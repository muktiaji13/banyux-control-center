// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::MIN_CPU_SAMPLE_GAP_MS;
use crate::system::current_time_hms;
use crate::utils::format::sanitize_display_text;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant, SystemTime};

const PF_KTHREAD: u64 = 0x0020_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    Running,
    Sleeping,
    DiskSleep,
    Stopped,
    Zombie,
    Idle,
    Other(char),
}

impl ProcessState {
    pub fn from_stat_char(ch: char) -> Self {
        match ch {
            'R' => Self::Running,
            'S' => Self::Sleeping,
            'D' => Self::DiskSleep,
            'T' | 't' => Self::Stopped,
            'Z' => Self::Zombie,
            'I' => Self::Idle,
            other => Self::Other(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Sleeping => "Sleeping",
            Self::DiskSleep => "Disk Sleep",
            Self::Stopped => "Stopped",
            Self::Zombie => "Zombie",
            Self::Idle => "Idle",
            Self::Other(_) => "Other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcStat {
    pub pid: u32,
    pub name: String,
    pub state: ProcessState,
    pub ppid: u32,
    pub is_kernel_thread: bool,
    pub total_ticks: u64,
    pub nice: i32,
    pub num_threads: u32,
    pub starttime_ticks: u64,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: Arc<str>,
    pub uid: Option<u32>,
    pub owner: Option<Arc<str>>,
    pub cpu_percent: f32,
    pub cpu_time_secs: u64,
    pub memory_bytes: u64,
    pub state: ProcessState,
    pub ppid: u32,
    pub is_kernel_thread: bool,
    pub num_threads: u32,
    pub nice: i32,
    pub starttime_ticks: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskManagerSnapshot {
    pub sampled_time_hms: String,
    pub cpu_calibrated: bool,
    pub total_memory_bytes: u64,
    pub total_processes: usize,
    pub processes: Vec<ProcessEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProcKey {
    pid: u32,
    starttime_ticks: u64,
}

#[derive(Debug, Clone)]
struct PrevProcRecord {
    ticks: u64,
    cpu_pct: f32,
    name: Arc<str>,
    uid: Option<u32>,
    owner: Option<Arc<str>>,
}

pub struct ProcessCollector {
    proc_root: PathBuf,
    passwd_path: PathBuf,
    page_size: u64,
    clk_tck: u64,
    logical_cores: usize,
    fallback_total_mem: u64,
    passwd_stamp: Option<(u64, Option<SystemTime>)>,
    passwd_map: HashMap<u32, Arc<str>>,
    uid_str_cache: HashMap<u32, Arc<str>>,
    prev_global_ticks: Option<u64>,
    prev_sample_at: Option<Instant>,
    prev_procs: HashMap<ProcKey, PrevProcRecord>,
    work_path: PathBuf,
}

impl Default for ProcessCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessCollector {
    pub fn new() -> Self {
        Self::with_paths(PathBuf::from("/proc"), PathBuf::from("/etc/passwd"))
    }

    pub fn with_paths(proc_root: PathBuf, passwd_path: PathBuf) -> Self {
        let page_size = query_sysconf_u64(libc::_SC_PAGESIZE, 4096);
        let clk_tck = query_sysconf_u64(libc::_SC_CLK_TCK, 100);
        let phys_pages = query_sysconf_u64(libc::_SC_PHYS_PAGES, 0);
        let fallback_total_mem = phys_pages.saturating_mul(page_size);
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        Self {
            proc_root,
            passwd_path,
            page_size,
            clk_tck,
            logical_cores,
            fallback_total_mem,
            passwd_stamp: None,
            passwd_map: HashMap::new(),
            uid_str_cache: HashMap::new(),
            prev_global_ticks: None,
            prev_sample_at: None,
            prev_procs: HashMap::new(),
            work_path: PathBuf::with_capacity(64),
        }
    }

    pub fn reset_baseline(&mut self) {
        self.prev_global_ticks = None;
        self.prev_sample_at = None;
        self.prev_procs.clear();
    }

    pub fn reset_and_shrink(&mut self) {
        self.reset_baseline();
        self.prev_procs.shrink_to_fit();
        self.uid_str_cache.clear();
        self.uid_str_cache.shrink_to_fit();
    }

    pub fn collect(&mut self) -> TaskManagerSnapshot {
        self.refresh_passwd_cache();

        let now = Instant::now();
        let cur_global_ticks = self.read_global_cpu_ticks();
        let total_memory_bytes = self
            .read_total_memory_bytes()
            .unwrap_or(self.fallback_total_mem);
        let had_baseline = self.prev_sample_at.is_some() && !self.prev_procs.is_empty();

        let (capacity_ticks, advance_baseline) = match (
            self.prev_global_ticks,
            cur_global_ticks,
            self.prev_sample_at,
        ) {
            (_, _, None) => (None, true),
            (Some(prev_g), Some(cur_g), Some(_)) if cur_g > prev_g => {
                (Some((cur_g - prev_g) as f64), true)
            }
            (Some(_), Some(_), Some(_)) => (None, false),
            (_, _, Some(prev_at)) => {
                let elapsed = now.duration_since(prev_at);
                if elapsed >= Duration::from_millis(MIN_CPU_SAMPLE_GAP_MS) {
                    let denom =
                        elapsed.as_secs_f64() * (self.clk_tck as f64) * (self.logical_cores as f64);
                    ((denom > 0.0).then_some(denom), true)
                } else {
                    (None, false)
                }
            }
        };

        let est_cap = self.prev_procs.len().max(128);
        let mut next_procs = if advance_baseline {
            HashMap::with_capacity(est_cap)
        } else {
            HashMap::new()
        };
        let mut processes = Vec::with_capacity(est_cap);
        let mut stat_buf = [0u8; 768];

        if let Ok(entries) = fs::read_dir(&self.proc_root) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    continue;
                };
                if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(pid) = name_str.parse::<u32>() else {
                    continue;
                };
                if pid == 0 {
                    continue;
                }

                self.work_path.clear();
                self.work_path.push(&self.proc_root);
                self.work_path.push(name_str);
                self.work_path.push("stat");

                let Ok(mut stat_file) = File::open(&self.work_path) else {
                    continue;
                };
                let Ok(n_read) = stat_file.read(&mut stat_buf) else {
                    continue;
                };
                let Some(stat) = parse_proc_stat_bytes(&stat_buf[..n_read], self.page_size) else {
                    continue;
                };
                if stat.pid != pid {
                    continue;
                }

                let key = ProcKey {
                    pid: stat.pid,
                    starttime_ticks: stat.starttime_ticks,
                };

                let (name_arc, uid, owner_arc, cpu_percent) =
                    if let Some(prev) = self.prev_procs.get(&key) {
                        let name = if prev.name.as_ref() == stat.name.as_str() {
                            Arc::clone(&prev.name)
                        } else {
                            Arc::from(stat.name.as_str())
                        };
                        let pct = if !advance_baseline {
                            prev.cpu_pct
                        } else if let Some(denom) = capacity_ticks {
                            let delta = stat.total_ticks.saturating_sub(prev.ticks) as f64;
                            ((delta / denom) * 100.0).clamp(0.0, 100.0) as f32
                        } else {
                            0.0
                        };
                        (name, prev.uid, prev.owner.clone(), pct)
                    } else {
                        self.work_path.pop();
                        let uid = fs::metadata(&self.work_path).ok().map(|m| m.uid());
                        let owner = uid.map(|u| self.resolve_uid_arc(u));
                        (Arc::from(stat.name.as_str()), uid, owner, 0.0)
                    };

                if advance_baseline {
                    next_procs.insert(
                        key,
                        PrevProcRecord {
                            ticks: stat.total_ticks,
                            cpu_pct: cpu_percent,
                            name: Arc::clone(&name_arc),
                            uid,
                            owner: owner_arc.clone(),
                        },
                    );
                }

                processes.push(ProcessEntry {
                    pid: stat.pid,
                    name: name_arc,
                    uid,
                    owner: owner_arc,
                    cpu_percent,
                    cpu_time_secs: stat.total_ticks / self.clk_tck.max(1),
                    memory_bytes: stat.rss_bytes,
                    state: stat.state,
                    ppid: stat.ppid,
                    is_kernel_thread: stat.is_kernel_thread,
                    num_threads: stat.num_threads,
                    nice: stat.nice,
                    starttime_ticks: stat.starttime_ticks,
                });
            }
        }

        let cpu_calibrated = if advance_baseline {
            self.prev_global_ticks = cur_global_ticks;
            self.prev_sample_at = Some(now);
            self.prev_procs = next_procs;
            had_baseline && capacity_ticks.is_some()
        } else {
            had_baseline
        };

        let total_processes = processes.len();
        TaskManagerSnapshot {
            sampled_time_hms: current_time_hms(),
            cpu_calibrated,
            total_memory_bytes,
            total_processes,
            processes,
        }
    }

    fn resolve_uid_arc(&mut self, uid: u32) -> Arc<str> {
        if let Some(found) = self.passwd_map.get(&uid) {
            return Arc::clone(found);
        }
        if let Some(cached) = self.uid_str_cache.get(&uid) {
            return Arc::clone(cached);
        }
        if self.uid_str_cache.len() >= 4096 {
            self.uid_str_cache.clear();
        }
        let arc: Arc<str> = Arc::from(uid.to_string());
        self.uid_str_cache.insert(uid, Arc::clone(&arc));
        arc
    }

    fn refresh_passwd_cache(&mut self) {
        let Ok(meta) = fs::metadata(&self.passwd_path) else {
            return;
        };
        let stamp = (meta.len(), meta.modified().ok());
        if self.passwd_stamp.as_ref() == Some(&stamp) {
            return;
        }
        if let Ok(raw) = fs::read_to_string(&self.passwd_path) {
            self.passwd_map = parse_passwd_map(&raw)
                .into_iter()
                .map(|(k, v)| (k, Arc::from(v)))
                .collect();
            self.passwd_stamp = Some(stamp);
        }
    }

    fn read_global_cpu_ticks(&mut self) -> Option<u64> {
        self.work_path.clear();
        self.work_path.push(&self.proc_root);
        self.work_path.push("stat");
        let mut file = File::open(&self.work_path).ok()?;
        let mut buf = [0u8; 512];
        let n = file.read(&mut buf).ok()?;
        let text = std::str::from_utf8(&buf[..n]).ok()?;
        parse_proc_global_cpu_ticks(text)
    }

    fn read_total_memory_bytes(&mut self) -> Option<u64> {
        self.work_path.clear();
        self.work_path.push(&self.proc_root);
        self.work_path.push("meminfo");
        let mut file = File::open(&self.work_path).ok()?;
        let mut buf = [0u8; 256];
        let n = file.read(&mut buf).ok()?;
        let text = std::str::from_utf8(&buf[..n]).ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb_str = rest.split_whitespace().next()?;
                let kb: u64 = kb_str.parse().ok()?;
                return (kb > 0).then_some(kb.saturating_mul(1024));
            }
        }
        None
    }
}

fn query_sysconf_u64(name: libc::c_int, fallback: u64) -> u64 {
    // SAFETY: sysconf is thread-safe and reads immutable kernel configuration constants.
    let val = unsafe { libc::sysconf(name) };
    if val > 0 {
        val as u64
    } else {
        fallback
    }
}

pub fn parse_proc_global_cpu_ticks(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let mut sum = 0u64;
            let mut count = 0usize;
            for tok in rest.split_whitespace().take(8) {
                let val: u64 = tok.parse().ok()?;
                sum = sum.saturating_add(val);
                count += 1;
            }
            return (count >= 4).then_some(sum);
        }
    }
    None
}

pub fn parse_passwd_map(raw: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(username) = parts.next() else {
            continue;
        };
        let _passwd = parts.next();
        let Some(uid_str) = parts.next() else {
            continue;
        };
        if username.is_empty() {
            continue;
        }
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.entry(uid).or_insert_with(|| username.to_string());
        }
    }
    map
}

pub fn parse_proc_stat_bytes(raw: &[u8], page_size: u64) -> Option<RawProcStat> {
    let open_paren = raw.iter().position(|&b| b == b'(')?;
    let close_paren = raw.iter().rposition(|&b| b == b')')?;
    if close_paren <= open_paren {
        return None;
    }

    let pid_str = std::str::from_utf8(&raw[..open_paren]).ok()?;
    let pid: u32 = pid_str.trim().parse().ok()?;
    let raw_name = String::from_utf8_lossy(&raw[open_paren + 1..close_paren]);
    let name = sanitize_display_text(&raw_name);
    let after = std::str::from_utf8(raw.get(close_paren + 1..)?)
        .ok()?
        .trim_start();

    let mut fields = after.split_whitespace();
    let state_ch = fields.next()?.chars().next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    let _pgrp = fields.next()?;
    let _session = fields.next()?;
    let _tty_nr = fields.next()?;
    let _tpgid = fields.next()?;
    let flags: u64 = fields.next()?.parse().ok()?;
    let _minflt = fields.next()?;
    let _cminflt = fields.next()?;
    let _majflt = fields.next()?;
    let _cmajflt = fields.next()?;
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    let _cutime = fields.next()?;
    let _cstime = fields.next()?;
    let _priority = fields.next()?;
    let nice: i32 = fields.next()?.parse().ok()?;
    let num_threads: u32 = fields.next()?.parse().ok()?;
    let _itrealvalue = fields.next()?;
    let starttime_ticks: u64 = fields.next()?.parse().ok()?;
    let _vsize = fields.next()?;
    let rss_pages: i64 = fields.next()?.parse().ok()?;

    let is_kernel_thread = pid == 2 || ppid == 2 || (flags & PF_KTHREAD != 0);
    let rss_bytes = (rss_pages.max(0) as u64).saturating_mul(page_size.max(1));

    Some(RawProcStat {
        pid,
        name,
        state: ProcessState::from_stat_char(state_ch),
        ppid,
        is_kernel_thread,
        total_ticks: utime.saturating_add(stime),
        nice,
        num_threads: num_threads.max(1),
        starttime_ticks,
        rss_bytes,
    })
}

pub fn parse_proc_stat(raw: &str, page_size: u64) -> Option<RawProcStat> {
    parse_proc_stat_bytes(raw.as_bytes(), page_size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessMemoryTier {
    Low,
    Moderate,
    High,
}

pub fn classify_process_memory(
    memory_bytes: u64,
    total_memory_bytes: u64,
) -> (f32, ProcessMemoryTier) {
    let pct = if total_memory_bytes > 0 {
        (((memory_bytes as f64 / total_memory_bytes as f64) * 100.0) as f32).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let tier = if pct >= 12.0 || memory_bytes >= 1024 * 1024 * 1024 {
        ProcessMemoryTier::High
    } else if pct >= 4.0 || memory_bytes >= 384 * 1024 * 1024 {
        ProcessMemoryTier::Moderate
    } else {
        ProcessMemoryTier::Low
    };

    (pct, tier)
}

enum WorkerMsg {
    Wake,
    Shutdown,
}

struct WorkerSync {
    next_epoch: AtomicU64,
    active_epoch: AtomicU64,
    pending_refresh: AtomicBool,
    in_flight: AtomicBool,
}

type WorkerCallback = Arc<dyn Fn(u64, ThreadId, TaskManagerSnapshot) + Send + Sync>;

pub struct ProcessRefreshWorker {
    sync: Arc<WorkerSync>,
    callback: WorkerCallback,
    thread_slot: Mutex<Option<(mpsc::Sender<WorkerMsg>, JoinHandle<()>)>>,
}

impl ProcessRefreshWorker {
    pub fn new(
        on_snapshot: impl Fn(u64, ThreadId, TaskManagerSnapshot) + Send + Sync + 'static,
    ) -> Self {
        Self {
            sync: Arc::new(WorkerSync {
                next_epoch: AtomicU64::new(1),
                active_epoch: AtomicU64::new(0),
                pending_refresh: AtomicBool::new(false),
                in_flight: AtomicBool::new(false),
            }),
            callback: Arc::new(on_snapshot),
            thread_slot: Mutex::new(None),
        }
    }

    pub fn activate_new_epoch(&self) -> u64 {
        let ep = self.sync.next_epoch.fetch_add(1, Ordering::SeqCst);
        self.sync.pending_refresh.store(false, Ordering::SeqCst);
        self.sync.active_epoch.store(ep, Ordering::SeqCst);
        ep
    }

    pub fn set_active_epoch(&self, epoch: u64) {
        if epoch > 0 {
            let _ = self.sync.next_epoch.fetch_max(epoch + 1, Ordering::SeqCst);
        }
        self.sync.pending_refresh.store(false, Ordering::SeqCst);
        self.sync.active_epoch.store(epoch, Ordering::SeqCst);
    }

    pub fn active_epoch(&self) -> u64 {
        self.sync.active_epoch.load(Ordering::SeqCst)
    }

    pub fn request_refresh(&self, epoch: u64) -> bool {
        if epoch == 0 || self.sync.active_epoch.load(Ordering::SeqCst) != epoch {
            return false;
        }
        self.sync.pending_refresh.store(true, Ordering::SeqCst);
        if self
            .sync
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let Some(sender) = self.ensure_sender() else {
                self.sync.in_flight.store(false, Ordering::SeqCst);
                return false;
            };
            if sender.send(WorkerMsg::Wake).is_err() {
                self.sync.in_flight.store(false, Ordering::SeqCst);
                return false;
            }
        }
        true
    }

    pub fn deactivate_and_reset(&self) {
        self.sync.active_epoch.store(0, Ordering::SeqCst);
        self.sync.pending_refresh.store(false, Ordering::SeqCst);
        if self
            .sync
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let guard = self
                .thread_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((tx, _)) = guard.as_ref() {
                if tx.send(WorkerMsg::Wake).is_err() {
                    self.sync.in_flight.store(false, Ordering::SeqCst);
                }
            } else {
                self.sync.in_flight.store(false, Ordering::SeqCst);
            }
        }
    }

    fn ensure_sender(&self) -> Option<mpsc::Sender<WorkerMsg>> {
        let mut guard = self
            .thread_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((tx, _)) = guard.as_ref() {
            return Some(tx.clone());
        }

        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        let sync = Arc::clone(&self.sync);
        let cb = Arc::clone(&self.callback);
        let handle = thread::Builder::new()
            .name("banyux-proc".to_string())
            .spawn(move || {
                let mut collector = ProcessCollector::new();
                let mut worker_epoch = 0u64;
                let tid = thread::current().id();
                while let Ok(msg) = rx.recv() {
                    match msg {
                        WorkerMsg::Wake => loop {
                            let cur_ep = sync.active_epoch.load(Ordering::SeqCst);
                            if cur_ep == 0 {
                                if worker_epoch != 0 {
                                    collector.reset_and_shrink();
                                    worker_epoch = 0;
                                }
                                sync.in_flight.store(false, Ordering::SeqCst);
                                if sync.active_epoch.load(Ordering::SeqCst) != 0
                                    && sync.pending_refresh.load(Ordering::SeqCst)
                                    && sync
                                        .in_flight
                                        .compare_exchange(
                                            false,
                                            true,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_ok()
                                {
                                    continue;
                                }
                                break;
                            }

                            while sync.pending_refresh.swap(false, Ordering::SeqCst) {
                                let target_epoch = sync.active_epoch.load(Ordering::SeqCst);
                                if target_epoch == 0 {
                                    break;
                                }
                                if worker_epoch != target_epoch {
                                    collector.reset_baseline();
                                    worker_epoch = target_epoch;
                                }
                                let snap = collector.collect();
                                if sync.active_epoch.load(Ordering::SeqCst) == target_epoch {
                                    cb(target_epoch, tid, snap);
                                }
                            }

                            sync.in_flight.store(false, Ordering::SeqCst);
                            if sync.pending_refresh.load(Ordering::SeqCst)
                                && sync.active_epoch.load(Ordering::SeqCst) != 0
                                && sync
                                    .in_flight
                                    .compare_exchange(
                                        false,
                                        true,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    )
                                    .is_ok()
                            {
                                continue;
                            }
                            break;
                        },
                        WorkerMsg::Shutdown => break,
                    }
                }
            })
            .ok()?;

        let cloned = tx.clone();
        *guard = Some((tx, handle));
        Some(cloned)
    }
}

impl Drop for ProcessRefreshWorker {
    fn drop(&mut self) {
        self.sync.active_epoch.store(0, Ordering::Release);
        self.sync.pending_refresh.store(false, Ordering::Release);
        let mut guard = self
            .thread_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((tx, handle)) = guard.take() {
            let _ = tx.send(WorkerMsg::Shutdown);
            let _ = handle.join();
        }
    }
}

pub fn parse_loadavg_total_tasks(content: &str) -> Option<u32> {
    let entities = content.split_whitespace().nth(3)?;
    let (_running, total_str) = entities.split_once('/')?;
    let total: u32 = total_str.parse().ok()?;
    (total > 0).then_some(total)
}

pub fn read_kernel_task_count() -> Option<u32> {
    let raw = fs::read_to_string("/proc/loadavg").ok()?;
    parse_loadavg_total_tasks(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSortColumn {
    Cpu,
    Memory,
    Name,
    Pid,
}

impl ProcessSortColumn {
    pub fn default_order(self) -> SortOrder {
        match self {
            Self::Cpu | Self::Memory => SortOrder::Descending,
            Self::Name | Self::Pid => SortOrder::Ascending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Ascending,
    Descending,
}

impl SortOrder {
    pub fn toggle(self) -> Self {
        match self {
            Self::Ascending => Self::Descending,
            Self::Descending => Self::Ascending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessScope {
    AllSystem,
    UserProcesses,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskManagerQuery {
    pub search: String,
    pub scope: ProcessScope,
    pub sort_by: ProcessSortColumn,
    pub sort_order: SortOrder,
}

impl Default for TaskManagerQuery {
    fn default() -> Self {
        Self {
            search: String::new(),
            scope: ProcessScope::AllSystem,
            sort_by: ProcessSortColumn::Cpu,
            sort_order: SortOrder::Descending,
        }
    }
}

pub fn query_processes(
    entries: &[ProcessEntry],
    query: &TaskManagerQuery,
    current_uid: u32,
) -> Vec<usize> {
    let trimmed = query.search.trim();
    let needle_lower = trimmed.to_lowercase();
    let has_search = !needle_lower.is_empty();

    let mut indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, p)| match query.scope {
            ProcessScope::AllSystem => true,
            ProcessScope::UserProcesses => !p.is_kernel_thread && p.uid == Some(current_uid),
        })
        .filter(|(_, p)| {
            if !has_search {
                return true;
            }
            contains_case_insensitive(&p.name, &needle_lower) || pid_contains_digits(p.pid, trimmed)
        })
        .map(|(idx, _)| idx)
        .collect();

    indices.sort_by(|&ia, &ib| {
        let a = &entries[ia];
        let b = &entries[ib];
        let primary = match query.sort_by {
            ProcessSortColumn::Cpu => a
                .cpu_percent
                .total_cmp(&b.cpu_percent)
                .then_with(|| a.memory_bytes.cmp(&b.memory_bytes)),
            ProcessSortColumn::Memory => a
                .memory_bytes
                .cmp(&b.memory_bytes)
                .then_with(|| a.cpu_percent.total_cmp(&b.cpu_percent)),
            ProcessSortColumn::Name => cmp_ascii_case_insensitive(&a.name, &b.name),
            ProcessSortColumn::Pid => a.pid.cmp(&b.pid),
        };
        let directed = match query.sort_order {
            SortOrder::Ascending => primary,
            SortOrder::Descending => primary.reverse(),
        };
        directed.then_with(|| a.pid.cmp(&b.pid))
    });

    indices
}

pub(crate) fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let n_bytes = needle_lower.as_bytes();
        if n_bytes.is_empty() {
            return true;
        }
        return haystack
            .as_bytes()
            .windows(n_bytes.len())
            .any(|w| w.eq_ignore_ascii_case(n_bytes));
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn pid_contains_digits(mut pid: u32, needle: &str) -> bool {
    if needle.is_empty() || !needle.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut buf = [0u8; 10];
    let mut pos = buf.len();
    if pid == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while pid > 0 {
            pos -= 1;
            buf[pos] = b'0' + (pid % 10) as u8;
            pid /= 10;
        }
    }
    let pid_bytes = &buf[pos..];
    let n_bytes = needle.as_bytes();
    pid_bytes.windows(n_bytes.len()).any(|w| w == n_bytes)
}

pub(crate) fn cmp_ascii_case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
    for (ca, cb) in a.bytes().zip(b.bytes()) {
        let ord = ca.to_ascii_lowercase().cmp(&cb.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineState {
    Available(String),
    EmptyKernelThread,
    Empty,
    Restricted,
    Exited,
}

impl CmdlineState {
    pub fn display_text(&self) -> String {
        match self {
            Self::Available(s) => s.clone(),
            Self::EmptyKernelThread => {
                "Unavailable (Kernel thread — no user-space command line)".to_string()
            }
            Self::Empty => "Unavailable (No command-line arguments exposed)".to_string(),
            Self::Restricted => "Restricted (Permission denied)".to_string(),
            Self::Exited => "Unavailable (Process has exited)".to_string(),
        }
    }
}

pub fn read_process_cmdline(proc_root: &Path, pid: u32, is_kernel_thread: bool) -> CmdlineState {
    let pid_dir = proc_root.join(pid.to_string());
    let cmd_path = pid_dir.join("cmdline");

    let file = match File::open(&cmd_path) {
        Ok(f) => f,
        Err(err) => {
            return match err.kind() {
                std::io::ErrorKind::NotFound => CmdlineState::Exited,
                std::io::ErrorKind::PermissionDenied => CmdlineState::Restricted,
                _ if !pid_dir.exists() => CmdlineState::Exited,
                _ => CmdlineState::Restricted,
            };
        }
    };

    let mut raw = Vec::with_capacity(256);
    if let Err(err) = file.take(4096).read_to_end(&mut raw) {
        return match err.kind() {
            std::io::ErrorKind::NotFound => CmdlineState::Exited,
            std::io::ErrorKind::PermissionDenied => CmdlineState::Restricted,
            _ => CmdlineState::Exited,
        };
    }

    let args: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .map(|seg| {
            String::from_utf8_lossy(seg)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty())
        .collect();

    if args.is_empty() {
        return if is_kernel_thread {
            CmdlineState::EmptyKernelThread
        } else {
            CmdlineState::Empty
        };
    }

    let mut joined = args.join(" ");
    if joined.chars().count() > 512 {
        let cutoff = joined
            .char_indices()
            .nth(512)
            .map(|(i, _)| i)
            .unwrap_or(joined.len());
        joined.truncate(cutoff);
        joined.push('…');
    }
    CmdlineState::Available(joined)
}

pub fn current_effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and always succeeds on POSIX/Linux.
    unsafe { libc::geteuid() }
}

const PROTECTED_DAEMON_NAMES: &[&str] = &[
    "systemd",
    "init",
    "dbus-daemon",
    "dbus-broker",
    "dbus-broker-lau",
    "gnome-session-b",
    "gnome-session-binary",
    "Xorg",
    "Xwayland",
    "wayland",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateDenyReason {
    ProtectedPid,
    KernelThread,
    SelfProcess,
    ProtectedSystemDaemon,
    NotOwnedByCurrentUser,
}

impl TerminateDenyReason {
    pub fn message(self) -> &'static str {
        match self {
            Self::ProtectedPid => "Protected init/kernel manager PID cannot be terminated.",
            Self::KernelThread => "Linux kernel threads cannot be terminated from user space.",
            Self::SelfProcess => {
                "Close BANYUX Control Center normally using the window close button."
            }
            Self::ProtectedSystemDaemon => {
                "Protected desktop/system session daemon cannot be terminated."
            }
            Self::NotOwnedByCurrentUser => {
                "Owned by another user — only processes owned by your account can be ended."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateOutcome {
    Sent,
    AlreadyExited,
    PermissionDenied,
    Denied(TerminateDenyReason),
    SystemError(i32),
}

impl TerminateOutcome {
    pub fn message(self, pid: u32, name: &str) -> String {
        match self {
            Self::Sent => format!("Sent graceful SIGTERM to \"{name}\" (PID {pid})."),
            Self::AlreadyExited => format!("Process \"{name}\" (PID {pid}) has already exited."),
            Self::PermissionDenied => {
                format!("Permission denied when sending SIGTERM to PID {pid}.")
            }
            Self::Denied(reason) => reason.message().to_string(),
            Self::SystemError(errno) => {
                format!("Kernel rejected SIGTERM for PID {pid} (errno {errno}).")
            }
        }
    }
}

pub fn check_termination_eligibility(
    proc: &ProcessEntry,
    current_uid: u32,
    self_pid: u32,
) -> Result<(), TerminateDenyReason> {
    if proc.pid <= 2 {
        return Err(TerminateDenyReason::ProtectedPid);
    }
    if proc.is_kernel_thread {
        return Err(TerminateDenyReason::KernelThread);
    }
    if proc.pid == self_pid {
        return Err(TerminateDenyReason::SelfProcess);
    }
    if PROTECTED_DAEMON_NAMES
        .iter()
        .any(|d| proc.name.eq_ignore_ascii_case(d))
    {
        return Err(TerminateDenyReason::ProtectedSystemDaemon);
    }
    if proc.uid != Some(current_uid) {
        return Err(TerminateDenyReason::NotOwnedByCurrentUser);
    }
    Ok(())
}

pub fn terminate_process_sigterm(
    proc_root: &Path,
    target: &ProcessEntry,
    current_uid: u32,
    self_pid: u32,
) -> TerminateOutcome {
    if let Err(reason) = check_termination_eligibility(target, current_uid, self_pid) {
        return TerminateOutcome::Denied(reason);
    }

    let Ok(pid_i32) = i32::try_from(target.pid) else {
        return TerminateOutcome::Denied(TerminateDenyReason::ProtectedPid);
    };
    if pid_i32 <= 2 {
        return TerminateOutcome::Denied(TerminateDenyReason::ProtectedPid);
    }

    struct OwnedPidFd(libc::c_int);
    impl Drop for OwnedPidFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    // Open a Linux pidfd BEFORE inspecting /proc/<pid>/stat when operating on live /proc so PID reuse cannot redirect SIGTERM!
    let live_pidfd: Option<OwnedPidFd> = if proc_root == Path::new("/proc") {
        // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int flags)` and returns an owned FD or -1 on error.
        let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_i32, 0 as libc::c_uint) };
        if raw_fd >= 0 {
            Some(OwnedPidFd(raw_fd as libc::c_int))
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => return TerminateOutcome::AlreadyExited,
                Some(libc::ENOSYS) => None,
                _ => None,
            }
        }
    } else {
        None
    };

    // Re-verify live /proc/<pid> identity right before kill() to prevent TOCTOU / PID-reuse signaling
    let pid_dir = proc_root.join(target.pid.to_string());
    let live_meta = match fs::metadata(&pid_dir) {
        Ok(m) => m,
        Err(err) => {
            return match err.kind() {
                std::io::ErrorKind::NotFound => TerminateOutcome::AlreadyExited,
                std::io::ErrorKind::PermissionDenied => TerminateOutcome::PermissionDenied,
                _ => TerminateOutcome::AlreadyExited,
            };
        }
    };

    if live_meta.uid() != current_uid {
        return TerminateOutcome::Denied(TerminateDenyReason::NotOwnedByCurrentUser);
    }

    let stat_raw = match fs::read(pid_dir.join("stat")) {
        Ok(b) => b,
        Err(err) => {
            return match err.kind() {
                std::io::ErrorKind::NotFound => TerminateOutcome::AlreadyExited,
                std::io::ErrorKind::PermissionDenied => TerminateOutcome::PermissionDenied,
                _ => TerminateOutcome::AlreadyExited,
            };
        }
    };

    let Some(live_stat) = parse_proc_stat_bytes(&stat_raw, 4096) else {
        return TerminateOutcome::AlreadyExited;
    };

    if live_stat.pid != target.pid || live_stat.starttime_ticks != target.starttime_ticks {
        return TerminateOutcome::AlreadyExited;
    }
    if live_stat.is_kernel_thread {
        return TerminateOutcome::Denied(TerminateDenyReason::KernelThread);
    }
    if PROTECTED_DAEMON_NAMES
        .iter()
        .any(|d| live_stat.name.eq_ignore_ascii_case(d))
    {
        return TerminateOutcome::Denied(TerminateDenyReason::ProtectedSystemDaemon);
    }

    if let Some(pfd) = &live_pidfd {
        // SAFETY: `pfd.0` is a verified pidfd pinned to `(target.pid, target.starttime_ticks)`.
        let sig_rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pfd.0,
                libc::SIGTERM,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if sig_rc == 0 {
            return TerminateOutcome::Sent;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => return TerminateOutcome::AlreadyExited,
            Some(libc::EPERM) | Some(libc::EACCES) => return TerminateOutcome::PermissionDenied,
            Some(libc::ENOSYS) => {}
            Some(errno) => return TerminateOutcome::SystemError(errno),
            None => return TerminateOutcome::SystemError(-1),
        }
    }

    // SAFETY: pid_i32 > 2 is verified above as a live user-owned non-kernel process matching starttime.
    let rc = unsafe { libc::kill(pid_i32, libc::SIGTERM) };
    if rc == 0 {
        return TerminateOutcome::Sent;
    }

    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => TerminateOutcome::AlreadyExited,
        Some(libc::EPERM) | Some(libc::EACCES) => TerminateOutcome::PermissionDenied,
        Some(errno) => TerminateOutcome::SystemError(errno),
        None => TerminateOutcome::SystemError(-1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg_parser_extracts_total_tasks_and_rejects_malformed_input() {
        assert_eq!(
            parse_loadavg_total_tasks("0.42 0.38 0.31 2/845 19402\n"),
            Some(845)
        );
        assert_eq!(parse_loadavg_total_tasks("corrupted"), None);
        assert_eq!(
            parse_loadavg_total_tasks("0.1 0.1 0.1 2/notanumber 1"),
            None
        );
        assert!(read_kernel_task_count().is_some_and(|n| n >= 1));
    }

    #[test]
    fn proc_stat_parser_handles_nested_parentheses_spaces_and_kernel_threads() {
        let normal = "4821 (Web Content (1)) R 1900 4821 4821 0 -1 4194304 120 0 2 0 1500 500 0 0 20 0 64 0 987654 2000000000 325120 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 1 0 0 0 0 0\n";
        let parsed = parse_proc_stat(normal, 4096).expect("valid stat line");
        assert_eq!(parsed.pid, 4821);
        assert_eq!(parsed.name, "Web Content (1)");
        assert_eq!(parsed.state, ProcessState::Running);
        assert_eq!(parsed.ppid, 1900);
        assert!(!parsed.is_kernel_thread);
        assert_eq!(parsed.total_ticks, 2000);
        assert_eq!(parsed.nice, 0);
        assert_eq!(parsed.num_threads, 64);
        assert_eq!(parsed.starttime_ticks, 987_654);
        assert_eq!(parsed.rss_bytes, 325_120 * 4096);

        let kthread =
            "89 (kworker/u8:2-ev) I 2 0 0 0 -1 69238880 0 0 0 0 12 34 0 0 20 -5 1 0 150 0 -3\n";
        let kp = parse_proc_stat(kthread, 4096).expect("valid kernel thread stat");
        assert_eq!(kp.pid, 89);
        assert_eq!(kp.state, ProcessState::Idle);
        assert!(kp.is_kernel_thread);
        assert_eq!(kp.nice, -5);
        assert_eq!(kp.rss_bytes, 0);

        assert!(parse_proc_stat("", 4096).is_none());
        assert!(parse_proc_stat("123 (unclosed R 1 2 3", 4096).is_none());
        assert!(parse_proc_stat("notapid (bash) S 1 1 1", 4096).is_none());
        assert!(parse_proc_stat("123 (bash) S 1 1", 4096).is_none());
    }

    #[test]
    fn global_cpu_ticks_and_passwd_map_parse_cleanly() {
        let stat = "cpu  1000 20 300 8000 50 10 20 0 999 888\ncpu0 500 10 150 4000 25 5 10 0 0 0\n";
        assert_eq!(parse_proc_global_cpu_ticks(stat), Some(9400));
        assert_eq!(parse_proc_global_cpu_ticks("intr 1 2 3\n"), None);

        let passwd = "root:x:0:0:root:/root:/bin/bash\n# comment\nmukti:x:1000:1000:Mukti:/home/mukti:/bin/bash\nmalformed_line\n";
        let map = parse_passwd_map(passwd);
        assert_eq!(map.get(&0).map(String::as_str), Some("root"));
        assert_eq!(map.get(&1000).map(String::as_str), Some("mukti"));
    }

    #[test]
    fn collector_handles_calibration_deltas_vanishing_restricted_malformed_and_pid_reuse() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = PathBuf::from(format!(
            "/tmp/banyux_proc_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let proc_root = dir.join("proc");
        fs::create_dir_all(proc_root.join("net")).unwrap();
        fs::create_dir_all(proc_root.join("101")).unwrap();
        fs::create_dir_all(proc_root.join("102")).unwrap();
        fs::create_dir_all(proc_root.join("103")).unwrap();
        fs::create_dir_all(proc_root.join("104")).unwrap();
        fs::create_dir_all(proc_root.join("105")).unwrap();

        let passwd_path = dir.join("passwd");
        let my_uid = unsafe { libc::geteuid() };
        fs::write(
            &passwd_path,
            format!("testowner:x:{my_uid}:{my_uid}::/home/test:/bin/sh\n"),
        )
        .unwrap();

        fs::write(proc_root.join("stat"), "cpu  1000 0 200 8800 0 0 0 0 0 0\n").unwrap();
        fs::write(
            proc_root.join("101/stat"),
            "101 (firefox-bin) R 1 101 101 0 -1 0 0 0 0 0 100 50 0 0 20 0 12 0 5000 0 1024\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("102/stat"),
            "102 (ephemeral) S 1 102 102 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 5010 0 128\n",
        )
        .unwrap();
        fs::write(proc_root.join("103/stat"), "corrupted_stat_line\n").unwrap();
        let restricted_stat = proc_root.join("104/stat");
        fs::write(
            &restricted_stat,
            "104 (secret) S 1 104 104 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 5020 0 64\n",
        )
        .unwrap();
        fs::set_permissions(&restricted_stat, fs::Permissions::from_mode(0o000)).unwrap();
        fs::write(
            proc_root.join("105/stat"),
            "105 (old-worker) S 1 105 105 0 -1 0 0 0 0 0 900 100 0 0 20 0 1 0 1111 0 256\n",
        )
        .unwrap();

        let mut collector = ProcessCollector::with_paths(proc_root.clone(), passwd_path);
        let snap1 = collector.collect();
        assert!(!snap1.cpu_calibrated);
        assert_eq!(snap1.total_processes, 3);
        let ff1 = snap1.processes.iter().find(|p| p.pid == 101).unwrap();
        assert_eq!(ff1.cpu_percent, 0.0);
        assert_eq!(ff1.owner.as_deref(), Some("testowner"));
        assert!(ff1.memory_bytes >= 1024 * 4096);

        // Advance global CPU by 1000 ticks, PID 101 by 90 ticks (9.0%), remove PID 102, recycle PID 105
        fs::write(proc_root.join("stat"), "cpu  1600 0 400 9000 0 0 0 0 0 0\n").unwrap();
        fs::write(
            proc_root.join("101/stat"),
            "101 (firefox-bin) R 1 101 101 0 -1 0 0 0 0 0 160 80 0 0 20 0 12 0 5000 0 1024\n",
        )
        .unwrap();
        fs::remove_dir_all(proc_root.join("102")).unwrap();
        fs::write(
            proc_root.join("105/stat"),
            "105 (new-worker) R 1 105 105 0 -1 0 0 0 0 0 50 0 0 0 20 0 1 0 9999 0 512\n",
        )
        .unwrap();

        let snap2 = collector.collect();
        assert!(snap2.cpu_calibrated);
        assert_eq!(snap2.total_processes, 2);
        assert!(snap2.processes.iter().all(|p| p.pid != 102));

        let ff2 = snap2.processes.iter().find(|p| p.pid == 101).unwrap();
        assert!((ff2.cpu_percent - 9.0).abs() < 0.05);

        let recycled = snap2.processes.iter().find(|p| p.pid == 105).unwrap();
        assert_eq!(recycled.name.as_ref(), "new-worker");
        assert_eq!(recycled.cpu_percent, 0.0);

        fs::set_permissions(&restricted_stat, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    fn sample_entry(
        pid: u32,
        name: &str,
        uid: Option<u32>,
        cpu: f32,
        mem: u64,
        is_kthread: bool,
    ) -> ProcessEntry {
        ProcessEntry {
            pid,
            name: Arc::from(name),
            uid,
            owner: uid.map(|u| {
                if u == 0 {
                    Arc::from("root")
                } else {
                    Arc::from("mukti")
                }
            }),
            cpu_percent: cpu,
            cpu_time_secs: 12,
            memory_bytes: mem,
            state: ProcessState::Sleeping,
            ppid: if is_kthread { 2 } else { 1 },
            is_kernel_thread: is_kthread,
            num_threads: 4,
            nice: 0,
            starttime_ticks: 1000 + pid as u64,
        }
    }

    #[test]
    fn query_sorts_and_filters_by_name_pid_scope_and_empty_results() {
        let entries = vec![
            sample_entry(1, "systemd", Some(0), 0.2, 16_000_000, false),
            sample_entry(88, "kworker/0:1", Some(0), 1.5, 0, true),
            sample_entry(2148, "gnome-shell", Some(1000), 4.8, 412_000_000, false),
            sample_entry(4821, "Firefox-Bin", Some(1000), 9.2, 1_240_000_000, false),
            sample_entry(6310, "code-oss", Some(1000), 2.1, 684_000_000, false),
        ];

        // Default query: AllSystem, Cpu Descending
        let q_default = TaskManagerQuery::default();
        let idx = query_processes(&entries, &q_default, 1000);
        let pids: Vec<u32> = idx.iter().map(|&i| entries[i].pid).collect();
        assert_eq!(pids, vec![4821, 2148, 6310, 88, 1]);

        // Sort by Memory Descending then Ascending
        let q_mem = TaskManagerQuery {
            sort_by: ProcessSortColumn::Memory,
            sort_order: SortOrder::Descending,
            ..TaskManagerQuery::default()
        };
        let mem_pids: Vec<u32> = query_processes(&entries, &q_mem, 1000)
            .iter()
            .map(|&i| entries[i].pid)
            .collect();
        assert_eq!(mem_pids, vec![4821, 6310, 2148, 1, 88]);

        // Sort by Name Ascending (case-insensitive)
        let q_name = TaskManagerQuery {
            sort_by: ProcessSortColumn::Name,
            sort_order: SortOrder::Ascending,
            ..TaskManagerQuery::default()
        };
        let name_pids: Vec<u32> = query_processes(&entries, &q_name, 1000)
            .iter()
            .map(|&i| entries[i].pid)
            .collect();
        assert_eq!(name_pids, vec![6310, 4821, 2148, 88, 1]);

        // Sort by PID Ascending
        let q_pid = TaskManagerQuery {
            sort_by: ProcessSortColumn::Pid,
            sort_order: SortOrder::Ascending,
            ..TaskManagerQuery::default()
        };
        let asc_pids: Vec<u32> = query_processes(&entries, &q_pid, 1000)
            .iter()
            .map(|&i| entries[i].pid)
            .collect();
        assert_eq!(asc_pids, vec![1, 88, 2148, 4821, 6310]);

        // Search by case-insensitive process name
        let q_search_name = TaskManagerQuery {
            search: "  firefox ".to_string(),
            ..TaskManagerQuery::default()
        };
        let sn = query_processes(&entries, &q_search_name, 1000);
        assert_eq!(sn.len(), 1);
        assert_eq!(entries[sn[0]].pid, 4821);

        // Search by partial PID digits
        let q_search_pid = TaskManagerQuery {
            search: "214".to_string(),
            ..TaskManagerQuery::default()
        };
        let sp = query_processes(&entries, &q_search_pid, 1000);
        assert_eq!(sp.len(), 1);
        assert_eq!(entries[sp[0]].pid, 2148);

        // Empty search results
        let q_empty = TaskManagerQuery {
            search: "nonexistent_daemon_99999".to_string(),
            ..TaskManagerQuery::default()
        };
        assert!(query_processes(&entries, &q_empty, 1000).is_empty());

        // UserProcesses scope excludes root (UID 0) and kernel threads
        let q_user = TaskManagerQuery {
            scope: ProcessScope::UserProcesses,
            ..TaskManagerQuery::default()
        };
        let user_pids: Vec<u32> = query_processes(&entries, &q_user, 1000)
            .iter()
            .map(|&i| entries[i].pid)
            .collect();
        assert_eq!(user_pids, vec![4821, 2148, 6310]);
    }

    #[test]
    fn cmdline_reader_distinguishes_available_empty_kernel_restricted_and_exited() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from(format!(
            "/tmp/banyux_cmdline_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("200")).unwrap();
        fs::create_dir_all(root.join("201")).unwrap();
        fs::create_dir_all(root.join("202")).unwrap();
        fs::create_dir_all(root.join("203")).unwrap();

        fs::write(
            root.join("200/cmdline"),
            b"/usr/lib/firefox/firefox-bin\0-contentproc\0\0",
        )
        .unwrap();
        fs::write(root.join("201/cmdline"), b"").unwrap();
        fs::write(root.join("202/cmdline"), b"").unwrap();
        let restricted = root.join("203/cmdline");
        fs::write(&restricted, b"/sbin/secret\0").unwrap();
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();

        assert_eq!(
            read_process_cmdline(&root, 200, false),
            CmdlineState::Available("/usr/lib/firefox/firefox-bin -contentproc".to_string())
        );
        assert_eq!(
            read_process_cmdline(&root, 201, true),
            CmdlineState::EmptyKernelThread
        );
        assert_eq!(read_process_cmdline(&root, 202, false), CmdlineState::Empty);
        assert_eq!(
            read_process_cmdline(&root, 203, false),
            CmdlineState::Restricted
        );
        assert_eq!(
            read_process_cmdline(&root, 99999, false),
            CmdlineState::Exited
        );

        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_termination_enforces_ownership_protections_pid_reuse_and_real_sigterm() {
        use std::process::Command;

        let my_uid = current_effective_uid();
        let self_pid = std::process::id();

        // Block PID 1, PID 2, kernel threads, self, protected daemons, and root-owned processes
        let init_proc = sample_entry(1, "init", Some(my_uid), 0.0, 1024, false);
        assert_eq!(
            check_termination_eligibility(&init_proc, my_uid, self_pid),
            Err(TerminateDenyReason::ProtectedPid)
        );

        let kthread = sample_entry(45, "kthreadd-helper", Some(my_uid), 0.0, 0, true);
        assert_eq!(
            check_termination_eligibility(&kthread, my_uid, self_pid),
            Err(TerminateDenyReason::KernelThread)
        );

        let self_proc = sample_entry(self_pid, "banyux-control", Some(my_uid), 0.5, 4096, false);
        assert_eq!(
            check_termination_eligibility(&self_proc, my_uid, self_pid),
            Err(TerminateDenyReason::SelfProcess)
        );

        let protected_daemon = sample_entry(900, "dbus-daemon", Some(my_uid), 0.1, 4096, false);
        assert_eq!(
            check_termination_eligibility(&protected_daemon, my_uid, self_pid),
            Err(TerminateDenyReason::ProtectedSystemDaemon)
        );

        let other_user = sample_entry(901, "nginx", Some(my_uid + 1), 0.1, 4096, false);
        assert_eq!(
            check_termination_eligibility(&other_user, my_uid, self_pid),
            Err(TerminateDenyReason::NotOwnedByCurrentUser)
        );

        // Spawn a real owned child sleep process, collect it from /proc, and terminate via SIGTERM
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let child_pid = child.id();

        let mut collector = ProcessCollector::new();
        let snap = collector.collect();
        let target = snap
            .processes
            .iter()
            .find(|p| p.pid == child_pid)
            .expect("spawned sleep process present in /proc")
            .clone();
        assert_eq!(
            check_termination_eligibility(&target, my_uid, self_pid),
            Ok(())
        );

        // Tampered starttime_ticks (simulating PID reuse right before signal) must NOT kill child!
        let mut stale_target = target.clone();
        stale_target.starttime_ticks = target.starttime_ticks.wrapping_add(99_999);
        assert_eq!(
            terminate_process_sigterm(Path::new("/proc"), &stale_target, my_uid, self_pid),
            TerminateOutcome::AlreadyExited
        );
        assert!(child.try_wait().unwrap().is_none());

        // Authentic target receives graceful SIGTERM and exits cleanly
        assert_eq!(
            terminate_process_sigterm(Path::new("/proc"), &target, my_uid, self_pid),
            TerminateOutcome::Sent
        );
        let status = child.wait().expect("wait on terminated sleep child");
        assert!(!status.success());

        // Re-sending after process exited reports AlreadyExited cleanly
        assert_eq!(
            terminate_process_sigterm(Path::new("/proc"), &target, my_uid, self_pid),
            TerminateOutcome::AlreadyExited
        );

        // TOCTOU execve into protected daemon name (same pid + starttime_ticks) must be denied
        let fake_proc = std::env::temp_dir().join(format!("banyux_execve_toctou_{self_pid}"));
        let _ = fs::remove_dir_all(&fake_proc);
        fs::create_dir_all(fake_proc.join("555")).unwrap();
        fs::write(
            fake_proc.join("555/stat"),
            "555 (dbus-daemon) S 1 555 555 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 1555 0 128\n",
        )
        .unwrap();
        let pre_exec_entry = sample_entry(555, "harmless-app", Some(my_uid), 0.1, 4096, false);
        assert_eq!(
            terminate_process_sigterm(&fake_proc, &pre_exec_entry, my_uid, self_pid),
            TerminateOutcome::Denied(TerminateDenyReason::ProtectedSystemDaemon)
        );
        let _ = fs::remove_dir_all(&fake_proc);
    }

    #[test]
    fn sub_jiffy_collect_with_unchanged_proc_stat_preserves_cpu_percent_without_spike() {
        let dir = std::env::temp_dir().join(format!("banyux_subjiffy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let proc_root = dir.join("proc");
        fs::create_dir_all(proc_root.join("101")).unwrap();
        let passwd_path = dir.join("passwd");
        fs::write(&passwd_path, "").unwrap();

        fs::write(proc_root.join("stat"), "cpu  1000 0 200 8800 0 0 0 0 0 0\n").unwrap();
        fs::write(
            proc_root.join("101/stat"),
            "101 (app) R 1 101 101 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 5000 0 256\n",
        )
        .unwrap();

        let mut collector = ProcessCollector::with_paths(proc_root.clone(), passwd_path);
        let _s1 = collector.collect();

        // Normal 1000-tick interval: +90 proc ticks -> 9.0%
        fs::write(proc_root.join("stat"), "cpu  1600 0 400 9000 0 0 0 0 0 0\n").unwrap();
        fs::write(
            proc_root.join("101/stat"),
            "101 (app) R 1 101 101 0 -1 0 0 0 0 0 160 80 0 0 20 0 1 0 5000 0 256\n",
        )
        .unwrap();
        let s2 = collector.collect();
        assert!((s2.processes[0].cpu_percent - 9.0).abs() < 0.05);

        // Immediate rapid refresh where /proc/stat ticks have NOT incremented yet (11000 == 11000)
        // Even if pid stat gained 1 tick, it must preserve 9.0% rather than spiking to 100% via wall-clock fallback
        fs::write(
            proc_root.join("101/stat"),
            "101 (app) R 1 101 101 0 -1 0 0 0 0 0 161 80 0 0 20 0 1 0 5000 0 256\n",
        )
        .unwrap();
        let s3 = collector.collect();
        assert!(
            (s3.processes[0].cpu_percent - 9.0).abs() < 0.05,
            "expected preserved 9.0% on sub-jiffy refresh, got {}",
            s3.processes[0].cpu_percent
        );

        // Next full 1000-tick interval (12000 vs 11000, 290 vs 240 -> 5.0%) remains accurate!
        fs::write(proc_root.join("stat"), "cpu  2100 0 400 9500 0 0 0 0 0 0\n").unwrap();
        fs::write(
            proc_root.join("101/stat"),
            "101 (app) R 1 101 101 0 -1 0 0 0 0 0 210 80 0 0 20 0 1 0 5000 0 256\n",
        )
        .unwrap();
        let s4 = collector.collect();
        assert!((s4.processes[0].cpu_percent - 5.0).abs() < 0.05);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_tier_classifier_highlights_high_ram_without_false_danger() {
        let total_8gib = 8 * 1024 * 1024 * 1024u64;

        let (pct_low, tier_low) = classify_process_memory(40 * 1024 * 1024, total_8gib);
        assert!(pct_low < 1.0);
        assert_eq!(tier_low, ProcessMemoryTier::Low);

        let (pct_mod, tier_mod) = classify_process_memory(512 * 1024 * 1024, total_8gib);
        assert!((pct_mod - 6.25).abs() < 0.1);
        assert_eq!(tier_mod, ProcessMemoryTier::Moderate);

        let (pct_high, tier_high) = classify_process_memory(1536 * 1024 * 1024, total_8gib);
        assert!((pct_high - 18.75).abs() < 0.1);
        assert_eq!(tier_high, ProcessMemoryTier::High);
    }

    #[test]
    fn background_worker_reuses_single_thread_prevents_overlap_and_drops_stale_epochs() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (tx, rx) = mpsc::channel();
        let worker = ProcessRefreshWorker::new(move |epoch, worker_tid, snap| {
            let _ = tx.send((epoch, worker_tid, snap));
        });

        // Rapid overlapping requests coalesce without spawning multiple worker threads
        worker.set_active_epoch(1);
        for _ in 0..8 {
            worker.request_refresh(1);
        }
        let (ep1, tid1, snap1) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first worker snapshot");
        assert_eq!(ep1, 1);
        assert_ne!(tid1, std::thread::current().id());
        assert!(snap1.total_processes >= 2);
        while rx.try_recv().is_ok() {}

        // Stale epoch request must be ignored once active epoch advances (simulating navigation away)
        worker.set_active_epoch(2);
        worker.request_refresh(1); // stale epoch 1!
        worker.request_refresh(2); // current epoch 2!

        let (ep2, tid2, snap2) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second worker snapshot");
        assert_eq!(ep2, 2, "stale epoch 1 snapshot must not be emitted");
        assert_eq!(tid1, tid2, "worker must reuse the same background thread");
        assert!(snap2.total_processes >= 2);

        // Deactivation must zero active_epoch so off-page callbacks cannot trigger scans
        worker.deactivate_and_reset();
        assert_eq!(worker.active_epoch(), 0);

        // Rapid deactivate -> activate_new_epoch must preserve baseline calibration for the new epoch
        let ep3 = worker.activate_new_epoch();
        assert!(ep3 > ep2);
        assert_eq!(worker.active_epoch(), ep3);
        worker.request_refresh(ep3);
        let (_, _, snap3_first) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ep3 baseline sample");
        assert!(!snap3_first.cpu_calibrated);

        std::thread::sleep(Duration::from_millis(220));
        worker.request_refresh(ep3);
        let (_, _, snap3_second) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ep3 calibrated sample");
        assert!(
            snap3_second.cpu_calibrated,
            "new epoch baseline must not be wiped by prior deactivation"
        );
    }

    #[test]
    fn final_audit_non_utf8_comm_enumerated_and_sanitized() {
        // BUG-07: Processes with raw non-UTF-8 bytes in `/proc/<pid>/stat` `(<comm>)` must NOT be silently dropped!
        let sb = std::env::temp_dir().join(format!("banyux_proc_nonutf8_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sb);
        let proc_dir = sb.join("proc");
        fs::create_dir_all(proc_dir.join("4321")).unwrap();
        fs::write(proc_dir.join("stat"), "cpu  1000 0 500 8000 0 0 0 0 0 0\n").unwrap();
        fs::write(proc_dir.join("meminfo"), "MemTotal:        8192000 kB\n").unwrap();
        let passwd_path = sb.join("passwd");
        fs::write(&passwd_path, "mukti:x:1000:1000::/home/mukti:/bin/bash\n").unwrap();

        let mut raw_stat = Vec::new();
        raw_stat.extend_from_slice(b"4321 (app\xff\x1bname) S 1 4321 4321 0 -1 4194304 10 0 0 0 25 10 0 0 20 0 2 0 99999 40960000 512 18446744073709551615\n");
        fs::write(proc_dir.join("4321/stat"), &raw_stat).unwrap();

        let mut col = ProcessCollector::with_paths(proc_dir, passwd_path);
        let snap = col.collect();
        let _ = fs::remove_dir_all(&sb);
        assert_eq!(
            snap.processes.len(),
            1,
            "BUG-07: process with non-UTF-8 comm bytes must appear in TaskManagerSnapshot"
        );
        assert_eq!(snap.processes[0].pid, 4321);
        assert!(snap.processes[0].name.contains("app"));
        assert!(!snap.processes[0].name.contains('\x1b'));
    }
}
