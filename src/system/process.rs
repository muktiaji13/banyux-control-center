// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::current_time_hms;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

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
    pub name: String,
    pub uid: Option<u32>,
    pub owner: Option<String>,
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
    pub total_processes: usize,
    pub processes: Vec<ProcessEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProcKey {
    pid: u32,
    starttime_ticks: u64,
}

pub struct ProcessCollector {
    proc_root: PathBuf,
    passwd_path: PathBuf,
    page_size: u64,
    clk_tck: u64,
    logical_cores: usize,
    passwd_stamp: Option<(u64, Option<SystemTime>)>,
    passwd_map: HashMap<u32, String>,
    prev_global_ticks: Option<u64>,
    prev_sample_at: Option<Instant>,
    prev_proc_ticks: HashMap<ProcKey, u64>,
    scratch_buf: String,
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
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        Self {
            proc_root,
            passwd_path,
            page_size,
            clk_tck,
            logical_cores,
            passwd_stamp: None,
            passwd_map: HashMap::new(),
            prev_global_ticks: None,
            prev_sample_at: None,
            prev_proc_ticks: HashMap::new(),
            scratch_buf: String::with_capacity(512),
        }
    }

    pub fn proc_root(&self) -> &Path {
        &self.proc_root
    }

    pub fn reset_baseline(&mut self) {
        self.prev_global_ticks = None;
        self.prev_sample_at = None;
        self.prev_proc_ticks.clear();
    }

    pub fn collect(&mut self) -> TaskManagerSnapshot {
        self.refresh_passwd_cache();

        let now = Instant::now();
        let cur_global_ticks = self.read_global_cpu_ticks();
        let had_baseline = self.prev_sample_at.is_some() && !self.prev_proc_ticks.is_empty();

        let capacity_ticks = match (
            self.prev_global_ticks,
            cur_global_ticks,
            self.prev_sample_at,
        ) {
            (Some(prev_g), Some(cur_g), _) if cur_g > prev_g => Some((cur_g - prev_g) as f64),
            (_, _, Some(prev_at)) => {
                let secs = now.duration_since(prev_at).as_secs_f64();
                let denom = secs * (self.clk_tck as f64) * (self.logical_cores as f64);
                (denom > 0.0).then_some(denom)
            }
            _ => None,
        };

        let mut next_proc_ticks = HashMap::with_capacity(self.prev_proc_ticks.len().max(128));
        let mut processes = Vec::with_capacity(self.prev_proc_ticks.len().max(128));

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

                let pid_dir = entry.path();
                let Some(stat) = self.read_pid_stat(&pid_dir) else {
                    continue;
                };
                if stat.pid != pid {
                    continue;
                }

                let uid = fs::metadata(&pid_dir).ok().map(|m| m.uid());
                let owner = uid.map(|u| {
                    self.passwd_map
                        .get(&u)
                        .cloned()
                        .unwrap_or_else(|| u.to_string())
                });

                let key = ProcKey {
                    pid: stat.pid,
                    starttime_ticks: stat.starttime_ticks,
                };
                next_proc_ticks.insert(key, stat.total_ticks);

                let cpu_percent = match (capacity_ticks, self.prev_proc_ticks.get(&key)) {
                    (Some(denom), Some(&prev_ticks)) if denom > 0.0 => {
                        let delta = stat.total_ticks.saturating_sub(prev_ticks) as f64;
                        ((delta / denom) * 100.0).clamp(0.0, 100.0) as f32
                    }
                    _ => 0.0,
                };

                processes.push(ProcessEntry {
                    pid: stat.pid,
                    name: stat.name,
                    uid,
                    owner,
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

        self.prev_global_ticks = cur_global_ticks;
        self.prev_sample_at = Some(now);
        self.prev_proc_ticks = next_proc_ticks;

        let total_processes = processes.len();
        TaskManagerSnapshot {
            sampled_time_hms: current_time_hms(),
            cpu_calibrated: had_baseline && capacity_ticks.is_some(),
            total_processes,
            processes,
        }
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
            self.passwd_map = parse_passwd_map(&raw);
            self.passwd_stamp = Some(stamp);
        }
    }

    fn read_global_cpu_ticks(&mut self) -> Option<u64> {
        let stat_path = self.proc_root.join("stat");
        let mut file = File::open(stat_path).ok()?;
        self.scratch_buf.clear();
        file.read_to_string(&mut self.scratch_buf).ok()?;
        parse_proc_global_cpu_ticks(&self.scratch_buf)
    }

    fn read_pid_stat(&mut self, pid_dir: &Path) -> Option<RawProcStat> {
        let mut file = File::open(pid_dir.join("stat")).ok()?;
        self.scratch_buf.clear();
        file.read_to_string(&mut self.scratch_buf).ok()?;
        parse_proc_stat(&self.scratch_buf, self.page_size)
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

pub fn parse_proc_stat(raw: &str, page_size: u64) -> Option<RawProcStat> {
    let open_paren = raw.find('(')?;
    let close_paren = raw.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }

    let pid: u32 = raw[..open_paren].trim().parse().ok()?;
    let name = raw[open_paren + 1..close_paren].to_string();
    let after = raw.get(close_paren + 1..)?.trim_start();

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
        assert_eq!(recycled.name, "new-worker");
        assert_eq!(recycled.cpu_percent, 0.0);

        fs::set_permissions(&restricted_stat, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
