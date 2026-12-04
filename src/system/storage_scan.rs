// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::current_time_hms;
use crate::system::process::{cmp_ascii_case_insensitive, contains_case_insensitive, SortOrder};
use crate::system::storage::has_path_prefix;
use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_LARGE_FILES: usize = 200;
pub const MAX_INDEXED_DIRS: usize = 25_000;
const PROGRESS_THROTTLE_MS: u64 = 100;
const CANCEL_CHECK_STRIDE: usize = 64;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub stay_on_filesystem: bool,
    pub max_large_files: usize,
    pub max_indexed_dirs: usize,
    pub root_dev_override: Option<u64>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            stay_on_filesystem: true,
            max_large_files: MAX_LARGE_FILES,
            max_indexed_dirs: MAX_INDEXED_DIRS,
            root_dev_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirNode {
    pub path: PathBuf,
    pub name: Arc<str>,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub total_bytes: u64,
    pub direct_file_bytes: u64,
    pub recursive_files: u64,
    pub direct_files: u64,
    pub direct_subdirs: u64,
    pub unreadable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DirTreeIndex {
    pub nodes: Vec<DirNode>,
    pub by_path: HashMap<PathBuf, usize>,
    pub dirs_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LargeFileEntry {
    pub name: Arc<str>,
    pub parent_dir: Arc<str>,
    pub full_path: PathBuf,
    pub size_bytes: u64,
    pub file_type: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanProgress {
    pub dirs_scanned: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub permission_denied_count: u64,
    pub current_path: String,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub root_path: PathBuf,
    pub sampled_time_hms: String,
    pub elapsed_ms: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub symlinks_skipped: u64,
    pub special_files_skipped: u64,
    pub permission_denied_count: u64,
    pub missing_entries_skipped: u64,
    pub mounts_skipped: u64,
    pub tree: DirTreeIndex,
    pub large_files: Vec<LargeFileEntry>,
}

#[derive(Debug, Clone)]
pub enum ScanOutcome {
    Completed(ScanSummary),
    Cancelled {
        dirs_scanned: u64,
        files_scanned: u64,
    },
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirSortColumn {
    Size,
    Name,
}

impl DirSortColumn {
    pub fn default_order(self) -> SortOrder {
        match self {
            Self::Size => SortOrder::Descending,
            Self::Name => SortOrder::Ascending,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ScanWorkerEvent {
    Progress {
        scan_id: u64,
        progress: ScanProgress,
    },
    Finished {
        scan_id: u64,
        outcome: ScanOutcome,
    },
}

struct WorkerRequest {
    scan_id: u64,
    root: PathBuf,
    options: ScanOptions,
    cancel: Arc<AtomicBool>,
}

struct WorkerSlot {
    tx: Option<mpsc::Sender<WorkerRequest>>,
    current_cancel: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
}

pub struct StorageScanWorker {
    next_scan_id: AtomicU64,
    active_scan_id: Arc<AtomicU64>,
    on_event: Arc<dyn Fn(ScanWorkerEvent) + Send + Sync>,
    slot: Mutex<WorkerSlot>,
}

impl StorageScanWorker {
    pub fn new<F>(on_event: F) -> Self
    where
        F: Fn(ScanWorkerEvent) + Send + Sync + 'static,
    {
        Self {
            next_scan_id: AtomicU64::new(1),
            active_scan_id: Arc::new(AtomicU64::new(0)),
            on_event: Arc::new(on_event),
            slot: Mutex::new(WorkerSlot {
                tx: None,
                current_cancel: None,
                handle: None,
            }),
        }
    }

    pub fn start_scan(&self, root: PathBuf, options: ScanOptions) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        let scan_id = self.next_scan_id.fetch_add(1, Ordering::Relaxed);
        self.active_scan_id.store(scan_id, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));

        if let Some(prev_cancel) = guard.current_cancel.take() {
            prev_cancel.store(true, Ordering::Relaxed);
        }
        guard.current_cancel = Some(cancel.clone());

        if guard.tx.is_none() {
            let (tx, rx) = mpsc::channel::<WorkerRequest>();
            let active_id = self.active_scan_id.clone();
            let cb = self.on_event.clone();
            match thread::Builder::new()
                .name("banyux-storage".to_string())
                .spawn(move || run_storage_worker_loop(rx, active_id, cb))
            {
                Ok(handle) => {
                    guard.tx = Some(tx);
                    guard.handle = Some(handle);
                }
                Err(_) => {
                    self.active_scan_id.store(0, Ordering::SeqCst);
                    guard.current_cancel = None;
                    return 0;
                }
            }
        }

        if let Some(tx) = &guard.tx {
            let _ = tx.send(WorkerRequest {
                scan_id,
                root,
                options,
                cancel,
            });
        }

        scan_id
    }

    pub fn cancel_active_scan(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cancel) = guard.current_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn clear_active_scan(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        self.active_scan_id.store(0, Ordering::SeqCst);
        if let Some(cancel) = guard.current_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn active_scan_id(&self) -> u64 {
        self.active_scan_id.load(Ordering::SeqCst)
    }

    pub fn is_worker_spawned(&self) -> bool {
        let guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        guard.handle.is_some()
    }
}

impl Drop for StorageScanWorker {
    fn drop(&mut self) {
        let handle = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            self.active_scan_id.store(0, Ordering::SeqCst);
            if let Some(cancel) = guard.current_cancel.take() {
                cancel.store(true, Ordering::Relaxed);
            }
            guard.tx.take();
            guard.handle.take()
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

fn run_storage_worker_loop(
    rx: mpsc::Receiver<WorkerRequest>,
    active_scan_id: Arc<AtomicU64>,
    on_event: Arc<dyn Fn(ScanWorkerEvent) + Send + Sync>,
) {
    while let Ok(mut req) = rx.recv() {
        // Drain any newer queued requests so superseded scans never start disk traversal.
        while let Ok(newer) = rx.try_recv() {
            req.cancel.store(true, Ordering::Relaxed);
            req = newer;
        }

        let scan_id = req.scan_id;
        if active_scan_id.load(Ordering::SeqCst) != scan_id || req.cancel.load(Ordering::Relaxed) {
            continue;
        }

        let mut last_emit = Instant::now();
        let throttle = Duration::from_millis(PROGRESS_THROTTLE_MS);
        let active_for_prog = active_scan_id.clone();
        let cb_for_prog = on_event.clone();

        let outcome = scan_directory_tree(&req.root, &req.options, &req.cancel, |prog| {
            if last_emit.elapsed() >= throttle && active_for_prog.load(Ordering::SeqCst) == scan_id
            {
                last_emit = Instant::now();
                cb_for_prog(ScanWorkerEvent::Progress {
                    scan_id,
                    progress: prog.clone(),
                });
            }
        });

        // Emit outcome if this scan_id is still active (including user-initiated Cancel on this scan_id).
        if active_scan_id.load(Ordering::SeqCst) == scan_id {
            on_event(ScanWorkerEvent::Finished { scan_id, outcome });
        }
    }
}

fn normalize_lexical_path_str(path: &Path) -> String {
    let mut stack: Vec<String> = Vec::new();
    let is_abs = path.is_absolute();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = stack.pop();
            }
            std::path::Component::Normal(os) => {
                stack.push(os.to_string_lossy().into_owned());
            }
        }
    }
    if is_abs {
        if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else {
        stack.join("/")
    }
}

pub fn is_virtual_pseudo_root(path: &Path) -> bool {
    let s = normalize_lexical_path_str(path);
    has_path_prefix(&s, "/proc") || has_path_prefix(&s, "/sys") || has_path_prefix(&s, "/dev")
}

pub fn should_skip_child_dir(scan_root: &Path, child: &Path) -> bool {
    if is_virtual_pseudo_root(child) {
        return true;
    }
    let root_s = normalize_lexical_path_str(scan_root);
    let child_s = normalize_lexical_path_str(child);
    if has_path_prefix(&child_s, "/snap") && !has_path_prefix(&root_s, "/snap") {
        return true;
    }
    if has_path_prefix(&child_s, "/run")
        && !child_s.starts_with("/run/media/")
        && !has_path_prefix(&root_s, "/run")
    {
        return true;
    }
    false
}

pub fn is_virtual_or_excluded_scan_path(path: &Path) -> bool {
    should_skip_child_dir(Path::new("/"), path)
}

pub fn classify_file_type(file_name: &str) -> &'static str {
    let lower_buf;
    let name = if file_name.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_buf = file_name.to_ascii_lowercase();
        lower_buf.as_str()
    } else {
        file_name
    };

    for compound in [
        ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".txz", ".tbz2",
    ] {
        if name.ends_with(compound) {
            return "Archive";
        }
    }

    let trimmed = name.strip_prefix('.').unwrap_or(name);
    let Some((_, ext)) = trimmed.rsplit_once('.') else {
        return "Regular File";
    };

    match ext {
        "iso" | "img" | "raw" | "dmg" => "Disk Image",
        "qcow2" | "vdi" | "vmdk" | "vhd" | "vhdx" => "Virtual Disk",
        "zip" | "7z" | "rar" | "gz" | "xz" | "bz2" | "zst" | "tar" => "Archive",
        "deb" | "rpm" | "snap" | "flatpak" | "appimage" => "Package",
        "mp4" | "mkv" | "webm" | "mov" | "avi" | "flv" => "Video",
        "mp3" | "flac" | "wav" | "ogg" | "m4a" | "opus" => "Audio",
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "bmp" | "tiff" => "Image",
        "sqlite" | "sqlite3" | "db" | "mdb" | "parquet" => "Database",
        "log" | "journal" => "Log",
        "pdf" | "doc" | "docx" | "odt" | "ppt" | "pptx" | "xls" | "xlsx" | "epub" => "Document",
        "so" | "a" | "rlib" | "o" | "dll" => "Library / Object",
        "rs" | "c" | "cpp" | "h" | "py" | "js" | "ts" | "json" | "toml" | "yaml" | "yml" | "md"
        | "txt" | "html" | "css" | "sh" => "Text / Source",
        _ => "Regular File",
    }
}

#[derive(Clone, Eq, PartialEq)]
struct MinHeapFile(LargeFileEntry);

impl Ord for MinHeapFile {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Reverse order so BinaryHeap::peek() / pop() yields the SMALLEST file (to evict when > K).
        other
            .0
            .size_bytes
            .cmp(&self.0.size_bytes)
            .then_with(|| self.0.full_path.cmp(&other.0.full_path))
    }
}

impl PartialOrd for MinHeapFile {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

enum TraversalStep {
    Enter {
        path: PathBuf,
        name: Arc<str>,
        expected_dev_ino: (u64, u64),
        parent_frame: Option<usize>,
        arena_idx: Option<usize>,
    },
    Finish {
        frame_idx: usize,
    },
}

struct ActiveDirFrame {
    parent_frame: Option<usize>,
    arena_idx: Option<usize>,
    total_bytes: u64,
    direct_file_bytes: u64,
    recursive_files: u64,
    direct_files: u64,
    direct_subdirs: u64,
    unreadable: bool,
}

struct ScanOwnedFd(libc::c_int);
impl Drop for ScanOwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

struct ScanDirStream(*mut libc::DIR);
impl Drop for ScanDirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = libc::closedir(self.0);
            }
        }
    }
}

fn strip_trailing_slashes_path(raw: &Path) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = raw.as_os_str().as_bytes();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    PathBuf::from(OsStr::from_bytes(bytes))
}

fn is_virtual_kernel_fs_magic(f_type: i64) -> bool {
    matches!(
        f_type as u32,
        0x9fa0 // PROC_SUPER_MAGIC
            | 0x6265_6572 // SYSFS_MAGIC
            | 0x1cd1 // DEVPTS_SUPER_MAGIC
            | 0x0027_e0eb // CGROUP_SUPER_MAGIC
            | 0x6367_7270 // CGROUP2_SUPER_MAGIC
            | 0x6462_6720 // DEBUGFS_MAGIC
            | 0x7472_6163 // TRACEFS_MAGIC
            | 0x7363_6673 // SECURITYFS_MAGIC
            | 0x6165_676c // PSTOREFS_MAGIC
            | 0xde5e_81e4 // EFIVARFS_MAGIC
            | 0xcafe_4a11 // BPF_FS_MAGIC
    )
}

fn open_dir_nofollow(path: &Path) -> Result<(ScanOwnedFd, libc::stat), std::io::Error> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let clean = strip_trailing_slashes_path(path);
    let c_path = CString::new(clean.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let guard = ScanOwnedFd(fd);
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(guard.0, st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    Ok((guard, st))
}

pub fn scan_directory_tree<F>(
    root: &Path,
    options: &ScanOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> ScanOutcome
where
    F: FnMut(&ScanProgress),
{
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;

    let started = Instant::now();
    if cancel.load(Ordering::Relaxed) {
        return ScanOutcome::Cancelled {
            dirs_scanned: 0,
            files_scanned: 0,
        };
    }

    let clean_root = strip_trailing_slashes_path(root);
    if is_virtual_pseudo_root(&clean_root) {
        return ScanOutcome::Failed(format!(
            "Refusing to scan virtual kernel filesystem {}",
            clean_root.display()
        ));
    }

    let (root_fd_probe, root_st) = match open_dir_nofollow(&clean_root) {
        Ok(pair) => pair,
        Err(err) => {
            return ScanOutcome::Failed(format!("Cannot access {}: {err}", clean_root.display()));
        }
    };
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(root_fd_probe.0, sfs.as_mut_ptr()) } == 0 {
        let sfs = unsafe { sfs.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        if is_virtual_kernel_fs_magic(sfs.f_type as i64) {
            return ScanOutcome::Failed(format!(
                "Refusing to scan virtual kernel filesystem {}",
                clean_root.display()
            ));
        }
    }
    drop(root_fd_probe);

    #[allow(clippy::unnecessary_cast)]
    let actual_root_dev = root_st.st_dev as u64;
    #[allow(clippy::unnecessary_cast)]
    let root_ino = root_st.st_ino as u64;
    let root_dev = options.root_dev_override.unwrap_or(actual_root_dev);
    let max_dirs = options.max_indexed_dirs.max(1);
    let max_files = options.max_large_files;

    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::with_capacity(1024);
    visited_dirs.insert((actual_root_dev, root_ino));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut top_files: BinaryHeap<MinHeapFile> = BinaryHeap::with_capacity(max_files + 1);

    let root_name: Arc<str> = clean_root
        .file_name()
        .map(|n| Arc::from(n.to_string_lossy().as_ref()))
        .unwrap_or_else(|| Arc::from(clean_root.to_string_lossy().as_ref()));

    let mut tree = DirTreeIndex {
        nodes: Vec::with_capacity(256),
        by_path: HashMap::with_capacity(256),
        dirs_truncated: false,
    };
    tree.nodes.push(DirNode {
        path: clean_root.clone(),
        name: root_name.clone(),
        parent: None,
        children: Vec::new(),
        total_bytes: 0,
        direct_file_bytes: 0,
        recursive_files: 0,
        direct_files: 0,
        direct_subdirs: 0,
        unreadable: false,
    });
    tree.by_path.insert(clean_root.clone(), 0);

    let mut work_stack: Vec<TraversalStep> = Vec::with_capacity(128);
    let mut active_frames: Vec<ActiveDirFrame> = Vec::with_capacity(64);
    work_stack.push(TraversalStep::Enter {
        path: clean_root.clone(),
        name: root_name,
        expected_dev_ino: (actual_root_dev, root_ino),
        parent_frame: None,
        arena_idx: Some(0),
    });

    let mut progress = ScanProgress {
        dirs_scanned: 0,
        files_scanned: 0,
        bytes_scanned: 0,
        permission_denied_count: 0,
        current_path: String::with_capacity(256),
    };
    let mut symlinks_skipped: u64 = 0;
    let mut special_files_skipped: u64 = 0;
    let mut missing_entries_skipped: u64 = 0;
    let mut mounts_skipped: u64 = 0;

    while let Some(step) = work_stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return ScanOutcome::Cancelled {
                dirs_scanned: progress.dirs_scanned,
                files_scanned: progress.files_scanned,
            };
        }

        match step {
            TraversalStep::Enter {
                path,
                name: _dir_name,
                expected_dev_ino,
                parent_frame,
                arena_idx,
            } => {
                let frame_idx = active_frames.len();
                active_frames.push(ActiveDirFrame {
                    parent_frame,
                    arena_idx,
                    total_bytes: 0,
                    direct_file_bytes: 0,
                    recursive_files: 0,
                    direct_files: 0,
                    direct_subdirs: 0,
                    unreadable: false,
                });
                work_stack.push(TraversalStep::Finish { frame_idx });

                let (dir_fd, dir_st) = match open_dir_nofollow(&path) {
                    Ok(pair) => pair,
                    Err(err) => {
                        match err.raw_os_error() {
                            Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => {
                                symlinks_skipped += 1;
                            }
                            Some(code) if code == libc::ENOENT => {
                                missing_entries_skipped += 1;
                            }
                            Some(code) if code == libc::EACCES || code == libc::EPERM => {
                                progress.permission_denied_count += 1;
                                active_frames[frame_idx].unreadable = true;
                            }
                            _ => {
                                active_frames[frame_idx].unreadable = true;
                            }
                        }
                        continue;
                    }
                };
                #[allow(clippy::unnecessary_cast)]
                let opened_dev_ino = (dir_st.st_dev as u64, dir_st.st_ino as u64);
                if opened_dev_ino != expected_dev_ino {
                    // Directory or ancestor swapped mid-scan (TOCTOU guard)
                    symlinks_skipped += 1;
                    continue;
                }
                if options.stay_on_filesystem
                    && parent_frame.is_some()
                    && opened_dev_ino.0 != root_dev
                {
                    mounts_skipped += 1;
                    continue;
                }

                progress.dirs_scanned += 1;
                progress.current_path.clear();
                progress.current_path.push_str(&path.to_string_lossy());
                on_progress(&progress);
                if cancel.load(Ordering::Relaxed) {
                    return ScanOutcome::Cancelled {
                        dirs_scanned: progress.dirs_scanned,
                        files_scanned: progress.files_scanned,
                    };
                }

                let dup_fd = unsafe { libc::fcntl(dir_fd.0, libc::F_DUPFD_CLOEXEC, 0) };
                if dup_fd < 0 {
                    active_frames[frame_idx].unreadable = true;
                    continue;
                }
                let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
                if dir_ptr.is_null() {
                    unsafe {
                        let _ = libc::close(dup_fd);
                    }
                    active_frames[frame_idx].unreadable = true;
                    continue;
                }
                let stream = ScanDirStream(dir_ptr);

                let mut parent_dir_arc: Option<Arc<str>> = None;
                let mut child_steps: Vec<TraversalStep> = Vec::new();
                let mut entry_counter: usize = 0;

                loop {
                    if entry_counter % CANCEL_CHECK_STRIDE == 0 && cancel.load(Ordering::Relaxed) {
                        return ScanOutcome::Cancelled {
                            dirs_scanned: progress.dirs_scanned,
                            files_scanned: progress.files_scanned,
                        };
                    }
                    entry_counter += 1;

                    unsafe {
                        *libc::__errno_location() = 0;
                    }
                    let ent_ptr = unsafe { libc::readdir(stream.0) };
                    if ent_ptr.is_null() {
                        let err_no = unsafe { *libc::__errno_location() };
                        if err_no == libc::EACCES || err_no == libc::EPERM {
                            progress.permission_denied_count += 1;
                            active_frames[frame_idx].unreadable = true;
                        } else if err_no != 0 {
                            active_frames[frame_idx].unreadable = true;
                        }
                        break;
                    }

                    let c_name = unsafe { CStr::from_ptr((*ent_ptr).d_name.as_ptr()) };
                    let name_bytes = c_name.to_bytes();
                    if name_bytes == b"."
                        || name_bytes == b".."
                        || name_bytes.is_empty()
                        || name_bytes.contains(&b'/')
                    {
                        continue;
                    }

                    let mut cst = std::mem::MaybeUninit::<libc::stat>::zeroed();
                    if unsafe {
                        libc::fstatat(
                            dir_fd.0,
                            c_name.as_ptr(),
                            cst.as_mut_ptr(),
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        match std::io::Error::last_os_error().raw_os_error() {
                            Some(code) if code == libc::EACCES || code == libc::EPERM => {
                                progress.permission_denied_count += 1;
                            }
                            Some(code) if code == libc::ENOENT => {
                                missing_entries_skipped += 1;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    let cst = unsafe { cst.assume_init() };
                    let mode_fmt = cst.st_mode & libc::S_IFMT;

                    if mode_fmt == libc::S_IFLNK {
                        symlinks_skipped += 1;
                        continue;
                    }

                    let name_os = OsStr::from_bytes(name_bytes);
                    #[allow(clippy::unnecessary_cast)]
                    let c_dev = cst.st_dev as u64;
                    #[allow(clippy::unnecessary_cast)]
                    let c_ino = cst.st_ino as u64;

                    if mode_fmt == libc::S_IFDIR {
                        let child_path = path.join(name_os);
                        if should_skip_child_dir(&clean_root, &child_path) {
                            mounts_skipped += 1;
                            continue;
                        }
                        if options.stay_on_filesystem && c_dev != root_dev {
                            mounts_skipped += 1;
                            continue;
                        }
                        if !visited_dirs.insert((c_dev, c_ino)) {
                            continue;
                        }

                        active_frames[frame_idx].direct_subdirs += 1;
                        let child_name: Arc<str> = Arc::from(name_os.to_string_lossy().as_ref());

                        let child_arena_idx = if let Some(parent_idx) = arena_idx {
                            if tree.nodes.len() < max_dirs {
                                let new_idx = tree.nodes.len();
                                tree.nodes.push(DirNode {
                                    path: child_path.clone(),
                                    name: child_name.clone(),
                                    parent: Some(parent_idx),
                                    children: Vec::new(),
                                    total_bytes: 0,
                                    direct_file_bytes: 0,
                                    recursive_files: 0,
                                    direct_files: 0,
                                    direct_subdirs: 0,
                                    unreadable: false,
                                });
                                tree.by_path.insert(child_path.clone(), new_idx);
                                tree.nodes[parent_idx].children.push(new_idx);
                                Some(new_idx)
                            } else {
                                tree.dirs_truncated = true;
                                None
                            }
                        } else {
                            None
                        };

                        child_steps.push(TraversalStep::Enter {
                            path: child_path,
                            name: child_name,
                            expected_dev_ino: (c_dev, c_ino),
                            parent_frame: Some(frame_idx),
                            arena_idx: child_arena_idx,
                        });
                    } else if mode_fmt == libc::S_IFREG {
                        #[allow(clippy::unnecessary_cast)]
                        let c_nlink = cst.st_nlink as u64;
                        if c_nlink > 1 && !seen_hardlinks.insert((c_dev, c_ino)) {
                            continue;
                        }

                        let size = u64::try_from(cst.st_size).unwrap_or(0);
                        progress.files_scanned += 1;
                        progress.bytes_scanned = progress.bytes_scanned.saturating_add(size);

                        let frame = &mut active_frames[frame_idx];
                        frame.direct_files += 1;
                        frame.recursive_files += 1;
                        frame.direct_file_bytes = frame.direct_file_bytes.saturating_add(size);
                        frame.total_bytes = frame.total_bytes.saturating_add(size);

                        if max_files > 0 && size > 0 {
                            let qualifies = top_files.len() < max_files
                                || top_files.peek().is_some_and(|min| size >= min.0.size_bytes);
                            if qualifies {
                                let p_dir = parent_dir_arc
                                    .get_or_insert_with(|| {
                                        Arc::from(path.to_string_lossy().as_ref())
                                    })
                                    .clone();
                                let fname_str = name_os.to_string_lossy();
                                let ftype = classify_file_type(&fname_str);
                                let candidate = MinHeapFile(LargeFileEntry {
                                    name: Arc::from(fname_str.as_ref()),
                                    parent_dir: p_dir,
                                    full_path: path.join(name_os),
                                    size_bytes: size,
                                    file_type: ftype,
                                });
                                top_files.push(candidate);
                                if top_files.len() > max_files {
                                    top_files.pop();
                                }
                            }
                        }
                    } else {
                        special_files_skipped += 1;
                    }
                }
                drop(stream);
                drop(dir_fd);

                for step in child_steps.into_iter().rev() {
                    work_stack.push(step);
                }
            }
            TraversalStep::Finish { frame_idx } => {
                debug_assert_eq!(frame_idx + 1, active_frames.len());
                let Some(finished) = active_frames.pop() else {
                    continue;
                };
                if let Some(p_frame) = finished.parent_frame {
                    active_frames[p_frame].total_bytes = active_frames[p_frame]
                        .total_bytes
                        .saturating_add(finished.total_bytes);
                    active_frames[p_frame].recursive_files = active_frames[p_frame]
                        .recursive_files
                        .saturating_add(finished.recursive_files);
                }
                if let Some(idx) = finished.arena_idx {
                    let node = &mut tree.nodes[idx];
                    node.total_bytes = finished.total_bytes;
                    node.direct_file_bytes = finished.direct_file_bytes;
                    node.recursive_files = finished.recursive_files;
                    node.direct_files = finished.direct_files;
                    node.direct_subdirs = finished.direct_subdirs;
                    node.unreadable = finished.unreadable;
                }
            }
        }
    }

    let mut large_files: Vec<LargeFileEntry> = top_files.into_iter().map(|m| m.0).collect();
    large_files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.full_path.cmp(&b.full_path))
    });

    let total_bytes = tree.nodes.first().map(|n| n.total_bytes).unwrap_or(0);
    let total_files = tree.nodes.first().map(|n| n.recursive_files).unwrap_or(0);

    ScanOutcome::Completed(ScanSummary {
        root_path: clean_root,
        sampled_time_hms: current_time_hms(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        total_bytes,
        total_files,
        total_dirs: progress.dirs_scanned,
        symlinks_skipped,
        special_files_skipped,
        permission_denied_count: progress.permission_denied_count,
        missing_entries_skipped,
        mounts_skipped,
        tree,
        large_files,
    })
}

pub fn query_dir_children(
    tree: &DirTreeIndex,
    dir_idx: usize,
    sort_by: DirSortColumn,
    order: SortOrder,
) -> Vec<usize> {
    let Some(node) = tree.nodes.get(dir_idx) else {
        return Vec::new();
    };
    let mut indices = node.children.clone();
    indices.sort_by(|&ia, &ib| {
        let a = &tree.nodes[ia];
        let b = &tree.nodes[ib];
        let primary = match sort_by {
            DirSortColumn::Size => a
                .total_bytes
                .cmp(&b.total_bytes)
                .then_with(|| a.recursive_files.cmp(&b.recursive_files)),
            DirSortColumn::Name => cmp_ascii_case_insensitive(&a.name, &b.name),
        };
        let directed = match order {
            SortOrder::Ascending => primary,
            SortOrder::Descending => primary.reverse(),
        };
        directed.then_with(|| cmp_ascii_case_insensitive(&a.name, &b.name))
    });
    indices
}

pub fn query_large_files(files: &[LargeFileEntry], search: &str, order: SortOrder) -> Vec<usize> {
    let needle_lower = search.trim().to_lowercase();
    let has_search = !needle_lower.is_empty();

    let mut indices: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, f)| !has_search || contains_case_insensitive(&f.name, &needle_lower))
        .map(|(i, _)| i)
        .collect();

    indices.sort_by(|&ia, &ib| {
        let a = &files[ia];
        let b = &files[ib];
        let primary = a.size_bytes.cmp(&b.size_bytes);
        let directed = match order {
            SortOrder::Ascending => primary,
            SortOrder::Descending => primary.reverse(),
        };
        directed.then_with(|| a.full_path.cmp(&b.full_path))
    });

    indices
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct TempTree {
        root: PathBuf,
        locked_dirs: Vec<PathBuf>,
    }

    impl TempTree {
        fn new(prefix: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "banyux_sa_test_{}_{}_{}",
                prefix,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test root");
            Self {
                root: dir,
                locked_dirs: Vec::new(),
            }
        }

        fn write_bytes(&self, rel: &str, len: usize) -> PathBuf {
            let p = self.root.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, vec![0xAB_u8; len]).unwrap();
            p
        }

        fn mkdir(&self, rel: &str) -> PathBuf {
            let p = self.root.join(rel);
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn lock_dir(&mut self, rel: &str) -> PathBuf {
            let p = self.mkdir(rel);
            fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
            self.locked_dirs.push(p.clone());
            p
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            for d in &self.locked_dirs {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn directory_size_and_file_aggregation_and_sorting_work_accurately() {
        let fx = TempTree::new("agg");
        fx.write_bytes("readme.md", 1_000);
        fx.write_bytes("empty.txt", 0);
        fx.write_bytes("alpha/a1.bin", 4_000);
        fx.write_bytes("beta/sub1/b1.bin", 10_000);
        fx.write_bytes("beta/sub2/b2.bin", 6_000);
        fx.mkdir("gamma_empty");

        let cancel = AtomicBool::new(false);
        let outcome = scan_directory_tree(&fx.root, &ScanOptions::default(), &cancel, |_| {});
        let ScanOutcome::Completed(summary) = outcome else {
            panic!("expected Completed scan");
        };

        assert_eq!(summary.total_bytes, 21_000);
        assert_eq!(summary.total_files, 5);
        // root + alpha + beta + sub1 + sub2 + gamma_empty = 6 dirs
        assert_eq!(summary.total_dirs, 6);

        let root_node = &summary.tree.nodes[0];
        assert_eq!(root_node.total_bytes, 21_000);
        assert_eq!(root_node.direct_file_bytes, 1_000);
        assert_eq!(root_node.direct_files, 2);
        assert_eq!(root_node.recursive_files, 5);
        assert_eq!(root_node.direct_subdirs, 3);

        let by_size_desc =
            query_dir_children(&summary.tree, 0, DirSortColumn::Size, SortOrder::Descending);
        let names_desc: Vec<&str> = by_size_desc
            .iter()
            .map(|&i| summary.tree.nodes[i].name.as_ref())
            .collect();
        assert_eq!(names_desc, vec!["beta", "alpha", "gamma_empty"]);

        let by_name_asc =
            query_dir_children(&summary.tree, 0, DirSortColumn::Name, SortOrder::Ascending);
        let names_asc: Vec<&str> = by_name_asc
            .iter()
            .map(|&i| summary.tree.nodes[i].name.as_ref())
            .collect();
        assert_eq!(names_asc, vec!["alpha", "beta", "gamma_empty"]);

        // Drill into beta and verify parent link back to root (0)
        let beta_idx = by_size_desc[0];
        assert_eq!(summary.tree.nodes[beta_idx].parent, Some(0));
        assert_eq!(summary.tree.nodes[beta_idx].total_bytes, 16_000);
        assert_eq!(summary.tree.nodes[beta_idx].direct_subdirs, 2);
    }

    #[test]
    fn large_files_top_k_filtering_sorting_and_file_type_classification() {
        let fx = TempTree::new("large");
        fx.write_bytes("isos/banyux-24.04.iso", 50_000);
        fx.write_bytes("vms/ubuntu.qcow2", 40_000);
        fx.write_bytes("backups/home.tar.gz", 30_000);
        fx.write_bytes("videos/demo.MP4", 20_000);
        fx.write_bytes("pkgs/app.deb", 10_000);
        fx.write_bytes("notes/tiny.txt", 500);

        let opts = ScanOptions {
            max_large_files: 4,
            ..ScanOptions::default()
        };
        let cancel = AtomicBool::new(false);
        let ScanOutcome::Completed(summary) = scan_directory_tree(&fx.root, &opts, &cancel, |_| {})
        else {
            panic!("expected Completed");
        };

        assert_eq!(summary.large_files.len(), 4);
        let top_names: Vec<&str> = summary
            .large_files
            .iter()
            .map(|f| f.name.as_ref())
            .collect();
        assert_eq!(
            top_names,
            vec![
                "banyux-24.04.iso",
                "ubuntu.qcow2",
                "home.tar.gz",
                "demo.MP4"
            ]
        );
        assert_eq!(summary.large_files[0].file_type, "Disk Image");
        assert_eq!(summary.large_files[1].file_type, "Virtual Disk");
        assert_eq!(summary.large_files[2].file_type, "Archive");
        assert_eq!(summary.large_files[3].file_type, "Video");

        let filtered = query_large_files(&summary.large_files, "UBUNTU", SortOrder::Descending);
        assert_eq!(filtered, vec![1]);

        let asc = query_large_files(&summary.large_files, "", SortOrder::Ascending);
        assert_eq!(asc, vec![3, 2, 1, 0]);
    }

    #[test]
    fn symlinks_circular_links_broken_links_hardlinks_and_special_fifos_are_safe() {
        let fx = TempTree::new("links");
        let real = fx.write_bytes("real_data.bin", 8_192);
        let sub = fx.mkdir("nested");

        // Symlink to regular file, circular symlink to ancestor, broken symlink
        symlink(&real, fx.root.join("sym_to_real.bin")).unwrap();
        symlink(&fx.root, sub.join("loop_to_root")).unwrap();
        symlink(
            Path::new("/nonexistent_banyux_target"),
            fx.root.join("broken_link"),
        )
        .unwrap();

        // Hardlink to the same inode: should NOT double-count 8,192 bytes
        fs::hard_link(&real, fx.root.join("hardlink_copy.bin")).unwrap();

        // Named FIFO special file: must NOT be opened or block scan
        let fifo_path = fx.root.join("test_pipe.fifo");
        let c_fifo = CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in our private temp directory.
        let fifo_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(fifo_rc, 0);

        let cancel = AtomicBool::new(false);
        let ScanOutcome::Completed(summary) =
            scan_directory_tree(&fx.root, &ScanOptions::default(), &cancel, |_| {})
        else {
            panic!("expected Completed");
        };

        assert_eq!(summary.total_bytes, 8_192);
        assert_eq!(summary.symlinks_skipped, 3);
        assert_eq!(summary.special_files_skipped, 1);
    }

    #[test]
    fn permission_denied_missing_root_and_cross_mount_guards_behave_safely() {
        assert!(is_virtual_or_excluded_scan_path(Path::new("/proc")));
        assert!(is_virtual_or_excluded_scan_path(Path::new("/proc/1/fd")));
        assert!(is_virtual_or_excluded_scan_path(Path::new("/sys/class")));
        assert!(is_virtual_or_excluded_scan_path(Path::new("/dev/shm")));
        assert!(!is_virtual_or_excluded_scan_path(Path::new("/")));
        assert!(!is_virtual_or_excluded_scan_path(Path::new("/home/mukti")));
        assert!(!is_virtual_or_excluded_scan_path(Path::new(
            "/run/media/mukti/USB"
        )));

        // Direct root scan on virtual /proc must fail immediately rather than scanning /proc/kcore
        let cancel = AtomicBool::new(false);
        let proc_root_scan =
            scan_directory_tree(Path::new("/proc"), &ScanOptions::default(), &cancel, |_| {});
        assert!(
            matches!(proc_root_scan, ScanOutcome::Failed(_)),
            "direct root scan of /proc must be rejected"
        );
        // Subdirectories under an explicit /run/user/<uid>/... scan root (e.g. $TMPDIR) must NOT be skipped
        assert!(!should_skip_child_dir(
            Path::new("/run/user/1000/banyux_tmp"),
            Path::new("/run/user/1000/banyux_tmp/subdir")
        ));
        assert!(should_skip_child_dir(
            Path::new("/"),
            Path::new("/run/user/1000")
        ));

        // Nonexistent root fails gracefully without panicking
        let missing = scan_directory_tree(
            Path::new("/tmp/banyux_definitely_missing_root_999999"),
            &ScanOptions::default(),
            &cancel,
            |_| {},
        );
        assert!(matches!(missing, ScanOutcome::Failed(_)));

        let mut fx = TempTree::new("perm_mount");
        fx.write_bytes("accessible/file.bin", 4_096);
        let secret = fx.lock_dir("restricted_vault");

        let ScanOutcome::Completed(summary) =
            scan_directory_tree(&fx.root, &ScanOptions::default(), &cancel, |_| {})
        else {
            panic!("expected partial Completed");
        };
        assert_eq!(summary.total_bytes, 4_096);
        // Non-root users trigger EACCES on 0o000 directory
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                summary.permission_denied_count >= 1,
                "expected permission_denied_count >= 1 for {:?}",
                secret
            );
        }

        // Cross-mount guard: overriding root_dev to a different synthetic dev ID skips child subdirectories
        let cross_opts = ScanOptions {
            stay_on_filesystem: true,
            root_dev_override: Some(u64::MAX - 7),
            ..ScanOptions::default()
        };
        let ScanOutcome::Completed(cross_summary) =
            scan_directory_tree(&fx.root, &cross_opts, &cancel, |_| {})
        else {
            panic!("expected Completed with skipped mounts");
        };
        assert!(cross_summary.mounts_skipped >= 1);
        assert_eq!(cross_summary.total_bytes, 0);
    }

    #[test]
    fn cancellation_halts_traversal_promptly() {
        let fx = TempTree::new("cancel");
        for i in 0..40 {
            fx.write_bytes(&format!("dir_{i:02}/payload.bin"), 1_024);
        }

        let cancel = AtomicBool::new(false);
        let outcome = scan_directory_tree(&fx.root, &ScanOptions::default(), &cancel, |prog| {
            if prog.dirs_scanned >= 3 {
                cancel.store(true, Ordering::Relaxed);
            }
        });

        match outcome {
            ScanOutcome::Cancelled { dirs_scanned, .. } => {
                assert!(
                    dirs_scanned < 40,
                    "scan should stop well before all 40 dirs"
                );
            }
            other => panic!("expected Cancelled, got {other:?}"),
        }
    }

    #[test]
    fn background_storage_worker_is_lazy_cancels_inflight_and_rejects_stale_scan_ids() {
        let fx1 = TempTree::new("wk1");
        for i in 0..30 {
            fx1.write_bytes(&format!("d{i}/f.bin"), 512);
        }
        let fx2 = TempTree::new("wk2");
        fx2.write_bytes("final.iso", 16_384);

        let events: Arc<Mutex<Vec<ScanWorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = events.clone();
        let worker = StorageScanWorker::new(move |ev| {
            ev_clone.lock().unwrap().push(ev);
        });

        assert!(!worker.is_worker_spawned());
        assert_eq!(worker.active_scan_id(), 0);

        let id1 = worker.start_scan(fx1.root.clone(), ScanOptions::default());
        assert_eq!(id1, 1);
        assert!(worker.is_worker_spawned());

        let id2 = worker.start_scan(fx2.root.clone(), ScanOptions::default());
        assert_eq!(id2, 2);
        assert_eq!(worker.active_scan_id(), 2);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut finished_id2 = None;
        while Instant::now() < deadline {
            if let Some(ScanWorkerEvent::Finished { scan_id, outcome }) = events
                .lock()
                .unwrap()
                .iter()
                .find(|e| matches!(e, ScanWorkerEvent::Finished { scan_id: 2, .. }))
                .cloned()
            {
                assert_eq!(scan_id, 2);
                finished_id2 = Some(outcome);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let Some(ScanOutcome::Completed(sum2)) = finished_id2 else {
            panic!("expected Scan 2 to complete");
        };
        assert_eq!(sum2.total_bytes, 16_384);

        worker.clear_active_scan();
        assert_eq!(worker.active_scan_id(), 0);
    }

    #[test]
    fn bounded_directory_arena_preserves_exact_ancestor_totals_when_truncated() {
        let fx = TempTree::new("bounded_dirs");
        fx.write_bytes("d1/d2/d3/d4/deep.bin", 12_345);

        let opts = ScanOptions {
            max_indexed_dirs: 2,
            ..ScanOptions::default()
        };
        let cancel = AtomicBool::new(false);
        let ScanOutcome::Completed(summary) = scan_directory_tree(&fx.root, &opts, &cancel, |_| {})
        else {
            panic!("expected Completed");
        };

        assert!(summary.tree.dirs_truncated);
        assert_eq!(summary.tree.nodes.len(), 2);
        assert_eq!(summary.total_bytes, 12_345);
        assert_eq!(summary.tree.nodes[0].total_bytes, 12_345);
        assert_eq!(summary.tree.nodes[0].recursive_files, 1);
    }

    #[test]
    fn final_audit_pseudo_fs_bypass_and_symlink_root_rejected() {
        let cancel = AtomicBool::new(false);
        // BUG-05a: `//proc` previously bypassed lexical `is_virtual_pseudo_root`!
        assert!(is_virtual_pseudo_root(Path::new("//proc")));
        assert!(matches!(
            scan_directory_tree(
                Path::new("//proc"),
                &ScanOptions::default(),
                &cancel,
                |_| {}
            ),
            ScanOutcome::Failed(_)
        ));

        // BUG-05b: Symlinked scan root (`ln -s real_dir sym_root`) previously followed the symlink via `fs::metadata(root)`!
        let fx = TempTree::new("symlink_scan_root");
        fx.write_bytes("sub/data.bin", 4096);
        let sym_root = fx
            .root
            .parent()
            .unwrap()
            .join(format!("banyux_sym_scan_root_{}", std::process::id()));
        let _ = fs::remove_file(&sym_root);
        std::os::unix::fs::symlink(&fx.root, &sym_root).unwrap();
        let res = scan_directory_tree(&sym_root, &ScanOptions::default(), &cancel, |_| {});
        let _ = fs::remove_file(&sym_root);
        assert!(
            matches!(res, ScanOutcome::Failed(_)),
            "BUG-05b: symlinked root must be rejected with O_NOFOLLOW rather than traversed"
        );
    }
}
