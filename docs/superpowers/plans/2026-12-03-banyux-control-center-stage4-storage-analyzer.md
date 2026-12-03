# Stage 4: Storage Analyzer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the read-only, non-blocking GTK4 Storage Analyzer module with multi-volume overview, cancellable off-thread filesystem traversal, virtualized directory usage explorer, and virtualized large-file discovery for low-end Linux hardware.

**Architecture:** Extend `src/system/storage.rs` with deduplicated physical/mounted volume enumeration (`collect_mounted_volumes`), add `src/system/storage_scan.rs` for iterative post-order read-only filesystem scanning (`scan_directory_tree`), bounded Top-200 large-file tracking, in-memory directory navigation/sorting/filtering, and epoch-isolated `StorageScanWorker`, then build `StorageAnalyzerPage` in `src/ui/pages/storage_analyzer.rs` using positional `GtkStringList` virtualization and wire lazy lifecycle teardown in `src/ui/window.rs`.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage4-storage-analyzer-design.md`

## Global Constraints

- `rust-version = "1.75"` (no `c"..."` C-string literals or post-1.75 standard library APIs).
- `gtk4` `v4_10` feature floor only (no GTK 4.12+ widgets or methods).
- Zero new crate dependencies in `Cargo.toml`.
- Strictly read-only Stage 4 behavior: zero file deletions, cleanups, writes, `chmod`/`chown`, or `File::open` calls on scanned files.
- Never follow symlinks recursively; never scan `/proc`, `/sys`, `/dev`, or cross into other mounted filesystems by default.
- Do not start background directory scans automatically when `Storage Analyzer` is opened; keep `active_timer_count() == 0` on `Storage Analyzer`.
- Responsive without clipping or horizontal scrollbars at `1280×800` and `1280×720`.

## Review Focus

1. **Bind mounts, shadowed `/` mounts, and Ubuntu `/snap/*` loop mounts in `/proc/mounts`:** Must collapse duplicate `st_dev` / `/dev/*` partitions to their canonical shortest mount point (`/` first) and exclude `squashfs`/`tmpfs`/`proc`/`sysfs`/`devtmpfs` so capacity is never double-counted; pinned in Task 1 tests.
2. **Symlink loops, broken symlinks, hardlinks (`nlink > 1`), and named FIFOs (`mkfifo`) during traversal:** Must skip symlinks and FIFOs via `d_type`/`lstat` without opening files or hanging, deduplicate hardlinked regular files by `(dev, ino)`, and prevent directory inode cycles via `visited_dirs`; pinned in Task 2 tests.
3. **Permission-denied subdirectories and vanishing files mid-scan:** Must record `permission_denied_count` / `missing_entries_skipped` and complete partial aggregation of sibling directories without panicking; pinned in Task 2 tests.
4. **Rapid `Start Scan` → `Cancel Scan` → `Start Scan` / `Clear Status` race conditions:** Earlier worker completions or throttled progress messages must never overwrite a newer `scan_id` or repopulate UI after `Clear Status`; pinned in Task 3 and Task 4 tests.
5. **`GtkListView` widget churn on large directories (`1,000+` subfolders) and shell teardown:** Must use positional `StringList` tail-delta splicing (`< 25 ms` update latency) and release `GtkStack` cleanly (`weak_stack.upgrade().is_none()`) on drop; pinned in Task 4 `tests/gtk_lifecycle.rs`.

---

### Task 1: Multi-Volume Discovery & Deduplication (`src/system/storage.rs`)

**Files:**
- Modify: `src/system/storage.rs`

**Interfaces:**
- Produces:
  - `pub struct StorageVolume { pub mount_point: String, pub device: String, pub fs_type: String, pub total_bytes: u64, pub used_bytes: u64, pub avail_bytes: u64, pub usage_percent: f32, pub dev_id: u64 }`
  - `pub struct RawVolumeStats { pub total_bytes: u64, pub used_bytes: u64, pub avail_bytes: u64, pub dev_id: u64 }`
  - `pub fn collect_mounted_volumes_with<F>(mounts_content: &str, stat_fn: F) -> Vec<StorageVolume> where F: FnMut(&str) -> Option<RawVolumeStats>`
  - `pub fn collect_mounted_volumes() -> Vec<StorageVolume>`

- [ ] **Step 1: Write failing unit tests in `src/system/storage.rs`**
  Add tests verifying:
  1. `mounted_volumes_filters_virtual_and_snap_mounts_and_unescapes_spaces`: excludes `proc`, `sysfs`, `tmpfs`, `devtmpfs`, `cgroup2`, `/snap/core22/123` (`squashfs`), `/run/user/1000`, while retaining `/`, `/home`, `/mnt/Data\\040Drive`, and `/run/media/mukti/USB`.
  2. `mounted_volumes_deduplicates_shadowed_mounts_and_bind_mounts`: `rootfs / rootfs` shadowed by `/dev/nvme0n1p2 / ext4`, plus bind mount `/dev/nvme0n1p2 /var/snap/firefox/common/host-hunspell ext4` (same `dev_id` / device) collapses to a single `/` entry; unavailable mount returning `None` or `total_bytes == 0` is skipped gracefully.
  3. `live_collect_mounted_volumes_includes_root`: `collect_mounted_volumes()` returns non-empty list with `/` first and valid byte invariants.

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test --offline --lib system::storage::tests`
  Expected: FAIL (missing `StorageVolume` and `collect_mounted_volumes_with`).

- [ ] **Step 3: Implement `StorageVolume`, `collect_mounted_volumes_with`, and `collect_mounted_volumes` in `src/system/storage.rs`**
  Reuse existing `unescape_mount_field` and `statvfs` block math; use `libc::stat` + `libc::statvfs` with NUL-checked `CString` (no Rust 1.77 `c"..."` literals).

- [ ] **Step 4: Run tests to verify GREEN**
  Run: `cargo test --offline`
  Expected: PASS.

---

### Task 2: Read-Only Filesystem Scanner, Edge-Case Guards & Query Pipeline (`src/system/storage_scan.rs`)

**Files:**
- Create: `src/system/storage_scan.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Consumes: `crate::system::process::SortOrder`
- Produces:
  - `pub const MAX_LARGE_FILES: usize = 200;`
  - `pub const MAX_INDEXED_DIRS: usize = 25_000;`
  - `pub struct ScanOptions { pub stay_on_filesystem: bool, pub max_large_files: usize, pub max_indexed_dirs: usize }`
  - `pub struct DirNode { pub path: PathBuf, pub name: Arc<str>, pub parent: Option<usize>, pub children: Vec<usize>, pub total_bytes: u64, pub direct_file_bytes: u64, pub recursive_files: u64, pub direct_files: u64, pub direct_subdirs: u64, pub unreadable: bool }`
  - `pub struct DirTreeIndex { pub nodes: Vec<DirNode>, pub by_path: HashMap<PathBuf, usize>, pub dirs_truncated: bool }`
  - `pub struct LargeFileEntry { pub name: Arc<str>, pub parent_dir: Arc<str>, pub full_path: PathBuf, pub size_bytes: u64, pub file_type: &'static str }`
  - `pub struct ScanProgress { pub dirs_scanned: u64, pub files_scanned: u64, pub bytes_scanned: u64, pub permission_denied_count: u64, pub current_path: String }`
  - `pub struct ScanSummary { pub root_path: PathBuf, pub sampled_time_hms: String, pub elapsed_ms: u64, pub total_bytes: u64, pub total_files: u64, pub total_dirs: u64, pub symlinks_skipped: u64, pub special_files_skipped: u64, pub permission_denied_count: u64, pub missing_entries_skipped: u64, pub mounts_skipped: u64, pub tree: DirTreeIndex, pub large_files: Vec<LargeFileEntry> }`
  - `pub enum ScanOutcome { Completed(ScanSummary), Cancelled { dirs_scanned: u64, files_scanned: u64 }, Failed(String) }`
  - `pub enum DirSortColumn { Size, Name }`
  - `pub fn scan_directory_tree<F>(root: &Path, options: &ScanOptions, cancel: &AtomicBool, on_progress: F) -> ScanOutcome where F: FnMut(&ScanProgress)`
  - `pub fn query_dir_children(tree: &DirTreeIndex, dir_idx: usize, sort_by: DirSortColumn, order: SortOrder) -> Vec<usize>`
  - `pub fn query_large_files(files: &[LargeFileEntry], search: &str, order: SortOrder) -> Vec<usize>`
  - `pub fn classify_file_type(file_name: &str) -> &'static str`

- [ ] **Step 1: Write failing unit tests in `src/system/storage_scan.rs`**
  Using isolated RAII `/tmp` synthetic directory fixtures (`Drop` cleans up and restores permissions), write tests covering:
  1. Exact recursive directory & direct file size aggregation across nested trees + `query_dir_children` (`Size` desc/asc, `Name` asc/desc) and parent linkage.
  2. Large-file Top-K cap (`max_large_files`), `classify_file_type`, and `query_large_files` filename filtering + size sorting.
  3. Symlinks (symlink to file, circular symlink to ancestor `..`, broken symlink) are never followed and never double-count target bytes.
  4. Hardlinks (`std::fs::hard_link`, `nlink > 1`) count physical logical size once, and special FIFO (`libc::mkfifo`) is skipped without blocking.
  5. Permission-denied subdirectory (`0o000` when non-root + deterministic fault simulation) increments `permission_denied_count` and preserves sibling totals; missing/nonexistent root returns `ScanOutcome::Failed` cleanly without panic.
  6. Mid-scan `AtomicBool` cancellation halts traversal immediately and returns `ScanOutcome::Cancelled`.

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test --offline --lib system::storage_scan::tests`
  Expected: FAIL.

- [ ] **Step 3: Implement iterative post-order `scan_directory_tree` and query helpers in `src/system/storage_scan.rs`**
  Use iterative explicit stack (`Enter` / `Aggregate` phases), `DirEntry::file_type()` + `fs::symlink_metadata`, `(dev, ino)` cycle/hardlink guards, virtual path guards (`/proc`, `/sys`, `/dev`), and Top-K `BinaryHeap<Reverse<...>>`.

- [ ] **Step 4: Run tests to verify GREEN**
  Run: `cargo test --offline`
  Expected: PASS.

---

### Task 3: Cancellable Background `StorageScanWorker` (`src/system/storage_scan.rs`)

**Files:**
- Modify: `src/system/storage_scan.rs`

**Interfaces:**
- Consumes: `scan_directory_tree`, `ScanOptions`, `ScanProgress`, `ScanOutcome`
- Produces:
  - `pub enum ScanWorkerEvent { Progress { scan_id: u64, progress: ScanProgress }, Finished { scan_id: u64, outcome: ScanOutcome } }`
  - `pub struct StorageScanWorker` with:
    - `pub fn new<F>(on_event: F) -> Self where F: Fn(ScanWorkerEvent) + Send + Sync + 'static`
    - `pub fn start_scan(&self, root: PathBuf, options: ScanOptions) -> u64`
    - `pub fn cancel_active_scan(&self)`
    - `pub fn clear_active_scan(&self)`
    - `pub fn active_scan_id(&self) -> u64`

- [ ] **Step 1: Write failing worker lifecycle & race-condition tests in `src/system/storage_scan.rs`**
  Verify:
  1. Lazy thread spawn: `StorageScanWorker::new` spawns 0 threads until `start_scan` is called.
  2. Cancellation & superseding scan: starting Scan 2 while Scan 1 is mid-flight cancels Scan 1, updates `active_scan_id() == 2`, and delivers `Finished { scan_id: 2, outcome: Completed(_) }` without leaking extra threads.
  3. `clear_active_scan()` sets `active_scan_id() == 0` and cancels any running scan so stale completions are rejected by `event_scan_id == worker.active_scan_id()`.

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test --offline --lib system::storage_scan::tests`
  Expected: FAIL.

- [ ] **Step 3: Implement `StorageScanWorker` in `src/system/storage_scan.rs`**
  Single reusable `"banyux-storage"` thread draining superseded commands in the channel and throttling `ScanWorkerEvent::Progress` to `100 ms`.

- [ ] **Step 4: Run tests to verify GREEN**
  Run: `cargo test --offline`
  Expected: PASS.

---

### Task 4: GTK4 `StorageAnalyzerPage`, Shell Lifecycle & Integration Tests

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/storage_analyzer.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`

**Interfaces:**
- Consumes: `StorageVolume`, `collect_mounted_volumes`, `StorageScanWorker`, `ScanWorkerEvent`, `ScanSummary`, `ScanOutcome`, `DirSortColumn`, `query_dir_children`, `query_large_files`, `HealthThresholds`
- Produces:
  - `pub struct StorageAnalyzerPage` in `src/ui/pages/storage_analyzer.rs` with:
    - `pub fn new(thresholds: HealthThresholds, on_refresh_volumes: Rc<dyn Fn()>, on_start_scan: Rc<dyn Fn(PathBuf)>, on_cancel_scan: Rc<dyn Fn()>, on_clear_scan: Rc<dyn Fn()>) -> Self`
    - `pub fn widget(&self) -> &gtk4::Box`
    - `pub fn apply_volumes(&self, volumes: Vec<StorageVolume>, sampled_hms: &str)`
    - `pub fn handle_worker_event(&self, active_scan_id: u64, event: ScanWorkerEvent)`
    - `pub fn mark_scan_started(&self, scan_id: u64, target: &Path)`
    - `pub fn mark_scan_cancelled(&self)`
    - `pub fn clear_scan_state(&self)`
    - Test inspection methods: `volume_count()`, `selected_mount_point()`, `select_volume(idx)`, `current_dir_path()`, `displayed_dir_names()`, `open_directory_at(row_idx)`, `navigate_parent()`, `set_dir_sort(col)`, `displayed_large_file_names()`, `set_file_search(q)`, `toggle_file_sort()`, `status_badge_text()`

- [ ] **Step 1: Add Stage 4 GTK4 lifecycle & UI behavior tests in `tests/gtk_lifecycle.rs` (RED)**
  Verify:
  1. Navigating `BanyuxShell` to `PageId::StorageAnalyzer` keeps `active_timer_count() == 0` (no auto-scan or polling timer) and drops `GtkStack` cleanly without reference-cycle leaks.
  2. `StorageAnalyzerPage` renders multiple `StorageVolume` entries, updates capacity overview on volume selection, applies `ScanSummary`, supports directory sorting (`Size`/`Name`), subdirectory drill-down (`open_directory_at`), parent navigation (`navigate_parent`), large-file filename filtering + size sorting, stale `scan_id` rejection, `clear_scan_state()`, and `< 25 ms` update of `500` synthetic directory rows in a realized `1280×800` GTK4 window.

- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` to verify RED**
  Expected: FAIL (compile error on missing `StorageAnalyzerPage`).

- [ ] **Step 3: Implement `StorageAnalyzerPage`, CSS tokens, and `BanyuxShell` lazy wiring**
  Add `.btn-primary` and `.sa-volume-row` styles in `resources/style.css`, implement virtualized `StorageAnalyzerPage` in `src/ui/pages/storage_analyzer.rs`, and wire `StorageScanWorker` + `LazyPageRegistry` + `shutdown()` / page-exit scan cancellation in `src/ui/window.rs`.

- [ ] **Step 4: Run full test & lint gates to verify GREEN**
  Run:
  - `cargo fmt --check`
  - `cargo check --offline`
  - `cargo test --offline`
  - `GSK_RENDERER=cairo xvfb-run -a cargo test --offline`
  - `cargo clippy --offline --all-targets -- -D warnings`
  - `cargo build --offline --release`
  Expected: All PASS with zero warnings.
