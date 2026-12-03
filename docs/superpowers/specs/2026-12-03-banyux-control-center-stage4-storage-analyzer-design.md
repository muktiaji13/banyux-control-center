# BANYUX Control Center (Stage 4: Storage Analyzer) — Technical Specification

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** BANYUX OS (Ubuntu 24.04 LTS baseline, GTK 4.10+ API floor, Rust MSRV 1.75)  
**Target Hardware:** Intel Celeron N4020 dual-core, Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD  
**Scope:** Stage 4 (`Storage Analyzer` module, strictly read-only) — stop completely before Stage 5 (`Network Monitor`).

---

## 1. Objectives, Non-Goals, and Hard Constraints

### Objectives
1. **Storage Overview & Multi-Volume Discovery:** Enumerate real mounted storage volumes from `/proc/mounts` + `libc::statvfs`/`libc::stat`, displaying total capacity, used space, available space, usage percentage, filesystem type, device, mount point, and threshold-aware disk usage bars while filtering virtual filesystems, snap loop mounts, shadowed mounts, and duplicate bind mounts.
2. **Interactive Directory Usage Explorer:** Provide a virtualized GTK4 directory explorer showing directory name, total calculated recursive size, recursive file count, direct subdirectory count, and scan status, with instant in-memory sorting (`Size` / `Name`), subdirectory drill-down, and parent navigation (`↑ Parent` + path indicator).
3. **Large File Discovery:** Surface the top largest regular files found during scanning with filename, size, parent directory location, and inferred file type, supporting instant in-memory size sorting (`Descending` / `Ascending`) and case-insensitive filename filtering without framing user files as "junk".
4. **Cancellable Non-Blocking Scan Controls:** Provide `Start Scan`, `Cancel Scan`, `Refresh Volumes`, live throttled `Scan Progress`, and `Clear Scan` controls backed by a single lazy background worker thread (`"banyux-storage"`) with `AtomicBool` cancellation and monotonic `scan_id` epoch isolation.
5. **Strict Read-Only Safety:** Perform zero file deletions, cache cleanups, modifications, `chmod`/`chown`, or file-content reads (`open()` is never called on scanned files).

### Non-Goals & Anti-Goals
- **No Destructive Operations:** Although the Stitch HTML prototype (`storage_analyzer/code.html`) depicts a cache-cleanup modal, Stage 4 is strictly read-only per project safety rules; cache cleanup belongs to later maintenance stages (`System Care`).
- **No Auto-Scan on Page Open:** Opening `Storage Analyzer` refreshes lightweight volume capacity metadata (`statvfs`, `< 1 ms`) and leaves `active_timer_count() == 0` with zero background disk traversal until the user explicitly clicks `Start Scan`.
- **No Stage 5+ Modules:** `Network Monitor`, `Startup Manager`, `System Care`, `Backup & Recovery`, and `Settings` remain untouched placeholders.

### Hard Constraints
- Rust 2021 edition, `rust-version = "1.75"` (no `c"..."` literals or post-1.75 std APIs).
- `gtk4 = { version = "0.9", features = ["v4_10"] }` (no GTK 4.12+ APIs).
- Zero new crate dependencies (`Cargo.toml` stays `gtk4`, `sysinfo`, `libc`).
- Responsive without clipping or horizontal scrollbars at both `1280×800` and `1280×720`.

---

## 2. System Architecture & Data Structures

### 2.1 Mounted Volume Discovery (`src/system/storage.rs`)

```rust
#[derive(Debug, Clone, PartialEq)]
pub struct StorageVolume {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub usage_percent: f32,
    pub dev_id: u64,
}
```

- **Mount Parsing & Shadow Resolution (`collect_mounted_volumes_with`):**
  1. Parse `/proc/mounts` lines `(device, mount_point, fs_type)` using existing `unescape_mount_field` (no duplicate unescaper).
  2. Resolve mount-point shadowing first: if multiple entries target the exact same `mount_point` (e.g., `rootfs` shadowed by `/dev/nvme0n1p2` on `/`), the **last** entry in `/proc/mounts` wins.
  3. **Virtual & Loop Filtering (`is_eligible_storage_mount`):**
     - Reject virtual/pseudo filesystem types: `proc`, `sysfs`, `devtmpfs`, `devpts`, `tmpfs`, `ramfs`, `cgroup`, `cgroup2`, `pstore`, `bpf`, `tracefs`, `debugfs`, `securityfs`, `configfs`, `fusectl`, `mqueue`, `hugetlbfs`, `autofs`, `binfmt_misc`, `efivarfs`, `nsfs`, `rpc_pipefs`, `squashfs`, `fuse.portal`, `fuse.gvfsd-fuse`, `portal`.
     - Reject virtual/system mount-point prefixes: `/proc`, `/sys`, `/dev`, `/snap` (and subpaths), and `/run` except `/run/media/` (removable drives on Linux desktops).
     - Allow `overlay` / `fuse-overlayfs` **only** when mounted at `/` (so container/live-session root volumes remain visible while nested overlay layers are ignored).
  4. **Stat & Deduplication:**
     - Query `statvfs` + `stat` (`st_dev`) on each surviving candidate; skip entries where `statvfs` fails (unavailable/stale mount) or `total_bytes == 0`.
     - Deduplicate bind mounts and shared partitions:
       - Choose canonical representative per underlying volume (shortest `mount_point.len()`, tie-broken lexicographically, with `"/"` always winning).
       - Deduplicate by `dev_id` (`st_dev`, when non-zero) **and** by block `device` path when `device.starts_with("/dev/")` (so bind mounts and subvolume mounts on the same partition are not double-counted as separate physical disks).
     - Order resulting `Vec<StorageVolume>` with `"/"` first, followed by lexicographical `mount_point`.

### 2.2 Read-Only Filesystem Scanner & Bounded Index (`src/system/storage_scan.rs`)

#### Memory-Bounded Representation
- **Iterative Post-Order Traversal (Zero Call-Stack Recursion):**
  - Uses an explicit heap work stack `Vec<ScanFrame>` rather than recursive function calls so arbitrarily deep directory hierarchies (`> 5,000` levels) cannot overflow the worker thread stack.
- **Safety Invariants During Traversal:**
  - **Symlinks Never Followed:** Inspects `DirEntry::file_type()` (`getdents64` `d_type`, zero extra syscall on `ext4`/`btrfs`/`xfs`) and `fs::symlink_metadata` (`lstat`). Any entry where `file_type.is_symlink()` increments `symlinks_skipped` and is neither traversed nor size-counted.
  - **Special Files Ignored Without Opening:** FIFOs, sockets, character devices, and block devices (`!is_file() && !is_dir()`) are skipped immediately without calling `File::open`, preventing hangs on named pipes or device nodes.
  - **Circular Reference & Hardlink Guards:**
    - `visited_dirs: HashSet<(u64, u64)>` keyed by `(meta.dev(), meta.ino())` prevents traversing any directory inode twice even under bind-mount loops.
    - `seen_hardlinks: HashSet<(u64, u64)>` records `(meta.dev(), meta.ino())` **only** for regular files with `meta.nlink() > 1`, preventing multi-link files from inflating directory totals while keeping `HashSet` memory near zero for ordinary single-link files.
  - **Virtual Path & Single-Filesystem Boundary:**
    - Skips `/proc`, `/sys`, `/dev`, and `/run` (unless `scan_root` itself was explicitly placed inside a test `/tmp` or `/run/media` mount).
    - When `stay_on_filesystem = true` (default), subdirectories whose `meta.dev() != root_dev` increment `mounts_skipped` and are not entered, preventing `/` scans from re-traversing `/home` or external drives or pseudo-mounts.
  - **Graceful Error Handling:**
    - `PermissionDenied` on `read_dir` or `symlink_metadata` increments `permission_denied_count` and continues scanning sibling paths.
    - `NotFound` (file/directory deleted mid-scan) increments `missing_entries_skipped` and continues cleanly.
- **Bounded Memory Caps (Celeron N4020 / 8 GB RAM Target):**
  - **Top-K Largest Files Heap (`MAX_LARGE_FILES = 200`):** Maintained via `BinaryHeap<Reverse<LargeFileEntry>>` (~`24 KiB` max heap footprint regardless of whether 1,000 or 1,000,000 files are scanned).
  - **Bounded Directory Arena (`MAX_INDEXED_DIRS = 25_000`):** Stores compact `DirNode` records (`path`, `name: Arc<str>`, `parent: Option<usize>`, `children: Vec<usize>`, `total_bytes`, `direct_file_bytes`, `recursive_files`, `direct_files`, `direct_subdirs`, `unreadable: bool`). Even if a pathological filesystem has `> 25,000` directories, exact byte/file rollups still propagate to every ancestor directory while excess deep leaf nodes are not retained in memory (`dirs_truncated: bool` noted in summary).

#### In-Memory Explorer & Large File Queries
- `DirSortColumn`: `Size` (default `Descending`) | `Name` (default `Ascending`), using existing `SortOrder` from `crate::system::process`.
- `query_dir_children(tree: &DirTreeIndex, dir_idx: usize, sort_by: DirSortColumn, order: SortOrder) -> Vec<usize>` — `O(K log K)` over direct child indices, zero disk I/O.
- `query_large_files(files: &[LargeFileEntry], search: &str, order: SortOrder) -> Vec<usize>` — case-insensitive substring match against `file.name`, sorted by `size_bytes` (`Descending` default or `Ascending`), deterministic tie-break by `full_path`.
- `classify_file_type(file_name: &str) -> &'static str` — lightweight extension/name classifier (`Disk Image`, `Virtual Disk`, `Archive`, `Package`, `Video`, `Audio`, `Image`, `Database`, `Log`, `Document`, `Code / Text`, `Shared Library`, `Regular File`) with zero file reads and neutral non-judgmental labels.

### 2.3 Background Scan Worker & Epoch Isolation (`StorageScanWorker`)

```rust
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
```

- Spawns at most **1** background thread (`"banyux-storage"`) lazily on the first `start_scan()` call; blocks on `mpsc::Receiver::recv()` at `0.000%` CPU when idle.
- Each `start_scan(root: PathBuf, options: ScanOptions) -> u64`:
  1. Signals `cancel_flag.store(true, Ordering::Relaxed)` on any in-flight scan.
  2. Allocates a fresh `scan_id = next_id.fetch_add(1)` and stores it in `active_scan_id`.
  3. Sends `WorkerCmd::Scan { scan_id, root, options, cancel_flag }` (worker drains queued obsolete commands so only the newest scan executes!).
- Progress callbacks fire at most every `100 ms` (`PROGRESS_THROTTLE_MS = 100`) and check `cancel_flag` every `64` entries + at each directory boundary (`< 15 ms` typical cancel latency).
- `cancel_active_scan()` and `clear_active_scan()` set `cancel_flag = true` and advance/zero `active_scan_id` so late worker events from a cancelled scan can **never** overwrite cleared or newer UI state.

---

## 3. GTK4 UI Specification (`src/ui/pages/storage_analyzer.rs`)

### Visual Hierarchy (1280×800 and 1280×720)
1. **Header (`PageHeader::new_with_refresh`):**
   - Title: `"Storage Analyzer"`
   - Subtitle: `"Inspect mounted volumes, analyze directory usage, and discover large files safely (read-only)"`
   - Button: refreshes mounted volumes (`collect_mounted_volumes()`) and updates `Sampled HH:MM:SS`.
2. **Storage Overview & Mounted Volumes Panel (`.surface-card`):**
   - **Active Volume Summary:** Volume title (`Mount Point • Filesystem • Device`), `Used / Total • Available`, tabular `XX.X% Used`, and threshold-colored `GtkProgressBar` (`.metric-bar`, `#38BDF8` normal, `#F59E0B` `>= 85%`, `#EF4444` `>= 95%`).
   - **Mounted Volumes Table:** Compact selectable list (`Mount Point`, `Device`, `Filesystem`, `Total`, `Used`, `Available`, `Usage %`) inside a bounded `ScrolledWindow` (`max_content_height = 116`) so 1–3 partitions fit compactly and systems with 6+ partitions scroll cleanly without pushing workspaces off-screen.
3. **Scan Control & Progress Bar (`.surface-card`):**
   - Target selector pills: **`Selected Volume (<mount>)`** and **`Home Directory (~)`** (when `$HOME` exists and differs from `<mount>`), plus current target path badge.
   - Action buttons: **`Start Scan`** (`.btn-primary` `#38BDF8`), **`Cancel Scan`** (`.btn-secondary`, enabled only during active scan), **`Clear Status`** (`.btn-secondary`, clears scan data from memory and resets status).
   - Live status badge (`Ready`, `Scanning`, `Completed`, `Cancelled`, `Partial`) + slim progress bar + live counters (`dirs • files • calculated size • skipped/restricted notes`).
4. **Two-Column Analysis Workspace (`gtk4::Box` Horizontal, `14px` gap, `homogeneous = true`, `vexpand = true`):**
   - **Left Panel — Directory Usage Explorer (`.surface-panel`):**
     - Header: `"Directory Usage"`, current relative/absolute path label, **`↑ Parent`** button, and `Size` / `Name` sort buttons.
     - Subheader: recursive size, direct subdirectory count, and direct file count/bytes in the current folder.
     - Virtualized `gtk4::ListView` backed by positional `gtk4::StringList` (`"0".."{N-1}"`, tail-delta splicing, `O(1)` fixed column widths, `RenderedDirRowState` diffing) + `Open ›` row action and double-click activation.
   - **Right Panel — Largest Files (`.surface-panel`):**
     - Header: `"Largest Files"` + count label (`"Top N files"`), `gtk4::SearchEntry` (`"Filter by filename…"`), and `Size ↓` / `Size ↑` sort toggle.
     - Virtualized `gtk4::ListView` backed by positional `gtk4::StringList` displaying filename, file size, share bar, inferred file type, and parent location path.

### Lifecycle Integration (`src/ui/window.rs`)
- `LazyPageRegistry` constructs `StorageAnalyzerPage` lazily on first navigation to `PageId::StorageAnalyzer` and immediately populates **only** `collect_mounted_volumes()` (no background scan started, `active_timer_count() == 0`).
- Navigating away from `PageId::StorageAnalyzer` or closing the window (`BanyuxShell::shutdown()`) cancels any in-flight storage scan so background disk I/O stops immediately.
