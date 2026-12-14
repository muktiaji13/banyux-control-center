# BANYUX Control Center: Stage 4 Storage Analyzer Report

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`rust-version = "1.75"`, GTK `v4_10`)  
**Benchmark Hardware:** Intel Celeron N4020 (2 cores @ 1.10 GHz), Intel UHD Graphics 600, 7.6 GiB RAM

---

## 1. Architecture & Features Implemented

1. **Multi-Volume Storage Overview (`src/system/storage.rs`, `src/ui/pages/storage_analyzer.rs`):**
   - Parses `/proc/mounts` via non-UTF-8-safe single-space tokenization (`parse_mount_line`), resolves shadowed mount points, excludes virtual/pseudo filesystems (`proc`, `sysfs`, `devtmpfs`, `tmpfs`, `cgroup2`, `squashfs`, `/snap/*`, `/run/user/*`, `fuse.portal`), ranks `"/"` and writable user mounts ahead of read-only/system bind mounts (`mount_canonical_rank`), and deduplicates block devices and `st_dev` IDs before running `statvfs`.
   - Displays capacity, used, available, usage `%`, filesystem type, device, mount point, and threshold-colored usage bars across selectable mounted volumes.
2. **Read-Only Iterative Filesystem Scanner (`src/system/storage_scan.rs`):**
   - Strictly read-only: zero `File::open`, deletion, cleanup, permission, or write calls.
   - Explicit iterative post-order stack (`TraversalStep::Enter` / `Finish`), eliminating call-stack recursion risk on arbitrarily deep directory trees.
   - Never follows symlinks (`DirEntry::file_type` + `fs::symlink_metadata`), skips FIFOs/sockets/devices without opening them, deduplicates hardlinked regular files (`nlink > 1`) via `(dev, ino)`, prevents directory cycles via `visited_dirs`, enforces single-filesystem (`st_dev`) and virtual-path (`/proc`, `/sys`, `/dev`) boundaries, and handles `PermissionDenied` and vanishing entries gracefully.
   - Memory-bounded via a Top-200 `BinaryHeap` (`MAX_LARGE_FILES = 200`) and a `25,000`-node directory arena (`MAX_INDEXED_DIRS = 25_000`).
3. **Cancellable Background `StorageScanWorker` & Virtualized GTK4 UI (`src/ui/pages/storage_analyzer.rs`, `src/ui/window.rs`):**
   - Lazy `"banyux-storage"` worker thread (`0` threads spawned on page open; `active_timer_count() == 0`), `AtomicBool` cancellation (`0.183 ms` measured stop latency), throttled `100 ms` progress updates, and monotonic `scan_id` isolation.
   - Positional `GtkStringList` virtualization with `(view_gen, slot)` diff keys and `connect_teardown` pool cleanup for both **Directory Usage Explorer** (Size/Name sort, drill-down `Open ›`, `↑ Parent`) and **Largest Files** (Size sort, filename filter, neutral file-type classification).

---

## 2. Benchmark Results (Intel Celeron N4020, `GSK_RENDERER=cairo` under Xvfb)

### A. Profiler & Synthetic Tree Benchmarks (`stage4_profiler --release`)

| Benchmark | Measured Result | Memory / Responsiveness Notes |
|---|---|---|
| **Open `Storage Analyzer` (`navigate_to`)** | **`63.36 ms`** (`612` allocs, `69.9 KiB`) | `worker_spawned = false`, `+5.4 KiB` live Rust heap (`VmRSS 92.5 → 93.7 MB`) |
| **Synthetic Scan (`5,000` files / `250` dirs)** | **`47.78 ms`** (`104,642` files/s) | Peak heap delta `+231.6 KiB`, retained summary `+151.9 KiB` (`267` nodes, `200` files) |
| **Synthetic Scan (`20,000` files / `1,000` dirs)** | **`169.77 ms`** (`117,805` files/s) | Peak heap delta `+428.0 KiB`, retained summary `+360.0 KiB` (`1,017` nodes, `200` files) |
| **Post-Clear / Drop Memory Reclamation** | **`+0.0 KiB` net Rust heap** | Entire `ScanSummary` (`DirTreeIndex` + `Vec<LargeFileEntry>`) freed immediately |
| **GTK `10 ms` Main-Loop Probe During `20k` Scan** | **`18.66 ms` median** (`94.87 ms` p95) | Main loop stays interactive throughout off-thread traversal |
| **Mid-Scan Worker Cancellation Latency** | **`0.183 ms` (`183 µs`)** | Stopped cleanly at `65` dirs / `1,240` files without thread leak |

### B. Whole-Process OS Benchmarks (`1280×800` & `1280×720`)

| Mode / Page | Startup CPU (`0..1.2s`) | Steady CPU (% of 1 Core) | `VmRSS` | `Pss` | `RssAnon` (Start → End) |
|---|---|---|---|---|---|
| **Storage Analyzer (Idle, `0` timers)** | `340-390 ms` | **`0.000%`** (`0` ticks / `7.33s`) | `108.4 MiB` | `72.2 MiB` | `27.7 → 27.7 MiB` (`0 kB` drift) |
| **Storage Analyzer (Scanned `3,540` files, `1280×800`)** | `490 ms` | **`0.000%`** post-scan | `121.2 MiB` | `84.6 MiB` | `39.3 → 39.3 MiB` (`0 kB` drift) |
| **Storage Analyzer (Scanned `3,540` files, `1280×720`)** | `390 ms` | **`0.000%`** post-scan | `121.7 MiB` | `84.9 MiB` | `39.9 → 39.9 MiB` (`0 kB` drift) |
| **Dashboard (`4s` timer)** | `440 ms` | `0.274%` | `99.2 MiB` | `69.8 MiB` | `28.1 → 28.1 MiB` |
| **Task Manager (`5s` timer)** | `450 ms` | `1.501%` | `123.8 MiB` | `85.2 MiB` | `37.7 → 37.8 MiB` |
| **Placeholder (`Network Monitor`, `0` timers)** | `410 ms` | **`0.000%`** | `93.8 MiB` | `65.6 MiB` | `25.0 → 25.0 MiB` |

---

## 3. Independent Code Review Summary

Independent reviewer `0c3154e4-3ad6-4d3d-9e14-18f6a7230ff6` audited `2a99fa5..63ac78b` and identified **1 Critical**, **3 Important**, and **4 Minor** issues; **all 8 were fixed and verified**:

1. **Critical #1 (`GtkListView` recycled rows on scroll):** Replaced `rendered_gen: Cell<u64>` with `rendered_key: Cell<Option<(u64, usize)>>` and reset on `unbind`; verified via realized scroll-to-bottom assertions in `tests/gtk_lifecycle.rs`.
2. **Important #2 (`connect_teardown` & pool cleanup):** Wired `factory.connect_teardown` on both factories and added `.shrink_to_fit()` + pooled cache clearing in `clear_scan_state()`.
3. **Important #3 (Empty-state copy on restricted/capped folders):** Distinguished `permission denied`, `25,000-folder index limit`, and genuinely empty folders, and added `directory index capped at 25,000` to completion notes.
4. **Important #4 (Virtual `/proc`/`/sys`/`/dev` root guard & `/run/user` `$TMPDIR` support):** Added `is_virtual_pseudo_root` rejection on `scan_directory_tree` entry and `should_skip_child_dir(root, child)`.
5. **Minors #5-#8 + Visual QA Fix:** Added `Align::Fill` + `xalign` on column/row labels (fixing `"…"` label collapse caught during screenshot inspection), `.sa-scan-strip` progress trough contrast (`#1F2937`), mutex-serialized `active_scan_id` transitions, pre-`statvfs` block-device deduplication, and conditional `Home (~)` tab visibility.
