# BANYUX Control Center (Stage 7: System Care) — Technical Specification

**Date:** 2026-12-04  
**Branch:** `feat/stage-0-1-dashboard`  
**Baseline Commit:** `8885315`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** Ubuntu 24.04 LTS / BANYUX OS (GTK `v4_10` API floor, Rust MSRV `1.75`)  
**Target Hardware:** Intel Celeron N4020 dual-core, Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD  
**Scope:** Stage 7 (`System Care` module) — stop completely before Stage 8 (`Backup & Recovery`).

---

## 1. Intent, Goals, Non-Goals, and Anti-Goals

### Intent
Provide a calm, trustworthy, low-overhead native GTK4 system maintenance dashboard for Ubuntu 24.04 LTS that helps users understand temporary/cache/Trash storage usage, distinguishes measured bytes from safely reclaimable bytes, and performs strictly allowlisted, descriptor-pinned, explicitly confirmed user-level cleanup without risking active sessions, user documents, browser profiles, or system stability.

### Goals
1. **Honest Telemetry & Epistemic Clarity:** Separate **Measured Value**, **Estimated Reclaimable Space**, **Excluded / Unclassified Data**, **Permission-Limited Data**, and **Unavailable Data** across every summary card, category row, and inspector detail.
2. **Curated, Conservative Category Model:** Inspect four user-level cleanup categories (`User Temporary Files`, `Thumbnail Preview Cache`, `Developer & Tooling Caches`, `User Trash`) alongside two strictly read-only informational categories (`Protected & Unclassified ~/.cache`, `System APT Package Cache & Update Advisories`).
3. **Kernel-Level TOCTOU-Safe Cleanup Engine:** Traverse and unlink eligible user-owned items exclusively via file-descriptor-pinned POSIX calls (`openat` with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, `fstat`, `fstatat` with `AT_SYMLINK_NOFOLLOW`, `st_dev` mount-boundary verification, `st_uid` ownership verification, and `unlinkat`), followed by mandatory post-cleanup filesystem re-verification and an in-memory session audit log.
4. **Preview & Explicit Irreversible Confirmation:** Allow read-only item & exclusion previews before cleanup, require an explicit confirmation modal detailing scope, exclusions, and irreversibility, and forbid one-click cleanup from summary cards or automatic cleanup on page open.
5. **Lightweight Off-Thread Execution:** Stream directory scans with `O(1)` bounded preview heaps (`64` sample items per category), run all scans and cleanups off the GTK main thread via a serialized, coalescing, non-persistent `SystemCareWorker` (`0` periodic timers, `0` idle worker threads), and fit cleanly at both `1280×800` and `1280×720`.

### Non-Goals & Anti-Goals
- **Not a "PC Booster" or Registry/RAM Cleaner:** Never fabricate "health scores", fake optimization percentages, `drop_caches` gimmicks, or inflated reclaimable totals.
- **No Duplication of Storage Analyzer or Device Health:** General directory-tree browsing and top-200 large-file discovery belong to `Storage Analyzer`; hardware thermals and RAM/swap gauges belong to `Device Health`.
- **No System-Level Mutation or Privilege Escalation:** Never invoke `sudo`, `pkexec`, `apt-get clean`, `journalctl --vacuum`, or shell commands. System caches (`/var/cache/apt/archives`), pending update stamps, and reboot advisories are strictly read-only in Stage 7.
- **No Log, Journal, Crash-Dump, Browser-Profile, or Arbitrary-Path Deletion:** Logs (`*.log`, `/var/log`, systemd journals), crash dumps (`/var/crash`, `*.dmp`, `*.crash`, `core.*`), browser profiles/caches (`mozilla`, `BraveSoftware`, `chromium`, `google-chrome`), desktop session caches (`dconf`, `at-spi`, `gvfsd`, `kwin`, `plasmashell`, `ibus`), and arbitrary user-chosen paths are never deleted.

---

## 2. Approaches Considered

1. **Approach A — Descriptor-Pinned (`openat`/`unlinkat`) Policy Engine + Streaming Bounded Scanner + Short-Lived Serialized Worker (Selected):**
   - Uses fixed `SystemCarePaths` roots (configurable in tests, `live_default()` in production), streams `lstat` directory walks into exact `u64` counters plus bounded preview buffers, and performs deletions via RAII `OwnedDirFd` descriptors with `O_NOFOLLOW` and live `fstatat` re-validation before every `unlinkat`.
   - *Trade-offs:* Requires ~350 lines of careful `libc` FFI wrapper code around `openat`/`fdopendir`/`fstatat`/`unlinkat`, but eliminates path-based TOCTOU symlink-swap vulnerabilities, adds zero Cargo dependencies, keeps memory flat on `100,000`-file caches, and leaves `0` background threads when idle.
2. **Approach B — Standard-Library Path-Based `std::fs::remove_file` / `std::fs::remove_dir_all`:**
   - *Rejected:* Path-based recursive removal in user-writable directories (`/tmp`, `~/.cache`) is susceptible to mid-traversal directory-to-symlink TOCTOU races and mount-point crossings.
3. **Approach C — External CLI Subprocesses (`gio trash --empty`, `find /tmp -delete`, `pkexec apt-get clean`):**
   - *Rejected:* Violates the zero-shell-command and zero-privilege-escalation safety rules, obscures partial-failure accounting, and introduces external binary behavioral variance.

---

## 3. Hard Constraints

- `edition = "2021"`, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"` — **zero new crate dependencies**.
- **Zero `.unwrap()` or `.expect()`** in production `src/`.
- **Zero GTK main-thread filesystem traversal or deletion** (including preview modal opening — previews render pre-sampled bounded metadata from the active snapshot).
- **Zero symlink following and zero symlink deletion:** Every `S_IFLNK` encountered during scan or cleanup is never followed, never unlinked, and recorded under `ExclusionSummary.symlinks_skipped`.

---

## 4. Category Taxonomy & Eligibility Policy (`src/system/system_care.rs`)

### 4.1 Measurement & Confidence States

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CareCategoryId {
    UserTempFiles,
    ThumbnailCache,
    ToolingCaches,
    UserTrash,
    UnclassifiedUserCache,
    SystemAptCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoryStatus {
    Cleanable,          // Safe user-owned items verified eligible for cleanup
    CleanZero,          // Category scanned cleanly; 0 reclaimable bytes currently
    ReadOnlyPolicy,     // Inspected read-only by safety policy (system or unclassified data)
    PermissionLimited,  // Root or entries inaccessible due to EACCES/EPERM
    Unavailable,        // Backing directory not present on this OS/session
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanConfidence {
    ExactVerified,      // All entries inspected with zero permission errors
    PartialPermissions, // Some subtrees returned EACCES/EPERM; totals are lower bounds
    UncertainReadOnly,  // Contains unclassified data intentionally excluded from cleanup
    Unavailable,        // Target path does not exist on this system
}
```

### 4.2 Exact Category Rules

| Category | Backing Root | Cleanup Eligibility | Exclusions & Safety Guards |
|---|---|---|---|
| **1. User Temporary Files** (`UserTempFiles`) | `/tmp` (only top-level entries where `lstat.st_uid == current_uid`) | **Cleanable** (confirmed) | Rejects `/tmp` root deletion. Excludes symlinks, sockets/FIFOs/devices, cross-device mounts (`st_dev != tmp_dev`), dot-entries (`.X*`, `.ICE*`, `.*`), session/IPC/lock/log/crash names (`systemd-private-*`, `dbus-*`, `ssh-*`, `gpg-*`, `tmux-*`, `wayland-*`, `pipewire-*`, `pulse-*`, `at-spi*`, `ibus*`, `gvfs*`, `snap.*`, `flatpak-*`, `*.sock`, `*.socket`, `*.pid`, `*.lock`, `*.lck`, `*.log`, `*.dmp`, `*.crash`, `core.*`, `*apport*`), any file/dir open in `/proc/<pid>/fd` or `cwd` of a same-UID process, and any file with `now - mtime < 86_400s` (24 hours) or `mtime > now`. |
| **2. Thumbnail Preview Cache** (`ThumbnailCache`) | `$XDG_CACHE_HOME/thumbnails` (`~/.cache/thumbnails`) | **Cleanable** (confirmed) | Only regular `.png` / `.tmp` files owned by `current_uid` on the same `st_dev` inside standard FreeDesktop subdirectories (`normal`, `large`, `x-large`, `xx-large`, `fail`). Preserves the `~/.cache/thumbnails` root and standard subdirectory skeletons; non-matching files or symlinks are excluded (`UnclassifiedEntry` / `SymlinkSkipped`). |
| **3. Developer & Tooling Caches** (`ToolingCaches`) | Allowlisted subdirs of `$XDG_CACHE_HOME`: `pip`, `go-build`, `deno`, `npm`, `yarn`, `pnpm`, `matplotlib` | **Cleanable** (confirmed, with active-process guard) | Each subdir is mapped to its owning tool executables (e.g. `pip`/`pip3`, `go`, `deno`, `npm`/`yarn`/`pnpm`/`node`, `python`/`python3`). If a matching same-UID process is running or holds an open FD under that subdir, the entire subdir is marked `Excluded (InUseByRunningProcess)` (`reclaimable_bytes = 0`). Otherwise, regular files owned by `current_uid` on the same `st_dev` are eligible; symlinks and special files are skipped. |
| **4. User Trash** (`UserTrash`) | `$XDG_DATA_HOME/Trash` (`~/.local/share/Trash`: `files`, `info`, `expunged`) | **Cleanable** (confirmed) | Removes regular files and empty nested directories inside `files/`, `info/`, and `expunged/` owned by `current_uid` on `trash_dev`, while preserving `Trash`, `Trash/files`, and `Trash/info` directories. Symlinks, special files, cross-mount points, and open-FD files are excluded and preserved. |
| **5. Protected & Unclassified `~/.cache`** (`UnclassifiedUserCache`) | All remaining entries in `$XDG_CACHE_HOME` outside `thumbnails` and the `ToolingCaches` allowlist | **Read-Only (`ReadOnlyPolicy`)** | Measures browser caches (`mozilla`, `BraveSoftware`, `chromium`, `google-chrome`), desktop session state (`dconf`, `at-spi`, `gvfsd`, `kwin`, `plasmashell`, `mesa_shader_cache`), and third-party app dirs without crossing FUSE/portal mounts (`~/.cache/doc` skipped via `st_dev`). Always sets `reclaimable_bytes = 0` (`ScanConfidence::UncertainReadOnly`). |
| **6. APT Package Archive Cache** (`SystemAptCache`) | `/var/cache/apt/archives` (`*.deb`) + `/var/lib/update-notifier/updates-available` + `/var/run/reboot-required` | **Read-Only (`ReadOnlyPolicy` / `Unavailable` / `PermissionLimited`)** | Sums regular `*.deb` archives (excluding `partial/` and lock files) and reuses `parse_ubuntu_updates_stamp` from `src/system/advisories.rs` to surface pending update/reboot counts. Always sets `reclaimable_bytes = 0` in Stage 7 (no `sudo`/`pkexec`). |

---

## 5. Safe Cleanup Engine, Worker & Audit Trail (`src/system/system_care.rs`)

### 5.1 Root Containment & Pre-Cleanup Re-Validation
Before any cleanup executes for `category_id`:
1. `validate_approved_cleanup_root(paths, category_id)` resolves the exact category target root(s) exclusively from `SystemCarePaths` — UI callers pass only `CareCategoryId` (never raw `PathBuf`s from widget text!), structurally preventing arbitrary-path injection.
2. Verified against hard root guards:
   - Path must be absolute, contain zero `..` (`ParentDir`) components, and have depth `>= 2`.
   - `(st_dev, st_ino)` must never equal `/`, `$HOME`, `$XDG_CACHE_HOME` itself, `$XDG_DATA_HOME` itself, or any system directory (`/etc`, `/usr`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`).
   - Every ancestor from the user base (`$HOME` or `/tmp`) down to the category root is opened step-by-step with `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`; any symlinked ancestor fails immediately with `ELOOP` before a single byte is touched.
3. Live `/proc` process & open-FD snapshot is refreshed **again** immediately prior to cleanup so an application launched *after* the initial scan is protected from concurrent deletion.

### 5.2 Partial Failure Accounting, Post-Cleanup Verification & Session Audit Log
- Deletion iterates entries via `OwnedDirFd`, recording:
  - `files_removed: u64`, `dirs_removed: u64`, `bytes_reclaimed: u64` (sum of `st_size` of `unlinkat`-confirmed files)
  - `items_skipped: u64` (symlinks, newly active files, recent files, cross-mount entries)
  - `failed_items: u64` + bounded redacted error summaries (e.g. `EACCES` on a read-only parent directory) — partial failures continue safely on sibling items and report `CleanupResultStatus::PartialSuccess` or `Failed` honestly.
- Immediately after `unlinkat` traversal completes (while still holding `job_mutex`), `collect_system_care_snapshot` re-scans all categories on disk so reported post-cleanup category sizes and summary cards reflect verified filesystem reality rather than arithmetic subtraction.
- Appends a `CleanupAuditRecord` (`timestamp_hms`, `category_title`, `status`, `files_removed`, `bytes_reclaimed`, `items_skipped`, `failed_items`, `verified_remaining_bytes`) to a bounded in-memory ring (`MAX_AUDIT_RECORDS = 20`), storing zero file contents.

### 5.3 Serialized, Coalescing `SystemCareWorker`
- Mirrors the hardened Stage 6 worker design with cancellation support from Stage 4:
  - `scan_epoch: Arc<AtomicU64>` + `current_scan_cancel: Option<Arc<AtomicBool>>`: starting a new scan or leaving `System Care` sets `cancel = true` so in-flight scans abort within `64` entries; throttled `ScanProgress` events (`100 ms`) keep the status bar responsive on large directories.
  - `cleanup_epoch: Arc<AtomicU64>` + `job_mutex: Arc<Mutex<()>>`: serializes scans and cleanups so they never overlap on disk, rejects duplicate concurrent cleanup requests (`has_cleanup_in_flight()`), preserves `CleanupCompleted` across transient page switches while `shutdown()` / `Drop` cancels scans and joins all worker handles cleanly.
  - Zero periodic timers (`active_timer_count() == 0`) and zero persistent threads when idle (`!is_worker_spawned()`).

---

## 6. Native GTK4 UI Architecture (`src/ui/pages/system_care.rs`)

Designed for zero outer scrolling and zero clipped labels at both `1280×800` and `1280×720`:
1. **`PageHeader`:** `"System Care"`, subtitle `"Inspect temporary files, user caches, Trash, and read-only package cache opportunities"`, `Sampled HH:MM:SS`, and `Refresh Scan` button.
2. **4 Summary Cards (`homogeneous = true`, compact `.sm-summary-card`):**
   - `Temporary Files` — Estimated reclaimable bytes (`Measured X • Y excluded` or `Not scanned`)
   - `User Caches` — Reclaimable bytes in Thumbnails + Tooling Caches (`Unclassified X read-only`)
   - `User Trash` — Reclaimable bytes & item count (`Empty` / `Unavailable` / `N items`)
   - `Package Cache` — Read-only `/var/cache/apt/archives` `.deb` size (`Unavailable` / `Permission-limited` / `N updates pending`)
3. **Scan Status & Confidence Bar (`.surface-card .sm-filter-bar`):**
   - Displays `StatusBadge` (`Idle`, `Scanning…`, `Verified`, `Partial — Permissions`, `Cleanup Complete` / `Partial Cleanup`), scan summary (`Last scan HH:MM:SS • Reclaimable X of Y measured`), `Scan Now` button, and `Cancel Scan` button.
   - Contains **no** one-click cleanup button.
4. **Two-Column Main Workspace (`vexpand = true`):**
   - **Left (`Category List + Session Audit Strip`):**
     - Diff-updated 6-row category table (`Category / Path`, `Measured`, `Reclaimable`, `Status` badge) with selection highlight and zero widget recreation on refresh.
     - Compact bottom **Session Cleanup Audit** bar showing the latest audit entry (`HH:MM:SS • Cleaned Thumbnail Cache: 14.2 MiB across 84 files • Verified 0 B remaining`) plus `Audit Log (N)` modal viewer button when `audit_log.len() > 0`.
   - **Right (`Category Details Inspector`, `width = 384px`, `.sm-inspector-card`):**
     - Selected category title + `StatusBadge` + description
     - Key-value rows: `Target Scope`, `Measured Size`, `Est. Reclaimable`, `Excluded / Skipped`, `Confidence`
     - `ELIGIBILITY & EXCLUSIONS` box (policy reason + per-reason exclusion counts)
     - Footer buttons: `Preview Items` (read-only modal showing bounded eligible & excluded sample items) and `Clean Category…` (opens explicit confirmation modal showing category, eligible count, estimated reclaimed bytes, exact path scope, excluded count, safety note, and permanent-deletion warning).
