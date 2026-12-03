# Stage 7: System Care Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a native GTK4 System Care module that inspects temporary files, user caches, Trash, and read-only system package cache off-thread, strictly distinguishes measured size from safely reclaimable space, and executes descriptor-pinned (`openat`/`unlinkat`), TOCTOU-safe, explicitly confirmed user-level cleanup with post-cleanup verification and session audit logging.

**Architecture:** Add `src/system/system_care.rs` providing streaming `lstat` category scanners with bounded preview buffers, `/proc` active-process & open-FD detection, `OwnedDirFd` (`O_NOFOLLOW | O_DIRECTORY`) TOCTOU-safe deletion with `st_dev` mount-boundary and `st_uid` guards, post-cleanup re-scan verification, bounded session audit records, and a serialized non-persistent `SystemCareWorker`. Replace the `src/ui/pages/system_care.rs` placeholder with `SystemCarePage` (4 summary cards, scan status & confidence bar, keyed 6-row category list + session audit strip, details inspector, read-only preview modal, and explicit irreversible confirmation modal) wired lazily into `src/ui/window.rs` with `0` periodic timers.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-04-banyux-control-center-stage7-system-care-design.md`

## Global Constraints

- `rust-version = "1.75"` (no `c"..."` literals, `LazyLock`, `is_none_or`, or post-1.75 APIs).
- `gtk4` `v4_10` API floor only (no GTK 4.12+ symbols).
- Zero new crate dependencies in `Cargo.toml`.
- Zero `.unwrap()` or `.expect()` in production `src/`.
- Never follow symlinks while scanning or cleaning, never delete symlinks or symlink targets, never cross mount boundaries (`st_dev`), never delete `/`, `$HOME`, mount roots, system directories, browser profiles, active session caches, logs, journals, or crash dumps, and never invoke `sudo`, `pkexec`, or shell commands.
- Distinguish Measured Value, Estimated Reclaimable Space, Excluded/Unclassified Data, Permission-Limited Data, and Unavailable Data across all metrics.
- Require explicit modal confirmation before any destructive cleanup; never auto-clean on page open or offer one-click summary-card cleanup.
- Maintain readable, non-clipped layout at both `1280×720` and `1280×800`.

## Review Focus

1. **Symlinked ancestor / child & mid-cleanup directory-to-symlink swap (TOCTOU):** If `~/.cache/thumbnails` or `~/.local/share/Trash/files/sub` is a symlink (or swapped to a symlink pointing to `~/Documents` between scan and cleanup), `openat(..., O_NOFOLLOW | O_DIRECTORY)` must reject it with zero target files touched; pinned in Task 1 and Task 2 tests.
2. **Cross-mount FUSE / bind mounts inside `~/.cache` or `Trash` (e.g. `~/.cache/doc` XDG portal mount):** Entries whose `st_dev` differs from the category root's `st_dev` must never be traversed or unlinked and must be counted under `mounts_skipped`; pinned in Task 1 and Task 2 tests.
3. **Active-process open FDs, running tooling binaries, and recent `< 24h` `/tmp` files:** A `/tmp` file modified `< 24h` ago, matching `.X11-unix`/`*.lock`/`*.log`/`*.dmp`, or referenced in `/proc/<pid>/fd` (or `~/.cache/pip` while `pip3` is running) must be classified `Excluded` (`reclaimable_bytes = 0`) and preserved during cleanup; pinned in Task 1 and Task 2 tests.
4. **Hardlinked files (`st_nlink > 1`) & sparse files inflating byte estimates:** Counting the same `(st_dev, st_ino)` twice in one category or reporting logical sparse file length when disk blocks are zero would misstate reclaimable space; deduplicate `(st_dev, st_ino)` within a scan and cap reported file bytes cleanly while accounting partial permission errors (`EACCES`) as `PartialPermissions`; pinned in Task 1 and Task 2 tests.
5. **Concurrent scan cancellation vs in-flight cleanup serialization & GTK main-thread zero-I/O:** Navigating away from `System Care` must cancel in-flight scans promptly without dropping an already-confirmed `CleanupCompleted` outcome or leaking worker threads/timers, and opening `Preview Items` must read pre-collected bounded preview items without touching the filesystem on the GTK main thread; pinned in Task 2 and Task 3 tests.

---

### Task 1: System Care Category Scanner, Eligibility Policy & Bounded Preview Engine (`src/system/system_care.rs`)

**Files:**
- Create: `src/system/system_care.rs`
- Modify: `src/system/mod.rs`
- Modify: `src/system/advisories.rs` (expose `pub(crate) fn read_ubuntu_updates_stamp` if needed for reuse without duplication)

**Interfaces:**
- Produces:
  - `pub enum CareCategoryId { UserTempFiles, ThumbnailCache, ToolingCaches, UserTrash, UnclassifiedUserCache, SystemAptCache }`
  - `pub enum CategoryStatus { Cleanable, CleanZero, ReadOnlyPolicy, PermissionLimited, Unavailable }`
  - `pub enum ScanConfidence { ExactVerified, PartialPermissions, UncertainReadOnly, Unavailable }`
  - `pub enum ExclusionReason { SymlinkSkipped, SpecialFileSkipped, CrossMountSkipped, InUseByRunningProcess, RecentActivity, ProtectedPattern, UnclassifiedEntry, PermissionDenied }`
  - `pub struct ExclusionBreakdown`, `pub struct PreviewItem`, `pub struct CareCategoryReport`
  - `pub struct SystemCareSummary`, `pub struct SystemCareSnapshot`, `pub struct ScanProgressInfo`
  - `pub struct SystemCarePaths` (hermetic test roots + `live_default()`)
  - `pub fn collect_system_care_snapshot(paths: &SystemCarePaths, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(ScanProgressInfo)>) -> Option<SystemCareSnapshot>`

- [ ] **Step 1: Write failing unit tests in `src/system/system_care.rs` (RED)**
  Cover:
  1. Category classification across all 6 categories (`UserTempFiles`, `ThumbnailCache`, `ToolingCaches`, `UserTrash`, `UnclassifiedUserCache`, `SystemAptCache`), verifying exact `measured_bytes` vs `reclaimable_bytes`, item counts, `(st_dev, st_ino)` hardlink deduplication, and bounded `PreviewItem` caps (`<= 64` eligible, `<= 32` excluded) on large directories (`300+` files).
  2. `UserTempFiles` 4-gate policy: excludes foreign-UID files, symlinks, FIFOs, `.X11-unix` / `systemd-private-*` / `*.lock` / `*.log` / `*.crash` / `core.*`, files modified `< 24h` ago (or future `mtime`), and files open in simulated `/proc/<pid>/fd` or `cwd`, while marking idle `>= 24h` user temp files `Cleanable`.
  3. `ThumbnailCache` (`.png` inside `normal/`/`large/` eligible; stray `.db` or symlink excluded), `ToolingCaches` (`pip` excluded when simulated `/proc` shows running `pip3`; `go-build` cleanable when idle), `UnclassifiedUserCache` (`mozilla`, `dconf` measured as `ReadOnlyPolicy` with `reclaimable_bytes = 0`; cross-mount `st_dev` dir skipped), and `SystemAptCache` (`*.deb` summed as `ReadOnlyPolicy`, `partial/` ignored, missing dir → `Unavailable`, unreadable dir → `PermissionLimited`).
  4. Mid-scan `AtomicBool` cancellation returning `None` promptly without corrupt snapshots.

- [ ] **Step 2: Run `cargo test --offline --lib system::system_care::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `SystemCarePaths` and `collect_system_care_snapshot` in `src/system/system_care.rs`**

- [ ] **Step 4: Run `cargo test --offline --lib system::system_care::tests` to verify GREEN**
  Expected: PASS.

---

### Task 2: Descriptor-Pinned Safe Cleanup Engine (`openat`/`unlinkat`), Post-Cleanup Verification & `SystemCareWorker` (`src/system/system_care.rs`)

**Files:**
- Modify: `src/system/system_care.rs`

**Interfaces:**
- Produces:
  - `pub enum CleanupResultStatus { Completed, PartialSuccess, NothingEligible, RejectedSafety, Failed }`
  - `pub struct CleanupAuditRecord`, `pub struct CleanupOutcome`
  - `pub fn validate_cleanup_root_path(candidate: &Path, paths: &SystemCarePaths) -> Result<(), String>`
  - `pub fn execute_category_cleanup(paths: &SystemCarePaths, category: CareCategoryId) -> CleanupOutcome`
  - `pub enum SystemCareWorkerEvent { ScanProgress { epoch: u64, progress: ScanProgressInfo }, ScanCompleted { epoch: u64, snapshot: SystemCareSnapshot }, CleanupCompleted { epoch: u64, outcome: CleanupOutcome } }`
  - `pub struct SystemCareWorker` with `new(on_event)`, `request_scan() -> u64`, `request_scan_with_paths(paths) -> u64`, `request_cleanup(category) -> u64`, `request_cleanup_with_paths(paths, category) -> u64`, `cancel_scan()`, `shutdown()`, `active_scan_epoch() -> u64`, `active_cleanup_epoch() -> u64`, `has_cleanup_in_flight() -> bool`, `is_worker_spawned() -> bool`

- [ ] **Step 1: Write failing cleanup safety, TOCTOU, partial-failure, and worker lifecycle tests in `src/system/system_care.rs` (RED)**
  Cover:
  1. Path & root rejection: rejects `/`, `$HOME`, `$XDG_CACHE_HOME` root, mount roots, `/etc`, `/usr`, `/var`, relative paths, `../` traversal, symlinked category roots (`~/.cache/thumbnails -> ~/Documents`), and read-only categories (`UnclassifiedUserCache`, `SystemAptCache`).
  2. Symlink & target preservation + mount-point protection: symlinks inside `Trash/files`, `thumbnails/normal`, `pip`, and `/tmp` are never followed and never deleted, their external targets remain intact, and cross-`st_dev` subtrees are untouched.
  3. Live pre-cleanup re-validation & concurrent mutation: a file that becomes open in `/proc/<pid>/fd` or is replaced by a symlink *after* scan but *before* `execute_category_cleanup` is preserved (`items_skipped >= 1`), vanished files (`ENOENT`) do not abort sibling cleanup, and `chmod 0500` unwritable subdir reports honest `PartialSuccess` (`failed_items >= 1`) while cleaning writable siblings.
  4. Post-cleanup verification & audit record: verifies `Trash`, `Trash/files`, `Trash/info`, and `thumbnails/normal` structural directories remain intact while eligible files are verified gone (`verified_remaining_reclaimable == 0`), produces accurate `CleanupAuditRecord` without file contents, and passes static check for zero `.unwrap(` / `.expect(` in production `system_care.rs`.
  5. `SystemCareWorker` lazy spawn, scan cancellation on `cancel_scan()`, serialized scan + cleanup (`CleanupCompleted` preserved across `cancel_scan()`), duplicate concurrent cleanup guard, and clean `shutdown()` / `Drop` join.

- [ ] **Step 2: Run `cargo test --offline --lib system::system_care::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `OwnedDirFd`, `openat`/`fstatat`/`unlinkat` cleanup engine, post-cleanup re-scan verification, and `SystemCareWorker`**

- [ ] **Step 4: Run `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings` to verify GREEN and commit Tasks 1–2**
  Expected: PASS with zero warnings.

---

### Task 3: Native GTK4 `SystemCarePage`, Preview & Confirmation Modals, and Shell Lifecycle

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/system_care.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`

**Interfaces:**
- Produces:
  - `pub struct SystemCarePage` in `src/ui/pages/system_care.rs`
  - Lazy page construction, `DRAIN_HANDLERS` receiver (preserving `CleanupCompleted` priority over `ScanCompleted`/`ScanProgress`), initial async scan on page entry (`0` periodic timers), scan cancellation on page exit, and clean `shutdown()` in `src/ui/window.rs`

- [ ] **Step 1: Add Stage 7 GTK4 UI, preview/confirmation gating, audit trail, and lifecycle tests in `tests/gtk_lifecycle.rs` (RED)**
  Verify:
  1. `SystemCarePage` renders all 4 summary cards (`Temporary Files`, `User Caches`, `User Trash`, `Package Cache`), scan status & confidence strip, 6 category rows (distinguishing `Measured` vs `Reclaimable` vs `Read-Only` vs `Permission-Limited` vs `Unavailable`), and updates the Category Details Inspector without GTK main-thread filesystem I/O.
  2. Action gating & confirmation safety: `Clean Category…` is sensitive **only** for `Cleanable` categories with `eligible_items > 0` (disabled for `CleanZero`, `ReadOnlyPolicy`, `PermissionLimited`, `Unavailable`, and while `cleanup_in_flight`), never triggers cleanup on page creation or snapshot load, dispatches `CareCategoryId` only after explicit confirmation, and renders `CleanupOutcome` + session audit log entry cleanly.
  3. Realized `1280×800` and `1280×720` GTK4 window refresh completes in `< 25 ms` with zero widget recreation across repeated snapshots.
  4. `BanyuxShell` keeps `active_timer_count() == 0` on `PageId::SystemCare`, runs initial scan off-thread (`!is_system_care_worker_spawned()` once settled), cancels scans on page exit / `shutdown()`, and passes `weak_stack.upgrade().is_none()` leak check plus all Stage 0–6 regression checks.

- [ ] **Step 2: Run `GSK_RENDERER=cairo xvfb-run -a cargo test --offline --test gtk_lifecycle` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `SystemCarePage`, read-only Preview Modal, explicit Confirmation Modal, Audit Log Modal, CSS classes, and `BanyuxShell` integration**

- [ ] **Step 4: Run full verification suite (`fmt --check`, `check`, `test`, `xvfb-run cargo test`, `clippy -D warnings`, `build --release`) to verify GREEN and commit**
  Expected: All PASS with zero warnings.
