# BANYUX Control Center — Stage 7: System Care Final Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter`)
- **Stage:** Stage 7 — `System Care`
- **Branch:** `feat/stage-0-1-dashboard`
- **Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`edition = "2021"`, `rust-version = "1.75"`, `gtk4 = 0.9` with `v4_10`)
- **Target Hardware:** Intel Celeron N4020 (2 cores / 2 threads @ 1.10 GHz), Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD
- **Design Specification:** `docs/superpowers/specs/2026-12-04-banyux-control-center-stage7-system-care-design.md`
- **Implementation Plan:** `docs/superpowers/plans/2026-12-04-banyux-control-center-stage7-system-care.md`

---

## 1. Executive Summary

Stage 7 replaces the `System Care` placeholder with a safety-first, descriptor-pinned Linux maintenance and safe user-level cleanup module built natively with Rust and GTK4 (`0` new Cargo dependencies, `0` periodic timers, `0` background daemons, `0` privilege escalation calls, `0` shell invocations).

Key outcomes:
1. **Honest Data Semantics:** Explicitly separates **Measured Size** (`st_blocks`-capped allocated bytes, deduplicated across hardlinks), **Estimated Reclaimable Space** (accounting only for eligible regular files whose entire link count is contained within the cleanup scope), **Excluded / Read-Only Items** (with itemized `ExclusionBreakdown`), **Permission-Limited Data**, and **Unavailable Data** across 4 summary cards, a scan confidence strip, 6 curated category rows, and a detailed inspector.
2. **Curated User-Level Categories & Strict Read-Only Boundaries:**
   - **Cleanable (confirmed user-level):** `UserTempFiles` (`/tmp` user-owned entries idle `>= 24h`), `ThumbnailCache` (`~/.cache/thumbnails/{normal,large,x-large,xx-large,fail}` `.png`/`.tmp`), `ToolingCaches` (`~/.cache/{pip,go-build,deno,npm,yarn,pnpm,matplotlib}` with active-process protection), and `UserTrash` (`~/.local/share/Trash/{files,info,expunged}` with `.trashinfo` counterpart pairing).
   - **Strictly Read-Only in Stage 7:** `UnclassifiedUserCache` (browser profiles/caches, `dconf`/`at-spi`/`gvfsd`/`kwin`/`mesa` session state, FUSE mounts, and third-party `~/.cache/*`) and `SystemAptCache` (`/var/cache/apt/archives/*.deb` + Ubuntu update/reboot stamps).
3. **Descriptor-Pinned Safe Cleanup Engine:** Uses POSIX `open(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`, `openat`, `fstat`, `fstatat(..., AT_SYMLINK_NOFOLLOW)`, and `unlinkat` (`OwnedDirFd` + `PinnedChildDir`). Never follows symlinks, never deletes symlinks or symlink targets, enforces `st_dev` and `st_ino` continuity at every directory step, re-validates live `/proc` open file descriptors and working directories right before unlinking, requires explicit user confirmation in a modal dialog (no one-click cleanup, no auto-cleanup), and re-scans afterward to verify actual reclaimed space.
4. **Lightweight Low-End Hardware Footprint:** On the Intel Celeron N4020, steady-state CPU usage on `System Care` is **`0.000%`**, process PSS is **`~71.7 MiB`** (`RssAnon ~30.2–30.4 MiB`, Rust live heap **`61.0 KiB`**), synthetic 2,250-file scans complete in **`17.74 ms` median**, live host ~2.95 GB cache scans complete off-thread in **`609.65 ms` median** while keeping the GTK main loop responsive (`11.24 ms` median on a 10 ms probe), and 50 repeated scan/render cycles exhibit **`-37.7 KiB`** Rust live heap drift (`+12 kB` `RssAnon`).

---

## 2. Architecture & Safety Model

### 2.1 Module Structure

| File | Responsibility |
| :--- | :--- |
| `src/system/system_care.rs` | Category models, XDG/mount/system root guards, scoped `/proc` active-process & open-FD/CWD detector, bounded preview collector, non-following category scanner, `openat`/`fstatat`/`unlinkat` cleanup engine, post-cleanup verification, and serialized `SystemCareWorker`. |
| `src/system/advisories.rs` | Exposed `pub(crate) fn read_ubuntu_updates_stamp(path: &Path) -> Option<(u32, u32)>` so `Dashboard` and `System Care` share identical Ubuntu update-notifier stamp parsing without code duplication. |
| `src/system/mod.rs` | Exports `pub mod system_care;` and key `SystemCare*` public types. |
| `src/ui/pages/system_care.rs` | Native GTK4 `SystemCarePage`: 4 summary cards, scan status & confidence bar, 6 keyed category rows with diffed updates, session audit strip (`MAX_AUDIT_RECORDS = 20`), inspector panel, read-only `Preview Items` modal, irreversible `Confirm Cleanup` modal, and `Audit Log` modal. |
| `src/ui/window.rs` | Lazy `PageId::SystemCare` construction, `SystemCareWorker` mpsc/idle marshaling with epoch-ordered drain handling, navigation scan cancellation, shutdown cleanup, and `GtkStack` `vhomogeneous = false` sizing. |
| `resources/style.css` | Semantic `.sc-*` styling (calm cyan informational badges for cleanable items, green for verified clean `0 B`, muted slate for read-only/unavailable, amber warning box strictly inside confirmation modal). |
| `tests/gtk_lifecycle.rs` | End-to-end GTK4 tests for category selection, read-only/permission-limited/unavailable button gating, user-pinned category preservation, transient modal realization, audit log recording, `< 25 ms` refresh latency at `1280×800` & `1280×720`, `0` idle timers, and `GtkStack` drop check. |

### 2.2 Mandatory Safety Invariants Enforced

1. **Root & XDG Environment Validation (`validate_cleanup_root_path`, `validate_safe_cache_home`, `validate_safe_trash_dir`):**
   - Unconditionally rejects `/`, `/home`, `/media`, and system hierarchies (`/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/var`, `/opt`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/snap`, `/root`, `/srv`, `/mnt`, with ostree `/var/home/<user>` compatibility when `$HOME` resides there).
   - Rejects `$HOME`, `~/.cache` root, `Trash` root, `/tmp` root, and any mount point in `/proc/mounts`.
   - Protects against misconfigured `XDG_CACHE_HOME` / `XDG_DATA_HOME` (e.g., pointing to `$HOME`, `~/Documents`, `~/Projects`, `/etc`, or `/tmp`), while supporting legitimate user-owned external cache/Trash directories on secondary drives.
2. **Symlink & Mount-Boundary Immunity:**
   - Scanner uses `fs::symlink_metadata` exclusively; symlinks and cross-device subtrees (`st_dev != root_dev`) are recorded in `ExclusionBreakdown` and never traversed.
   - Cleanup engine opens anchors and every child directory via `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, verifies `fstatat(..., AT_SYMLINK_NOFOLLOW)` + post-open `fstat` `(st_dev, st_ino, st_uid)` identity (`PinnedChildDir`), and skips `S_IFLNK` entries without deleting either the link or its target.
3. **Live Active-Process & Open-FD/CWD Guard (`ActiveProcessContext`):**
   - Inspects same-UID `/proc/<pid>/{status,exe,cmdline,cwd,fd}` (scanning up to 16 `cmdline` tokens to catch `python3 -u -W ignore -m pip ...`), maps canonical `/proc` paths back to logical `tmp_dir` / `cache_home` / `trash_dir` roots, and protects open files, open directories, and subtrees beneath active process `cwd`s.
   - Re-collects `/proc` state immediately prior to `unlinkat` execution to close the scan-to-cleanup TOCTOU window.
4. **FreeDesktop Trash Metadata Pairing:**
   - `Trash/files` is scanned and cleaned before `Trash/info`. Any `<stem>.trashinfo` whose `Trash/files/<stem>` counterpart still exists (preserved symlink, open file, cross-mount dir, or failed unlink verified via `fstatat(files_fd, stem, AT_SYMLINK_NOFOLLOW)`) is preserved so desktop restoration metadata is never orphaned.
5. **Accurate Disk Block & Hardlink Byte Accounting:**
   - File sizes are capped by allocated 512-byte blocks (`len.min(blocks * 512)`), preventing hole-only sparse files from inflating reclaimable totals.
   - Hardlinked files (`st_nlink > 1`) only contribute to `reclaimable_bytes` if all `st_nlink` links are eligible inside the category, and `bytes_reclaimed` only increments when `unlinkat` removes the final link (`st_nlink <= 1` immediately prior to unlink).

---

## 3. Independent Adversarial Code Review & Fixes

Independent reviewer subagent (`20af2e51-f8b0-4568-8a57-9f7cf6183d69`) audited commits `8885315..b77d539` against all Stage 7 functional, security, and performance requirements and reported **12 findings** (`3 Critical`, `5 Important`, `4 Minor`). One additional confidence-propagation edge case was caught during synthetic benchmark verification. Every item was resolved via strict `RED → GREEN` regression tests (`79b9d0c`, `a1fbf52`, `32520f5`):

| ID | Severity | Finding Summary | Resolution & Regression Test |
| :--- | :--- | :--- | :--- |
| **C1** | Critical | `validate_cleanup_root_path` checked `is_forbidden_system_prefix` after `under_*` (`cache_home=/etc` bypass); `$HOME/Documents` misconfiguration risk; external-disk `XDG_CACHE_HOME` failed `strip_prefix(home)`. | Moved `is_forbidden_system_prefix_for_paths` and `trash_dir` root checks to top of `validate_cleanup_root_path`; added `validate_safe_cache_home` & `validate_safe_trash_dir`; added `resolve_cleanup_anchor` supporting valid external user-owned XDG dirs. Verified in `review_regressions_...`. |
| **C2** | Critical | `UserTrash` cleaned `Trash/info` independently of `Trash/files`, deleting `.trashinfo` metadata for preserved trashed items. | Paired `Trash/files/<stem>` with `Trash/info/<stem>.trashinfo` in both `scan_user_trash_category` (`preserved_stems`) and `execute_category_cleanup` (`fstatat` against pinned `files_fd` requiring `ENOENT`). Verified in `review_regressions_...`. |
| **C3** | Critical | Category subroot opening discarded parent `st_dev` (`~/.cache/pip` mount boundary gap) and lacked `st_ino` re-check after `openat`. | Enforced `step_dev == anchor_dev` in `open_descendant_nofollow`, introduced `open_child_dir_pinned` verifying pre/post `(st_dev, st_ino, st_uid)` from pinned `cache_fd`/`thumb_fd`/`trash_fd`, and added `sub_ino == ino` check in `clean_pinned_dir_contents`. Verified in `review_regressions_...`. |
| **I4** | Important | `ActiveProcessContext` missed `cwd` ancestor subtrees, canonical `/proc` symlink prefixes, and `-m pip` beyond arg 3. | Extended `cmdline` scan to 16 args, mapped canonical/logical scoped prefixes, and added `scoped_cwds` ancestor matching (`path.starts_with(cwd)`). Verified in `review_regressions_...`. |
| **I5** | Important | Unfiltered `/proc/<pid>/fd` `symlink_metadata` calls, linear `Vec<PathBuf>` scan, unconditional `nlink == 1` `HashSet` inserts, and unchecked `readdir` `errno`. | Filtered `/proc` links to scoped prefixes before `lstat`, switched to `HashSet<PathBuf>`, skipped `HashSet`/`HashMap` tracking when `nlink <= 1`, and cleared/checked `errno` around `libc::readdir`. |
| **I6** | Important | Raw `st_size` over-reported `0`-block sparse files and external hardlinks (`st_nlink > 1` surviving outside category). | Capped file bytes with `st_blocks * 512`, tracked `eligible_hardlinks` (`seen_eligible >= nlink`), and counted `bytes_reclaimed` only when `st_nlink <= 1` before `unlinkat`. Verified in `review_regressions_...`. |
| **I7** | Important | `register_system_care_receiver` `else if` could drop a newer `ScanCompleted` drained alongside `CleanupCompleted`; `shutdown()` didn't join worker threads; `MAX_CLEANUP_DEPTH` (`16`) != `MAX_SCAN_DEPTH` (`20`). | Unified `MAX_CLEANUP_DEPTH = MAX_SCAN_DEPTH` (`20`), joined worker handles in `shutdown()`, updated `is_worker_spawned()`, and applied newer `snap_epoch > clean_epoch` snapshots after `CleanupCompleted`. |
| **I8** | Important | Categories with `0` eligible items and `permission_denied > 0` reported `CleanZero`; Summary Card 2 (`User Caches`) lacked `Unavailable`/`Perm Limited` handling; `UnclassifiedUserCache` `permission_denied` didn't set `PartialPermissions`. | Set `CategoryStatus::PermissionLimited` when `eligible_items == 0 && permission_denied > 0`, handled `Unavailable`/`Perm Limited` on Card 2, handled `cache_home` `EACCES`/`RejectedSafety`, and propagated `UnclassifiedUserCache` permission errors to `overall_confidence`. Verified in `review_regressions_...` & `gtk_lifecycle`. |
| **M9** | Minor | Confirmation modal showed bare `/home/user/.cache` for `ToolingCaches` instead of exact allowlist. | Formatted `Exact Cleanup Scope` as `<cache_home>/{pip,go-build,deno,npm,yarn,pnpm,matplotlib}` for `ToolingCaches`. |
| **M10** | Minor | Initial snapshot auto-selection could override an explicit user row click made before scan completion. | Added `user_selected_category: bool` in `MutableState` and verified preservation in `tests/gtk_lifecycle.rs`. |
| **M11** | Minor | `PageHeader` refresh callback lacked page-layer `scanning || cleanup_in_flight` guard. | Guarded both `PageHeader` refresh and `Scan Categories` click handlers against `scanning || cleanup_in_flight`. |
| **M12** | Minor | `tests/gtk_lifecycle.rs` did not click `Preview Items`, `Clean Category…`, or `Audit Log` to realize transient modals or benchmark `1280×800` alongside `1280×720`. | Added transient modal realization & close assertions for all 3 modals plus `< 25 ms` `1280×800` and `1280×720` refresh benchmarks in `tests/gtk_lifecycle.rs`. |

---

## 4. Test Suite & Quality Gates

All offline checks and test suites pass with zero warnings and zero `.unwrap()` / `.expect()` calls in Stage 7 production code:

- `cargo fmt --check` — **PASS**
- `cargo clippy --offline --all-targets -- -D warnings` — **PASS** (`0` warnings, `0` errors)
- `xvfb-run -a cargo test --offline` — **PASS** across all **65 test targets**:
  - `57/57` library unit tests (`src/lib.rs`, including 5 comprehensive `system::system_care::tests` suites)
  - `3/3` binary & packaging metadata tests (`src/main.rs`)
  - `1/1` integrated Stage 0–7 GTK4 UI, modal, virtualization, performance, and lifecycle suite (`tests/gtk_lifecycle.rs`)
  - `4/4` live telemetry & Ubuntu stamp integration tests (`tests/telemetry_integration.rs`)

---

## 5. Performance Benchmarks (Intel Celeron N4020)

### 5.1 Methodology

Two complementary release-mode (`--release`, binary size **`2.44 MiB` / `2,559,408 B`**) benchmark harnesses were executed under Xvfb (`GSK_RENDERER=cairo` software rendering):
1. **`stage7_profiler` (In-Process Counting Allocator + GTK Main-Loop Probe):** Measures exact Rust live heap (`GlobalAlloc`), `SystemCarePage` lazy build latency, live host `~/.cache` + `/tmp` scan latency (`15` runs), synthetic `2,250`-file + `chmod 0000` fixture scan (`20` runs), `1,200`-file `openat`/`unlinkat` cleanup + verification scan latency, `10 ms` GTK main-loop responsiveness during `5` concurrent off-thread host scans, `60`-cycle memory drift, and timer/worker/widget teardown.
2. **`benchmark_stage7.py` (External OS `/proc/<pid>/{stat,status,smaps_rollup}` Profiler):** Measures full-application startup+scan CPU, steady-state idle CPU over `3.3–7.3s` windows, and kernel `VmRSS` / `Pss` / `RssAnon` across `1280×800`, `1280×720`, and all Stage 1–8 routes.

> Note: Under headless Xvfb with `GSK_RENDERER=cairo`, GTK4 allocates Cairo X11 shared-memory backing surfaces in software (~25–30 MiB of process PSS). Rust's own live heap for `SystemCarePage` + cached snapshot is **`61.0 KiB`**.

### 5.2 Internal Latency, Responsiveness & Memory Drift Results

| Metric | Measured Result | Assessment |
| :--- | :--- | :--- |
| Lazy `SystemCarePage` UI build (`navigate_to(SystemCare)`) | `255.73 ms` (`+49.5 KiB` Rust live heap, `0` periodic timers) | One-time lazy build; `0` cost at app startup |
| Live host scan (`2.95 GB` measured, `761.3 MiB` reclaimable, `10,461` eligible, `367` excluded, 15 runs) | **Median `609.65 ms`** \| p95 `654.77 ms` \| `48.2%` of 1 core while active | Runs 100% off-thread; `0.000%` CPU once finished |
| Synthetic `2,250`-file + `chmod 0000` fixture scan (20 runs) | **Median `17.74 ms`** \| p95 `20.36 ms` \| max `23.91 ms` \| peak heap delta `+29.8 KiB` | Fast bounded traversal (`Partial (Permission Limited)` verified) |
| Safe cleanup (`1,200` thumbnails via `openat`/`unlinkat` + full post-cleanup verification scan) | **`222.82 ms`** (`Completed`, `1,200` removed, `0 B` verified remaining) | Atomic descriptor-pinned unlink + immediate verification |
| `10 ms` GTK main-loop tick gap during 5 full off-thread host scans (`134` ticks) | **Median `11.24 ms`** \| p95 `23.96 ms` \| max `45.31 ms` | UI remains fluid and responsive on dual-core N4020 |
| `SystemCarePage::apply_snapshot` UI diff refresh (`1280×800` & `1280×720`) | **`< 25 ms`** (enforced in `tests/gtk_lifecycle.rs`) | Zero widget destruction/rebuilding on refresh |
| Repeated 60-cycle scan + UI apply drift (Cycle 10 → Cycle 60, `+50` scans) | `RustLiveHeap`: `163.2 KiB → 125.5 KiB` (**`-37.7 KiB`**); `RssAnon`: `+12 kB` | Bounded preview heaps; zero memory leaks |
| Idle / Page Exit / `shutdown()` + `drop` | `timers = 0`, `worker_spawned = false`, `stack_freed = true` | Zero background threads, timers, or reference cycles |

### 5.3 OS-Level Cross-Page Resource Footprint (`benchmark_stage7.py`)

| Route & Geometry | Startup+Scan CPU (`0..1.4s`) | Steady-State CPU | `VmRSS` | `Pss` | `RssAnon` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`System Care` (`1280×800`)** | `530.0 ms` | **`0.000%`** | `103,752 kB` | **`71,694 kB`** | **`30,352 kB`** |
| **`System Care` (`1280×720`)** | `410.0 ms` | **`0.000%`** | `103,448 kB` | **`71,626 kB`** | **`30,208 kB`** |
| `Dashboard` (`1280×800`, 3s live) | `550.0 ms` | `0.232%` | `100,044 kB` | `68,558 kB` | `28,168 kB` |
| `Device Health` (`1280×800`, 4s live) | `530.0 ms` | `0.232%` | `97,444 kB` | `67,073 kB` | `27,308 kB` |
| `Task Manager` (`1280×800`, 5s live) | `560.0 ms` | `3.018%` | `127,740 kB` | `86,432 kB` | `39,372 kB` |
| `Storage Analyzer` (`1280×800`, idle) | `560.0 ms` | `0.000%` | `110,592 kB` | `72,265 kB` | `28,444 kB` |
| `Network Monitor` (`1280×800`, 2s live) | `600.0 ms` | `0.464%` | `111,356 kB` | `76,844 kB` | `32,160 kB` |
| `Startup Manager` (`1280×800`, idle) | `620.0 ms` | `0.000%` | `119,916 kB` | `85,314 kB` | `40,192 kB` |
| `Backup & Recovery` Placeholder (`1280×800`) | `510.0 ms` | `0.000%` | `95,856 kB` | `65,482 kB` | `25,684 kB` |

---

## 6. Visual QA Verification

All 9 rendered screenshots (`stage7_system_care_1280x800.png`, `stage7_system_care_1280x720.png`, `stage7_dashboard_1280x800.png`, `stage7_device_health_1280x800.png`, `stage7_task_manager_1280x800.png`, `stage7_storage_analyzer_1280x800.png`, `stage7_network_monitor_1280x800.png`, `stage7_startup_manager_1280x800.png`, and `stage7_placeholder_backup_recovery_1280x800.png`) were captured from Xvfb and inspected directly:
- **Visual Defect Caught & Resolved Before Completion:** Initial inspection of `stage7_system_care_1280x720.png` revealed that `gtk4::Stack` defaulted to `vhomogeneous = true`, causing `DashboardPage`'s ~`745px` minimum height to carry over and clip the bottom `25px` of `SystemCarePage` at `720px` height, alongside minor truncation on the scan status summary text. Setting `stack.set_vhomogeneous(false)` / `set_hhomogeneous(false)` in `BanyuxShell` and tightening table column widths resolved both issues completely (`32520f5`), verified by re-capturing and re-inspecting `1280×800` and `1280×720`.
- **Design System & Color Restraint:** Matches the Obsidian Slate Stitch palette (`#101418` canvas, `#1C2026` cards, `#8DCDFF` primary cyan, `#4ADE80` verified clean, muted badges for read-only/unavailable, amber warning reserved strictly for irreversible cleanup confirmation and permission limits).
- **Stage 1–6 & Placeholder Regressions:** All prior modules and the Stage 8 `Backup & Recovery` placeholder render identically with zero layout or functional regressions.

---

## 7. Known Limitations & Intentional Stage 7 Boundaries

1. **System Package & Log Cleanup Remains Read-Only:** Cleaning `/var/cache/apt/archives`, `journald` logs, `snap` revisions, or system-wide caches requires root privileges (`sudo` / `pkexec`) and is intentionally excluded in Stage 7 (`SystemAptCache` is read-only).
2. **Browser & Session Caches Remain Read-Only:** Browser profiles (`BraveSoftware`, `mozilla`, `chromium`, `google-chrome`) and active desktop/GPU caches (`dconf`, `at-spi`, `gvfsd`, `kwin`, `mesa_shader_cache`) are measured under `UnclassifiedUserCache` (`ReadOnlyPolicy`) and never auto-deleted to prevent session corruption, cookie/site-state loss, or shader stutter.
3. **Permanent Unlink Semantics:** As explicitly warned in the confirmation modal, cleaning `UserTempFiles`, `ThumbnailCache`, `ToolingCaches`, or `UserTrash` unlinks eligible files directly via `unlinkat` without moving them to a secondary recovery bin.
4. **In-Memory Session Audit Log:** `CleanupAuditRecord` entries (`MAX_AUDIT_RECORDS = 20`) are stored in session memory only (no background database or file-content logging).

---

## 8. Commit History (Stage 7)

- `bd319db` — `feat(system): add System Care category scanner, openat/unlinkat safe cleanup engine, and worker`
- `b77d539` — `feat(ui): implement GTK4 SystemCarePage, preview/confirmation modals, and shell lifecycle`
- `79b9d0c` — `fix(review): harden Stage 7 XDG root guards, trashinfo pairing, mount/cwd checks, and byte accounting`
- `a1fbf52` — `fix(system-care): propagate unclassified cache permission errors to overall confidence`
- `32520f5` — `fix(ui): disable GtkStack vhomogeneous carry-over and refine System Care 1280x720 layout`
