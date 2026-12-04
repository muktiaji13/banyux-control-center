# BANYUX Control Center — Stage 8: Backup & Recovery Final Engineering Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Branch:** `feat/stage-0-1-dashboard`
- **Baseline Commit (Stage 7 Approved):** `4398747`
- **Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`edition = "2021"`, `rust-version = "1.75"`, `gtk4 = "0.9"` `v4_10`)
- **Target Hardware:** Intel Celeron N4020 (2 cores, 8 GB RAM, 256 GB NVMe SSD + 500 GB SATA HDD)
- **Cargo Dependencies Added:** `0` (`gtk4 = "0.9"`, `sysinfo = "0.31"`, `libc = "0.2"` unchanged)

---

## 1. Executive Summary

Stage 8 replaces the `Backup & Recovery` placeholder with a native GTK4 user-data backup, standalone integrity verification, and non-destructive restore module designed specifically for low-end Linux desktops:

1. **Honest MVP Product Positioning:** Strictly scoped to user-selected data folders (`~/Documents`, project folders, external USB/SATA storage) without claiming bare-metal OS snapshot rollback, Timeshift/Btrfs volume snapshots, cloud sync, remote backup, or background scheduled daemons. Dashboard's Quick Access subtitle was also updated from `"Snapshots & safe restore"` to `"Back up, verify, and restore user folders safely"`.
2. **Zero-Dependency FIPS 180-4 Streaming SHA-256 & Self-Sealed Manifest (`manifest.v1.banyux`):** Pure-Rust streaming SHA-256 implementation (`64 KiB` chunk buffer, `< 80 KiB` peak Rust heap delta on `64 MiB` payloads, full 64-bit bit-length padding validated above `512 MiB` / `2^32` bits) paired with a versioned, canonical percent-encoded, self-sealed `BANYUX-BACKUP-MANIFEST-V1` format.
3. **FD-Pinned TOCTOU-Safe Backup, Verification & Restore Engine:** Uses `OwnedDirFd` (`O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`) and `OwnedFileFd` (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`), `/proc/self/fd/<fd>` kernel path verification, `(st_dev, st_ino)` ancestor cycle/overlap guards, symlink/FIFO/mount-boundary exclusion, atomic staging (`.banyux-staging-<ts>-<pid>-<seq>/` → `syncfs` → `renameat2(..., RENAME_NOREPLACE)` into `banyux-backup-<YYYYMMDD-HHMMSS>-<seq4>/`), and two-phase batched pre-commit restore (`<= 128` SHA-256-verified `.banyux-restore-*.tmp` files flushed via `syncfs` **before** `RENAME_NOREPLACE`).
4. **Non-Destructive Restore & Explicit User Confirmation:** Zero one-click backup, restore, or deletion actions. Every backup and restore requires an asynchronous read-only preview modal (`Confirm User-Folder Backup` / `Confirm Non-Destructive Restore & Conflict Policy`) with three explicit non-destructive conflict policies (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`).
5. **Adversarial Hardening & Zero Regressions:** Audited in two independent adversarial passes (pre-coding design/threat-model review `4eb36152-de57-48e3-9ed2-43a85200d587` with 22 findings integrated into the spec, followed by post-implementation code review `c15affcb-5f1f-40e8-a42e-1044abc2be71` with all 17 findings `C1–C5`, `I1–I7`, `M1–M5` resolved via `RED → GREEN` regression tests). All `77/77` automated tests pass with zero `clippy` warnings and zero `.unwrap()` / `.expect()` calls in production Stage 8 source files.

---

## 2. Architecture & Security Design

### 2.1 Module Structure

| File | Responsibility |
| --- | --- |
| `src/system/backup_recovery.rs` | Pure-Rust FIPS 180-4 `Sha256`, canonical manifest v1 encoder/parser/validator, `OwnedDirFd`/`OwnedFileFd` root & overlap guards, `preview_backup_source`, `execute_backup`, `list_destination_backups`, `count_orphan_staging_dirs`, `verify_backup_bundle`, `validate_restore_target`, `preview_restore`, `execute_restore`, `BackupHistoryRecord`, and multi-epoch `BackupRecoveryWorker`. |
| `src/ui/pages/backup_recovery.rs` | Native GTK4 `BackupRecoveryPage` (4 summary cards, source/destination folder choosers via `gtk4::FileDialog::select_folder`, live progress bar + `Cancel`, segmented `Snapshots in Destination` / `Operation History` views with widget-pooled `ListBoxRow` reuse, right-hand `Snapshot & Restore Inspector`, and 3 `WeakRef`-safe modals). |
| `src/ui/pages/dashboard.rs` | Honest Stage 8 Quick Access card subtitle (`"Back up, verify, and restore user folders safely"`). |
| `src/ui/window.rs` | Lazy `PageId::BackupRecovery` construction (`0` periodic timers, `0` worker threads until user action), epoch-checked main-thread `DRAIN_HANDLERS` receiver, preview cancellation on route switch, and clean window teardown. |
| `resources/style.css` | `.br-*` path pills, danger/info notices, conflict-policy radio cards, dark-slate `.surface-panel scrolledwindow > viewport` enforcement, and `progressbar.metric-bar` geometry polish. |
| `tests/gtk_lifecycle.rs` | Headless Xvfb GTK4 integration tests for lazy shell invariants, modal `WeakRef` disposal, `1280×800` & `1280×720` layout/refresh latency (`< 25 ms`), and Stage 0–8 regressions. |

### 2.2 Snapshot Bundle Layout & Manifest Format (`manifest.v1.banyux`)

Each completed backup creates an immutable directory bundle inside the user-selected destination parent folder:

```text
banyux-backup-YYYYMMDD-HHMMSS-0001/
├── manifest.v1.banyux
└── payload/
    └── <mirrored directories and regular files>
```

- **Header & Schema Versioning:** Starts with `BANYUX-BACKUP-MANIFEST-V1\n` (`schema_version=1`). Unknown future versions classify cleanly as `IntegrityStatus::Unsupported`; missing or truncated seals classify as `IntegrityStatus::Incomplete`.
- **Canonical Lossless Relative Path Encoding:** Escapes raw non-UTF-8 bytes (`0x80..=0xFF`), ASCII C0 controls (`<= 0x1F`), `0x7F`, Unicode C1 controls (`U+0080..=U+009F`), `%`, `\`, and space/tab/bidi characters as uppercase `%XX`, rejecting `.` / `..`, leading/trailing/empty `/` segments, interior `NUL`, or depths above `MAX_BACKUP_DEPTH + 1` (`32` nested directories + `1` leaf file).
- **Cryptographic Self-Seal:** Every line prior to `manifest_sha256=<64-hex>\n` is hashed with `Sha256`, binding header totals (`dir_count`, `file_count`, `total_bytes`, `excluded_count`, `consistency`), parent-before-child ordering, file byte sizes, sanitized modes, timestamps, and per-file SHA-256 digests into one tamper-evident seal.

### 2.3 Backup, Verification, and Non-Destructive Restore Flows

1. **Root & Overlap Safety Guards (`open_validated_root`):**
   - Rejects `/`, `/proc`, `/sys`, `/dev`, `/boot`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/var`, `/snap`, `/root`, `/run` (except mounted drives under `/run/media/<user>/<drive>`), bare mount parents (`/home`, `/media`, `/mnt`, `/run/media`, unmounted `/media/<user>`), XDG portal virtual paths (`/run/user/<uid>/doc`), `.banyux-staging-*`, `.banyux-restore-*`, and writing/restoring inside any `banyux-backup-*` bundle.
   - Verifies symlink-free root identity via `symlink_metadata(raw_path)`, `canonicalize`, `open(O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`, `fstat`, `symlink_metadata(canonical)`, and `/proc/self/fd/<fd>` kernel path inspection.
   - Prevents infinite backup recursion and self-overwrite by checking both canonical prefix overlap and `(st_dev, st_ino)` ancestor sets.
2. **Staged Streaming Backup (`execute_backup`):**
   - Streams regular files in `64 KiB` chunks (`O(1)` memory) while computing SHA-256 on the fly; detects concurrent file growth/shrinkage or `(mtime, ctime, size)` mutation during read and marks the snapshot `SnapshotConsistency::UncertainModified` rather than silently sealing torn metadata.
   - Excludes symbolic links, FIFOs/sockets/device nodes, cross-mount subtrees, and unreadable items with explicit category counts (`BackupExclusionBreakdown`).
   - Calls `syncfs` on the staging directory before writing `manifest.v1.banyux`, `fdatasync`s the manifest, and atomically commits the staging folder via `renameat2(..., RENAME_NOREPLACE)` (cleaning up staging completely on cancellation or failure).
3. **Standalone Integrity Verification (`verify_backup_bundle`):**
   - Validates untrusted bundle directory identity (`folder_name == manifest.snapshot_id`), parses and verifies `manifest.v1.banyux` (`<= 64 MiB`), verifies every declared directory and regular file via `O_NOFOLLOW` + `O_NONBLOCK`, aborts immediately if a file exceeds its declared manifest size, recomputes every file's SHA-256, and scans `payload/` for unmanifested extra files, symlinks, or mount points (tracking uncapped `total_issue_count` alongside bounded diagnostic messages).
4. **Two-Phase Non-Destructive Restore (`execute_restore`):**
   - Restricts in-place policies (`SkipExisting`, `RestoreOnlyMissing`) on `$HOME`, `$HOME/.*` (including symlinked dotdirs like `~/.config -> ~/dotfiles/config`), `XDG_CONFIG_HOME`, and `XDG_DATA_HOME` (with `getpwuid_r` fallback when `HOME` is unset), guiding users to `RestoreIntoNewDirectory` (`restored-<snapshot_id>`).
   - Verifies `payload` file `st_size == manifest.size` **before** creating `.banyux-restore-<pid>-<seq>.tmp` on the target disk (neutralizing sparse size-amplification bombs), computes SHA-256 while streaming, sanitizes modes (stripping `0o7022` on files/dirs and stripping `+x` on all `.desktop` files including non-UTF-8 filenames), flushes batches of up to `128` verified `.tmp` files via `syncfs` **before** `commit_file_noreplace` (`RENAME_NOREPLACE` → `linkat` → `fstatat+renameat`), and finalizes created directory modes/mtimes bottom-up verified by `(st_dev, st_ino)` on all exit paths (including `Cancel`).

---

## 3. Independent Adversarial Code Review & Resolutions

Post-implementation review (`c15affcb-5f1f-40e8-a42e-1044abc2be71`) inspected the full diff `4398747..b5b9a3d` and reported **17 findings (`5 Critical`, `7 Important`, `5 Minor`)**. Every single finding was reproduced with failing `RED` tests and fixed (`4f662cd`):

| ID | Severity | Summary of Finding | Resolution & Regression Coverage |
| --- | --- | --- | --- |
| **C1** | Critical | `encode_utf8_chunk` did not percent-encode Unicode C1 controls (`U+0080..=U+009F`), which `decode_manifest_rel_path` rejected via `ch.is_control()`. | Changed `encode_utf8_chunk` to escape all `ch.is_control()` codepoints; verified round-trip backup + verify + restore on `c1_\u{0085}_\u{009F}_report.txt`. |
| **C2** | Critical | Tampered sparse `payload/` file (`st_size = 64 MiB..100 GiB` vs manifest `size = 4`) streamed full sparse zeros to target disk before size mismatch check. | Enforced `src_st.st_size == manifest.size` before creating `.tmp` and capped read loops in both `execute_restore` and `verify_backup_bundle`. |
| **C3** | Critical | Post-loop `syncfs` after `commit_file_noreplace` could leave 0-byte/partial final files on crash or delayed-allocation `ENOSPC`/`EIO`, permanently blocking `SkipExisting`/`RestoreOnlyMissing`. | Implemented two-phase batched pre-commit flush (`MAX_RESTORE_BATCH_FILES = 128`): `syncfs` runs **before** `commit_file_noreplace`, unlinking all `.tmp` files and leaving zero final files if writeback fails. |
| **C4** | Critical | Symlinked `~/.config` bypassed canonical-only dotdir guard; unset `HOME` disabled `$HOME` guard; `open_validated_root` lacked `/proc/self/fd/<fd>` check; `RestoreTarget` allowed restoring into `banyux-backup-*`. | Checked both `raw_target` and `target_canonical` against `$HOME`, `XDG_CONFIG_HOME`, and `XDG_DATA_HOME`; added `getpwuid_r` fallback; verified `/proc/self/fd/<fd>` and `canon_sym`; blocked `banyux-backup-*` in `RootRole::RestoreTarget`. |
| **C5** | Critical | `sanitize_restored_file_mode` used `OsStr::to_str()`, failing to strip `+x` on non-UTF-8 `.desktop` filenames (`b"evil_\xff.desktop"`). | Matched `.desktop` case-insensitively on raw `OsStrExt::as_bytes()` (`0o644` mask verified in regression test). |
| **I1** | Important | Strong widget/window clones inside `show_restore_preview_modal` (`sync_policy_ui`), `show_backup_preview_modal`, and `show_diagnostics_modal` created GObject reference cycles on close. | Replaced all button and `GtkWindow` captures in modal closures with `.downgrade()` (`WeakRef`); verified `upgrade().is_none()` after `.close()` in `gtk_lifecycle`. |
| **I2** | Important | UI keyed selection and `Verified` retention by `snapshot_id` instead of `bundle_path`, and non-`banyux-backup-*` copied folder names bypassed `snapshot_id` mismatch checks. | Keyed UI selection and `prev_verified` cache by `PathBuf` (`bundle_path`), cleared cache on manual header refresh, and enforced `folder_name == manifest.snapshot_id` unconditionally across listing, verify, and restore. |
| **I3** | Important | `mark_job_started` ran before checking `request_* != 0`; cancelled previews left `"Scanning…"` badge; `latest_dest` in `window.rs` could overwrite a newly triggered post-backup refresh. | Checked `request_* != 0` first with `mark_job_dispatch_failed` fallback; reset badge to `"Idle"` on preview cancel; re-checked `dest_ep == worker.active_dest_list_epoch()` after `completed_jobs` and guarded `apply_destination_listing` when `job_in_flight`. |
| **I4** | Important | Files inside depth-32 directories (`33` path components) failed `encode_manifest_rel_path`, and `> 512 B` `source_display` headers caused late backup failure after copying payload. | Allowed `MAX_BACKUP_DEPTH + 1` (`33`) components for regular files inside depth-32 directories and truncated header strings cleanly via `truncate_header_utf8`. |
| **I5** | Important | Directory/symlink/FIFO collision at a manifest `RegularFile` path incremented `files_skipped_conflict` instead of `failed_items`, letting `RestoreOnlyMissing` report `Completed`. | Treated non-`S_IFREG` target collisions on `RegularFile` entries as `failed_items += 1` (`PartialFailure` / `Failed`). |
| **I6** | Important | Cancelled restore skipped bottom-up directory `chmod`, stranding newly created directories at `0o700`, and `utimensat` ran even if `openat` failed. | Recorded `(dev, ino)` on `mkdirat` and ran `finalize_created_restore_dirs` (`fchmod` + `futimens` on verified `dfd`) on all exit paths including `Cancel`. |
| **I7** | Important | Unmounted `/media/<user>` (`3` components) was not blocked as a bare mount container, and `show_backup_preview_modal` lacked an outer `ScrolledWindow` for `1280×720`. | Blocked unmounted `/media/<user>` when absent from `/proc/mounts`, wrapped `show_backup_preview_modal` body in an outer `ScrolledWindow` (`<= 720 px`), and fixed `seg_note` ellipsization. |
| **M1** | Minor | `stream_state.entries.clone()` duplicated up to 250k `ManifestEntry` structs during manifest sealing. | Replaced with `std::mem::take(&mut stream_state.entries)` before the `seq` loop (`0` clones) and preserved `warnings_and_errors` on `syncfs` error. |
| **M2** | Minor | Leftover `.banyux-staging-*` directories from past power loss were invisible to the user. | Added `count_orphan_staging_dirs` + `orphan_staging_count` in `DestinationListed` and surfaced `• N unfinished staging` in the Snapshots summary card. |
| **M3** | Minor | Backup completion message said `"Created verified snapshot"` before standalone read-back verification. | Changed completion copy to `"Created sealed snapshot"` to accurately distinguish write-time sealing from read-back verification. |
| **M4** | Minor | `VerificationReport` truncated issue counts at `64`, and `preview_restore` hardcoded `restored-<id>` even when `-02` would be used. | Added uncapped `total_issue_count: u64` to `VerificationReport` and probed `1..=99` in `preview_restore` via `fstatat_nofollow`. |
| **M5** | Minor | `Sha256` lacked a unit test above `512 MiB` (`>= 2^32` bits), and `snap_slots` never pruned beyond peak snapshot count. | Added `0x2000_0003` (`> 512 MiB`) FIPS 180-4 64-bit length test and pruned `snap_slots` down to `snapshots.len().max(64)`. |

---

## 4. Automated Test Suite Results

All **77** automated tests across all 4 test binaries pass (`0` failures, `0` ignored, `cargo clippy --offline --all-targets -- -D warnings` clean):

- **Unit tests (`cargo test --offline --lib`):** `69 passed; 0 failed` (including `12` comprehensive Stage 8 unit & adversarial regression suites covering FIPS 180-4 SHA-256 vectors & `> 512 MiB` bit-length padding, canonical manifest v1 fuzzing/tampering, root/overlap/mount/symlink guards, concurrent file modification during backup, atomic staging & mid-stream cancellation, standalone verification of corrupt/unlisted/incomplete/unsupported bundles, all 3 restore conflict policies, sparse-file amplification bombs, pre-commit `syncfs` failure rollback, `16 MiB` + `1,200`-file worker round-trip, and static zero-`unwrap`/`expect` source audit).
- **Binary metadata tests (`cargo test --offline --bins`):** `3 passed; 0 failed`.
- **GTK4 headless lifecycle & UI regression suite (`xvfb-run -a cargo test --offline --test gtk_lifecycle`):** `1 passed; 0 failed` (verifies lazy page construction across all Stage 0–8 modules, `0` background timers and `0` worker threads on `BackupRecovery`, button sensitivity guards, `WeakRef` disposal of all 3 modals, `1280×800` & `1280×720` layout/refresh budgets, and zero regressions on Stages 0–7).
- **Live Linux telemetry integration tests (`cargo test --offline --test telemetry_integration`):** `4 passed; 0 failed`.

---

## 5. Performance Benchmarks (Celeron N4020 Hardware Profile)

Measured on `--release` builds (`banyux-control-center` binary size: **`2.93 MiB`** / `3,068,304 bytes`):

| Metric | Measured Result | Target Budget | Status |
| --- | --- | --- | --- |
| **Pure-Rust Streaming SHA-256 Throughput (`64 MiB`)** | **`72.91 MiB/s`** (`877.80 ms`) | Zero external crate, streaming | PASS |
| **`64 MiB` Large-File Backup Throughput & Peak Heap Delta** | **`66.40 MiB/s`** (`963.86 ms`), **`+70.1 KiB`** (`0.069 MiB`) | `< 2.0 MiB` heap delta (`O(1)` RAM) | PASS |
| **`64 MiB` Standalone Verify Throughput & Peak Heap Delta** | **`73.84 MiB/s`** (`866.74 ms`), **`+64.6 KiB`** | `< 2.0 MiB` heap delta (`O(1)` RAM) | PASS |
| **`64 MiB` Safe Two-Phase Restore & Peak Heap Delta** | **`67.92 MiB/s`** (`942.29 ms`), **`+77.8 KiB`** | `< 2.0 MiB` heap delta (`O(1)` RAM) | PASS |
| **`2,500`-File Source Preview Scan (`25` dirs, `15` runs)** | **Median `13.51 ms`**, **p95 `15.10 ms`**, max `15.62 ms` | Responsive preview (`< 250 ms`) | PASS |
| **Lazy `BackupRecoveryPage` Construction** | **`24.76 ms`** (`+2.4 KiB` heap, `0` timers, `worker=false`) | `< 35 ms`, `0` timers on open | PASS |
| **Active Backup Cancellation + Staging Cleanup Latency** | **`2.10 ms`** | Prompt `< 100 ms` cleanup | PASS |
| **GTK Main-Loop `10 ms` Tick Probe (`2,500`-file Backup+Verify+Restore)** | **Median `10.11 ms`** (`+0.11 ms` UI overhead), p95 `33.75 ms` | Non-blocking GTK main thread | PASS |
| **30-Cycle Repeated List + Verify + UI Apply Memory Drift** | **`93.6 KiB → 93.4 KiB`** (`-0.2 KiB` heap; `RssAnon` `0 kB` delta) | Zero memory leak / drift | PASS |
| **OS Steady-State Idle CPU on `Backup & Recovery` (`1280×800` & `1280×720`)** | **`0.000%` of 1 core** (`0` ticks over `3.2s` window) | `0%` background polling CPU | PASS |
| **OS Process Memory on `Backup & Recovery` (`1280×800`)** | `VmRSS = 104.5 MiB`, `Pss = 73.0 MiB`, `RssAnon = 29.8 MiB` | Lightweight GTK4 footprint | PASS |

---

## 6. Visual QA & Stage 0–7 Regression Verification

All 14 headless Xvfb screenshots were captured from the `--release` binary and directly inspected:

- **Stage 8 Primary Views & Interactive States:**
  - `stage8_backup_recovery_1280x800.png` — Populated `1280×800` view showing 4 honest summary cards (`Documents`, `3.7 GiB Free`, `3 Snapshots`, `No Runs Yet`), source & destination path pills, `Snapshots in Destination (3)` list on dark `#1F2937` slate canvas, and `Snapshot & Restore Inspector` with `Restore Snapshot...` safely disabled until a restore target is chosen.
  - `stage8_backup_recovery_1280x720.png` — Compact `1280×720` laptop viewport verifying zero horizontal overflow, clean middle-ellipsized paths, and unclipped bottom diagnostics strip + inspector buttons.
  - `stage8_backup_preview_modal_1280x800.png` — `Confirm User-Folder Backup` modal displaying source/destination paths, file/directory counts, payload size vs `64 MiB` headroom, symlink exclusion breakdown, included/excluded samples, and `Cancel` / `Start Backup` actions.
  - `stage8_verification_result_1280x800.png` — Post-verification state distinguishing `• Verified` (green), `• Unchecked` (blue), and `• Failed` (red) snapshots, with the tampered snapshot's exact SHA-256 mismatch diagnostic displayed in the inspector and `Restore Snapshot...` disabled.
  - `stage8_restore_conflict_dialog_1280x720.png` — `Confirm Non-Destructive Restore & Conflict Policy` modal at `1280×720` showing all 3 conflict resolution policies (`Skip existing files`, `Restore only missing files`, `Restore into a new directory`), detected conflict list, and unclipped `Cancel` / `Confirm Restore` footer buttons.
  - `stage8_progress_and_error_1280x800.png` — Live measured progress bar (`• Backing Up...`, `74/120 file(s) (42 MiB / 64 MiB)`), active `Cancel` button, disabled `Preview & Back Up...`, and `Operation History (1)` displaying a `• Partial Failure` record.
- **Stage 0–7 Regressions & Stage 9 Placeholder Verified Clean:**
  - `stage8_reg_dashboard_1280x800.png` (honest Backup & Recovery Quick Access subtitle verified), `stage8_reg_device_health_1280x800.png`, `stage8_reg_task_manager_1280x800.png`, `stage8_reg_storage_analyzer_1280x800.png`, `stage8_reg_network_monitor_1280x800.png`, `stage8_reg_startup_manager_1280x800.png`, `stage8_reg_system_care_1280x800.png`, and `stage8_placeholder_settings_1280x800.png`.

---

## 7. Known MVP Limitations & Recommendations for Stage 9 (`Settings`)

1. **Known MVP Scope Boundaries (By Design):**
   - **User-Folder Scope Only:** Stage 8 backs up regular files and directory hierarchies inside user-selected folders; it does not image partitions, bootloaders, `/etc`, or root filesystems, and never invokes `sudo`/`pkexec`.
   - **Symlinks & Special Files Excluded:** Symbolic links, FIFOs, sockets, device nodes, and nested submounts are explicitly skipped and reported in preview/manifest totals rather than dereferenced.
   - **Uncompressed Plain Directory Bundles:** Backups are stored as plain human-inspectable `payload/` trees plus `manifest.v1.banyux` so users can recover files even with standard file managers without proprietary archive tooling, trading compression ratio for zero-dependency simplicity and low Celeron N4020 CPU overhead.
   - **No Snapshot Deletion UI:** Existing snapshots are never deleted or overwritten by BANYUX Control Center; users manage old `banyux-backup-*` folders or `.banyux-staging-*` remnants manually in their file manager if desired.
2. **Recommendations for Stage 9 (`Settings` & Final Polish):**
   - Expose user-configurable refresh intervals (`dashboard_secs`, `device_health_secs`, `task_manager_secs`, `network_monitor_secs`) and health warning/critical thresholds persisted atomically to `~/.config/banyux-control-center/config.toml` (`AppConfig`), applying live to `BanyuxShell` without requiring an app restart.
   - Include an optional default Backup Destination directory preference (validated through `BackupRecovery` safety guards on use, never auto-running backups) and an official `About BANYUX Control Center` section displaying Mukutist project identity, version `0.1.0`, `GPL-3.0-or-later` license notice, and support/security contacts.
