# BANYUX Control Center — Stage 8.1: Selective Backup & Restore Final Engineering Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Branch:** `feat/stage-0-1-dashboard`
- **Baseline Commit (Stage 8 Approved):** `e7df794`
- **Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`edition = "2021"`, `rust-version = "1.75"`, `gtk4 = "0.9"` `v4_10`)
- **Target Hardware:** Intel Celeron N4020 (2 cores, 8 GB RAM, 256 GB NVMe SSD + 500 GB SATA HDD)
- **Cargo Dependencies Added:** `0` (`gtk4 = "0.9"`, `sysinfo = "0.31"`, `libc = "0.2"` unchanged)

---

## 1. Initial Audit Findings (Stage 8 Baseline `e7df794`)

Before modifying any code, the Stage 8 implementation was audited end-to-end across UI, manifest format, backup/restore engine, and worker concurrency:

1. **Source Selection UI:** Stage 8 exposed a single `gtk4::FileDialog::select_folder` source picker (`source_path: Option<PathBuf>`), making it impossible to select individual files, multiple files, multiple folders, or mixed file/folder sets.
2. **Backup Engine Input:** `open_validated_root` opened sources exclusively with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, rejecting regular files (`ENOTDIR`) and assuming a single directory root stripped into `payload/`.
3. **Manifest Format (`BANYUX-BACKUP-MANIFEST-V1`):** Already modeled arbitrary sorted parent-before-child `D` (directory) and `F` (regular file with byte size + SHA-256) entries under `payload/` (`MAX_BACKUP_DEPTH = 32`), allowing Stage 8.1 to preserve **100% `schema_version=1` compatibility** without bumping the manifest version or breaking Stage 8 verification/restore.
4. **Staging, Symlink Protection & Restore Engine:** Already provided `.banyux-staging-*` → `syncfs` → `renameat2(..., RENAME_NOREPLACE)` atomic commit, `O_NOFOLLOW` traversal, `/proc/self/fd` verification, and two-phase batched pre-commit restore (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`). Stage 8.1 extended `MAX_MANIFEST_PATH_COMPONENTS` to `35` (`source-NNNN-<slug>/<folder>/<32_nested_dirs>/<file>`), added `O_PATH | O_NOFOLLOW | O_DIRECTORY` traversal for file parent directories (supporting readable files inside `0o111` `--x------` directories), and added a final directory `syncfs` barrier in `execute_restore`.

---

## 2. Selective Source Selection, Validation & Archive Layout

### 2.1 Native GTK4 Selection Controls & Selected Sources Table

- **Incremental Multi-Selection Actions:**
  - **Add Files…** (`gtk4::FileDialog::open_multiple`)
  - **Add Folders…** (`gtk4::FileDialog::select_multiple_folders`)
  - **Remove Selected** (removes checked rows via `Vec::retain`, or removes the highlighted visible row when 0 checkboxes are checked)
  - **Clear All** (clears all selected sources in one click)
- **Selected Sources Tab (`Selected Sources` | `Snapshots` | `History`):**
  - Displays each entry's **Name**, **Type** (`File`, `Folder`, or `Unknown`), **Source path & archive target** (`~/work/report.pdf → payload/source-02-work/report.pdf`), **Estimated size** (exact byte size for files, `On preview` for folders until scanned), **Validation status badge** (`Valid`, `Overlap`, or `Invalid`), per-row checkbox, and inline **Remove** button.
  - Reuses up to `64` widget-pooled `SourceRowSlot` rows (`Rc<Cell<usize>>` index cells + `syncing_selection` re-entrancy guard) so incremental additions, checkbox removals, and clearing never stall the GTK main thread or trigger `RefCell` `BorrowMutError`.

### 2.2 Four-Stage Selection Evaluator (`evaluate_source_selection`)

1. **Duplicate Prevention (`merge_incremental_source_paths`):** Deduplicates exact normalized paths, non-symlink canonical file paths (with cached parent canonicalization), and directory `(effective_dev, st_ino)` pairs on add, capping top-level selections at `MAX_SELECTED_SOURCES = 256` with an explicit banner notice.
2. **Never Silently Discarding Invalid Selections:** Symlinks, virtual GIO/MTP URIs (`file.path() == None`), FIFOs/sockets/device nodes, missing paths, unreadable files/folders, bare mount parents (`/`, `/home`, `/media`, `/mnt`, `/run/media`, unmounted `/media/<user>`), forbidden system hierarchies (`/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/var`, `/boot`, `/snap`, `/root`), `.banyux-staging-*` / `banyux-backup-*` artifacts, and sources overlapping the destination remain **visibly listed** as `SourceValidationStatus::Invalid { reason }` and disable **Preview & Back Up…** until removed or resolved.
3. **Reachability-Verified Overlap Deduplication (`RedundantOverlap`):** Evaluates surviving folders from shallowest to deepest and marks nested files or subfolders `RedundantOverlap` **only** when reachable from the covering folder on the same filesystem without crossing symlinks, sub-mounts, unreadable intermediate directories, `banyux-backup-*` exclusions, `MAX_BACKUP_DEPTH` (`32`), or `MAX_REL_PATH_BYTES` (`4096 B`) — including verifying that nested subfolders do not contain deeper entries (`d33/...`) that the ancestor folder's 32-depth cap would skip.
4. **Case-Folded Collision-Safe Archive Layout (`payload/`):**
   - **Unique source leaf names** (folded via full Unicode `c.to_uppercase().flat_map(|u| u.to_lowercase())` for ext4 + exFAT/VFAT safety) map to `payload/<exact_leaf_name>` (`payload/thesis.pdf`, `payload/Documents/...`).
   - **Colliding top-level names** (e.g., `~/work/Report.pdf` and `~/personal/report.pdf`, or `~/a/config` file + `~/b/config` folder) are isolated under deterministic `1`-based wrapper directories `payload/source-NN-<parent_slug>/<exact_leaf_name>` (`payload/source-01-work/Report.pdf` and `payload/source-02-personal/report.pdf`), preventing accidental file overwrite or directory merging.
   - **Backward Compatibility:** Legacy Stage 8 `execute_backup` snapshots (`payload/<contents>`) and Stage 8.1 selective snapshots share the exact same `BANYUX-BACKUP-MANIFEST-V1` seal, listing, verification, and non-destructive restore pipeline.

---

## 3. Independent Adversarial Reviews & Security Resolutions

### 3.1 Phase A — Pre-Implementation Adversarial Design Review (`5455020a-9393-4f79-9a3d-3e07abbe80cb`)

Audited the Stage 8.1 specification and plan across 16 threat vectors before coding; all **23 findings (`8 Critical`, `10 Important`, `5 Minor`)** were integrated directly into [2026-12-04-banyux-control-center-stage8-1-selective-backup-design.md](../specs/2026-12-04-banyux-control-center-stage8-1-selective-backup-design.md).

### 3.2 Phase C — Post-Implementation Adversarial Code Review (`eb2c757d-d135-4e91-b6f2-ece01d83cea5`)

Audited the complete Stage 8.1 implementation across 20 threat vectors and identified **14 findings (`3 Critical`, `6 Important`, `5 Minor`)**. Every finding was reproduced with failing `RED` regression tests and fixed to `GREEN`:

| ID | Severity | Summary of Finding | Resolution & Regression Coverage |
| --- | --- | --- | --- |
| **C1** | Critical | `request_source_preview_action` passed `Vec<PathBuf>` instead of pinned `SourceSelectionReport`, allowing a selection-to-preview parent-symlink swap, and `show_backup_preview_modal` truncated `source_items` at `64`. | Added `preview_confirmed_backup_sources` & `request_confirmed_source_preview`, updated `BackupPageCallbacks::on_request_source_preview` to pass pinned `SourceSelectionReport` (`expected_dev`, `expected_ino`, `expected_kind`), and rendered all `<= 256` items in the preview modal. |
| **C2** | Critical | Relocating the destination folder inside an active source folder mid-backup bypassed initial root validation. | Tracked `(dst_root.dev, dst_root.ino)` during `walk_source_preview` and `stream_backup_dir` to abort with `RejectedSafety` if encountered, and re-verified `dst_root.fd` via `/proc/self/fd` before each source and before manifest commit. |
| **C3** | Critical | `folder_covers_candidate_reachably` marked a deep subfolder (`d32`) `RedundantOverlap` even when it contained `d33/important.txt` beyond the parent's `32`-level cap, and checked `cand.canonical` instead of walking from `folder.canonical`. | Walked strictly from `folder.canonical`, enforced worst-case archive relative byte budget (`<= 4096 B`), and added `folder_subtree_exceeds_parent_budget` so deep subfolders with `> 32` relative content stay `Valid`. |
| **I1** | Important | `refresh_tabs_and_lists` held `inner.state.borrow()` across `snap_list_box.remove(...)` (`BorrowMutError` when shrinking `> 64` snapshots with a high row selected) and left stale row selection when removing source rows. | Dropped `state` borrow before mutating `snap_list_box`, guarded `remove`/`select_row` with `syncing_selection`, filtered `selected_row()` by `is_visible()`, and cleared `src_list_box` row selection on source removal/clear. |
| **I2** | Important | Intra-batch `EEXIST` inside `flush_and_commit_restore_batch` under `RestoreIntoNewDirectory` incremented `files_skipped_conflict` instead of `failed_items`. | Incremented `failed_items` and recorded an explicit collision diagnostic whenever `RestoreIntoNewDirectory` encounters `EEXIST` (`PartialFailure` verified in regression test). |
| **I3** | Important | `scan_unlisted_payload_entries` flagged `depth >= 35` instead of `depth > 35`, falsely failing `verify_backup_bundle` on valid 35-component `D` entries. | Changed depth guard to `depth > MAX_MANIFEST_PATH_COMPONENTS` (`35`) and verified 35-component `D` bundle passes `verify_backup_bundle`. |
| **I4** | Important | Untrusted strings in `ManifestError::fmt` and `open_rel_parent_nofollow` were formatted without Bidi/control-character sanitization. | Wrapped all `ManifestError::fmt` variant payloads and `open_rel_parent_nofollow` error paths in `sanitize_display_text`. |
| **I5** | Important | `verify_backup_bundle` opened `bundle_dir` directly with `open(O_NOFOLLOW)` without validating ancestor symlinks into forbidden roots. | Routed `verify_backup_bundle` through `open_validated_root(bundle_dir, RootRole::BundleRead, env)`. |
| **I6** | Important | Folder backup traversed nested `banyux-backup-*` directories inside selected folders, skipping `manifest.v1.banyux` and copying unsealed `payload/` files. | Excluded nested `banyux-backup-*` directories in `walk_source_preview`, `stream_backup_dir` (`reserved_skipped += 1`), and `folder_covers_candidate_reachably`. |
| **M1** | Minor | Top-level selected file mutation check in `stream_backup_sources` checked `(st_mtime, st_size)` without `st_ctime`. | Added `st_ctime` / `st_ctime_nsec` comparison matching `stream_backup_dir`. |
| **M2** | Minor | `casefold_os_str` used `to_lowercase()` only (missing Greek `ς`/`Σ` full casefold), and `check_fat_exfat_name_hazard` skipped raw non-UTF-8 bytes. | Updated `casefold_os_str` to `c.to_uppercase().flat_map(|u| u.to_lowercase())` and flagged non-UTF-8 filenames in `check_fat_exfat_name_hazard`. |
| **M3** | Minor | `restored-*` subfolder suffix probed `1..=999` and stayed behind as an empty directory if `RestoreIntoNewDirectory` cancelled before restoring any item. | Expanded suffix probe to `1..=9999` across `preview_restore` and `execute_restore`, and `unlinkat(..., AT_REMOVEDIR)`s the empty subfolder when `files_restored == 0 && dirs_restored == 0` on cancel/early abort. |
| **M4** | Minor | Post-`syncfs` cancel gap before `renameat2`, unguarded `set_destination_path`/`set_restore_target_path` during `job_in_flight`, `0`-byte progress jumping to `100%`, and `BANYUX_BR_SOURCE` running before `BANYUX_BR_DEST`. | Re-checked `cancel` after `syncfs`, guarded setters when `job_in_flight`, used `files_done / files_total` when `bytes_total == Some(0)`, and parsed `BANYUX_BR_DEST` before `BANYUX_BR_SOURCE` via `var_os`. |
| **M5** | Minor | `stream_backup_dir` probed `faccessat(R_OK)` on every regular file even when standard `0o044` read bits were set. | Probed `faccessat` only when `(mode_perm & 0o044) != 0o044`, and cached up to `16` verified `O_PATH` parent FDs in `CachedParentDir` during batch file selection. |

---

## 4. Automated Test Suite & Practical Scenario Coverage

All **80** automated tests across all 4 Cargo test targets pass (`0` failures, `0` ignored, `cargo fmt --check` clean, `cargo clippy --offline --all-targets -- -D warnings` with `0` warnings):

- **Unit & Engine Tests (`cargo test --offline --lib`):** `72 passed; 0 failed` — including all **16 mandatory practical scenarios**:
  1. Single regular file backup, verify & restore (`thesis.pdf`, `0o640` + mtime preserved)
  2. Multiple files from the same directory
  3. Multiple files from different directories with colliding case-folded names (`~/work/Report.pdf` + `~/personal/report.pdf` → `source-01-work/Report.pdf` & `source-02-personal/report.pdf`)
  4. Single directory backup, verify & restore (`Photos/2026/sunset.jpg` → `payload/Photos/...`)
  5. Multiple directories + colliding directory leaf names (`~/a/src` + `~/b/src`)
  6. Mixed files and directories in one snapshot
  7. Duplicate source selection prevention (exact, trailing slash, canonical, incremental)
  8. Nested parent + child overlap (`Documents` + `Documents/notes.txt` → `RedundantOverlap`, copied once; reverse order identical)
  9. Empty file (`0 B`) and empty folder (`0` files, `1` `D` entry) backup, verify & restore
  10. Special filenames (spaces, UTF-8 accents/CJK, brackets, `%`, quotes, raw non-UTF-8 `0xFF` bytes)
  11. Unreadable file (`0o000`), readable file inside traverse-only `0o111` directory, symlink source (`Invalid`), and broken symlink inside folder (skipped with warning)
  12. Destination inside selected source folder (`Invalid` / `RejectedSafety`)
  13. Restore with `SkipExisting` on selective mixed snapshot
  14. Restore with `RestoreOnlyMissing` on selective mixed snapshot
  15. Restore with `RestoreIntoNewDirectory` (`restored-<snapshot_id>`) + mid-stream cancellation cleanup on both backup and restore
  16. Full backward compatibility verifying, listing, and restoring pre-Stage-8.1 `execute_backup` snapshots
- **Binary Metadata Tests (`cargo test --offline --bins`):** `3 passed; 0 failed`.
- **GTK4 Headless Lifecycle & UI Regression Tests (`xvfb-run -a cargo test --offline --test gtk_lifecycle`):** `1 passed; 0 failed` (covers incremental additions, duplicate skipping, overlap & invalid badges, `Invalid` blocking `Preview & Back Up…`, checkbox & highlighted-row removal, `Clear All`, pinned `SourceSelectionReport` preview callback, `70 → 10` snapshot shrink without `BorrowMutError`, `WeakRef` modal disposal, `1280×800` & `1280×720` layout/slot-refresh latency, and Stage 0–8 regressions).
- **Live Linux Telemetry Integration Tests (`cargo test --offline --test telemetry_integration`):** `4 passed; 0 failed`.

---

## 5. Performance & Resource Benchmarks (`--release`)

### 5.1 Methodology

- **Synthetic In-Process Benchmarks (`stage8_profiler --release`):** Measures pure-Rust `CountingAlloc` live/peak heap deltas, deterministic temp-tree workloads (`1`/`32`/`256` source selection evaluations, `4 × 16 MiB = 64 MiB` multi-file selective backup/verify/restore, `82`-file mixed sources with overlap + collisions, `32`-level nested directory tree, `2,510` small files across `25` dirs + `10` standalone files, `10 ms` GTK main-loop responsiveness ticks, mid-stream cancellation latency, and `30`-cycle UI/verify memory drift).
- **Live OS Process Telemetry (`benchmark_stage8_1.py` on `./target/release/banyux-control-center`):** Measures release binary size (`3.11 MiB`), `/proc/<pid>/stat` kernel ticks during idle steady state on `Backup & Recovery` (`1280×800` & `1280×720`), and `/proc/<pid>/status` + `/proc/<pid>/smaps_rollup` (`VmRSS`, `Pss`, `RssAnon`, `Threads`).

### 5.2 Measured Results

| Workload / Metric | Type | Measured Result | Budget / Target | Status |
| --- | --- | --- | --- | --- |
| **Release Binary Size (`banyux-control-center`)** | Live OS | **`3.11 MiB`** (`3,264,992 B`) | Lightweight native binary, `0` new deps | PASS |
| **Steady Idle CPU on `Backup & Recovery` (`1280×800` & `1280×720`)** | Live OS | **`0.000%`** (`0` kernel ticks over `3.5–4.5 s`, `0` timers) | `0%` idle background polling | PASS |
| **Steady Process Memory (`1280×800` populated)** | Live OS | **`VmRSS = 99,016 kB`** (`96.7 MiB`), **`Pss = 66,087 kB`**, **`RssAnon = 28,172 kB`** (`27.5 MiB`) | Fits comfortably in 8 GB Celeron N4020 budget | PASS |
| **Selection Evaluation Latency (`1` / `32` / `256` sources, `15` runs)** | Synthetic | `1`: **`1.14 ms`** (`p95 1.50 ms`) • `32`: **`7.15 ms`** (`p95 11.12 ms`) • `256`: **`42.91 ms`** (`p95 54.10 ms`) | Instant interactive UI selection | PASS |
| **`4 × 16 MiB` (`64 MiB`) Multi-File Selective Backup** | Synthetic | **`78.37 MiB/s`** (`816.63 ms`), Peak Rust Heap Delta **`+73.3 KiB`** (`0.072 MiB`) | `O(1)` streaming (`< 2.0 MiB` heap delta) | PASS |
| **`4 × 16 MiB` (`64 MiB`) Multi-File Standalone Verify** | Synthetic | **`79.68 MiB/s`** (`803.18 ms`), Peak Rust Heap Delta **`+65.5 KiB`** | `O(1)` streaming (`< 2.0 MiB` heap delta) | PASS |
| **`4 × 16 MiB` (`64 MiB`) Multi-File Safe Restore** | Synthetic | **`73.34 MiB/s`** (`872.63 ms`), Peak Rust Heap Delta **`+78.6 KiB`** | `O(1)` streaming (`< 2.0 MiB` heap delta) | PASS |
| **Mixed Sources (`82` files + `1` overlap + `2` collisions)** | Synthetic | Preview median **`6.28 ms`** (`p95 6.52 ms`), Backup **`45.03 ms`** | Responsive mixed preview & commit | PASS |
| **Deep `32`-Level Directory Tree (`31` nested levels + `31` files)** | Synthetic | Preview **`39.58 ms`**, Backup **`292.49 ms`**, Verify **`633.84 ms`**, Restore **`1,093.28 ms`** | Safe `O_NOFOLLOW` deep traversal | PASS |
| **`2,510`-File Selective Preview Scan (`15` runs)** | Synthetic | Median **`16.82 ms`**, **`p95 20.00 ms`**, max `21.06 ms` | `< 250 ms` off-thread preview | PASS |
| **`2,510`-File Off-Thread Worker Throughput** | Synthetic | Backup **`1,934 files/s`** (`1.30 s`) • Verify **`2,054 files/s`** (`1.22 s`) • Restore **`908 files/s`** (`2.77 s` w/ `syncfs`) | Non-blocking worker execution | PASS |
| **GTK Main-Loop `10 ms` Probe (`376` ticks during `2,510`-file jobs)** | Synthetic | Median **`10.13 ms`**, **`p95 21.54 ms`** (single kernel `syncfs` writeback max `588.16 ms`) | Responsive UI + live Cancel button | PASS |
| **Active Selective Backup Cancellation + Staging Cleanup** | Synthetic | **`2.67 ms`** (`0` orphan `.banyux-staging-*` dirs) | Prompt `< 100 ms` clean abort | PASS |
| **`30`-Cycle Selection + List + Verify + UI Refresh Drift** | Synthetic | Rust Live Heap `146.4 KiB → 146.3 KiB` (**`-0.2 KiB`**), `VmRSS` **`-24 kB`**, `stack_freed = true` | Zero memory or widget leaks | PASS |

---

## 6. Visual QA Verification (`1280×800` & `1280×720`)

All 8 rendered PNG screenshots were captured under Xvfb + Cairo and directly inspected pixel-by-pixel:

- `stage8_1_selected_sources_1280x800.png` & `stage8_1_selected_sources_1280x720.png`: Mixed `Folder` + `File` sources (`Documents`, collision-isolated `~/work/report.pdf` & `~/personal/report.pdf`, `~/.config/banyux/settings.toml`, and `Overlap`-badged `~/Documents/notes.txt`), crisp `#1F2937` list surface (`list.sc-category-list` CSS node fix), checkboxes, and zero horizontal overflow on the `1280×720` control bar.
- `stage8_1_invalid_blocked_1280x800.png` & `stage8_1_invalid_blocked_1280x720.png`: Symbolic link (`hostname_symlink`) visibly retained with danger `Invalid` badge, summary card warning (`1 Invalid`), and `Preview & Back Up…` disabled until resolved.
- `stage8_1_backup_preview_modal_1280x800.png` & `stage8_1_backup_preview_modal_1280x720.png`: `Confirm Selective Backup` modal displaying `=== SELECTED SOURCES & ARCHIVE LAYOUT ===` (`payload/Documents`, `payload/source-02-work/report.pdf [collision-isolated]`, `[DEDUP]`), payload file samples, headroom check, and `Start Backup (2 MiB)`.
- `stage8_1_snapshots_verified_1280x800.png` & `stage8_1_restore_conflict_1280x720.png`: `Snapshots (2)` tab showing verified Stage 8.1 multi-source snapshot (`Documents + 3 more (4 sources)`) alongside a legacy Stage 8 snapshot, plus `Confirm Non-Destructive Restore & Conflict Policy` modal fitting cleanly within `1280×720`.

---

## 7. Known Scope Boundaries & Limitations

- **Top-Level Selection Cap (`256` items):** Intentional UI/FD guardrail (`MAX_SELECTED_SOURCES = 256`); users backing up thousands of files select their parent directory via **Add Folders…** (which supports up to `250,000` manifest entries per snapshot).
- **Standard User-Space Scope Only:** Symbolic links, special device/FIFO/socket nodes, cross-filesystem sub-mounts, virtual GIO/MTP URIs without local POSIX paths, and root-owned system hierarchies remain intentionally excluded or blocked with explicit diagnostics.
- **No Compression, Encryption, Cloud Sync, or Background Daemons:** Snapshots are stored as transparent, directly inspectable directory trees (`payload/` + `manifest.v1.banyux`) with zero background services when the page or app is idle.
