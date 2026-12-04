# BANYUX Control Center — Stage 8.1: Selective Backup & Restore Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend Stage 8 Backup & Recovery to support selecting, validating, previewing, backing up, verifying, and restoring individual files, multiple files, individual folders, multiple folders, and mixed file/folder selections with collision-safe archive layout and zero regressions on Stage 0–8.

**Architecture:** Generalize `src/system/backup_recovery.rs` with `evaluate_source_selection` (4-stage pipeline: individual validation, destination-overlap invalidation, reachability-verified order-independent `RedundantOverlap` detection, and case-folded collision-safe `archive_rel_path` allocation), fail-closed `open_canonical_dir_nofollow` + one-FD-at-a-time `open_validated_file_source`, preview-pinned `ConfirmedBackupSource` execution (`preview_backup_sources`, `execute_confirmed_backup_sources`, `execute_backup_sources`) over `BANYUX-BACKUP-MANIFEST-V1`, and `RootRole::BundleRead` separation. Extend `src/ui/pages/backup_recovery.rs` and `src/ui/window.rs` with `Add Files…` (`FileDialog::open_multiple`), `Add Folders…` (`FileDialog::select_multiple_folders`), `Remove Selected`, `Clear All`, and a 3-tab workspace (`Selected Sources` | `Snapshots` | `History`).

**Tech Stack:** Rust (`edition = "2021"`, `rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"` (zero new dependencies).

**Spec:** `docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-1-selective-backup-design.md`

## Global Constraints

- `rust-version = "1.75"`, `edition = "2021"`, zero new Cargo dependencies, no post-1.75 `c"..."` or `utf8_chunks` APIs, and GTK4 `v4_10` API floor.
- Zero `.unwrap()` or `.expect()` in production Stage 8 / 8.1 code (`src/system/backup_recovery.rs`, `src/ui/pages/backup_recovery.rs`, `src/ui/window.rs`).
- Zero periodic polling timers when idle (`active_timer_count() == 0`), zero filesystem syscalls inside `refresh_all_ui`, `O(1)` open file descriptors during selection/preview/backup (`EMFILE`-safe), and bounded `64 KiB` streaming memory (`< 2 MiB` heap delta on `64 MiB` payloads).
- Never silently discard invalid selections (including virtual GVFS/MTP URIs, symlinks, FIFOs, missing paths, forbidden roots, or destination overlaps); any `Invalid` entry remains visible and blocks backup execution until removed or resolved.
- Maintain 100% compatibility with existing Stage 8 `BANYUX-BACKUP-MANIFEST-V1` backup bundles (`verify_backup_bundle`, `list_destination_backups`, `preview_restore`, `execute_restore`).

## Review Focus (Incorporating All 23 Phase-A Adversarial Design Findings)

- **Symlink & Preview-to-Backup TOCTOU (`C4`, `C5`):** Walk canonical directory prefixes with `open_canonical_dir_nofollow` (`O_NOFOLLOW` at every segment from `/`), enforce fail-closed `/proc/self/fd` verification, hold at most 2 open FDs per item (`EMFILE`-safe), and bind `Start Backup` to `ConfirmedBackupSource` `(canonical_path, expected_kind, expected_dev, expected_ino, archive_rel_path)` so parent symlink swaps (`sub -> ~/.ssh`) after preview abort immediately with `RejectedSafety`.
- **Zero Silent Data Loss in `RedundantOverlap` (`C2`, `C3`, `I2`):** Only mark `C` as `RedundantOverlap` under folder `F` when `C.dev == F.dev`, relative directory depth `<= MAX_BACKUP_DEPTH`, no intermediate component is in `/proc/mounts` or reserved, and every intermediate directory passes `faccessat(R_OK | X_OK)`; tie-break bind-mounted folders by `i < j` (no mutual annihilation) and multi-ancestor overlaps (`/a`, `/a/b`, `/a/b/c.txt`) by shallowest covering folder.
- **Case-Folded Collision Isolation & FAT32/exFAT Safety (`C6`, `I3`):** Key top-level collision detection and `used_top_keys` reservation by `casefold_os_str` (`Report.pdf` + `report.pdf` and `SOURCE-01-WORK` isolated without `EEXIST` on FAT32/exFAT), normalize `parent_slug` (`fallback = "dir"`), and warn on intra-folder case collisions when destination is FAT32/exFAT.
- **Depth Alignment, Mode Masking & Empty-Folder Durability (`C1`, `C7`, `I6`, `M4`):** Align `scan_unlisted_payload_entries` (`depth >= MAX_MANIFEST_PATH_COMPONENTS`) and `remove_staging_contents_recursive` with `MAX_MANIFEST_PATH_COMPONENTS = 35`, switch `validate_restore_target` / `preview_restore` / `execute_restore` to `RootRole::BundleRead`, mask top-level modes with `& 0o777` + sanitize staged `.desktop` modes, and run final `syncfs` whenever `!created_dirs.is_empty()` in `execute_restore`.
- **GTK4 Layout, Caching, Virtual URIs & `RefCell` Safety (`C8`, `I1`, `I4`, `I5`, `I7`–`I10`, `M1`–`M5`):** Cache `SourceSelectionReport` in `MutableState`, retain `gio::File::path() == None` URIs as `Invalid`, keep `selectors_row.set_homogeneous(false)`, sanitize all `.display()` strings (`archive_display`), separate `dest_list_error` from `selection_report.dest_error`, and guard pooled checkboxes with `syncing_selection: Cell<bool>`.

---

### Task 1: Source Selection Evaluator, Reachability-Verified Overlap Deduplicator & Case-Folded Collision Layout

**Files:**
- Modify: `src/system/backup_recovery.rs`
- Test: `src/system/backup_recovery.rs` (`mod tests`)

**Interfaces:**
- Produces:
  - `pub const MAX_MANIFEST_PATH_COMPONENTS: usize = MAX_BACKUP_DEPTH + 3;`
  - `pub const MAX_SELECTED_SOURCES: usize = 256;`
  - `pub enum SelectedSourceKind { File, Folder }`
  - `pub enum SourceValidationStatus { Valid, RedundantOverlap { covered_by_path: PathBuf, covered_by_display: String }, Invalid { reason: String } }`
  - `pub struct EvaluatedSourceEntry`, `pub struct ConfirmedBackupSource`, `pub struct SourceSelectionReport`, `pub struct SourceAddOutcome`
  - `pub fn merge_incremental_source_paths(existing: &mut Vec<PathBuf>, candidates: Vec<PathBuf>, env: &BackupEnvConfig) -> SourceAddOutcome`
  - `pub fn evaluate_source_selection(raw_sources: &[PathBuf], dest_parent: Option<&Path>, env: &BackupEnvConfig) -> SourceSelectionReport`

- [ ] **Step 1: Write failing unit tests for incremental deduplication, invalid retention, reachability-verified overlaps, read-only destination overlap, and case-folded collision layout**
  Add `stage8_1_selection_evaluator_handles_duplicates_invalid_items_overlaps_and_name_collisions` in `src/system/backup_recovery.rs` testing:
  1. `merge_incremental_source_paths` skips exact raw duplicates, trailing-slash duplicates on broken symlinks, canonical duplicates via parent symlinks, and `> 256` cap excess while keeping distinct POSIX hardlinks (`a.txt` and `a_hardlink.txt`).
  2. `evaluate_source_selection` retains virtual URIs (`mtp://...`), symlinks, FIFOs, missing paths, `/etc/hosts`, `/swapfile`, `banyux-backup-*`, and destination-overlapping files/folders (even on `0o555` read-only destinations!) as `SourceValidationStatus::Invalid`.
  3. Order-independent `RedundantOverlap` on `[folder, file]`, `[file, folder]`, and `[/a/b, /a, /a/b/c.txt]` (always reporting shallowest `/a`), PLUS verifying that a descendant behind a `0o111` (`--x------`) intermediate directory or simulated mount point in `/proc/mounts` stays `Valid` (`C2` zero silent data loss!).
  4. Case-folded collision isolation on `[~/work/Report.pdf, ~/personal/report.pdf, ~/other/SOURCE-01-WORK]` assigning non-colliding `source-NN-<slug>` containers while preserving exact leaf casing.

- [ ] **Step 2: Run test to verify RED**
  Run: `cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --lib stage8_1_selection_evaluator`
  Expected: FAIL to compile (`evaluate_source_selection` / `merge_incremental_source_paths` not defined).

- [ ] **Step 3: Implement `open_canonical_dir_nofollow`, `open_validated_file_source`, `RootRole::BundleRead`, `merge_incremental_source_paths`, `evaluate_source_selection`, and depth limit alignment (`C1`–`C7`, `I1`–`I5`, `M2`, `M3`)**
  Update `validate_restore_target`, `preview_restore`, and `execute_restore` to `RootRole::BundleRead`, update `scan_unlisted_payload_entries` and `remove_staging_contents_recursive` to `MAX_MANIFEST_PATH_COMPONENTS`, make `/proc/self/fd` verification fail-closed, and implement the 4-stage cached-parent evaluator.

- [ ] **Step 4: Run tests to verify GREEN**
  Run: `cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --lib stage8_1_selection_evaluator && cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --lib`
  Expected: PASS (`0` failures).

---

### Task 2: Multi-Source Preview, Preview-Pinned Streaming Backup, Empty-Folder Restore Durability & Worker APIs

**Files:**
- Modify: `src/system/backup_recovery.rs`
- Modify: `tests/gtk_lifecycle.rs` (add new `SourceBackupPreview` fields to existing struct literal at line 1991 so `--all-targets` compiles cleanly)
- Test: `src/system/backup_recovery.rs` (`mod tests`)

**Interfaces:**
- Produces:
  - Extended `SourceBackupPreview`: adds `pub source_items: Vec<EvaluatedSourceEntry>`, `pub confirmed_sources: Vec<ConfirmedBackupSource>`, `pub deduplicated_overlap_count: usize`
  - `pub fn preview_backup_sources(...) -> Result<Option<SourceBackupPreview>, String>`
  - `pub fn execute_confirmed_backup_sources(confirmed_sources: &[ConfirmedBackupSource], dest_parent: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> BackupRunOutcome`
  - `pub fn execute_backup_sources(sources: &[PathBuf], dest_parent: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> BackupRunOutcome`
  - `BackupRecoveryWorker::request_source_preview_multi` / `_with_env`, `request_confirmed_backup` / `_with_env`, and `request_backup_multi` / `_with_env`

- [ ] **Step 1: Write failing tests covering all 16 practical scenarios + `C1`/`C4`/`C5`/`C6`/`C7`/`I6` guards in `src/system/backup_recovery.rs`**
  Add `stage8_1_selective_backup_verify_restore_all_16_practical_scenarios_and_toctou_guards` exercising all 16 practical scenarios, depth-32 collision-isolated folder `verify_backup_bundle` (`C1`), `0o2755` setgid folder & top-level `.desktop` `+x` stripping (`C7`), parent-directory symlink swap between `preview_backup_sources` and `execute_confirmed_backup_sources` (`C4`), 300-file one-FD-at-a-time streaming (`C5`), mid-read modification (`UncertainModified`), empty-folder restore `fail_restore_syncfs_for_test` (`I6`), and Stage 8 pre-8.1 snapshot verification/restore compatibility (Scenario 16).

- [ ] **Step 2: Run test to verify RED**
  Run: `cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --lib stage8_1_selective_backup`
  Expected: FAIL to compile (`preview_backup_sources` / `execute_confirmed_backup_sources` not defined).

- [ ] **Step 3: Implement `preview_backup_sources`, `execute_confirmed_backup_sources`, `execute_backup_sources`, final directory `syncfs`, history counter fallback (`M4`), and `BackupRecoveryWorker` methods**
  Stream one source FD at a time in `64 KiB` chunks, emit wrapper `D` entries (`0o755`) and `& 0o777`-masked top-level entries in canonical manifest order, check intra-folder case collisions on FAT32/exFAT previews, and update `tests/gtk_lifecycle.rs:1991` struct literal.

- [ ] **Step 4: Run lib tests & Clippy `--all-targets` to verify GREEN**
  Run: `cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --lib && cargo clippy --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --all-targets -- -D warnings`
  Expected: PASS (`0` failures, `0` warnings).

---

### Task 3: Native GTK4 Selective Source UI (`Add Files…`, `Add Folders…`, `Selected Sources` Tab, Preview Modal, Shell Wiring & `README.md`)

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/backup_recovery.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`
- Modify: `README.md`

**Interfaces:**
- Produces:
  - Updated `BackupPageCallbacks`: `on_request_source_preview: Rc<dyn Fn(Vec<PathBuf>, PathBuf)>`, `on_confirm_backup: Rc<dyn Fn(Vec<ConfirmedBackupSource>, PathBuf)>`
  - `BackupViewTab::Sources` (alongside `Snapshots` and `History`)
  - `BackupRecoveryPage` methods: `add_source_paths`, `set_source_path`, `remove_selected_sources`, `remove_source_at`, `clear_sources`, `set_source_checked_for_test`, `selected_source_count`, `evaluated_sources`

- [ ] **Step 1: Write failing GTK4 lifecycle & UI tests in `tests/gtk_lifecycle.rs`**
  Update existing Stage 8 test (`line 1879`) to create real temporary sandbox paths (`C8`), and add Stage 8.1 GTK4 assertions covering incremental file+folder addition, duplicate skipping, virtual URI `Invalid` retention (`I7`), `RedundantOverlap` badge, `Invalid` source blocking `Preview & Back Up…` until `remove_selected_sources()`, multi-check removal without index-shift bugs (`M1`), row-highlight `Remove Selected` sensitivity (`M5`), `clear_sources()`, destination-change revalidation (`I5`), `Confirm Selective Backup` modal layout & empty-folder `Start Backup` enablement + `WeakRef` disposal, and `< 25 ms` realized refresh at `1280×800` and `1280×720` with zero `Gtk-WARNING`s (`I8`).

- [ ] **Step 2: Run `gtk_lifecycle` to verify RED**
  Run: `xvfb-run -a cargo test --manifest-path /home/mukti/Projects/SO/banyux-control-center/Cargo.toml --offline --test gtk_lifecycle`
  Expected: FAIL to compile (`add_source_paths` / `BackupViewTab::Sources` not defined).

- [ ] **Step 3: Implement GTK4 `Selected Sources` UI, `open_multiple` / `select_multiple_folders` dialogs, `window.rs` wiring (`BANYUX_BR_SOURCE` colon-safe parser), and `README.md` Stage 0–8.1 documentation**
  Implement cached `SourceSelectionReport` updates, pooled `SourceRowSlot` rows with `syncing_selection: Cell<bool>`, `Confirm Selective Backup` layout preview, `ConfirmedBackupSource` worker dispatch in `window.rs`, and full Stage 0–8.1 feature documentation in `README.md`.

- [ ] **Step 4: Run full Stage 0–8.1 test suite + Clippy + rustfmt to verify GREEN**
  Run: `cargo fmt --check && cargo clippy --offline --all-targets -- -D warnings && xvfb-run -a cargo test --offline --test gtk_lifecycle && cargo test --offline --test telemetry_integration && cargo test --offline --bins && cargo test --offline --lib`
  Expected: PASS (`0` failures, `0` warnings).
