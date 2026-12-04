# BANYUX Control Center — Stage 8.1: Selective Backup & Restore Technical Specification

- **Date:** 2026-12-04
- **Application:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Stage:** Stage 8.1 — Selective File, Folder, and Mixed Multi-Source Backup & Restore
- **Target OS & Hardware:** Ubuntu 24.04 LTS / BANYUX OS on Intel Celeron N4020 (2 cores, 8 GB RAM, UHD Graphics 600, NVMe SSD + SATA HDD)
- **Toolchain & Dependencies:** Rust `edition = "2021"`, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"` (**zero new Cargo dependencies**)

---

## 1. Mandatory Initial Audit Findings

Before designing Stage 8.1, the Stage 8 implementation (`HEAD` `e7df794`) and local `gtk4-0.9.7` crate APIs were audited end-to-end:

### 1.1 Current UI & Native GTK4 `FileDialog` Capabilities
- **Current UI Limitation (`src/ui/pages/backup_recovery.rs`):** `BackupRecoveryPage` stores a single `source_path: Option<PathBuf>` in `MutableState` and exposes only one `"Choose Source…"` button wired to `gtk4::FileDialog::select_folder`. Users cannot select individual files, multiple files, multiple folders, or mixed selections.
- **Verified `gtk4` `0.9.7` (`features = ["v4_10"]`) `FileDialog` APIs:**
  - `FileDialog::open_multiple(parent, cancellable, callback)` → `Result<gio::ListModel, glib::Error>` (`gio::File` items): natively selects one or more individual files via XDG Desktop Portal / GTK4 chooser.
  - `FileDialog::select_multiple_folders(parent, cancellable, callback)` → `Result<gio::ListModel, glib::Error>` (`gio::File` items): natively selects one or more folders.
  - `FileDialog::select_folder(parent, cancellable, callback)` → `Result<gio::File, glib::Error>`: natively selects a single folder (retained for Backup Destination and Restore Target).
  - **Portal / GTK4 Constraint:** Neither GTK4 `FileDialog` nor `org.freedesktop.portal.FileChooser` supports selecting regular files and directories simultaneously in a single dialog invocation (`directory` portal option is boolean). Separate **`Add Files…`** and **`Add Folders…`** actions accumulating into a managed **Selected Sources** list are therefore required.

### 1.2 Backend Backup Engine Audit (`src/system/backup_recovery.rs`)
- **Where Backend Changes Are Necessary:**
  1. `open_validated_root(raw_path, RootRole::Source, env)` enforces `sym.file_type().is_dir()` and opens with `O_DIRECTORY`, rejecting regular files. In addition, `validate_restore_target`, `preview_restore`, and `execute_restore` open snapshot bundles using `RootRole::Source`; separating `RootRole::BundleRead` allows `RootRole::Source` to reject `banyux-backup-*` paths when selected as raw backup sources without breaking restore/verify.
  2. `preview_backup_source(source: &Path, ...)` and `execute_backup(source: &Path, ...)` accept only a single directory `&Path` and stream its *children* directly into `payload/` without a multi-source selection model, cross-source overlap deduplication, or same-basename collision protection.
  3. `BackupRecoveryWorker` only exposes single-folder `request_source_preview` and `request_backup` methods.
- **Where Existing Stage 8 Infrastructure Already Supports Selective Backup & Restore (Targeted Adjustments Only):**
  1. **Manifest Format (`BANYUX-BACKUP-MANIFEST-V1` / `manifest.v1.banyux`):** `validate_manifest_semantics`, `write_manifest_v1`, and `parse_and_validate_manifest_reader` **already** support top-level regular files (`rel_path = "notes.txt"`, `parent == ""`), empty files (`size = 0`), empty directories (`D` entry with zero children), multiple top-level folders, and mixed files + folders. Only `MAX_MANIFEST_PATH_COMPONENTS` needs widening from `MAX_BACKUP_DEPTH + 1` (`33`) to `MAX_BACKUP_DEPTH + 3` (`35`) so a depth-32 directory tree inside `<folder_name>/` or `source-NN-<slug>/<folder_name>/` encodes cleanly without altering any Stage 8 manifest encoding or SHA-256 seal.
  2. **Standalone Verification & Staging Cleanup (`verify_backup_bundle`, `remove_staging_contents_recursive`):** Already verifies single-file, multi-file, empty-file, empty-folder, multi-folder, mixed, and pre-Stage-8.1 bundles; only `scan_unlisted_payload_entries` (`depth >= MAX_MANIFEST_PATH_COMPONENTS`) and `remove_staging_contents_recursive` (`depth > MAX_MANIFEST_PATH_COMPONENTS + 4`) need their depth guards aligned with `MAX_MANIFEST_PATH_COMPONENTS = 35`.
  3. **Restore Preview & Two-Phase Safe Restore (`preview_restore`, `execute_restore`):** Already previews conflicts and restores top-level files, empty files, empty directories, nested directories, and mixed trees under `SkipExisting`, `RestoreOnlyMissing`, and `RestoreIntoNewDirectory` with SHA-256 verification before `RENAME_NOREPLACE` commit. Only one durability fix is needed: running a final `syncfs(base_dst_fd.0)` barrier whenever `!created_dirs.is_empty()` after `finalize_created_restore_dirs` (failing with `BackupOpStatus::Failed` if `files_restored == 0` and `syncfs` fails).

---

## 2. Design Approaches Considered

### 2.1 Multi-Source Payload Layout & Same-Name Collision Protection

1. **Approach A — Flat Root Merging (Rejected):**
   - Places contents of all selected folders directly into `payload/`.
   - *Why rejected:* Violates requirement *"Do not flatten multiple sources into one directory without collision protection"*; merges unrelated folders, loses top-level folder names, and drops empty selected folders (`0` entries).
2. **Approach B — Mandatory Synthetic Slot Prefixes for Every Item (`01_Documents/...`, `02_notes.txt`) (Rejected):**
   - Wraps or renames every selected item even when there is no collision.
   - *Why rejected:* Restoring a single file `notes.txt` or `[~/Documents, ~/Pictures]` creates synthetic prefixes (`01_notes.txt` or `01_Documents/`) that users did not ask for.
3. **Approach C — Natural Top-Level Source Identity + Case-Folded Container Isolation on Basename Collision (Selected):**
   - Every valid non-overlapping selected source preserves its exact `OsStr` basename (`<name>`) at the top of `payload/` whenever its case-folded basename is unique across the active selection:
     - Selected file `~/Documents/notes.txt` → `payload/notes.txt` (`F` entry)
     - Selected folder `~/Documents` → `payload/Documents/` (`D` entry for `Documents` + recursive children `Documents/...`, preserving empty folders as `D ... EmptyFolder`)
   - When **two or more** valid selected sources share the same **case-folded basename** (e.g., `~/work/config.toml` + `~/personal/config.toml`, `~/a/Report.pdf` + `~/b/report.pdf`, `~/work/src` + `~/personal/src`, or file `~/a/notes` + folder `~/b/notes`), **all** sources in that colliding group are placed inside deterministic, human-readable ASCII origin containers:
     - `payload/source-01-work/Report.pdf`
     - `payload/source-02-personal/report.pdf`
   - *Why selected:*
     - Preserves unmodified leaf filenames, casing, and extensions (`Report.pdf`, `.desktop`, `255`-byte `NAME_MAX` names, and raw non-UTF-8 bytes) across POSIX, FAT32, exFAT, and NTFS destinations.
     - Never merges unrelated same-named folders (`work/src` vs `personal/src`) and never fails with `EEXIST` on case-insensitive FAT32/exFAT USB drives.
     - Keeps unique-name selections completely clean (`Documents/...`, `Pictures/...`, `notes.txt`).
     - Remains 100% standard `BANYUX-BACKUP-MANIFEST-V1` (`source-01-work` is a normal `0o755` `D` entry preceding its child), so both Stage 8 and Stage 8.1 verifiers/restorers process it natively.

### 2.2 UI Layout for `Selected Sources` at `1280×800` and `1280×720`

1. **Approach 1 — Stacked Dual Tables on Left Panel (Rejected):**
   - Stacks a `Selected Sources` table vertically above `Snapshots in Destination`.
   - *Why rejected:* At `1280×720`, vertical height (`720px`) leaves `< 110px` per table, causing vertical cramping.
2. **Approach 2 — Three Segmented Tabs in Left Workspace Panel: `Selected Sources (N)` | `Snapshots (N)` | `History (N)` (Selected):**
   - Places `Add Files…`, `Add Folders…`, `Remove Selected`, and `Clear All` alongside `Destination` in the top control card (`selectors_row.set_homogeneous(false)` so controls fit cleanly without horizontal `Gtk-WARNING` overflow), and adds `Selected Sources (N)` as the first tab in the segmented workspace panel.
   - *Why selected:* Gives `Selected Sources` full table height (`~340px` at `1280×720`, `~420px` at `1280×800`) to display `Checkbox`, `Name & Source Path` (plus archive path / validation error), `Type` (`File` / `Folder`), `Estimated Size`, `Validation Status` badge, and per-row `Remove` button without redesigning Stage 8's page architecture.

---

## 3. Detailed Technical Specification

### 3.1 Source Selection Data Model & Deterministic 4-Stage Evaluation Pipeline

```rust
pub const MAX_SELECTED_SOURCES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedSourceKind {
    File,
    Folder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceValidationStatus {
    Valid,
    RedundantOverlap {
        covered_by_path: PathBuf,
        covered_by_display: String,
    },
    Invalid {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedSourceEntry {
    pub raw_path: PathBuf,
    pub canonical_path: Option<PathBuf>,
    pub name_display: String,
    pub path_display: String,
    pub kind: Option<SelectedSourceKind>,
    pub estimated_bytes: Option<u64>,
    pub archive_rel_path: Option<PathBuf>,
    pub archive_display: Option<String>,
    pub collision_isolated: bool,
    pub status: SourceValidationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedBackupSource {
    pub raw_path: PathBuf,
    pub canonical_path: PathBuf,
    pub expected_kind: SelectedSourceKind,
    pub expected_dev: u64,
    pub expected_ino: u64,
    pub wrapper_dir: Option<OsString>,
    pub archive_rel_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSelectionReport {
    pub entries: Vec<EvaluatedSourceEntry>,
    pub confirmed_sources: Vec<ConfirmedBackupSource>,
    pub valid_count: usize,
    pub valid_file_count: usize,
    pub valid_folder_count: usize,
    pub overlap_count: usize,
    pub invalid_count: usize,
    pub known_file_bytes: u64,
    pub has_unscanned_folders: bool,
    pub dest_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAddOutcome {
    pub added_count: usize,
    pub skipped_duplicates: Vec<String>,
    pub capped_excess_count: usize,
}
```

#### Incremental Addition, Duplicate Prevention & Selection Cap (`merge_incremental_source_paths`)
1. **Trailing-Slash Normalization & Duplicate Prevention:**
   - Non-root trailing `'/'` bytes on raw `PathBuf`s are stripped before comparison so `/home/u/bad_link` and `/home/u/bad_link/` never duplicate even when `canonicalize` fails or the leaf is a symlink.
   - Exact normalized `raw_path` matches and non-symlink `canonical_path` matches (e.g., `/home/u/dir_link/a.txt` vs `/home/u/real_dir/a.txt`) are skipped and recorded in `skipped_duplicates`.
   - Candidate directories whose `(st_dev, st_ino)` matches an already-selected valid directory (bind-mount alias) are also skipped as duplicates.
   - Distinct canonical regular-file paths that happen to be POSIX hardlinks (`nlink > 1` sharing `(st_dev, st_ino)`) are **not** duplicates: both user-chosen filenames remain selectable and `Valid`.
2. **Non-Local Virtual URIs Retained Visibly (`gio::File::path() == None`):**
   - When `FileDialog::open_multiple` or `select_multiple_folders` yields a `gio::File` with `path() == None` (e.g., `mtp://`, `smb://`, `google-drive://`), its `uri()` string is passed as a `PathBuf` into `add_source_paths` rather than silently skipped. Stage 1 validation marks non-absolute / virtual URIs `SourceValidationStatus::Invalid` with an explicit explanation.
3. **Bounded Selection Cap (`MAX_SELECTED_SOURCES = 256`):**
   - Enforced in `merge_incremental_source_paths` so `ListBox` widget count and main-thread stat work stay bounded on Intel Celeron N4020 (`capped_excess_count > 0` surfaces a clear guidance message to use **`Add Folders…`** for bulk directories).

#### Strict 4-Stage `evaluate_source_selection` Pipeline (Cached in UI State)
`evaluate_source_selection` parses `/proc/mounts` **once** per invocation, memoizes parent directory validation (`HashMap<PathBuf, ...>`) to eliminate redundant syscalls on same-folder multi-file selections, holds **at most 2 open FDs at any instant** (preventing `EMFILE` under `RLIMIT_NOFILE = 1024`), and executes in strict order:

1. **Stage 1 — Individual Source Validation (Never Silently Discards Invalid Entries):**
   - Non-absolute / virtual URIs, symlinks (`raw_sym.file_type().is_symlink()`), FIFOs/sockets/devices, missing paths (`ENOENT`), unreadable files/folders (`EACCES`), paths inside forbidden system hierarchies, files/folders directly inside `/` or bare mount parents (`/swapfile`, `/home/stray`, `/media/foo`, `/mnt/foo`), XDG document-portal paths (`/run/user/<uid>/doc/...`), and reserved BANYUX artifacts (`banyux-backup-*`, `.banyux-staging-*`, `.banyux-restore-*`, `manifest.v1.banyux`) are retained in `entries` as `SourceValidationStatus::Invalid { reason }`.
2. **Stage 2 — Destination Read + Writability Check & Source-vs-Destination Overlap Invalidation:**
   - Opens `dest_parent` with `RootRole::DestinationRead` first so source-vs-destination overlap is **always** checked even if `dest_parent` is read-only (`0o555`), then checks `faccessat(dst_fd, ".", W_OK | X_OK, AT_EACCESS)` to populate `report.dest_error` (blocking new backups on read-only destinations while keeping read-only snapshot browsing/verification/restore functional via separate `dest_list_error` in UI state).
   - Any Stage-1 `Valid` candidate `S` that equals, contains, resides inside, or shares `(st_dev, st_ino)` / `strict_ancestor_dev_inos` with `dst_root` transitions to `SourceValidationStatus::Invalid { reason }` **before** Stage 3 runs.
3. **Stage 3 — Reachability-Verified, Order-Independent `RedundantOverlap` Detection:**
   - Among remaining `Valid` candidates, folder `F` (at index `i`) covers candidate `C` (at index `j != i`) if and only if:
     - Either `(C.kind == Folder && (C.dev, C.ino) == (F.dev, F.ino) && i < j)` (deterministic tie-break preventing mutual annihilation of bind-mounted directories!), **OR**
     - `C` is a strict descendant of `F` (by `canonical_path` prefix or `C.strict_ancestor_dev_inos.contains(&(F.dev, F.ino))`) **AND `F`'s backup walker (`stream_backup_dir`) is guaranteed to reach `C`:**
       1. `C.dev == F.dev` (same device).
       2. Relative directory depth of `C` inside `F` is `<= MAX_BACKUP_DEPTH` (`32`).
       3. Every intermediate component (and `C` itself) is non-reserved, non-symlink, on `F.dev`, **not** in `mount_points` (`/proc/mounts`), and every intermediate directory between `F` and `C` passes `faccessat(AT_FDCWD, dir, R_OK | X_OK, AT_EACCESS)`.
     - *Zero Silent Data Loss Guarantee:* If `C` sits on a sub-mount inside `F`, exceeds `MAX_BACKUP_DEPTH` inside `F`, or sits behind a traverse-only `0o111` intermediate directory inside `F` that `stream_backup_dir` would skip, `F` does **not** cover `C` — `C` remains `Valid` and is backed up as its own top-level item!
   - When multiple `Valid` folders cover `C` (e.g., `/u/a`, `/u/a/b`, and `/u/a/b/c.txt` selected in any order), `C` always reports the **shallowest** covering `Valid` folder (fewest canonical path components, tie-broken by lowest index), making `covered_by` 100% order-independent.
4. **Stage 4 — Case-Folded Deterministic Collision-Safe `archive_rel_path` Allocation:**
   - Compute `key = casefold_os_str(&S.leaf_name)` (Unicode lowercase for valid UTF-8 chunks + distinct ASCII-lowercased byte framing for raw non-UTF-8 bytes) for every remaining `Valid` source `S`.
   - Seed `used_top_keys: HashSet<Vec<u8>>` with `key` for **every** `Valid` source whose occurrence count of `key` is `1` (no exceptions — e.g., a sibling folder literally named `source-01-work` or `SOURCE-01-WORK` reserves `"source-01-work"`).
   - For each `Valid` source `S` (at 1-based position `pos = entry_idx + 1` in `entries`):
     - If `count(key) == 1`: `wrapper_dir = None`, `archive_rel_path = PathBuf::from(&S.leaf_name)`, `collision_isolated = false`.
     - If `count(key) >= 2`: normalize `parent_slug` from `S.parent_canonical.file_name()` (`a-z0-9_-`, collapsed `-`/`_`, trimmed, max `20` chars, fallback `"dir"`), try `format!("source-{pos:02}-{parent_slug}")` then `-{n}` (`n = 2..=9999`) until `used_top_keys.insert(casefold_os_str(&container))` succeeds, and set `wrapper_dir = Some(OsString::from(&container))`, `archive_rel_path = PathBuf::from(&container).join(&S.leaf_name)`, `collision_isolated = true`.
   - `archive_display` is pre-sanitized via `sanitize_display_text` so bidi overrides (`\u{202E}`), C1 controls, and embedded newlines can never spoof extensions or inject lines in GTK4 widgets/modals.

### 3.2 Fail-Closed Symlink-Proof Descriptor Opening & Preview-Pinned Execution

1. **`open_canonical_dir_nofollow` & Fail-Closed `/proc/self/fd` Verification:**
   - Both `open_validated_root` and `open_validated_file_source` walk `canonical` / `parent_canonical` component-by-component from `/` using `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` (`open_canonical_dir_nofollow`), and verify `fs::read_link("/proc/self/fd/<fd>") == expected_canonical` **fail-closed** (`Err` on `read_link` failure).
   - `open_validated_file_source` opens the leaf relative to `parent_fd` via `openat(parent_fd.0, c_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)`, verifies `fstat` `S_IFREG`, verifies `(st_dev, st_ino)` matches `raw_sym` and `canon_sym` (and matches `(expected_dev, expected_ino)` when re-opening a `ConfirmedBackupSource`), verifies `/proc/self/fd/<file_fd> == file_canonical`, and clears `O_NONBLOCK`.
2. **Preview-to-Backup TOCTOU Protection (`ConfirmedBackupSource`):**
   - `SourceBackupPreview` embeds `confirmed_sources: Vec<ConfirmedBackupSource>` capturing the exact `(canonical_path, expected_kind, expected_dev, expected_ino, wrapper_dir, archive_rel_path)` approved by the user in the preview modal.
   - Clicking **Start Backup** passes `preview.confirmed_sources` (never re-reading mutable UI state or re-running `fs::canonicalize` on raw paths). If an intermediate directory is swapped to a symlink (e.g., `untrusted/sub -> ~/.ssh`) or a file is replaced after preview, `open_canonical_dir_nofollow` (`ELOOP`) or the `(expected_dev, expected_ino)` check immediately aborts the backup with `RejectedSafety` and cleans `.banyux-staging-*`.
3. **One-FD-At-A-Time `64 KiB` Streaming & Mode Masking:**
   - `execute_confirmed_backup_sources` / `execute_backup_sources` opens, streams (`64 KiB` stack/single buffer, invoking `env.mid_read_hook` and checking pre/post `fstat` `(size, mtime, mtime_nsec, ctime, ctime_nsec)`), and closes one source at a time.
   - All top-level file and folder `ManifestEntry.mode` values are masked with `& 0o777` (so `0o2755` setgid directories never trigger `ManifestError::UnsafeMode`), synthetic `source-NN-<slug>` wrapper `D` entries use `mode: 0o755`, and staged `payload/` files are chmodded via `sanitize_restored_file_mode` (stripping `+x` from staged `.desktop` files while recording `orig_mode & 0o777` in the manifest).

### 3.3 Manifest Metadata, Empty Items, Restore Durability & Stage 8 Compatibility

- **Manifest Schema (`BANYUX-BACKUP-MANIFEST-V1`):**
  - Unchanged header keys and entry grammar (`D` and `F` rows + `manifest_sha256` seal), `MAX_MANIFEST_PATH_COMPONENTS = 35`.
  - Header summary fields:
    - `1` valid source: `source_name = <leaf_name>`, `source_display = env.abbreviate_path(&canonical)`.
    - `N >= 2` valid sources: `first_short = truncate_header_utf8(&first_name, 200)` formatted BEFORE appending `format!("{first_short} + {} more ({N} sources)", N - 1)` so `"+ N more"` is never truncated away by 255-byte non-UTF-8 filenames; `source_display` joins abbreviated paths cleanly truncated via `truncate_header_utf8(..., 512)`.
- **Empty Selection vs Empty Files / Empty Folders:**
  - `valid_count == 0` or `invalid_count > 0` blocks preview and backup.
  - Empty `0 B` regular file → `1` `F` entry (`size = 0`, SHA-256 of `""`).
  - Empty `0`-child folder → `1` `D` entry (`rel_path = "<FolderName>"`, `dir_count = 1`, `file_count = 0`, `total_bytes = 0`), with `Start Backup` enabled in preview modal when `has_sufficient_space && (file_count > 0 || dir_count > 0)` and `BackupHistoryRecord.items_succeeded` falling back to `dirs_copied`/`dirs_verified`/`dirs_restored` when `files == 0 && dirs > 0`.
- **Restore & Stage 8 Compatibility:**
  - `validate_restore_target`, `preview_restore`, and `execute_restore` use `RootRole::BundleRead` and restore `1` file, `N` files, `1` folder, `N` folders, mixed snapshots, and legacy pre-Stage-8.1 snapshots identically across `SkipExisting`, `RestoreOnlyMissing`, and `RestoreIntoNewDirectory`.
  - `execute_restore` runs a final `syncfs(base_dst_fd.0)` barrier whenever `!created_dirs.is_empty()` after `finalize_created_restore_dirs` (failing with `BackupOpStatus::Failed` if `files_restored == 0` and `syncfs` fails).
  - Intra-directory case collisions (`a.txt` + `A.txt` inside a selected ext4 folder) emit a `compatibility_warnings` entry in `walk_source_preview` when `dest_parent` is FAT32/exFAT.

### 3.4 GTK4 User Interface & Worker Integration

- **Cached UI Evaluation (`refresh_all_ui` = Zero Filesystem Syscalls):**
  - `MutableState` stores `source_items: Vec<SelectedSourceItem>` (`{ raw_path: PathBuf, checked: bool }`), `selection_report: SourceSelectionReport`, `dest_list_error: Option<String>`, and `dialog_cancellable: gio::Cancellable`.
  - `evaluate_source_selection` runs ONLY when sources are added/removed/cleared, destination changes, or explicit Refresh runs — never inside `refresh_all_ui`.
- **Control Card & 3-Tab Workspace (`1280×800` & `1280×720`):**
  - Row 1 (`selectors_row.set_homogeneous(false)`): **`Add Files…`** (`FileDialog::open_multiple`), **`Add Folders…`** (`FileDialog::select_multiple_folders`), **`Remove Selected`** (removes checked items, or highlighted row when `0` checked, updated on `connect_row_selected`), **`Clear All`**, and `Destination` chooser. All source mutation buttons/checkboxes disable while `job_in_flight`.
  - Row 2: `StatusBadge` + `ProgressBar` + `status_text_lbl` + **`Preview & Back Up…`** (`valid_count >= 1 && invalid_count == 0 && dest_path.is_some() && selection_report.dest_error.is_none() && !job_in_flight`) + **`Cancel`**.
  - Tabs: `Selected Sources (N)` | `Snapshots (N)` | `History (N)` with pooled `SourceRowSlot` rows (`syncing_selection: Cell<bool>` guard preventing `RefCell` re-entrancy panics).
  - `Confirm Selective Backup` modal renders per-source archive mappings (`=== SELECTED SOURCES & ARCHIVE LAYOUT ===`, capped at 64 rows + tail summary) inside the scrolled `sample_report` `TextView` (`max_content_height(340)`) so total modal height stays `<= 560 px` at `1280×720`.
- **`BANYUX_BR_SOURCE` Multi-Path Env Hook:**
  - Splits on `'\n'` when newlines are present, or on `':'` only when `>= 2` segments exist and every non-empty segment starts with `'/'`; otherwise treats the value as a single `PathBuf` (preserving filenames containing `:`).

---

## 4. Explicit Non-Goals & Known Limitations

- **Not an OS / Partition Image Tool:** Forbidden system roots (`/`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, `/dev`, `/boot`, `/snap`, `/root`) remain strictly blocked for both files and folders.
- **Symlinks & Special Files Never Dereferenced:** Selecting a symlink or FIFO/device/socket directly marks that selection `Invalid` with an explicit error message rather than following the symlink; symlinks encountered *inside* a selected folder continue to be skipped and counted in `BackupExclusionBreakdown`.
- **Top-Level Interactive Selection Cap (`256` items):** Interactive selection caps top-level rows at `256` items to guarantee `< 25 ms` GTK4 layout responsiveness on Intel Celeron N4020; directories added via **`Add Folders…`** continue to stream up to `500,000` nested entries.
- **Whole-Snapshot Restore Granularity in MVP:** Stage 8.1 restores all entries recorded in the selected snapshot into the chosen restore target using the chosen conflict policy; cherry-picking individual sub-entries out of a multi-item snapshot during restore is deferred beyond Stage 8.1.
