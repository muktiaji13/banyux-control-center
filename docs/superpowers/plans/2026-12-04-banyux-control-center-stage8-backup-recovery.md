# Stage 8: Backup & Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a fail-safe, native GTK4 user-data Backup & Recovery module supporting folder selection, read-only source preview, atomic staged streaming backups with self-sealed SHA-256 manifests, standalone untrusted integrity verification, previewed conflict-aware restore, safe cancellation, and session operation history.

**Architecture:** Add `src/system/backup_recovery.rs` implementing a pure-Rust FIPS 180-4 streaming SHA-256 engine, percent-encoded self-sealed `BANYUX-BACKUP-MANIFEST-V1` parser/serializer, root/overlap validators, `OwnedDirFd` (`O_NOFOLLOW | O_DIRECTORY`) source scanner, `.banyux-staging-*` → `RENAME_NOREPLACE` backup engine with mid-read mutation detection, untrusted `payload/` + manifest verifier, pre-commit SHA-256-verified restore engine with 3 non-destructive conflict policies, bounded operation history, and serialized `BackupRecoveryWorker`. Replace `src/ui/pages/backup_recovery.rs` with `BackupRecoveryPage` (`gtk4::FileDialog` folder choosers, 4 honest summary cards, live progress/cancel bar, snapshot/history workspace, inspector, Backup Preview modal, and Restore Preview & Conflict Resolution modal) wired lazily into `src/ui/window.rs` with `0` periodic timers.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"` (zero new crate dependencies).

**Spec:** `docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-backup-recovery-design.md`

## Global Constraints

- `rust-version = "1.75"` (no `c"..."` literals, `LazyLock`, `is_none_or`, or post-1.75 APIs).
- `gtk4` `v4_10` API floor only (`gtk4::FileDialog` is `v4_10`; no GTK 4.12+ symbols).
- Zero new crate dependencies in `Cargo.toml`.
- Zero `.unwrap()` or `.expect()` in production Stage 8 `src/` files.
- Backup is strictly read-only on source; never follows symlinks (`O_NOFOLLOW`); skips sockets/FIFOs/devices and cross-`st_dev` mounts; flags files modified mid-backup (`UncertainModified`); stages in `.banyux-staging-*` and finalizes via `RENAME_NOREPLACE` without overwriting existing backups.
- Treat external/existing backups as untrusted input: verify `manifest_sha256` seal, schema `V1`, unique normalized relative paths, safe octal modes (`<= 0o777`), exact file sizes, streaming SHA-256 digests, and absence of unlisted `payload/` entries.
- Restore requires preview + explicit confirmation; rejects `/`, `/home`, `/root`, bare mount parents, and system directories; never deletes target dir; never overwrites existing files (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory` via `.banyux-restore-*.tmp` + pre-commit SHA-256 check + `RENAME_NOREPLACE`); strips `setuid`/`setgid`/`sticky` and group/world write bits; never executes restored files or invokes `sudo`/`pkexec`.
- Maintain non-clipped, readable layout at both `1280×800` and `1280×720` with `0` periodic timers and `< 2 MiB` worker heap delta on large files.

## Review Focus

1. **Manifest spoofing, `%2F` smuggled slashes, reverse-order collisions, unvalidated `snapshot_id`, & single-line OOM:** Enforce `MAX_MANIFEST_LINE_BYTES = 16 KiB` before newline buffering, validate `snapshot_id` (`banyux-backup-[A-Za-z0-9_-]+`), reject decoded `0x2F`/`0x00` and non-canonical `%XX` encodings, enforce strict parent-before-child `seen_dirs` ordering, reject Bidi/control chars in headers, and check `u64` overflow via `checked_add`; pinned in Task 1 tests.
2. **Intermediate parent symlink bypass (`/tmp/p -> /` → `/tmp/p/etc`), FIFO `openat` deadlock, & read-only `0o555` source dirs:** Validate both lexical and `canonicalize`d paths + pinned `OwnedDirFd` `(st_dev, st_ino)` identity, open files with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` before `fstat` (`S_IFREG`), stage dirs as `(mode & 0o755) | 0o700`, and flush staging via `syncfs` prior to sealing `manifest.v1.banyux`; pinned in Task 2 tests.
3. **Mid-backup concurrent file size/mtime mutation & disk-full (`ENOSPC`) / USB FAT32 tolerance:** Record `bytes_copied` in `ManifestEntry.size` & `total_bytes` while flagging `ModifiedDuringRead`/`UncertainModified`, tolerate `EPERM`/`EINVAL`/`EOPNOTSUPP` on non-POSIX `fchmod` and dir-FD `fsync`, pre-flag FAT32 illegal chars/`>=4 GiB` files in preview, and remove `.banyux-staging-*` on `ENOSPC` or cancel; pinned in Task 2 tests.
4. **Corrupt backup payload, sparse/hardlink disk-exhaustion DoS, & target symlink race during restore:** Enforce `target_avail_bytes >= required_bytes + 64 MiB` via `fstatvfs`, stream into `.banyux-restore-<ts>-<pid>-<seq>.tmp` verifying SHA-256 + `fdatasync` before 3-tier non-replacing commit (`renameat2(RENAME_NOREPLACE)` → `linkat`+`unlinkat` → `fstatat(ENOENT)`+`renameat`), use `PartialFailure` (`Danger`) whenever `failed_items > 0`, and block target symlinks via `O_NOFOLLOW`; pinned in Task 3 tests.
5. **`$HOME` & `$HOME/.*` (`~/.config`, `~/.ssh`, `~/.local`) dot-directory persistence & multi-stream worker epochs:** Block `SkipExisting` and `RestoreOnlyMissing` on both `$HOME` and `$HOME/.*` (`allow_in_place_policies = false`), keep separate `dest_list_epoch` / `source_preview_epoch` / `restore_preview_epoch` / `job_epoch`, always emit terminal `JobCompleted` events drained as a `Vec` (never dropping history), and ensure modals scroll cleanly at `1280×720`; pinned in Task 3 and Task 4 tests.

---

### Task 1: Streaming FIPS 180-4 SHA-256 Engine, Versioned Manifest Schema & Untrusted Validator

**Files:**
- Create: `src/system/backup_recovery.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Produces:
  - `pub struct Sha256` (`new()`, `update(&mut self, &[u8])`, `finalize(self) -> [u8; 32]`, `finalize_hex(self) -> String`)
  - `pub enum SnapshotConsistency { Exact, UncertainModified }`
  - `pub enum FileConsistency { Exact, ModifiedDuringRead }`
  - `pub enum IntegrityStatus { Verified, Failed, Incomplete, Unsupported, Unchecked }`
  - `pub enum ManifestEntryKind { Directory, RegularFile }`
  - `pub struct ManifestEntry`, `pub struct BackupManifest`
  - `pub enum ManifestError { UnsupportedVersion(String), Incomplete(String), ChecksumMismatch, Malformed(String), UnsafePath(String), DuplicatePath(String), UnsafeMode(u32), InconsistentTotals(String) }`
  - `pub fn encode_manifest_rel_path(path: &Path) -> Result<String, ManifestError>`
  - `pub fn decode_manifest_rel_path(encoded: &str) -> Result<PathBuf, ManifestError>`
  - `pub fn write_manifest_v1<W: std::io::Write>(manifest: &BackupManifest, writer: W) -> Result<(), ManifestError>`
  - `pub fn serialize_manifest_v1(manifest: &BackupManifest) -> Result<Vec<u8>, ManifestError>`
  - `pub fn parse_and_validate_manifest_reader<R: Read>(reader: R) -> Result<BackupManifest, ManifestError>`

- [ ] **Step 1: Write failing unit tests in `src/system/backup_recovery.rs` (RED)**
  Cover:
  1. Official NIST FIPS 180-4 SHA-256 test vectors (`""`, `"abc"`, 448-bit `"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"`, `55`/`56`/`63`/`64`/`65`-byte padding boundaries, and `1,000,000` `'a'`s across odd chunk splits) AND cross-verification against `gtk4::glib::Checksum::new(gtk4::glib::ChecksumType::Sha256)`.
  2. Lossless canonical `encode_manifest_rel_path` / `decode_manifest_rel_path` for spaces, Unicode, `%`, `\t`, and `\n` in filenames, plus rejection of `/abs`, `../escape`, `%2F` smuggled slash, `%00`, non-canonical `%41` / `%2ebanyux-staging`, `./cur`, `back\slash`, empty segments `a//b`, trailing `/`, `.banyux-staging-x`, and NUL bytes.
  3. `serialize_manifest_v1` → `parse_and_validate_manifest_reader` round-trip (including pre-1970 negative `mtime_secs`), plus rejection of: `>16 KiB` newline-less single-line OOM input, invalid `snapshot_id` (`x/../../evil`), Bidi/control chars in headers, unknown `BANYUX-BACKUP-MANIFEST-V2` (`ManifestError::UnsupportedVersion`), truncated manifest (`ManifestError::Incomplete`), 1-bit tampered body (`ManifestError::ChecksumMismatch`), duplicate paths, reverse-order `F a/b` then `F a` or missing parent `D a` before `F a/b`, `04755` / `02755` / `01777` mode bits (`ManifestError::UnsafeMode`), mismatched `file_count` / `total_bytes` / `u64::MAX` overflow (`ManifestError::InconsistentTotals`), and `consistency == exact` when an entry has `ModifiedDuringRead`.

- [ ] **Step 2: Run `cargo test --offline --lib system::backup_recovery::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `Sha256`, path encoding/validation, and `BANYUX-BACKUP-MANIFEST-V1` serializer/validator in `src/system/backup_recovery.rs`**

- [ ] **Step 4: Run `cargo test --offline --lib system::backup_recovery::tests` and `cargo clippy --offline --all-targets -- -D warnings` to verify GREEN, then commit**
  Expected: PASS with zero warnings.

---

### Task 2: Root/Overlap Guards, Safe Source Scanner, Atomic Staged Backup & Standalone Verifier

**Files:**
- Modify: `src/system/backup_recovery.rs`

**Interfaces:**
- Consumes: Task 1 `Sha256`, `BackupManifest`, `ManifestEntry`, `IntegrityStatus`, `SnapshotConsistency`
- Produces:
  - `pub struct BackupEnvConfig` (configurable forbidden/home/mount overrides & optional `max_write_bytes_for_test` fault injector for deterministic `ENOSPC` testing; `live_default()` in production)
  - `pub struct BackupExclusionBreakdown`, `pub struct BackupPreviewItem`, `pub struct SourceBackupPreview`
  - `pub struct BackupSnapshotSummary`, `pub struct VerificationReport`, `pub struct BackupRunOutcome`
  - `pub enum BackupOpStatus { Completed, CompletedWithWarnings, PartialFailure, Cancelled, Failed, RejectedSafety }`
  - `pub enum BackupProgressPhase { ScanningSource, BackingUp, Verifying, PreviewingRestore, Restoring }`
  - `pub struct BackupProgressInfo`
  - `pub fn validate_source_and_destination(source: &Path, dest_parent: &Path, env: &BackupEnvConfig) -> Result<(), String>`
  - `pub fn preview_backup_source(source: &Path, dest_parent: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> Result<Option<SourceBackupPreview>, String>`
  - `pub fn execute_backup(source: &Path, dest_parent: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> BackupRunOutcome`
  - `pub fn list_destination_backups(dest_parent: &Path, env: &BackupEnvConfig) -> Result<(u64, Vec<BackupSnapshotSummary>), String>`
  - `pub fn verify_backup_bundle(bundle_dir: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> VerificationReport`

- [ ] **Step 1: Write failing unit tests in `src/system/backup_recovery.rs` (RED)**
  Cover:
  1. Root & overlap guards: rejects `/`, `/etc`, `/proc`, `/home` as source/dest (including intermediate parent-symlink bypasses like `/tmp/p -> /` → `/tmp/p/etc` via canonical + pinned `OwnedDirFd` checks), rejects `source == dest`, rejects `dest = source/backups` (bidirectional `(st_dev, st_ino)` ancestor check), and rejects symlinked `source` or `dest`.
  2. Source preview & exclusions: counts regular files & dirs accurately (per-entry logical `st_size` without hardlink deduplication), skips symlinks (preserving external targets untouched), skips FIFOs (`mkfifo` without hanging via `O_NONBLOCK`), skips cross-`st_dev` / bind-mount cycles (`active_ancestors`), records `chmod 0o000` unreadable subdir in `permission_denied` without aborting, handles read-only `0o555` source dirs cleanly in staging, and respects `AtomicBool` cancellation.
  3. Atomic staged backup & failure/cancel safety: creates `banyux-backup-*` with sealed `manifest.v1.banyux` + `payload/` flushed via `syncfs`; never modifies source files/permissions; detects mid-backup file growth/mutation (recording `bytes_copied` in `ManifestEntry.size` + `SnapshotConsistency::UncertainModified` & `CompletedWithWarnings` so verification still succeeds); cleans up `.banyux-staging-*` on `cancel` or simulated `ENOSPC` (`max_write_bytes_for_test`) leaving `0` valid backups reported by `list_destination_backups` (which also ignores unrelated non-BANYUX folders); retries `seq4` on same-second `RENAME_NOREPLACE` collision and never overwrites existing backup directories.
  4. Standalone `verify_backup_bundle`: returns `Verified` on intact bundle, `Incomplete` on `.banyux-staging-*` or missing manifest, `Unsupported` on `V2` header, and `Failed` on: 1-byte payload corruption (checksum mismatch), size mismatch, missing declared file, symlink or FIFO planted in `payload/`, or extra unmanifested file injected into `payload/`.

- [ ] **Step 2: Run `cargo test --offline --lib system::backup_recovery::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `OwnedDirFd` source preview scanner, staged streaming `execute_backup`, `list_destination_backups`, and `verify_backup_bundle`**

- [ ] **Step 4: Run `cargo test --offline --lib system::backup_recovery::tests` and `cargo clippy --offline --all-targets -- -D warnings` to verify GREEN, then commit**
  Expected: PASS with zero warnings.

---

### Task 3: Restore Conflict Preview, Safe Descriptor-Pinned Restore Engine, History & `BackupRecoveryWorker`

**Files:**
- Modify: `src/system/backup_recovery.rs`

**Interfaces:**
- Consumes: Task 1 & Task 2 types and manifest/verification helpers
- Produces:
  - `pub enum RestoreConflictPolicy { SkipExisting, RestoreOnlyMissing, RestoreIntoNewDirectory }`
  - `pub struct RestoreConflictItem`, `pub struct RestorePreview`
  - `pub struct RestoreRunOutcome`, `pub struct BackupHistoryRecord`, `pub enum OperationKind { Backup, Verify, Restore }`
  - `pub fn validate_restore_target(bundle_dir: &Path, target_dir: &Path, policy: RestoreConflictPolicy, env: &BackupEnvConfig) -> Result<(), String>`
  - `pub fn preview_restore(bundle_dir: &Path, target_dir: &Path, env: &BackupEnvConfig, cancel: Option<&AtomicBool>) -> Result<Option<RestorePreview>, String>`
  - `pub fn execute_restore(bundle_dir: &Path, target_dir: &Path, policy: RestoreConflictPolicy, env: &BackupEnvConfig, cancel: Option<&AtomicBool>, on_progress: Option<&dyn Fn(BackupProgressInfo)>) -> RestoreRunOutcome`
  - `pub enum BackupWorkerEvent` & `pub struct BackupRecoveryWorker` (`request_destination_refresh`, `request_source_preview`, `request_restore_preview`, `request_backup`, `request_verify`, `request_restore`, `cancel_active`, `shutdown`, `has_job_in_flight`, `is_worker_spawned`)

- [ ] **Step 1: Write failing unit tests in `src/system/backup_recovery.rs` (RED)**
  Cover:
  1. Target, free-space & policy guards: rejects `/`, `/home`, `/root`, `/etc`, `/usr`, `/var`, intermediate parent-symlink escapes, symlinked `target_dir`, bidirectional `target_dir`/`bundle_dir` overlap, insufficient `statvfs` free space (`< required + 64 MiB`), and blocks `SkipExisting` / `RestoreOnlyMissing` on both `$HOME` and `$HOME/.*` dot-directories (`~/.config`, `~/.ssh`, `~/.local`) while allowing `RestoreIntoNewDirectory` and `$HOME/Restored`.
  2. `preview_restore` & all 3 `RestoreConflictPolicy` behaviors: traverses `target_dir` via `OwnedDirFd` + `fstatat(AT_SYMLINK_NOFOLLOW)` (catching broken symlinks and counting descendants under blocked dirs); `SkipExisting` restores missing files, preserves existing files byte-for-byte, and reports `CompletedWithWarnings` with skipped conflict paths; `RestoreOnlyMissing` restores only missing files cleanly while keeping existing files untouched; `RestoreIntoNewDirectory` creates a fresh `<target_dir>/restored-<snapshot_id>` subfolder with `0` conflicts and `100%` restored files.
  3. Adversarial restore safety:
     - Corrupt payload file (SHA-256 mismatch) fails pre-commit check, unlinks `.banyux-restore-*.tmp`, reports `PartialFailure` (`failed_items > 0`), and leaves **zero** corrupt or partial file at target path!
     - Symlink planted inside `target_dir` (`target/notes -> outside_dir`) is blocked by `openat(..., O_NOFOLLOW)` (`ELOOP`) with zero files written to `outside_dir`!
     - Dangerous permissions (`0o777` world-writable file/dir and `+x` `.desktop` launcher) are sanitized (`0o755`/`0o644`, zero `setuid`/`setgid`/`0o022`), and no script/binary is executed.
     - Mid-restore cancellation & simulated `ENOSPC` clean up `.banyux-restore-*.tmp`, preserve pre-existing files untouched, and report accurate partial counts.
  4. Large file (`16 MiB`) + many-file (`1,200` files) streaming round-trip (backup → verify → restore byte-for-byte), multi-epoch `BackupRecoveryWorker` (`dest_list_epoch`, `source_preview_epoch`, `restore_preview_epoch`, `job_epoch`) always emitting terminal `JobCompleted` events, `shutdown()` join, and static check for zero `.unwrap(` / `.expect(` in both `src/system/backup_recovery.rs` and `src/ui/pages/backup_recovery.rs`.

- [ ] **Step 2: Run `cargo test --offline --lib system::backup_recovery::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `preview_restore`, `execute_restore`, `BackupHistoryRecord`, and `BackupRecoveryWorker`**

- [ ] **Step 4: Run `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings` to verify GREEN, then commit**
  Expected: PASS with zero warnings.

---

### Task 4: Native GTK4 `BackupRecoveryPage`, Modals, Honest Dashboard Copy & Shell Lifecycle

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/backup_recovery.rs`
- Modify: `src/ui/pages/dashboard.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`

**Interfaces:**
- Consumes: Tasks 1–3 `src/system/backup_recovery.rs` public types and `BackupRecoveryWorker`
- Produces:
  - `pub struct BackupRecoveryPage` in `src/ui/pages/backup_recovery.rs`
  - Lazy `PageId::BackupRecovery` construction, `DRAIN_HANDLERS` event coalescing, navigation preview-cancel, and `shutdown()` cleanup in `src/ui/window.rs`

- [ ] **Step 1: Add Stage 8 GTK4 UI, modal, conflict-dialog, stale-epoch, and lifecycle tests in `tests/gtk_lifecycle.rs` (RED)**
  Verify:
  1. `BackupRecoveryPage` renders honest empty/populated summary cards, source/destination selectors, live progress bar + `Cancel` sensitivity, segmented `Snapshots in Destination` / `Operation History` views, and inspector details (`Verified`, `Failed`, `Incomplete`, `Unsupported`, `Unchecked`).
  2. Safety gating & modal realization: no one-click backup or one-click restore; clicking `Preview & Back Up…` opens transient Backup Preview modal without starting backup until confirmed; clicking `Restore Snapshot…` opens Restore Preview & Conflict Resolution modal with all 3 conflict policy choices (`Skip existing files`, `Restore only missing files`, `Restore into a new directory`) without restoring until confirmed; `Verify Integrity` dispatches non-destructive verification; diagnostics modal realizes cleanly.
  3. Realized `1280×800` and `1280×720` window UI updates complete in `< 25 ms` with zero widget churn, and stale preview epochs are ignored after source/destination changes.
  4. `BanyuxShell` keeps `active_timer_count() == 0` on `PageId::BackupRecovery`, exits worker threads when idle (`!is_backup_recovery_worker_spawned()`), cleans up on `shutdown()` and `drop` (`weak_stack.upgrade().is_none()`), and passes all Stage 0–7 regression checks.

- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `BackupRecoveryPage`, modals (`Backup Preview`, `Restore Preview & Conflict Dialog`, `Diagnostics`), `.br-*` CSS rules, `Dashboard` Quick Access honest subtitle, and `BanyuxShell` integration**

- [ ] **Step 4: Run full verification suite (`cargo fmt --check`, `cargo clippy --offline --all-targets -- -D warnings`, `xvfb-run -a cargo test --offline`, `cargo build --offline --release`) and commit**
  Expected: All PASS with zero warnings.
