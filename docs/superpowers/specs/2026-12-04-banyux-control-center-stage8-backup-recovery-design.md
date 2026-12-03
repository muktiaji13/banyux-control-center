# BANYUX Control Center (Stage 8: Backup & Recovery) — Technical Specification

**Date:** 2026-12-04  
**Branch:** `feat/stage-0-1-dashboard`  
**Baseline Commit:** `4398747`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** Ubuntu 24.04 LTS / BANYUX OS (`gtk4 = 0.9` with `v4_10` API floor, Rust `edition = "2021"`, `rust-version = "1.75"`)  
**Target Hardware:** Intel Celeron N4020 dual-core, Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD  
**Scope:** Stage 8 (`Backup & Recovery` module) — stop completely after Stage 8 and wait for explicit approval before Stage 9.

---

## 1. Intent, Product Scope, Non-Goals & Anti-Goals

### 1.1 Intent
Deliver a transparent, fail-safe, native GTK4 **user-data Backup & Recovery** module for Ubuntu 24.04 LTS / BANYUX OS that lets users select a source directory and a backup destination directory, preview backup contents and exclusions before writing, create streaming SHA-256–manifested snapshot bundles staged atomically on disk, independently verify snapshot integrity without restoring, preview restore conflicts against a user-chosen target directory, and restore safely under an explicit non-destructive conflict policy with full operation history and cancellation support.

### 1.2 User Stories & Acceptance Criteria

| ID | User Story | Acceptance Criteria |
| :--- | :--- | :--- |
| **US-1: Select & Preview Backup** | As a user, I want to pick a source folder and backup destination via GTK4 folder choosers and preview exact file counts, estimated size, free space, and excluded items before starting a backup. | Source and destination can be chosen via `gtk4::FileDialog::select_folder`; overlapping, identical, or forbidden system paths are rejected; read-only source preview scan reports regular file count, directory count, total bytes, destination `statvfs` free bytes, and itemized exclusions (symlinks, sockets/FIFOs/devices, cross-mount subtrees, permission-denied items) with bounded sample previews. |
| **US-2: Atomic Streaming Backup** | As a user, I want backups to stream safely without modifying my source files, exhausting RAM on multi-GB files, or leaving half-written backups marked as valid if interrupted. | Source is opened strictly read-only (`O_RDONLY \| O_NOFOLLOW`); payload is streamed in `64 KiB` buffers into `.banyux-staging-<ts>-<pid>-<seq>/` with `O_CREAT \| O_EXCL \| O_NOFOLLOW`; concurrent mid-backup file mutations are detected via pre/post `fstat` and flagged honestly (`UncertainModified`); `manifest.v1.banyux` is sealed with its own SHA-256 and `fsync`ed; bundle finalizes via `RENAME_NOREPLACE` without overwriting existing backups; cancelled or failed runs remove their staging dir and are never marked valid. |
| **US-3: Standalone Integrity Verification** | As a user, I want to verify an existing backup's integrity without restoring it, even if the backup came from an external USB drive or was corrupted on disk. | Treats both `manifest.v1.banyux` and `payload/` as untrusted input; validates schema version, `manifest_sha256` seal, path normalization, duplicate-free entries, safe octal modes, header totals, `O_NOFOLLOW` payload file types/sizes/SHA-256 digests, and walks `payload/` to flag any unexpected unlisted files or symlinks; reports honest `IntegrityStatus`: `Verified`, `Failed`, `Incomplete`, or `Unsupported`. |
| **US-4: Safe Previewed Restore & Conflict Resolution** | As a user, I want to preview conflicts before restoring to a chosen directory and choose a clear non-destructive conflict policy without risking existing files. | Rejects `/`, `/home`, `/root`, bare mount roots, and system directories as direct restore targets; compares validated snapshot entries against target directory off-thread; presents conflicts and requires explicit confirmation under one of 3 policies: `SkipExisting`, `RestoreOnlyMissing`, or `RestoreIntoNewDirectory` (no mass-overwrite in MVP); verifies each payload file's SHA-256 while streaming into `.banyux-restore-*.tmp` before `RENAME_NOREPLACE` commit; strips `setuid`/`setgid`/`sticky` and group/world write bits; never executes restored files or invokes `sudo`/`pkexec`. |
| **US-5: Progress, Cancellation & Operation History** | As a user, I want accurate progress, safe cancellation, and detailed session history including partial failures. | Coalesced off-thread progress updates (`<= 12.5 Hz`) drive a real byte/file progress bar without blocking GTK; `Cancel` cleanly aborts previews, verifications, staged backups (cleaning staging), and restores (unlinking only the in-flight `.tmp` file while preserving existing and already-committed files); bounded operation history (`MAX_HISTORY_RECORDS = 30`) records `Backup`, `Verify`, and `Restore` outcomes with succeeded/skipped/failed counts and error diagnostics. |

### 1.3 Non-Goals & Anti-Goals
- **Not a Full-System or Bare-Metal Snapshot Tool:** Never claim to roll back the OS kernel, `/usr`, `/etc`, bootloader, or APT packages (Stitch's placeholder copy `"Configure system snapshots & restore points"` on `Dashboard` Quick Access is updated to `"Back up, verify, and restore user folders safely"`).
- **No Cloud Sync, Remote Protocols, Daemons, or Background Schedulers:** MVP operates strictly on local and mounted filesystems (NVMe, SATA HDD, USB drives under `/media` or `/run/media/<user>`) on explicit user action, with `0` background daemons and `0` periodic timers.
- **No Mass Overwrite, One-Click Restore, or One-Click Backup Deletion:** Existing user files and existing finalized backup bundles are never overwritten or deleted automatically.

---

## 2. Approaches Considered

1. **Approach A — Descriptor-Pinned Snapshot Bundle Directory (`banyux-backup-<ts>-<id>/`) with Staging-to-`RENAME_NOREPLACE` + Self-Sealed `manifest.v1.banyux` + Pure-Rust Streaming FIPS 180-4 SHA-256 (Selected):**
   - Stores each backup as an immutable-by-convention bundle directory containing `manifest.v1.banyux` and `payload/`, staged in `.banyux-staging-.../` on the destination filesystem and atomically renamed into place via `RENAME_NOREPLACE`.
   - Implements standard FIPS PUB 180-4 SHA-256 in ~130 lines of safe, zero-`unsafe` Rust (verified against official NIST vectors and cross-checked against `gtk4::glib::Checksum` in tests), keeping `Cargo.toml` at **zero new dependencies** and keeping the backend 100% UI-independent.
   - *Trade-offs:* Uses one inode per backed-up file on the destination filesystem rather than a single archive blob, but enables `O(1)`-RAM streaming, selective missing-file restore without scanning a multi-GB tarball, zero USTAR/PAX header parsing attack surface, and direct emergency readability on any Linux file manager.
2. **Approach B — Single-File USTAR/PAX Archive Container:**
   - *Rejected:* Requires complex PAX extended header generation/parsing for paths `> 100` bytes and sizes `> 8 GiB`, forces sequential multi-GB scans for selective restores, and carries classic tar path/link extraction pitfalls without adding compression or deduplication value under zero-dependency constraints.
3. **Approach C — Subprocess Wrapper Around `tar` / `rsync` / `sha256sum`:**
   - *Rejected:* Violates project zero-shell discipline, weakens descriptor-pinned `O_NOFOLLOW` guarantees, complicates per-file cancellation and partial-failure accounting, and couples behavior to external CLI locale/output formatting.

---

## 3. Hard Engineering & Platform Constraints

- **Toolchain & Dependencies:** `edition = "2021"`, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"` — **zero new crates**.
- **Error Discipline:** **Zero `.unwrap()` or `.expect()`** in production Stage 8 code (`src/system/backup_recovery.rs` and `src/ui/pages/backup_recovery.rs`).
- **Bounded Memory:** Streaming `64 KiB` (`65_536 B`) I/O buffer reused across file operations; manifest size capped at `MAX_MANIFEST_BYTES = 64 MiB` and `MAX_MANIFEST_ENTRIES = 250_000`; preview sample lists capped at `MAX_PREVIEW_FILES = 64` and `MAX_PREVIEW_EXCLUSIONS = 32` (`MAX_DIAGNOSTIC_ERRORS = 64`). Peak worker heap delta during a `64+ MiB` large-file backup must remain `< 2 MiB`.
- **Stage 0–7 Isolation:** Zero shared mutable state with `SystemCare` or Stages 1–6; `0` periodic timers on `PageId::BackupRecovery`; lazy page construction in `BanyuxShell`; clean layout at both `1280×800` and `1280×720`.

---

## 4. Backup Scope, Exclusion Policy & Path Guards

### 4.1 Forbidden, Canonical & Overlapping Root Validation
Because `lstat(path)` and `open(path, O_NOFOLLOW)` only inspect the final path component while following parent symlinks, every root validator (`validate_backup_source_root`, `validate_backup_destination_root`, `validate_restore_target_root`) enforces a **dual lexical + canonical + pinned-FD** check:
1. Require `symlink_metadata(path)` to be `S_IFDIR` (never `S_IFLNK`), resolve `canonical = fs::canonicalize(path)`, check forbidden prefixes against **both** raw `path` and `canonical` (with explicit diagnostic if a `/run/user/<uid>/doc` XDG document-portal FUSE path is encountered), open `OwnedDirFd` (`O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`), and verify `fstat(fd)` `(st_dev, st_ino) == stat(canonical)` `(st_dev, st_ino)` before passing that pinned `OwnedDirFd` into traversal.
2. **Source Root:** Rejects `/` and virtual/system hierarchies (`/proc`, `/sys`, `/dev`, `/boot`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/var`, `/snap`, `/root`, and `/run` except `/run/media/<uid_or_user>/...`).
3. **Backup Destination Parent:** Must be a writable directory; rejects `/`, `/home`, `/root`, `/media`, `/mnt`, `/run/media` bare mount parents, and all system prefixes above.
4. **Overlap & Cycle Prevention:** Walks `(st_dev, st_ino)` ancestor chains of both `source` and `destination` (bidirectional): rejects identical `(st_dev, st_ino)`, `destination` inside `source`, `source` inside an active `.banyux-staging-*` dir, and bind-mount cycles (`active_ancestors: HashSet<(u64, u64)>` + `statx(STATX_MNT_ID)` when supported by kernel, falling back to `st_dev`). `preview_backup_source` sums logical `st_size` per directory entry without hardlink deduplication (matching `execute_backup` byte-for-byte) and pre-flags FAT32/exFAT filename character (`[<>:"\\|?*]`, trailing dot/space) or FAT32 `>= 4 GiB` file limits via `fstatfs` (`MSDOS_SUPER_MAGIC` / `EXFAT_SUPER_MAGIC`).
5. **Restore Target Root:** Rejects `/`, `/home`, `/root`, `/media`, `/mnt`, `/run/media` bare mount parents, all system hierarchies, and bidirectional `(st_dev, st_ino)` overlap with `bundle_dir`. Whenever canonical `target` equals `$HOME` **or** lies inside any hidden dot-directory directly under `$HOME` (`$HOME/.*`, e.g. `~/.config`, `~/.local`, `~/.ssh`, `~/.gnupg`), in-place policies (`SkipExisting`, `RestoreOnlyMissing`) are blocked (`allow_in_place_policies = false`) and only `RestoreIntoNewDirectory` (or selecting a non-dot subfolder like `~/Restored`) is permitted, defeating `0644` `~/.config/autostart/*.desktop`, `~/.config/systemd/user/*`, and `~/.bashrc` persistence injection.

### 4.2 Source Traversal & Exclusion Policy
Source scanning and backup traversal descend up to `MAX_BACKUP_DEPTH = 32` using `O_NOFOLLOW`:
- **Included:** Regular files (`S_IFREG`) and directories (`S_IFDIR`) on the same `st_dev` as `source_root`.
- **Excluded (recorded in `BackupExclusionBreakdown` + bounded sample list, never followed/copied):**
  1. `SymlinkSkipped` — any `S_IFLNK` file or directory.
  2. `CrossMountSkipped` — any entry where `st_dev != source_root_dev` (mount points / FUSE portals).
  3. `SpecialFileSkipped` — sockets (`S_IFSOCK`), FIFOs (`S_IFIFO`), block/char devices (`S_IFBLK`, `S_IFCHR`).
  4. `ReservedArtifactSkipped` — `.banyux-staging-*` or `.banyux-restore-*` temporary artifacts.
  5. `PermissionDenied` — unreadable directories or files (`EACCES` / `EPERM`), recorded as partial exclusions/warnings rather than silent omissions.
  6. `DepthLimitSkipped` — entries exceeding `MAX_BACKUP_DEPTH`.

---

## 5. Snapshot Bundle Layout & Versioned Manifest Format

### 5.1 Bundle Directory Structure
Inside `<destination_parent>/`:
- In-flight staging (never valid): `.banyux-staging-<YYYYMMDD-HHMMSS>-<pid>-<seq>/` (mode `0o700`)
- Finalized snapshot bundle: `banyux-backup-<YYYYMMDD-HHMMSS>-<seq4>/` (mode `0o755` & user umask, committed via `RENAME_NOREPLACE`)
  - `manifest.v1.banyux` — Versioned, self-sealed UTF-8 manifest
  - `payload/` — Backed-up directory & regular-file tree

### 5.2 `manifest.v1.banyux` Specification

```text
BANYUX-BACKUP-MANIFEST-V1
snapshot_id	banyux-backup-20261204-043012-0001
created_unix_secs	1796333412
created_display	2026-12-04 04:30:12
app_version	0.1.0
source_name	Documents
source_display	~/Documents
consistency	exact
dir_count	2
file_count	3
total_bytes	1052672
excluded_count	1
---ENTRIES---
D	0755	0	1796300000	projects
F	0644	1048576	1796312345	<64-lowercase-hex-sha256>	exact	projects/spec.pdf
---END-ENTRIES---
manifest_sha256	<64-lowercase-hex-sha256-of-all-bytes-up-to-and-including----END-ENTRIES---\n>
```

#### Canonical Path Encoding & Untrusted Manifest Validation Rules
1. **Lossless, Canonical Byte-Safe Relative Path Encoding (`encode_rel_path` / `decode_rel_path`):**
   - Path components are separated by literal `/`. Within each component, `%`, `/`, `\`, control bytes `0x00..=0x1F` / `0x7F`, and non-UTF8 bytes are percent-encoded as uppercase `%[0-9A-F]{2}`.
   - `decode_rel_path` rejects empty strings, leading/trailing `/`, and `//`; splits on `/`; percent-decodes each segment into raw bytes; **rejects any decoded segment containing `0x2F` (`/`) or `0x00` (`\0`)**, empty segments, `.`, `..`, `.banyux-*` prefixes, or `len > 255`; and enforces canonical round-trip `encode_rel_path(&decoded) == Ok(encoded)` so `%2f`, `%2ebanyux`, or redundant `%41` encodings are rejected outright.
2. **Strict Untrusted Validation (`parse_and_validate_manifest_reader`):**
   - Checks `fstat.st_size <= MAX_MANIFEST_BYTES` (`64 MiB`), wraps reader in `.take(MAX_MANIFEST_BYTES + 1)`, and reads lines through a bounded helper enforcing **`MAX_MANIFEST_LINE_BYTES = 16_384` (`16 KiB`)** per line (preventing single-line newline-less OOM attacks), with `MAX_MANIFEST_ENTRIES = 250,000`. Serialization streams via `write_manifest_v1<W: Write>` through a `Sha256` tee writer without allocating a `64 MiB` `Vec<u8>`.
   - Validates `snapshot_id` strictly (`banyux-backup-` prefix, ASCII `[a-zA-Z0-9_-]` only, length `15..=80`), rejects control characters and Unicode Bidi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`) in header metadata strings (`<= 512` B), and stores signed `mtime_secs: i64` (`-2_208_988_800..=253_402_300_799`) for pre-1970 compatibility.
   - First line `BANYUX-BACKUP-MANIFEST-V<N>` with `N != 1` returns `UnsupportedVersion` → `IntegrityStatus::Unsupported`; missing `---END-ENTRIES---` or `manifest_sha256` returns `Incomplete` → `IntegrityStatus::Incomplete`; seal mismatch returns `ChecksumMismatch` → `IntegrityStatus::Failed`.
   - Enforces **strict parent-before-child directory declaration** (`seen_all: HashSet<PathBuf>` + `seen_dirs: HashSet<PathBuf>`): every entry must be unique, and any entry with a non-empty `parent()` requires `seen_dirs.contains(parent)`, closing reverse-order `F`/`D` collisions and unmanifested parent directories in `O(1)` per entry.
   - Rejects octal modes outside `0o000..=0o777`, verifies `dir_count`, `file_count`, and `checked_add` sum of `F` sizes (`bytes_copied`) equal `total_bytes`, and rejects `consistency == exact` if any `F` entry is `modified`.

---

## 6. Backup, Integrity Verification & Restore Semantics

### 6.1 Backup Execution (`execute_backup`)
1. Validates `source_root`, `destination_parent`, bidirectional non-overlap, and `statvfs` free space (`avail_bytes >= preview_bytes + 64 MiB` headroom when pre-known, plus runtime `ENOSPC` handling).
2. Opens pinned `source_root` and `destination_parent` `OwnedDirFd`s (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`).
3. Creates `.banyux-staging-<ts>-<pid>-<seq>/` and `payload/` via `mkdirat` (`0o700`). Staging subdirectories are always created with `(src_mode & 0o755) | 0o700` (recording original `src_mode & 0o777` in the manifest `D` row) so read-only `0o555` source directories remain writable during staging and removable on cleanup.
4. Streams directories (always parent-before-child) and regular files in deterministic sorted order:
   - Checks `fstatat(..., AT_SYMLINK_NOFOLLOW)` first (skipping symlinks/FIFOs/devices/mounts), then opens each source file via `openat(src_dir_fd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)` (preventing kernel FIFO deadlocks if raced!), verifies `fstat` is `S_IFREG` on `source_root_dev`, and clears `O_NONBLOCK` via `fcntl`. Transient source `ENOENT`/`EACCES` at `openat` is recorded as a skipped warning rather than aborting the backup.
   - Creates destination payload file via `openat(dst_dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)`, streams in `64 KiB` chunks while updating `Sha256` (using `u128` bit-length math) and checking `cancel`, and best-effort applies `fchmod` (tolerating `EPERM | EOPNOTSUPP | EINVAL` on FAT32/exFAT USB drives).
   - Re-`fstat`s `src_fd` (`post_stat`): `ManifestEntry.size` and header `total_bytes` **always record `bytes_copied`** (matching stored `payload/` bytes and `sha256`); if `bytes_copied != pre_stat.st_size` or `(post_stat.st_size, post_stat.st_mtime, post_stat.st_mtime_nsec)` changed, marks `FileConsistency::ModifiedDuringRead` and header `SnapshotConsistency::UncertainModified`.
5. Flushes all staged `payload/*` data & metadata in one batch via `libc::syncfs(staging_dir_fd)` (avoiding `N`-file `fsync` storms on SATA HDDs and USB flash drives while checking writeback `EIO`/`ENOSPC`), streams `manifest.v1.banyux.tmp`, `fsync`s `manifest_tmp_fd`, renames to `manifest.v1.banyux`, best-effort `fsync`s `staging_dir_fd` (tolerating `EINVAL | EBADF | EOPNOTSUPP` on non-POSIX mounts), and commits `.banyux-staging-...` → `banyux-backup-<YYYYMMDD-HHMMSS>-<seq4>` via `RENAME_NOREPLACE` (if `EEXIST` occurs on same-second collision, increments `seq4`, re-writes/seals `manifest.v1.banyux`, and retries up to 16 times). Once the final rename begins, `cancel` is ignored so terminal status always matches disk truth.
6. On error or `cancel` prior to final rename: recursively unlinks `.banyux-staging-...` via `OwnedDirFd` (`fchmod(..., 0o700)` on `EACCES`). `list_destination_backups` inspects only `banyux-backup-*` directories (or dirs containing `manifest.v1.banyux*`), ignoring unrelated user folders (`Photos/`) and `.banyux-staging-*` (reporting `orphan_staging_count` separately).

### 6.2 Standalone Integrity Verification (`verify_backup_bundle`)
1. Inspects `<bundle_dir>` (`O_NOFOLLOW`): if folder name starts with `.banyux-staging-` or `manifest.v1.banyux` is absent while `.tmp` or partial `payload/` exists → `IntegrityStatus::Incomplete`.
2. Parses and validates `manifest.v1.banyux` (`Unsupported` vs `Incomplete` vs `Failed`).
3. Opens `payload/` (`O_NOFOLLOW | O_DIRECTORY`):
   - Verifies every declared `D` entry is an `O_NOFOLLOW` directory on `payload_dev`.
   - Verifies every declared `F` entry via `fstatat(AT_SYMLINK_NOFOLLOW)` + `openat(..., O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)` + `fstat` (`S_IFREG`, `st_size == entry.size`), then streams `64 KiB` chunks verifying `SHA-256 == entry.sha256` and checking `cancel`.
   - Walks `payload/` (`O_NOFOLLOW`, bounded by `MAX_BACKUP_DEPTH + 1`, `cancel`, and early-exit diagnostic cap) to verify **zero unlisted files, directories, symlinks, or special files** exist outside the manifest's entry set.
4. Returns `VerificationReport` with `IntegrityStatus` (`Verified`, `Failed`, `Incomplete`, `Unsupported`), `files_verified`, `bytes_verified`, `snapshot_consistency`, and bounded sanitized `issues: Vec<String>`.

### 6.3 Restore Preview, Conflict Resolution & Safe Restore Engine (`preview_restore`, `execute_restore`)

#### Explicit Conflict Policies (`RestoreConflictPolicy`) & Outcome Statuses (`BackupOpStatus`)
- Policies: `SkipExisting`, `RestoreOnlyMissing`, and `RestoreIntoNewDirectory` (`<target_root>/restored-<validated_snapshot_id>/`, verified single `Component::Normal`).
- Statuses distinguish data/I/O failures from benign conflict skips: `Completed`, `CompletedWithWarnings` (`failed_items == 0` with conflict skips, source exclusions, or `UncertainModified`), `PartialFailure` (`failed_items > 0` alongside some restored/copied items, rendered `Danger`), `Cancelled`, `Failed`, and `RejectedSafety`.

#### Restore Preview & Execution Safety Invariants
1. `preview_restore` traverses `target_root` strictly via `OwnedDirFd` (`O_NOFOLLOW`) + `fstatat(..., AT_SYMLINK_NOFOLLOW)` (catching broken symlinks without probing symlink targets), computes `bytes_needed_for_missing`, `bytes_needed_full`, `target_avail_bytes` (`fstatvfs`), `allow_in_place_policies` (`false` on `$HOME` or `$HOME/.*`), and counts all manifest descendants under file/symlink/mount-blocked target directories as `type_collisions`.
2. Both UI and `execute_restore` enforce `target_avail_bytes >= required_bytes + 64 MiB` emergency headroom (preventing sparse-file / hardlink disk-exhaustion DoS on `$HOME`), re-validate `target_root`, and verify `manifest.v1.banyux` seal + schema before touching `target_root`.
3. Every target subdirectory is traversed/created step-by-step from `target_fd` via `mkdirat(..., 0o700)` + `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` + `fstat` (`st_dev == target_dev`): any symlink (`ELOOP`), cross-mount dir, or file-vs-dir collision halts that subtree cleanly without following or deleting the existing item.
4. For each regular file to restore:
   - Checks `fstatat(cur_target_dir_fd, file_name, AT_SYMLINK_NOFOLLOW)`: if entry exists (`== 0`), skips it per `RestoreConflictPolicy`.
   - Opens source `payload/` file via `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` (`S_IFREG` verified), creates `.banyux-restore-<ts>-<pid>-<seq>.tmp` in `cur_target_dir_fd` via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` (`0o600`, retrying incremented `<seq>` on `EEXIST`), and streams `64 KiB` chunks computing `Sha256`.
   - **Pre-Commit Integrity Gate:** If `bytes_read != entry.size`, `computed_sha256 != entry.sha256`, `cancel` fired, or `write`/`fdatasync` failed (`ENOSPC` / `EIO`), immediately `unlinkat`s `.banyux-restore-*.tmp` and never touches `file_name`!
   - Sanitizes mode (`(entry.mode & 0o755) | 0o600`, or `& 0o644 | 0o600` for `.desktop`), best-effort applies `fchmod`, and commits via 3-tier non-replacing `commit_file_noreplace`: (1) `renameat2(..., RENAME_NOREPLACE)`, (2) `linkat` + `unlinkat` on `EINVAL | ENOSYS | EOPNOTSUPP`, (3) `fstatat(AT_SYMLINK_NOFOLLOW) == ENOENT` + `renameat` on non-hardlink FAT/FUSE mounts. If `EEXIST` occurs mid-race, `unlinkat`s `tmp_name` and records a skipped conflict rather than overwriting.
5. Applies sanitized directory modes (`(entry.mode & 0o755) | 0o700`) and best-effort `utimensat(..., AT_SYMLINK_NOFOLLOW)` bottom-up on newly created directories. Never invokes `chown`, `sudo`, `pkexec`, or file execution.

---

## 7. Threat Model Summary

| Threat / Failure Vector | Mitigation |
| :--- | :--- |
| Malicious manifest path (`../../.ssh/authorized_keys`, `/etc/passwd`, `a\nb`) | Percent-encoded manifest paths + `validate_manifest_rel_path` + kernel `openat(..., O_NOFOLLOW)` relative to pinned `target_fd`. |
| Symlink planted in source, backup `payload/`, or restore target (`sub -> /etc`) | `O_NOFOLLOW` + `AT_SYMLINK_NOFOLLOW` on every directory and file open across scan, backup, verify, and restore; symlinks never followed or unlinked. |
| Manifest tampering, bit rot, or extra unmanifested files in `payload/` | `manifest_sha256` self-seal + per-file `SHA-256` verified during both `Verify` and `Restore` (before `.tmp` rename!) + full `payload/` walk rejecting unlisted entries. |
| Source/destination overlap (`dest = source/Backups`) | Canonical + `(st_dev, st_ino)` ancestor chain check rejects identical or nested source/destination pairs. |
| Concurrent file mutation during backup | Pre-read & post-read `fstat` comparison on open `src_fd` flags `ModifiedDuringRead` and `SnapshotConsistency::UncertainModified`. |
| Permission escalation (`04755` setuid binary or `0777` world-writable restore) | Manifest parser rejects modes `> 0o777`; restore masks `& 0o755` (`& 0o644` for `.desktop`), forces owner `rw`, never calls `chown`. |
| Disk full (`ENOSPC`), crash, or mid-run `Cancel` | Staging `.banyux-staging-*` cleaned on abort; restore `.banyux-restore-*.tmp` unlinked on abort/mismatch; existing files protected by `RENAME_NOREPLACE`. |
| Giant file (`10 GiB`) or malicious giant manifest (`10,000,000` lines) | `64 KiB` streaming I/O buffer (`O(1)` RAM) + `MAX_MANIFEST_BYTES = 64 MiB` & `MAX_MANIFEST_ENTRIES = 250,000` hard caps. |

---

## 8. Worker Lifecycle, GTK4 UI & Stage 0–7 Integration

### 8.1 `BackupRecoveryWorker`
- Lives in `src/system/backup_recovery.rs`, using **independent epochs per stream** (`dest_list_epoch`, `source_preview_epoch`, `restore_preview_epoch`, and serialized `job_epoch`) so destination refreshes never clobber an active source or restore preview modal.
- Active `Backup`, `Verify`, and `Restore` jobs **always emit a terminal `JobCompleted` event** after cleanup/finalization: clicking `[Cancel]` transitions UI to `"Cancelling…"` (`Cancel` insensitive) and sets `cancel: AtomicBool` without zeroing `job_epoch`, and `DRAIN_HANDLERS` drains `JobCompleted` into a `Vec` (never coalescing into `Option`) so zero history records are lost and cancel-at-final-rename races always report truthful disk state.
- `shutdown()` & `Drop`: signals `cancel` and `join()`s all worker handles cleanly; `0` threads remain when idle (`!is_worker_spawned()`).

### 8.2 Native GTK4 `BackupRecoveryPage` Layout (`1280×800` & `1280×720`)
1. **`PageHeader`:** `"Backup & Recovery"` — `"Back up user directories with SHA-256 manifests, verify snapshot integrity, and restore safely"`, `Sampled HH:MM:SS`, and `Refresh Snapshots` button.
2. **4 Honest Summary Cards (`.surface-card .sm-summary-card`):** `Selected Source`, `Destination Space`, `Snapshots in Destination`, and `Latest Operation`.
3. **Two-Row Selector & Live Progress Bar Card (`.surface-card`, responsive down to `960px`):**
   - Row 1: `Source` path pill (`hexpand`, `EllipsizeMode::Middle`) + `[Choose Source…]` (`gtk4::FileDialog::select_folder`, ignoring `DialogError::Dismissed`) and `Destination` path pill + `[Choose Destination…]`.
   - Row 2: `StatusBadge` + measured `gtk4::ProgressBar` (`160px`) + tabular monospace status text (`hexpand`) + `[Preview & Back Up…]` (`btn-primary`) + `[Cancel]` (`btn-secondary`).
   - Exposes programmatic test/QA hooks (`set_source_path`, `set_destination_path`, `set_restore_target_path` + `BANYUX_BR_SOURCE` / `BANYUX_BR_DEST` env vars in `window.rs`) for headless `xvfb-run` tests and screenshot QA.
4. **Two-Column Workspace (`vexpand = true`):**
   - **Left (`Snapshots & Operation History Panel`, `.surface-panel`):** Segmented mode bar switching between **`Snapshots in Destination (N)`** and **`Operation History (N)`**, plus persistent bottom summary strip (`Last Operation: ...` + `[Operation Log]`).
   - **Right (`Snapshot & Diagnostics Inspector`, `width = 360px`, `.surface-card .sm-inspector-card`):** Snapshot title + `IntegrityStatus` badge, key-value rows (`Schema & Seal`, `Payload Size`, `Consistency`, `Excluded Items`, `Verification`), height-capped diagnostics scroller (`max_content_height = 84`) + `[View Full Details]`, and footer `[Verify Integrity]` + `[Restore Snapshot…]`.
5. **Modals (`propagate_natural_height = true`, `max_content_height = 300` body `ScrolledWindow` so footers never clip on `1280×720`):**
   - **Backup Preview & Confirmation Modal**, **Restore Preview & Conflict Resolution Modal** (disabling in-place policies when `allow_in_place_policies == false`), and **Diagnostics / Report Modal**.

---

## 9. Testing, Performance Budget & Visual QA Gates

### 9.1 Required Automated Tests
- **Unit & Integration (`src/system/backup_recovery.rs`):** NIST FIPS 180-4 SHA-256 vectors + `glib::Checksum` parity; manifest v1 round-trip, percent-encoding (`\n`/`\t` filenames), malformed syntax, unknown `V2` schema (`Unsupported`), tampered `manifest_sha256`, duplicate paths, `../` & `\` traversal, `04755` setuid rejection; source/destination overlap & forbidden roots; symlinks & external symlink targets untouched; FIFOs & cross-`st_dev` mounts skipped; permission-denied (`0o000`) partial exclusions; mid-backup file mutation (`UncertainModified`); simulated `ENOSPC` disk-full cleanup of staging & `.tmp` restore files; corrupt payload SHA-256 mismatch caught on both Verify and Restore (zero corrupt target file created!); unmanifested extra file in `payload/` caught; all 3 conflict policies (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`); target directory symlink race (`ELOOP` destination escape block); permission sanitization (`setuid`/`setgid`/`0o022`/`.desktop` `+x` stripped); large streaming file (`16+ MiB`) & many files (`1,500+` files); cancellation during backup & restore; worker lifecycle & `shutdown()` join; static check for zero production `.unwrap()`/`.expect()`.
- **GTK4 Lifecycle (`tests/gtk_lifecycle.rs`):** Empty/populated states, honest summary cards, `Verify Integrity` & `Restore Snapshot…` gating, modal realization (`Backup Preview`, `Restore Preview & Conflict Dialog`, `Diagnostics`), stale worker epoch isolation, `< 25 ms` UI refresh at `1280×800` & `1280×720`, `0` periodic timers, worker idle exit, `GtkStack` drop check, and full Stage 0–7 regression pass.

### 9.2 Performance Budget (Intel Celeron N4020)
- **Idle CPU & Timers:** `0.000%` steady-state CPU, `0` periodic timers, `0` idle worker threads.
- **Peak Heap During Large-File (`64 MiB`) Backup:** `< 2 MiB` live Rust heap delta (`64 KiB` streaming buffer).
- **GTK Main-Loop Responsiveness:** `10 ms` probe median `< 15 ms`, p95 `< 35 ms` during active multi-file backup/verify/restore.
- **Repeated Operation Drift:** Near-zero heap growth across `30` repeated backup/verify/list cycles.
- **Visual QA:** Capture and directly inspect `1280×800` and `1280×720` screenshots covering Backup page (empty & populated), Backup Preview modal, Verification result (`Verified` & `Failed`), Restore Preview & Conflict dialog, Progress/Error state, and Stage 0–7 regression pages.
