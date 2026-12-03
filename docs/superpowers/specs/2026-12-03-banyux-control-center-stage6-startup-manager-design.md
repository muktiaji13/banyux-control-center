# BANYUX Control Center (Stage 6: Startup Manager) — Technical Specification

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Baseline Commit:** `8420a2a`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** BANYUX OS (Ubuntu 24.04 LTS baseline, GTK 4.10+ API floor, Rust MSRV 1.75)  
**Target Hardware:** Intel Celeron N4020 dual-core, Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD  
**Scope:** Stage 6 (`Startup Manager` module) — stop completely before Stage 7 (`System Care`).

---

## 1. Objectives, Non-Goals, and Hard Constraints

### Objectives
1. **Multi-Mechanism Startup Inventory:** Discover and classify Linux automatic startup entries across **XDG Application Autostart** (`~/.config/autostart` + `$XDG_CONFIG_DIRS/autostart`), **systemd Services** (User and System scopes across `/etc/systemd`, `/run/systemd`, `~/.config/systemd/user`, and `/usr/lib/systemd`), **Cron `@reboot` schedules**, and **Informational Session Startup Scripts** (`~/.xprofile`, `~/.xinitrc`, `/etc/rc.local`, `~/.config/autostart-scripts/*`).
2. **Strict Separation of Configuration vs. Runtime State:** Never conflate *"Enabled at boot/login"* with *"Running right now"*. Represent `StartupConfigState` (`Enabled`, `Disabled`, `Static`, `Masked`, `Generated`, `Transient`, `Informational`, `Invalid`) independently from `StartupRuntimeState` (`Running`, `ActiveExited`, `Failed`, `Inactive`, `Unavailable`, `NotTracked`).
3. **Safe XDG `.desktop` & systemd Unit Parsing:** Parse `[Desktop Entry]` metadata without executing any command, handling `Hidden`, `X-GNOME-Autostart-enabled`, `X-MATE-Autostart-enabled`, `OnlyShowIn`, `NotShowIn`, `TryExec` `$PATH` checks, `Exec` unquoting & field-code stripping (`%f`, `%u`, `%F`, `%U`, `%i`, `%c`, `%k`, `%%`), user-over-system filename precedence, and sensitive CLI secret redaction.
4. **In-Memory Search, Filtering & Virtualized GTK4 UI:** Filter by search query (name/service/command), scope (`All`, `User`, `System`), mechanism (`All`, `XDG Autostart`, `systemd`, `Other`), and state (`All`, `Enabled`, `Disabled`) plus `Name` / `State` sorting purely in memory over a positional `GtkListView` (`(view_gen, slot)` row diffing + `unbind`/`teardown` cleanup).
5. **Safe, Confirmed, Reversible User-Space Management Actions:** Support confirmed, atomic, reversible **Enable / Disable** and **Restore Vendor Default** for XDG Autostart entries strictly via user-level files in `$XDG_CONFIG_HOME/autostart` (never mutating `/etc/xdg/autostart`), optional confirmed `systemctl --user` enable/disable for non-protected installable user units when user systemd is active, and a read-only **Inspect Source** viewer modal for all readable entries.

### Security & Safety Restrictions
- **Never** delete or modify vendor/system files (`/etc/xdg/autostart/*`, `/usr/lib/systemd/*`, `/etc/systemd/system/*`, `/etc/crontab`, bootloader, or kernel parameters).
- **Never** execute `.desktop` `Exec` strings, arbitrary shell commands, or `sh -c` wrappers constructed from entry metadata.
- **Never** silently escalate privileges (`pkexec`/`sudo`) or mutate configuration without explicit modal confirmation.
- **Never** expose inline secrets (`--password=`, `--token=`, `--api-key=`, `--secret=`, `TOKEN=`, `PASSWORD=`) unredacted in command previews.
- **Hard Toolchain Constraints:** `edition = "2021"`, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, zero new crate dependencies in `Cargo.toml`, zero `.unwrap()` / `.expect()` in production `src/`.

---

## 2. Supported vs. Excluded Startup Mechanisms

| Mechanism | Scope | Support Level | Rationale |
|---|---|---|---|
| **XDG Autostart (`*.desktop`)** | User (`~/.config/autostart`) & System (`/etc/xdg/autostart`) | **Full Inspection + Confirmed Reversible User-Override Actions** | Standard FreeDesktop desktop login autostart with well-defined user override semantics. |
| **systemd `.service` Units** | User (`~/.config/systemd/user`, `/usr/lib/systemd/user`) & System (`/etc/systemd/system`, `/usr/lib/systemd/system`, `/run/systemd/*`) | **Full Config Inspection (`Enabled`, `Disabled`, `Static`, `Masked`, `Generated`, `Transient`) + Runtime (`sd_booted`) + Safe User-Unit Toggle (when user systemd active)** | Pure-Rust unit & `.wants`/`.requires`/mask scanner avoids slow `systemctl list-unit-files` (~38s on Celeron N4020 → <50ms in Rust); system services stay strictly read-only without root escalation. |
| **Cron `@reboot` Entries** | System (`/etc/crontab`, `/etc/cron.d/*`) & User spool (if readable) | **Read-Only Inspection** | Deterministic `@reboot` schedule prefix without executing or rewriting crontabs. |
| **Session / Legacy Startup Scripts** | `~/.xprofile`, `~/.xinitrc`, `~/.config/autostart-scripts/*`, `/etc/rc.local` (if executable) | **Informational Presence Only (Read-Only)** | Surfaced as `Informational` with source preview; arbitrary shell control flow is intentionally not interpreted. |
| **Interactive Shell RC & SysV Init** | `~/.bashrc`, `~/.zshrc`, `/etc/profile`, `/etc/init.d/*` | **Intentionally Excluded** | Interactive shell configs run per-terminal rather than solely at login, and `/etc/init.d` is shadowed by systemd generators on Ubuntu 24.04. |

---

## 3. Telemetry, Classification & Action Engine (`src/system/startup.rs`)

### 3.1 Core Data Model

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupMechanism {
    XdgAutostart,
    SystemdService,
    CronReboot,
    SessionScript,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupScope {
    User,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupConfigState {
    Enabled,
    Disabled,
    Static,
    Masked,
    Generated,
    Transient,
    Informational,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupRuntimeState {
    Running { pid: Option<u32> },
    ActiveExited,
    Failed,
    Inactive,
    Unavailable,
    NotTracked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionEligibility {
    XdgToggle { target_enable: bool, user_override_path: PathBuf },
    SystemdUserToggle { target_enable: bool, unit_name: String },
    ReadOnly { reason: String },
}
```

Each `StartupEntry` carries:
- `id: String` (stable key: `xdg:<desktop_id>`, `systemd-user:<unit>`, `systemd-sys:<unit>`, `cron:<path>:<line>`, `script:<path>`)
- `name: String`, `description: Option<String>`
- `mechanism: StartupMechanism`, `scope: StartupScope`
- `config_state: StartupConfigState`, `runtime_state: StartupRuntimeState`
- `command_display: Option<String>` (unquoted, field-codes stripped, secrets redacted)
- `raw_exec: Option<String>` (redacted raw `Exec=` / `ExecStart=` / `@reboot` directive)
- `source_path: PathBuf`
- `overridden_system_path: Option<PathBuf>` (`true` when `~/.config/autostart/<id>` shadows `/etc/xdg/autostart/<id>`)
- `state_reason: String` (human-readable explanation of why the entry has its `config_state`)
- `eligibility: ActionEligibility`

`StartupSummaryCounts` aggregates:
- `total`, `enabled`, `disabled`, `static_or_masked`, `user_count`, `system_count`, `running_now` (strictly counting only entries in `StartupRuntimeState::Running { .. }`).

### 3.2 XDG Autostart Precedence, Parsing & Runtime Matching
- Collects `*.desktop` filenames from `$XDG_CONFIG_HOME/autostart` followed by each deduplicated dir in `$XDG_CONFIG_DIRS` (`/etc/xdg` default) + `/autostart`.
- Reads `[Desktop Entry]` only (stopping at any subsequent `[...]` section header so `[Desktop Action ...]` keys never clobber `[Desktop Entry]` fields), capped at `256 KiB` per file.
- When a user file `~/.config/autostart/foo.desktop` overrides `/etc/xdg/autostart/foo.desktop`, missing display metadata (`Name`, `Comment`, `Exec`, `TryExec`, `OnlyShowIn`, `NotShowIn`) inherits from the shadowed vendor file so minimal `[Desktop Entry]\nHidden=true` overrides retain full human-readable metadata.
- **Enablement precedence**:
  1. Missing `[Desktop Entry]`, invalid `Type` (`!= Application`), or missing `Exec` (after inheritance) → `Invalid`.
  2. `Hidden=true` → `Disabled` (`"Disabled via Hidden=true in ..."`).
  3. `X-GNOME-Autostart-enabled=false` or `X-MATE-Autostart-enabled=false` → `Disabled`.
  4. `TryExec` present and binary not found / not executable (`mode & 0o111 == 0`) in path or `$PATH` → `Disabled` (`"Inactive: TryExec binary '...' not found"`).
  5. Active `$XDG_CURRENT_DESKTOP` excluded by `OnlyShowIn` / `NotShowIn` → `Disabled`.
  6. Otherwise → `Enabled` (noting any conditional `OnlyShowIn` when `$XDG_CURRENT_DESKTOP` is unset).
- **Conservative Runtime Matching for XDG Entries:**
  - Scans `/proc/<pid>/status` (`Uid:` == `current_uid`) + `/proc/<pid>/cmdline` `argv[0]` basename once per collection pass.
  - Generic interpreters/wrappers (`sh`, `bash`, `dash`, `zsh`, `env`, `python`, `python3`, `perl`, `ruby`, `node`, `java`, `flatpak`, `snap`, `dbus-send`, `gdbus`, `systemctl`, `xdg-open`) are **never** matched by basename (`StartupRuntimeState::NotTracked`), preventing false `"Running"` claims. Specific user binaries match `Running { pid: Some(pid) }`, else `Inactive`.

### 3.3 Pure-Rust systemd Service Discovery & Runtime Query
- Deduplicates unit search directories by `(st_dev, st_ino)` so `/lib/systemd/system` symlinked to `/usr/lib/systemd/system` is scanned once.
- Collects all `.wants/*.service` and `.requires/*.service` symlinks (including instantiated `foo@bar.service` targets referencing `foo@.service` templates) and `[Install] Alias=` links.
- Skips uninstantiated bare `foo@.service` template definitions unless instantiated by a `.wants`/`.requires` symlink.
- Checks `/dev/null` symlink or `0`-byte mask first (`Masked`), then generator/runtime directories (`Generated` / `Transient`), then `.wants`/`.requires` membership (`Enabled`), then `[Install]` `WantedBy=`/`RequiredBy=` presence (`Disabled` vs `Static`).
- Queries live systemd runtime states **only** when `/run/systemd/system` exists (`sd_booted`), running `systemctl list-units --type=service --all --no-pager --no-legend --plain` (and `--user` when `$XDG_RUNTIME_DIR/systemd/private` exists) off-thread; otherwise sets `StartupRuntimeState::Unavailable` with zero subprocess calls.

### 3.4 Safe Atomic Mutations, Confirmation & Rollback
1. **XDG Enable / Disable (`apply_xdg_autostart_toggle`)**:
   - Validates `desktop_id` is a single safe basename ending in `.desktop` (no `/`, `\`, `..`, or NUL) and verifies `user_autostart_dir` has no symlink traversal.
   - Records `UndoSnapshot { path, previous_bytes: Option<Vec<u8>> }` before touching disk.
   - Writes updated `[Desktop Entry]` (`Hidden=false`/`true`, updating `X-GNOME-Autostart-enabled` / `X-MATE-Autostart-enabled` when present; copying base metadata from vendor `.desktop` if creating a new override) to a sibling temp file `.banyux-startup-<pid>-<seq>.tmp`, `sync_all()`, and atomically `fs::rename`s onto `user_override_path`.
   - Verifies the written file re-parses to the expected `StartupConfigState`; if verification fails, automatically rolls back using `UndoSnapshot`!
2. **Restore Vendor Default (`restore_xdg_user_override`)**:
   - Verifies `user_override_path` resides directly inside `user_autostart_dir` and `vendor_path` exists, captures `previous_bytes`, removes `user_override_path`, and verifies vendor entry fallback (restoring `previous_bytes` atomically if verification fails).
3. **User systemd Toggle (`apply_systemd_user_toggle`)**:
   - Protected core user services (`dbus*`, `pipewire*`, `wireplumber*`, `pulseaudio*`, `xdg-desktop-portal*`, `gnome-session*`, `plasma-*`, `at-spi*`, `gpg-agent*`, `ssh-agent*`) are marked `ReadOnly`.
   - Validates `unit_name` (`[A-Za-z0-9_.@-]+`, ends with `.service`, no leading `-`), runs `Command::new("systemctl").args(["--user", action, "--", unit_name])` off-thread, verifies resulting state, and runs the inverse command on failure.
4. **One-Shot Off-Thread `StartupWorker`**:
   - Zero periodic timers (`active_timer_count() == 0`).
   - Collects snapshots and executes confirmed actions on a short-lived `"banyux-startup"` worker thread (`OneShotGuard` + `retired_handles` reaping + full `Drop` join, zero `.unwrap()` / `.expect()`), returning to `0` threads immediately when idle.

---

## 4. GTK4 UI Architecture (`src/ui/pages/startup_manager.rs`)

1. **`PageHeader`**: `"Startup Manager"`, subtitle `"Inspect login autostart apps, systemd boot services, and session startup items"`, `Sampled HH:MM:SS`, `Refresh Snapshot`.
2. **4 Summary Cards (`homogeneous = true`, `12px` spacing)**:
   - `Total Entries` (`User • System` split)
   - `Enabled at Startup` (`Boot & login configured`)
   - `Disabled / Static` (`Disabled • Static • Masked`)
   - `Running Now` (`Verified runtime only`)
3. **Filter & Sort Bar (`.surface-card`)**:
   - `SearchEntry` (`name`, `description`, `command`, or `path`)
   - Scope tabs (`All` | `User` | `System`), Mechanism pills (`All` | `Autostart` | `systemd` | `Other`), State pills (`All` | `Enabled` | `Disabled`), Sort buttons (`Name` | `State`).
4. **Two-Column Workspace (`vexpand = true`)**:
   - **Left (`GtkListView` positional virtualization)**: Entry name + command subtitle, `Mechanism • Scope` label, runtime state label, and config `StatusBadge`.
   - **Right (`width_request = 370`, `.surface-card` Inspector)**: Entry title + badge, description, `Mechanism`, `Scope`, `Config State`, `Runtime State`, `Source Path`, `Overrides`, `WHY THIS STATE` explanation box, `COMMAND / EXEC` box, and action footer (`Enable`/`Disable` with confirmation modal, `Restore Default` with confirmation modal, and `Inspect Source` read-only modal).
