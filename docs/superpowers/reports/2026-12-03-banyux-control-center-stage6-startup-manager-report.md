# BANYUX Control Center — Stage 6: Startup Manager Report

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`rust-version = "1.75"`, GTK `v4_10`)  
**Benchmark Hardware:** Intel Celeron N4020 (2 cores @ 1.10 GHz), Intel UHD Graphics 600, 7.6 GiB RAM

---

## 1. Architecture & Features Implemented

1. **Four-Mechanism Startup Discovery & Strict Configuration-vs-Runtime Separation (`src/system/startup.rs`):**
   - **XDG Desktop Autostart (`XdgAutostart`):** Scans `$XDG_CONFIG_HOME/autostart` (`~/.config/autostart`) and `$XDG_CONFIG_DIRS/autostart` (`/etc/xdg/autostart`, `/usr/share/gnome/autostart`), enforcing strict `[Desktop Entry]` group isolation, `Type=Application` validation, `Hidden`, `X-GNOME-Autostart-enabled`, `X-MATE-Autostart-enabled`, and `X-KDE-autostart-enabled` evaluation, `OnlyShowIn` / `NotShowIn` `$XDG_CURRENT_DESKTOP` matching in spec order, `TryExec` `$PATH` executable verification, quoted `Exec` tokenization with freedesktop field-code stripping (`%f`, `%F`, `%u`, `%U`, `%i`, `%c`, `%k`, `%%`), duplicate deduplication, and full vs partial user-over-system `.desktop` override merging.
   - **systemd Startup Services (`SystemdService` — User & System Scopes):** Pure-Rust unit, `*.service.d/*.conf` drop-in, `.wants`/`.requires` symlink, `/dev/null` mask, generator (`generator*`), and runtime transient (`/run/systemd/transient`, `$XDG_RUNTIME_DIR/systemd/transient`) scanner classifying units into `Enabled`, `Disabled`, `Static`, `Masked`, `Generated`, and `Transient`. Evaluates `sd_booted()` (`/run/systemd/system`) and queries fast in-memory `systemctl list-units` only when systemd is active (`Running` / `Failed` / `Activating` / `Inactive` vs `Unavailable`), eliminating `systemctl list-unit-files` (`~38 s` on Celeron N4020 → `~114 ms` full host scan).
   - **Cron `@reboot` Schedules (`CronReboot`) & Session Startup Scripts (`SessionScript`):** Read-only inspection of `@reboot` lines in `/etc/crontab`, `/etc/cron.d/*`, and readable user spool crontabs, plus `Informational` reporting of `~/.xprofile`, `~/.xinitrc`, `~/.config/autostart-scripts/*`, and executable `/etc/rc.local` without fragile shell-script interpretation. Interactive shell init files (`~/.bashrc`, `~/.zshrc`, `/etc/profile`) and legacy SysV `/etc/init.d` scripts are intentionally excluded.
   - **Quote-Aware Secret Redaction:** Redacts inline tokens, passwords, API keys (`--token`, `--password`, `--secret`, `-key`, `-pass`, `-pwd`), `Authorization: Bearer ...` headers, `KEY=VALUE` environment assignments, URL `user:pass@host` credentials, and sensitive lines inside `Inspect Source` previews across `.desktop`, systemd, cron, and session script files.

2. **Virtualized Native GTK4 UI, In-Memory Querying & Safe Reversible Management (`src/ui/pages/startup_manager.rs`, `src/ui/window.rs`):**
   - **4 Summary KPI Cards:** Total Startup Entries (`User • System`), Enabled at Startup, Disabled / Static (`Disabled • Static/Masked`), and Running Right Now (`Active now` vs `PID 1 non-systemd`).
   - **Zero-Disk-I/O Search, Filter & Sort:** Instant in-memory filtering by scope (`All` | `User` | `System`), mechanism (`All Types` | `Autostart` | `systemd` | `Other`), and configuration state (`All States` | `Enabled` | `Disabled`), search across name, unit/desktop ID, description, redacted command, and source path, and sorting by `Name` or `Config` state over a positional `GtkListView` with viewport-windowed row hydration (`visible_slot_window`).
   - **Safe, Reversible Actions with Confirmation & Post-Action Verification:**
     - User-level XDG toggle writes atomically (`create_new` `.tmp` + `sync_all` + `rename`) into `~/.config/autostart/<id>` while leaving `/etc/xdg/autostart/*` vendor files untouched, verifies effective post-write `StartupConfigState` on disk (rolling back automatically on mismatch), and supports `Restore Default` and asynchronous `Undo Last Override` (`XdgUndoToken`).
     - Rejects symlinked user files or parent directories, FIFOs/non-regular files, path traversal IDs, missing-`TryExec` / desktop-filtered entries, protected user session units (`dbus`, `pipewire`, `wireplumber`, `xdg-desktop-portal*`, `gnome-keyring*`, `at-spi*`, `gpg-agent`, `ssh-agent`, `pulseaudio`, `systemd-*`), globally wanted `/etc` or `/usr/lib` user units, and all system-wide root configurations (`ReadOnly` with clear explanation and zero `pkexec`/`sudo` prompts).

---

## 2. Benchmark Results (Intel Celeron N4020)

> **Measurement Environment Notes:**
> - **Live host benchmarks** scan the actual host filesystem (`418` total startup entries: `78` User + `340` System; `99` Enabled, `145` Disabled, `174` Static/Masked).
> - **Synthetic benchmarks** exercise `collect_startup_snapshot` and `StartupManagerPage` against a deterministic `148`-entry multi-mechanism fixture (`20` XDG autostart entries with user overrides, `30` user systemd units, `95` system systemd units, `2` `@reboot` cron jobs, `1` `.xprofile` script).
> - **Xvfb + `GSK_RENDERER=cairo` benchmarks** execute pure CPU software rasterization on the dual-core Celeron N4020 without GPU acceleration; on a native Wayland/X11 desktop with Intel UHD Graphics 600 (`GL`/`NGL` renderer), window compositing is offloaded to the GPU.

### A. Release Profiler & Memory Stability (`stage6_profiler --release`, Xvfb Cairo)

| Metric | Measured Result | Details & Invariants |
|---|---|---|
| **Release Binary Size** | **`2.15 MiB`** (`2,256,312` B) | Zero new crate dependencies (`gtk4`, `sysinfo`, `libc`) |
| **Page Opening UI Latency (`navigate_to`)** | **`77.00 ms`** | `8,635` allocs (`698.4 KiB`); non-blocking UI realization + `0` periodic timers |
| **Memory Before → After Loading `418` Entries** | **`+395.4 KiB` Rust heap** | `RustLiveHeap`: `10.6 → 406.0 KiB` (`VmRSS`: `99.2 → 111.6 MiB`, `Pss`: `67.4 → 79.8 MiB`) |
| **Collection Time — Live Host (`418` Entries)** | **`113.88 ms` median** (`131.52 ms` p95) | `25` runs (`max 140.30 ms`) — ~330× faster than `systemctl list-unit-files` (`~38 s`) |
| **Collection Time — Synthetic (`148` Entries)** | **`48.65 ms` median** (`60.53 ms` p95) | `50` runs (`max 67.93 ms`) across XDG, systemd, cron, and session scripts |
| **GTK `10 ms` Main-Loop Probe (During 6 Scans)** | **`11.13 ms` median** (`16.80 ms` p95) | `150` main-loop ticks (`max 41.27 ms`) while worker refreshes off-thread |
| **In-Memory Filter / Sort Latency (`0` Disk I/O)** | **`2.89 ms` median** | `120` scope/type/state/search/sort queries over `148` entries |
| **Repeated Refresh Memory (`50` Extra Cycles)** | **`+0.1 KiB` net heap drift** | Cycle 10 → 60: `RustLiveHeap` `630.1 → 630.2 KiB` (`VmRSS` `122.2 → 122.4 MiB`) |
| **Idle / Page-Exit / Shutdown Cleanup** | **`0` timers, `0` workers** | Idle: `timers=0, worker=false`; Exit: `timers=0, worker=false`; Shutdown: `stack_freed=true` |

### B. Whole-Process OS CPU & Memory Benchmarks (`1280×800` & `1280×720`, Xvfb Cairo)

| Mode / Page | Startup CPU (`0..1.2s`) | Steady Idle CPU (% of 1 Core) | `VmRSS` | `Pss` | `RssAnon` (Start → End) |
|---|---|---|---|---|---|
| **Startup Manager (`1280×800`, `418` Entries)** | `410 ms` | **`0.000%`** (`0` ticks / `7.31s`) | `117.0 MiB` | `78.2 MiB` | `39.5 → 39.5 MiB` (`0 kB` drift, `15` threads) |
| **Startup Manager (`1280×720`, `418` Entries)** | `400 ms` | **`0.000%`** (`0` ticks / `3.32s`) | `115.6 MiB` | `77.0 MiB` | `38.5 → 38.5 MiB` (`0 kB` drift, `15` threads) |
| **Dashboard (`4s` timer)** | `490 ms` | `0.464%` | `98.1 MiB` | `62.6 MiB` | `27.4 → 27.5 MiB` |
| **Device Health (`4s` timer)** | `510 ms` | `0.232%` | `96.1 MiB` | `61.2 MiB` | `26.0 → 27.1 MiB` |
| **Task Manager (`5s` timer)** | `500 ms` | `2.786%` | `123.2 MiB` | `78.1 MiB` | `37.1 → 37.5 MiB` |
| **Storage Analyzer (Idle, `0` timers)** | `470 ms` | **`0.000%`** | `108.0 MiB` | `65.7 MiB` | `27.7 → 27.7 MiB` |
| **Network Monitor (`Live @ 2s`)** | `510 ms` | `0.696%` | `107.4 MiB` | `68.8 MiB` | `30.6 → 30.6 MiB` |
| **Placeholder (`System Care`, `0` timers)** | `490 ms` | **`0.000%`** | `93.5 MiB` | `58.8 MiB` | `25.1 → 25.1 MiB` |

---

## 3. Independent Code Review & Visual QA Summary

Independent reviewer `1cfb3bd5-13fc-4752-a574-d91f804521e6` audited `8420a2a..fd26a30` and reported **4 Critical (`C1–C4`)**, **5 Important (`I1–I5`)**, and **4 Minor (`M1–M4`)** findings — **all 13 resolved via `RED → GREEN → REFACTOR`**, plus **2 Visual QA layout refinements**:

1. **Critical C1 (Worker job serialization & independent action/snapshot epochs):** Added `job_mutex` serialization and split `snapshot_epoch` from `action_epoch` in `StartupWorker` + `register_startup_receiver` so concurrent refreshes or transient tab switches never drop `ActionCompleted` / `XdgUndoToken` or race disk mutations, and handled thread-spawn errors without stuck UI spinners.
2. **Critical C2 (Symlink & non-regular file protection):** Added `ensure_safe_autostart_parent` and `read_regular_override_bytes` (`symlink_metadata` + `MAX_CONFIG_FILE_BYTES` cap) across `SetXdgEnabled`, `RestoreXdgDefault`, `atomic_write_bytes`, and `rollback_xdg_undo`, marking symlinked user `.desktop` files `ReadOnly` so dotfile-managed symlinks and FIFOs are never clobbered or blocked on.
3. **Critical C3 (Global user-unit `.wants`, `TryExec`/`OnlyShowIn` gating & post-action verification):** Marked globally enabled `/etc/systemd/user/*.wants` & `/usr/lib/systemd/user/*.wants` user units and missing-`TryExec` / desktop-filtered XDG entries `ReadOnly`, and verified effective on-disk `StartupConfigState` after every XDG/systemd mutation with automatic rollback on mismatch.
4. **Critical C4 (Zero main-thread `fsync` or `stat()`):** Moved `Undo Last Override` off the GTK main thread via `StartupActionRequest::UndoXdgOverride` (preserving `XdgUndoToken` on error for retry) and precomputed `source_readable` during background collection so `refresh_inspector` performs zero filesystem syscalls on search/filter keystrokes.
5. **Important I1–I5 & Minors M1–M4 + Visual QA:** Fixed full user `.desktop` override inheritance (`I1`), enforced `Type=Application` + `X-KDE-autostart-enabled` + freedesktop `OnlyShowIn`/`NotShowIn` order (`I2`), added quote-aware secret/Bearer/URL/`*_KEY`/`*_PASS` redaction including session scripts (`I3`), added systemd `*.service.d/*.conf` drop-in merging, `\` continuations, `ExecStart=` resets, `/dev/null` `.wants` filtering, and `Transient` unit classification (`I4`), added shebang script argv matching (`python3.12 /usr/bin/...`) while keeping generic interpreters `NotTracked` (`I5`), styled error banners with `tone-danger`, added `source_path` search, set `.destroy_with_parent(true)` on modals, hardened relative `XDG_*` env vars and malformed `@reboot` lines, and tuned compact inspector/card spacing plus monitor-clamped default window height so both `1280×800` and `1280×720` render with zero truncation or clipping.

---

## 4. Supported vs Unsupported Startup Mechanisms & Known Limitations

- **Supported (Manageable User Scope):** XDG Desktop Autostart (`~/.config/autostart` + reversible overrides for `/etc/xdg/autostart`) and installable non-protected `systemd --user` `.service` units when a user systemd manager is active.
- **Supported (Read-Only / Informational Inspection):** System-wide `systemd` `.service` units (`Enabled`, `Disabled`, `Static`, `Masked`, `Generated`, `Transient`), Cron `@reboot` jobs (`/etc/crontab`, `/etc/cron.d/*`, readable user spool), and Session Startup Scripts (`~/.xprofile`, `~/.xinitrc`, `~/.config/autostart-scripts/*`, executable `/etc/rc.local`).
- **Intentionally Unsupported:** Interactive shell init files (`~/.bashrc`, `~/.zshrc`, `/etc/profile`), legacy SysV `/etc/init.d` scripts, systemd `.timer`/`.socket`/`.path` units, D-Bus activation files, Flatpak portal background permissions, and root privilege escalation (`pkexec`/`sudo`).
- **Runtime Heuristic Note:** XDG `.desktop` autostart specifications do not record spawned PIDs; `Running` status for XDG entries is conservatively matched against same-UID `/proc/<pid>/exe` and `cmdline` basenames (including script shebang invocations), while generic interpreters/shells (`sh`, `bash`, `python3`, `env`, `flatpak`) are reported as `Not Tracked` to avoid false positives.
