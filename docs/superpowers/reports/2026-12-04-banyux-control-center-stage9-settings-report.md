# BANYUX Control Center — Stage 9: Settings & Application Configuration Final Engineering Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Branch:** `feat/stage-0-1-dashboard`
- **Baseline Commit (Stage 8.1 Approved):** `6652238`
- **Stage Scope:** Final planned feature stage — dedicated application **Settings** page and centralized configuration persistence (`8` core system-management modules + `1` separate `Settings` page; **no 9th core module**, **no Stage 10**)
- **Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`edition = "2021"`, `rust-version = "1.75"`, `gtk4 = "0.9"` `v4_10`)
- **Target Hardware:** Intel Celeron N4020 (2 cores, 8 GB RAM, Intel UHD Graphics 600, 256 GB NVMe SSD + 500 GB SATA HDD)
- **Cargo Dependencies Added:** `0` (`gtk4 = "0.9"`, `sysinfo = "0.31"`, `libc = "0.2"` unchanged)

---

## 1. Initial Audit Findings (Stage 8.1 Baseline `6652238`)

Before modifying code, the repository was audited end-to-end across navigation, timers, workers, themes, icons, and configuration structures:

1. **Architecture & Sidebar Separation (`src/ui/mod.rs`, `src/ui/sidebar.rs`):** `PageId::CORE_MODULES` already enumerated the exact 8 system-management modules (`Dashboard`, `DeviceHealth`, `TaskManager`, `StorageAnalyzer`, `NetworkMonitor`, `StartupManager`, `SystemCare`, `BackupRecovery`), with `PageId::Settings` separated below a divider (`!PageId::Settings.is_core_module()`) above the host OS/kernel footer.
2. **Placeholder Settings Page (`src/ui/pages/settings.rs`):** Previously rendered a static Stage 0 placeholder (`build_page()`) without interactive controls, status feedback, or persistence wiring.
3. **Configuration Authority (`src/config.rs`, `src/app.rs`):** `src/config.rs` held `RefreshIntervals` (including an unused Stage 0 `storage_analyzer_secs` field) and `HealthThresholds`, while `src/app.rs` passed `AppConfig::default()` without loading or saving user configuration.
4. **Live Polling vs Event-Driven Modules (`src/ui/window.rs`):** Only **4** modules use periodic `glib::SourceId` timers (`Dashboard` default `4s`, `DeviceHealth` default `4s`, `TaskManager` default `5s`, `NetworkMonitor` default `2s` across `[1, 2, 5]s`), whereas `StorageAnalyzer`, `StartupManager`, `SystemCare`, `BackupRecovery`, and `Settings` run strictly on demand with `0` periodic timers.
5. **Theme, SVG Icons & Cairo Charts (`resources/style.css`, `src/ui/icons.rs`, `src/ui/pages/network_monitor.rs`):** Base styling targeted BANYUX Dark (`#0B1220` / `#111827`), `icons.rs` cached single-theme textures and substituted `currentColor` with dark-mode hex colors, and `network_monitor.rs` drew Cairo chart backgrounds/gridlines with dark-only RGB constants.

---

## 2. Stage 9 Architecture & Implementation Summary

### 2.1 Centralized Configuration & `O_NOFOLLOW` Atomic Persistence (`src/config.rs`)

- **Authoritative Model (`AppConfig`):**
  - `ThemePreference::{System, Dark, Light}` (default `Dark`).
  - `RefreshIntervals`: `dashboard_secs` (`2..=30s`, default `4s`), `device_health_secs` (`2..=30s`, default `4s`), `task_manager_secs` (`2..=30s`, default `5s`), and `network_monitor_secs` (`[1, 2, 5]s`, default `2s`). Deprecated Stage 0 `storage_analyzer_secs` is accepted silently as a migration no-op in `parse_conf` and never serialized or scheduled.
  - `HealthThresholds`: `validate()` and `sanitized()` enforce finite `0.0 < warning < critical <= max` ordering, wired dynamically into both `DashboardCollector::collect_with_thresholds` (`src/system/advisories.rs`) and `DashboardCollector::collect_device_health`.
- **Two-Pass Corruption-Tolerant Parser (`parse_conf`):**
  - Rejects binary `NUL` bytes, non-UTF-8 payloads, files `> 64 KiB` (`MAX_CONFIG_FILE_BYTES`), syntax errors, and unsupported `schema_version` values across the entire file **before** applying keys (`RecoveredDefaults`), while preserving valid sibling fields when individual values are out of range (`LoadedWithWarnings`).
  - Strips C0/C1 control characters and Unicode bidirectional override characters via `sanitize_display_text` (`src/utils/format.rs`).
- **XDG Path Resolution & Hardened POSIX Persistence:**
  - Resolves `$BANYUX_CONFIG_DIR` (test override) → `$XDG_CONFIG_HOME/banyux-control-center/settings.conf` → `$HOME/.config/banyux-control-center/settings.conf` → `getpwuid_r(geteuid())` fallback, rejecting relative paths, `"/"`, and `.` / `..` components.
  - **Read-Only Startup (`load_config` / `load_config_from_dir`):** Opens the directory with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` and the file with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` + `fstat` (`S_IFREG`), never blocking on FIFOs/devices and never creating or overwriting files at launch.
  - **Atomic Save (`save_config` / `save_config_to_dir`):** Creates parent directories safely, creates the leaf directory with `mkdirat(..., 0o700)` + `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`, rejects symlinked `settings.conf` or `settings.conf.bak` (`UnsafeTarget`), preserves a prior malformed/warning config atomically as `settings.conf.bak` when `preserve_existing_backup == true`, writes `.settings.conf.tmp-<pid>-<seq>` (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`) + `sync_data()` (`fdatasync`) + `renameat` + directory `fsync`.

### 2.2 Live Theme Engine (`src/ui/theme.rs`, `src/ui/icons.rs`, `resources/style_light.css`)

- **System, Dark & Light Modes (`src/ui/theme.rs`):**
  - `ThemePreference::System` inspects `org.gnome.desktop.interface` safely via `SettingsSchemaSource::lookup(..., true)` + `schema.has_key("color-scheme")` / `has_key("gtk-theme")` + `Settings::new_full` (zero `g_critical` aborts in minimal/headless containers), honors `GTK_THEME` and pre-override `GtkSettings` dark hints (`resolve_theme_from_system_values_with_hint`), and defaults safely to BANYUX `Dark` when no desktop schema is present.
  - Uses GTK 4.20+ `gtk-interface-color-scheme` when present on `GtkSettings` and falls back cleanly to `gtk-application-prefer-dark-theme` on GTK 4.10–4.18 (Ubuntu 24.04 LTS), eliminating runtime GTK warnings across all GTK4 versions.
  - Attaches `resources/style_light.css` at `STYLE_PROVIDER_PRIORITY_APPLICATION + 1` in `Light` mode and detaches it in `Dark` mode.
  - `register_theme_listener` returns an RAII `ThemeListenerGuard` that disconnects `gio::Settings` signal handlers when all listeners drop or when leaving `ThemePreference::System`.
- **Dynamic SVG Icon Re-Tinting (`src/ui/icons.rs`) & Light Cairo Chart (`src/ui/pages/network_monitor.rs`):**
  - Caches rasterized SVG `gdk::Texture`s by `(IconName, IconTone, ResolvedTheme)` with a zero-panic `1×1` `gdk::MemoryTexture` fallback, and tracks `(WeakRef<gtk4::Image>, Cell<IconName>, Cell<IconTone>)` so live Dark ↔ Light switches re-tint every active icon while preserving dynamically mutated status icons (`VerifiedUser` ↔ `Warning`).
  - `NetworkMonitorPage::draw_traffic_chart` adapts canvas, gridline, RX (`#0284C7`), and TX (`#16A34A`) colors to `ResolvedTheme` and queues an immediate redraw on theme switch.

### 2.3 Native GTK4 `SettingsPage` & Live `BanyuxShell` Wiring (`src/ui/pages/settings.rs`, `src/ui/window.rs`, `src/app.rs`)

- **Settings UI (`SettingsPage`):**
  - Compact two-column native GTK4 layout fitting cleanly within both `1280×800` and `1280×720` (including when the 2-line startup recovery banner is visible):
    - **Left Card (`Live Monitoring Refresh Intervals`):** Preset pills + `−`/`+` steppers (`2s–30s`) for `Dashboard`, `Device Health`, and `Task Manager`; `1s` / `2s` / `5s` segmented selector for `Network Monitor`; explicit note confirming `0` background timers on event-driven modules.
    - **Right Column (`Appearance & Theme` + `Application & Configuration`):** `System Default`, `Dark (BANYUX Slate)`, and `Light` selector cards with live `Active: Dark / Light` badge; read-only Mukutist identity/version/App ID/contacts/license metadata and middle-ellipsized XDG `Config File` path with full tooltip.
    - **Bottom Action & Feedback Strip:** Status badge (`Saved`, `Unsaved`, `Recovery Notice`, `Defaults Restored`, `Save Error`) + tooltipped feedback label + `Reset to Defaults`, `Discard Changes`, and `Save & Apply`.
- **Live Synchronization & Timer Rescheduling (`BanyuxShell`):**
  - Bidirectional runtime synchronization between `NetworkMonitorPage`'s `1s/2s/5s` selector and `SettingsPage` without implicit disk writes; `Discard Changes` reverts both live theme and runtime `NetworkMonitor` interval to `disk_saved_config`.
  - Reschedules active polling pages via `ActiveTimers::replace_periodic` across all 4 periodic modules (`Dashboard`, `Device Health`, `Task Manager`, `Network Monitor`), preserving in-flight `250 ms` warmup timers, `DashboardCollector` baselines, and worker epochs with zero duplicate timers and zero impact on background workers.

---

## 3. Independent Adversarial Reviews & Resolutions

### 3.1 Phase A — Pre-Implementation Adversarial Design Review (`d5bfd77a-bdcf-4b9c-9305-93cb6a210c46`)

Audited the Stage 9 specification and plan before coding; all **13 design findings (`6 Critical`, `5 Important`, `2 Minor`)** — covering `GtkStack` weak-ref lifecycle, dynamic icon name/tone tracking, Light CSS child-label specificity, headless `GSettings` schema lookup, `mkdirat` + `O_NOFOLLOW` leaf directory creation, two-pass `parse_conf`, and `1280×720` height budget — were folded into the specification and plan prior to Task 1.

### 3.2 Phase C — Post-Implementation Adversarial Code Review (`bf86befe-ecfb-4b36-bf8e-edb56da74b81`)

Audited the complete Stage 9 diff across all 15 review categories and reported **`0 Critical`**, **`3 Important`**, and **`6 Minor`** findings. Every finding was reproduced with failing `RED` regression tests and resolved to `GREEN` (plus one visual QA disabled-pill polish caught during screenshot inspection):

| ID | Severity | Summary of Finding | Resolution & Regression Coverage |
| --- | --- | --- | --- |
| **I1** | Important | `reset_defaults_action` previewed `Dark` theme before `on_apply_and_save` and overwrote `st.draft = defaults` on save error, leaving live theme/draft out of sync with active runtime intervals when disk save failed. | Executed `on_apply_and_save` **before** previewing/committing `defaults`; on `Err`, preserved live theme, `disk_saved`, and user's unsaved `draft` intact (`tests/gtk_lifecycle.rs`). |
| **I2** | Important | `resources/style_light.css` hardcoded `#FFFFFF` on `button.btn-primary label`, making disabled primary buttons (`Save & Apply`, `Preview & Back Up…`, `Restore Snapshot…`) low-contrast white-on-pale-gray in Light mode. | Changed `button.btn-primary label` to `color: inherit;` and darkened `:disabled` text to `#475569` on `#E2E8F0` (`~6.1:1` WCAG AA contrast), plus added `:disabled` rules for `sa-open-btn`, `st-step-btn`, and `br-row-remove-btn`. |
| **I3** | Important | `schedule_network_for_epoch(..., with_warmup = false)` called `stop_all()` instead of `replace_periodic()`, cancelling any pending `250 ms` warmup timer if interval changed immediately after enabling Live mode. | Replaced `stop_all()` with `timers.borrow_mut().replace_periodic(periodic_id)` and verified pending warmup preservation (`active_timer_count() == 2` → `1` after settle) in `tests/gtk_lifecycle.rs`. |
| **M1** | Minor | `save_config_to_dir` `.bak` copy path did not re-verify `fstat_raw(old_fd)` (`S_IFREG`) or propagate non-`ENOENT` `openat` errors when `preserve_existing_backup == true`. | Added post-open `fstat_raw` (`S_IFREG` + `<= 64 KiB`), `.take(MAX_CONFIG_FILE_BYTES + 1)`, and non-`ENOENT` `openat` error propagation (`src/config.rs` unit test). |
| **M2** | Minor | `mark_draft_changed` checked only `preserve_existing_on_next_save`, dropping the `Recovery Notice` badge to `Saved` after `Discard Changes` when `!startup_warnings.is_empty()` without `.bak` (e.g., symlinked config). | Checked `st.preserve_existing_on_next_save \|\| !st.startup_warnings.is_empty()` in `mark_draft_changed` (`tests/gtk_lifecycle.rs`). |
| **M3** | Minor | Middle-ellipsized `status_msg_lbl` lacked a hover tooltip for truncated `Save Error` messages. | Set `status_msg_lbl.set_tooltip_text(...)` in `refresh_settings_ui` and verified via `status_message_tooltip_for_test()`. |
| **M4** | Minor | `ThemePreference::System` did not consult pre-override `GtkSettings` dark hints on non-GNOME desktops when `org.gnome.desktop.interface` held default values. | Added `resolve_theme_from_system_values_with_hint` and captured initial pre-override `GtkSettings` dark state once at startup (`src/ui/mod.rs` unit test). |
| **M5** | Minor | Test suite lacked explicit assertions for `DeviceHealth`/`TaskManager` live rescheduling, `Reset to Defaults` save failure, `ThemeListenerGuard` drop, and 3 remaining Stage 9 files in the static `.unwrap()` audit. | Expanded `tests/gtk_lifecycle.rs` across all 4 items (`11/11` Stage 9 source files audited for zero `.unwrap()` / `.expect()`). |
| **M6** | Minor | Minor method-name notes in Stage 9 Spec/Plan and pending Stage 9 report file referenced from `README.md`. | Synced Spec & Plan method names and authored this final engineering report. |

---

## 4. Verification Scenarios & Full Stage 0–9 Regression Results

All **80** automated unit/integration tests plus the full multi-stage headless GTK4 `gtk_lifecycle` harness pass with **zero warnings** (`cargo fmt --check`, `cargo clippy --offline --all-targets -- -D warnings` clean):

- **`cargo test --offline --lib`:** `76 passed; 0 failed` (`config::tests` `5/5`, `ui::tests` `3/3`, plus all Stage 1–8.1 collectors, parsers, and engines).
- **`cargo test --offline --test telemetry_integration`:** `4 passed; 0 failed`.
- **`xvfb-run -a cargo test --offline --test gtk_lifecycle`:** Passed 100%, verifying all **10 mandatory Stage 9 scenarios**:
  1. Launch with default configuration (`DefaultMissingFile`, `Dark`, `4s/4s/5s/2s`, zero implicit disk writes).
  2. Change refresh intervals (`Dashboard`, `Device Health`, `Task Manager`, `Network Monitor`) + bidirectional `NetworkMonitor` ↔ `Settings` sync + `Discard Changes` runtime rollback.
  3. Atomic `Save & Apply` persistence (`settings.conf` `0o600` inside `0o700` XDG dir).
  4. Simulated application restart reloading persisted intervals and `Light` theme automatically.
  5. Malformed binary/syntax config recovery (`RecoveredDefaults`), visible 2-line notice banner, and `.bak` preservation on subsequent save.
  6. Out-of-range/partial-invalid values (`0`, `999`, `9`) clamped safely while preserving valid sibling keys (`LoadedWithWarnings`), plus programmatic `0s` sanitization.
  7. Live theme switching (`Dark` → `Light` → `System` → `Dark`) across realized windows, SVG icons (`VerifiedUser` → `Warning` retention), and Cairo charts.
  8. Active-page periodic timer rescheduling across `Dashboard`, `Device Health`, `Task Manager`, and `Network Monitor` (`active_timer_count() == 1` when settled, pending `250 ms` warmup preserved, zero duplicate timers).
  9. Strict `0` background timers on `Settings`, `Storage Analyzer`, `Startup Manager`, `System Care`, and `Backup & Recovery`, plus leak-free `GtkStack` disposal on `drop(shell)`.
  10. Zero regressions across all 8 core modules + `Settings` at both `1280×800` and `1280×720`, and static verification of **zero `.unwrap()` / `.expect()`** in production code across all 11 Stage 9 source files.

---

## 5. Release Benchmarks, Resource Footprint & Visual QA

Measured on the optimized ThinLTO release binary (`target/release/banyux-control-center`, **`3.25 MiB` / `3,411,176 bytes`**):

### 5.1 Configuration & Theme Switch Microbenchmarks

| Operation | Sample Size | p50 Latency | p95 Latency |
| --- | --- | --- | --- |
| `parse_conf` (two-pass validation & parse) | `1,000` runs | **`1.32 µs`** | **`1.41 µs`** |
| `load_config_from_dir` (`O_NOFOLLOW` + `fstat` + read + parse) | `500` runs | **`142.41 µs`** | **`215.15 µs`** |
| `save_config_to_dir` (`.tmp` + `fdatasync` + `renameat` + dir `fsync` + `.bak`) | `50` runs | **`0.463 ms`** | **`2.346 ms`** |
| Live Dark ↔ Light theme switch across realized multi-page `BanyuxShell` (`1280×800`) | `40` toggles | **`34.11 ms`** | **`51.31 ms`** |

### 5.2 Live OS Process Telemetry (`Settings` & Light-Theme Views)

| Profile Scenario | Resolution | Steady CPU (`% of 1 core`) | `RssAnon` (Private Heap) | `Pss` | `VmRSS` | Net Memory Delta |
| --- | --- | --- | --- | --- | --- | --- |
| `Settings` — Dark (Default) | `1280×800` | **`0.000%`** (`0` ticks / `4.51s`) | `25.5 MiB` (`26,072 kB`) | `67.5 MiB` | `97.1 MiB` | **`0 kB`** |
| `Settings` — Dark (Default) | `1280×720` | **`0.000%`** (`0` ticks / `3.51s`) | `25.5 MiB` (`26,080 kB`) | `66.8 MiB` | `96.4 MiB` | **`0 kB`** |
| `Settings` — Light (`dashboard=6s, net=5s`) | `1280×800` | **`0.000%`** (`0` ticks / `4.52s`) | `25.5 MiB` (`26,140 kB`) | `67.0 MiB` | `96.6 MiB` | **`0 kB`** |
| `Settings` — Light (`dashboard=6s, net=5s`) | `1280×720` | **`0.000%`** (`0` ticks / `3.51s`) | `25.5 MiB` (`26,064 kB`) | `67.2 MiB` | `96.7 MiB` | **`0 kB`** |
| `Settings` — Recovery Notice Banner | `1280×720` | **`0.000%`** (`0` ticks / `3.04s`) | `25.6 MiB` (`26,264 kB`) | `67.4 MiB` | `97.0 MiB` | **`0 kB`** |

### 5.3 Direct Visual QA Inspection (`1280×800` & `1280×720`, Dark & Light)

All 9 rendered Xvfb screenshots were directly inspected (`Settings` Dark `1280×800` & `1280×720`, `Settings` Light `1280×800` & `1280×720`, `Settings` Recovery Notice `1280×720`, plus `Dashboard`, `Task Manager`, `Network Monitor`, and `Backup & Recovery` in `Light` mode):
- Zero vertical or horizontal clipping at `1280×800` or `1280×720` (both clean and with the 2-line yellow recovery banner visible).
- Crisp WCAG AA contrast across Dark and Light palettes, including disabled primary/secondary/stepper buttons (`#475569` / `#94A3B8`), `#0C4A6E` BANYUX logo container, Light-mode Cairo traffic chart (`#F1F5F9` canvas / `#CBD5E1` gridlines), and virtualized `ListView` selection highlights.
- Sidebar preserves the exact 8 core modules + separated `Settings` item + OS/kernel footer.
