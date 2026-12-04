# Stage 9: Settings & Application Configuration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the dedicated `Settings` application configuration page, centralized validated `AppConfig` with atomic XDG persistence, live refresh-interval updates across polling modules, and live `System` / `Dark` / `Light` theme support without adding a 9th core module or external dependencies.

**Architecture:** `src/config.rs` serves as the single authority for refresh interval bounds, `ThemePreference`, validation/sanitization, XDG path resolution, safe corrupted-file fallback, and `O_NOFOLLOW` + `.tmp` + `fdatasync` + `renameat` + dir-`fsync` persistence (`~/.config/banyux-control-center/settings.conf`). `src/ui/theme.rs` + `resources/style_light.css` + `src/ui/icons.rs` provide zero-dependency live `System`/`Dark`/`Light` switching across GTK widgets, SVG icon paintables, transient modals, and Cairo charts. `BanyuxShell` holds `Rc<RefCell<AppConfig>>` so `SettingsPage` (`src/ui/pages/settings.rs`) and `NetworkMonitorPage` stay bidirectionally synced while keeping `0` timers on `Settings` and event-driven pages.

**Tech Stack:** Rust (`edition = "2021"`, `rust-version = "1.75"`), `gtk4 = "0.9"` (`features = ["v4_10"]`), `sysinfo = "0.31"`, `libc = "0.2"`. Zero new Cargo dependencies.

**Spec:** `docs/superpowers/specs/2026-12-04-banyux-control-center-stage9-settings-design.md`

## Global Constraints

- Exact module architecture: **8 core modules** (`PageId::CORE_MODULES.len() == 8`) + **1 separate `Settings` route** (`!PageId::Settings.is_core_module()`). Never add a 9th core module.
- `Cargo.toml` dependencies remain unchanged (`gtk4 = "0.9"`, `sysinfo = "0.31"`, `libc = "0.2"`), `rust-version = "1.75"`, GTK floor `v4_10`.
- Zero `.unwrap()` or `.expect()` in new or modified production Stage 9 code (`src/config.rs`, `src/ui/theme.rs`, `src/ui/icons.rs`, `src/ui/pages/settings.rs`, `src/ui/window.rs`, `src/app.rs`).
- Periodic polling intervals apply **only** to `Dashboard` (`2..=30s`, default `4s`), `Device Health` (`2..=30s`, default `4s`), `Task Manager` (`2..=30s`, default `5s`), and `Network Monitor` (`[1, 2, 5]s`, default `2s`). `Storage Analyzer`, `Startup Manager`, `System Care`, `Backup & Recovery`, and `Settings` MUST maintain `0` periodic timers.
- Layout must remain crisp, unclipped, and free of forced vertical/horizontal scrolling at both `1280×800` and `1280×720`.
- Continue on branch `feat/stage-0-1-dashboard` from `6652238`; do NOT merge to `main` and do NOT push to remote.

## Review Focus

1. **Relative/`..` `$XDG_CONFIG_HOME` or symlinked `settings.conf` / config directory:** Relative, `"/"`, or `.`/`..` `$XDG_CONFIG_HOME` paths must be ignored in favor of `$HOME/.config`; `save_config_to_dir` must create the leaf dir via `mkdirat` + `openat(O_NOFOLLOW | O_DIRECTORY)` (never `create_dir_all` + `chmod` on a symlink!) and reject non-regular `settings.conf` or `settings.conf.bak` (`UnsafeTarget`), while sanitizing all untrusted diagnostics against C0/C1 controls and Unicode Bidi overrides.
2. **Interval underflow (`0`), negative values, `u32` overflow, and unsupported `network_monitor_secs` (`3`, `99`):** Must never reach `glib::timeout_add_seconds_local(0, ...)`; disk parser (two-pass so bottom `schema_version` errors abort cleanly) and `AppConfig::sanitized()` reset invalid fields to per-module defaults (`4s/4s/5s/2s`) while preserving valid sibling settings, and `HealthThresholds` validates `%` in `(0.0, 100.0]` and `°C` in `(0.0, 150.0]`.
3. **Corrupted `settings.conf` preservation:** Launching with a malformed `settings.conf` remains 100% read-only; saving later preserves the broken file at `settings.conf.bak` (`0o600`) before atomically committing `settings.conf`, and failed writes (`EACCES` / `ENOSPC`) unlink `.tmp` and keep `SettingsPage` draft + `preserve_existing_on_next_save` intact.
4. **Bidirectional `NetworkMonitorPage` ↔ `SettingsPage` sync, lazy build & duplicate timer prevention:** `SettingsPage::new` takes `(startup_report, disk_saved_config, live_config)` + `on_discard_to_saved` so runtime `NetworkMonitorPage` changes (`1s/2s/5s`) stay synced without polluting `~/.config`, and `ActiveTimers::replace_periodic` reschedules active timers without warmup bursts, epoch resets, or duplicate timers.
5. **Leak-free theme switching during active workers and open modals in headless/minimal environments:** `ThemeListenerGuard` RAII + weak-only closures + `schema.has_key(...)` + `(WeakRef<gtk4::Image>, Cell<IconName>, Cell<IconTone>)` ensure `Dark ↔ Light ↔ System` restyles CSS (`style_light.css` child `label`, `scrolledwindow`, `textview`, WCAG AA accents), dynamic status icons, and Cairo charts without panics, worker disruption, or `GtkStack` reference cycles.

---

### Task 1: Centralized Configuration, Validation, Migration & Atomic XDG Persistence (`src/config.rs`, `src/system/advisories.rs`, `src/system/mod.rs`)

**Files:**
- Modify: `src/config.rs`
- Modify: `src/system/advisories.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Produces in `src/config.rs`:
  - `ThemePreference::{System, Dark, Light}` (`as_str`, `parse_str`, `label`, `description`)
  - `RefreshIntervals { dashboard_secs, device_health_secs, task_manager_secs, network_monitor_secs }` (`validate`, `sanitized`, constants `MIN_POLL_INTERVAL_SECS = 2`, `MAX_POLL_INTERVAL_SECS = 30`, `NETWORK_MONITOR_ALLOWED_SECS = [1, 2, 5]`, `normalize_general_interval_secs`, `normalize_network_interval_secs`)
  - `AppConfig { pub theme: ThemePreference, pub refresh: RefreshIntervals, pub thresholds: HealthThresholds }` (`validate`, `sanitized`, `serialize_conf`, `parse_conf`)
  - `ConfigLoadStatus::{DefaultMissingFile, LoadedClean, LoadedWithWarnings, RecoveredDefaults}`, `ConfigLoadReport`, `ConfigSaveError`
  - `resolve_config_dir() -> Option<PathBuf>`, `resolve_config_dir_with_env(override_dir: Option<&OsStr>, xdg_config_home: Option<&OsStr>, home_dir: Option<&OsStr>) -> Option<PathBuf>`, `config_file_path(config_dir: &Path) -> PathBuf`
  - `load_config() -> ConfigLoadReport`, `load_config_from_dir(config_dir: &Path) -> ConfigLoadReport`
  - `save_config(config: &AppConfig, preserve_existing_backup: bool) -> Result<PathBuf, ConfigSaveError>`, `save_config_to_dir(config: &AppConfig, config_dir: &Path, preserve_existing_backup: bool) -> Result<PathBuf, ConfigSaveError>`
- Updates `evaluate_advisories_with_thresholds(..., thresholds: &HealthThresholds)` in `src/system/advisories.rs` (keeping `evaluate_advisories` wrapper for existing callers) and `DashboardCollector::collect_with_thresholds(&mut self, thresholds: &HealthThresholds)` in `src/system/mod.rs`.

- [ ] **Step 1: Write failing unit tests in `src/config.rs`** covering:
  - Explicit defaults (`ThemePreference::Dark`, `4s / 4s / 5s / 2s`), `validate()`, and `sanitized()` on underflow (`0`), overflow (`u32::MAX`, `"99999999999999"`), negative (`"-3"`), and invalid `network_monitor_secs` (`3`, `10`).
  - `parse_conf` & `serialize_conf` round-trip, comments/whitespace, legacy `storage_analyzer_secs = 10` & unknown-key migration tolerance, partial invalidity (`task_manager_secs = 12` preserved when `dashboard_secs = 0`), malformed syntax & `schema_version = 99` recovery.
  - `resolve_config_dir_with_env` rejecting relative `XDG_CONFIG_HOME` (`"rel/cfg"`) and using absolute `XDG_CONFIG_HOME` or `HOME/.config`.
  - `load_config_from_dir` & `save_config_to_dir` on missing dir, clean atomic write (`0o600`, zero leftover `.tmp`), corrupted-file startup read-only behavior + `settings.conf.bak` preservation on subsequent save, symlinked `settings.conf` / symlinked `config_dir` rejection (`UnsafeTarget`), oversized `> 64 KiB` file rejection, and read-only directory write failure cleanup.
- [ ] **Step 2: Run `cargo test --offline --lib config::tests` to confirm RED.**
- [ ] **Step 3: Implement the `src/config.rs` model, parser, validator, XDG resolver, and `O_NOFOLLOW` atomic persistence + `DashboardCollector::collect_with_thresholds`.**
- [ ] **Step 4: Run `cargo test --offline --lib` and `cargo clippy --offline --lib -- -D warnings` to confirm GREEN.**

---

### Task 2: Zero-Dependency Live Theme Engine & Native GTK4 `SettingsPage` (`src/ui/theme.rs`, `resources/style_light.css`, `src/ui/icons.rs`, `src/ui/mod.rs`, `src/ui/pages/network_monitor.rs`, `src/ui/pages/settings.rs`, `tests/gtk_lifecycle.rs`)

**Files:**
- Create: `src/ui/theme.rs`
- Create: `resources/style_light.css`
- Modify: `src/ui/icons.rs`
- Modify: `src/ui/mod.rs`
- Modify: `src/ui/pages/network_monitor.rs`
- Modify: `src/ui/pages/settings.rs`
- Modify: `resources/style.css`
- Modify: `tests/gtk_lifecycle.rs` (update `verify_sidebar_and_placeholders` + add `SettingsPage` unit/UI tests)

**Interfaces:**
- Produces in `src/ui/theme.rs`:
  - `ResolvedTheme::{Dark, Light}`, `ThemeListenerGuard`
  - `resolve_theme_from_system_values(color_scheme: Option<&str>, gtk_theme: Option<&str>, env_gtk_theme: Option<&str>) -> ResolvedTheme`
  - `resolve_theme_preference(pref: ThemePreference) -> ResolvedTheme`
  - `apply_theme_preference(pref: ThemePreference) -> ResolvedTheme`
  - `current_theme_preference() -> ThemePreference`, `current_resolved_theme() -> ResolvedTheme`
  - `register_theme_listener(cb: Rc<dyn Fn(ResolvedTheme)>) -> ThemeListenerGuard`
- Produces in `src/ui/pages/settings.rs`:
  - `SettingsPageCallbacks { pub on_preview_theme: Rc<dyn Fn(ThemePreference) -> ResolvedTheme>, pub on_apply_and_save: Rc<dyn Fn(AppConfig, bool) -> Result<PathBuf, String>>, pub on_discard_to_saved: Rc<dyn Fn(AppConfig)> }`
  - `SettingsPage::new(startup_report: ConfigLoadReport, disk_saved_config: AppConfig, live_config: AppConfig, config_path_display: String, resolved_theme: ResolvedTheme, callbacks: SettingsPageCallbacks) -> Self`
  - `SettingsPage` methods: `widget()`, `draft_config()`, `saved_config()`, `is_dirty()`, `is_save_enabled()`, `is_discard_enabled()`, `status_badge_text()`, `status_message_text()`, `sync_external_network_interval(secs: u32)`, `sync_resolved_theme_badge(resolved: ResolvedTheme)`, plus test helpers (`set_dashboard_interval_for_test`, `set_device_health_interval_for_test`, `set_task_manager_interval_for_test`, `set_network_interval_for_test`, `select_theme_for_test`, `trigger_save_for_test`, `trigger_discard_for_test`, `trigger_reset_defaults_for_test`, `status_message_tooltip_for_test`).

- [ ] **Step 1: Write failing unit/UI tests** in `src/ui/theme.rs` & `tests/gtk_lifecycle.rs` verifying `IconTone` Dark vs Light hex substitution, missing-GSettings-schema safety on `ThemePreference::System`, `SettingsPage` interval steppers/presets, dirty/save/discard/reset flows, save error handling, startup warning banner display, and `1280×800` / `1280×720` layout height (`<= 720`).
- [ ] **Step 2: Run `cargo test --offline --lib ui::` and `xvfb-run -a cargo test --offline --test gtk_lifecycle` to confirm RED.**
- [ ] **Step 3: Implement `src/ui/theme.rs`, `resources/style_light.css`, live `IconTone` WeakRef re-tinting in `src/ui/icons.rs`, Light-aware Cairo chart colors in `src/ui/pages/network_monitor.rs`, `.st-*` styles in `resources/style.css`, and `SettingsPage` in `src/ui/pages/settings.rs`.**
- [ ] **Step 4: Run `cargo test --offline --lib` to confirm unit tests GREEN (full `gtk_lifecycle` wired in Task 3).**

---

### Task 3: `BanyuxShell` Live Settings Wiring, App Startup Persistence, Full Lifecycle Suite & Documentation (`src/ui/window.rs`, `src/app.rs`, `tests/gtk_lifecycle.rs`, `README.md`)

**Files:**
- Modify: `src/ui/window.rs`
- Modify: `src/app.rs`
- Modify: `tests/gtk_lifecycle.rs`
- Modify: `README.md`

**Interfaces:**
- Updates `BanyuxShell` in `src/ui/window.rs`:
  - `BanyuxShell::new(config: AppConfig) -> Self` and `BanyuxShell::new_with_load_report(report: ConfigLoadReport, config_dir_override: Option<PathBuf>) -> Self`
  - `BanyuxShell::live_config(&self) -> AppConfig` and `BanyuxShell::saved_config(&self) -> AppConfig`
  - `apply_runtime_config_weak` (internal helper that sanitizes `AppConfig`, applies theme, syncs `net_ctrl` + `NetworkMonitorPage`, and reschedules active periodic timer via `replace_periodic` without duplicates or worker disruption)
  - `BanyuxShell::settings_page(&self) -> Option<SettingsPage>` and `BanyuxShell::network_monitor_page(&self) -> Option<NetworkMonitorPage>`
  - `build_application_window_with_report(app: &gtk4::Application, report: ConfigLoadReport) -> gtk4::ApplicationWindow` (with `build_application_window(app, config)` preserved for compatibility)
- Updates `src/app.rs` to call `load_config()` at activation and pass `ConfigLoadReport` into `build_application_window_with_report`.

- [ ] **Step 1: Expand `tests/gtk_lifecycle.rs` with all 10 Stage 9 verification scenarios** (default launch, interval changes, save & reload across simulated restart, malformed config recovery + `.bak`, invalid value clamping, live theme switching `Dark → Light → System → Dark` with active pages/modals, live timer rescheduling without duplicate timers, bidirectional `NetworkMonitor` ↔ `Settings` interval sync, `0` timers on `Settings` & event-driven modules, zero `GtkStack` leaks on drop, and zero regressions across all 8 core modules).
- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` to confirm RED before `window.rs` wiring.**
- [ ] **Step 3: Implement `src/ui/window.rs`, `src/app.rs`, and `README.md` updates.**
- [ ] **Step 4: Run `cargo fmt --check`, `cargo clippy --offline --all-targets -- -D warnings`, and all 4 test suites (`gtk_lifecycle`, `telemetry_integration`, `bins`, `lib`) to confirm 100% GREEN.**
