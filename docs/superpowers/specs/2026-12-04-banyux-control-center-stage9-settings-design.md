# BANYUX Control Center — Stage 9: Settings & Application Configuration Design Specification

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Target OS:** Ubuntu 24.04 LTS / BANYUX OS (`edition = "2021"`, `rust-version = "1.75"`, `gtk4 = "0.9"` `v4_10`)
- **Branch & Baseline:** `feat/stage-0-1-dashboard` @ `6652238` (Stage 8.1 Selective Backup & Restore)
- **Scope:** Stage 9 (Final planned feature stage — dedicated `Settings` application configuration page, centralized configuration authority, live refresh-interval & theme application, and atomic XDG persistence). **Not a 9th system module; no Stage 10.**

---

## 1. Repository Audit Report (Verified Against `6652238`)

1. **Git State:** Clean working tree on branch `feat/stage-0-1-dashboard` at commit `6652238`.
2. **Navigation & Sidebar (`src/ui/mod.rs`, `src/ui/sidebar.rs`):**
   - `PageId::CORE_MODULES` defines the exact **8 core system modules** (`Dashboard`, `DeviceHealth`, `TaskManager`, `StorageAnalyzer`, `NetworkMonitor`, `StartupManager`, `SystemCare`, `BackupRecovery`).
   - `PageId::Settings` (`!is_core_module()`, `ALL_NAV[8]`) is visually separated below `.sidebar-nav-separator` and above `.sidebar-footer` (`hostname`, `os_pretty_name`, `Linux <kernel_release>`). No sidebar structural changes are required or permitted.
3. **Settings Placeholder (`src/ui/pages/settings.rs`):**
   - Currently renders a Stage 0 `PlaceholderPageSpec` listing per-module refresh interval customization, dark/system theme preferences, and Mukutist application metadata.
4. **Centralized Configuration & Refresh Interval Audit (`src/config.rs`, `src/ui/window.rs`, `src/system/advisories.rs`):**
   - `src/config.rs` defines identity constants (`APP_NAME`, `APP_ID`, `APP_VERSION`, `DEVELOPER`, `DEVELOPER_DOMAIN`, `SUPPORT_CONTACT`, `SECURITY_CONTACT`), `CPU_WARMUP_MS = 250`, `MIN_CPU_SAMPLE_GAP_MS = 200`, `RefreshIntervals`, `HealthThresholds`, and `AppConfig`.
   - **Hardcoded / Disconnected Configuration Spots Found:**
     1. `RefreshIntervals` contains an unused Stage 0 field `storage_analyzer_secs: u32` (`10`). Stage 4 implemented `Storage Analyzer` as strictly on-demand (`0` periodic timers, enforced by `tests/gtk_lifecycle.rs:1731`). Similarly, `Startup Manager`, `System Care`, `Backup & Recovery`, and `Settings` have `0` periodic timers. Only **4 modules** (`Dashboard`, `Device Health`, `Task Manager`, `Network Monitor`) use periodic live timers.
     2. `src/ui/window.rs:821–823` copies `dashboard_secs`, `device_health_secs`, and `task_manager_secs` into immutable `u32` stack locals at shell construction, preventing runtime updates without restarting.
     3. `src/ui/window.rs:1113–1117` duplicates Network Monitor interval clamping (`match secs { 1 => 1, 5 => 5, _ => 2 }`) outside `src/config.rs`.
     4. `src/system/advisories.rs:84` instantiates `HealthThresholds::default()` internally instead of accepting `&HealthThresholds` from `AppConfig` via `DashboardCollector::collect`.
     5. `src/app.rs:21` passes `AppConfig::default()` without loading persisted XDG user configuration.
5. **Styling, Icons & Cairo Theme Audit (`resources/style.css`, `src/ui/icons.rs`, `src/ui/window.rs`, `src/ui/pages/network_monitor.rs`):**
   - `ensure_display_stylesheet` (`window.rs:1770`) runs once and forces `set_gtk_application_prefer_dark_theme(true)`.
   - `resources/style.css` defines the Stitch dark-slate palette (`#111827`, `#1F2937`, `#0B1220`, `#F9FAFB`).
   - `src/ui/icons.rs` renders cached `gdk::Texture`s with dark-surface hex colors (`IconTone::OnSurface = #F9FAFB` used on `PageHeader` refresh buttons, `OnPrimaryContainer = #C4E7FF`, `OnSuccessContainer = #6BFF8F`).
   - `src/ui/pages/network_monitor.rs:1208–1220` paints `#111827` chart background and `#1E293B` gridlines directly via Cairo.
6. **Persistence Audit:**
   - Zero existing `AppConfig` disk persistence exists. `Cargo.toml` has only `gtk4 = "0.9"`, `sysinfo = "0.31"`, and `libc = "0.2"`. Both `startup.rs` and `backup_recovery.rs` already use `libc` `O_NOFOLLOW` + `.tmp` + `fsync` + atomic `renameat` patterns, which we reuse in `src/config.rs` with zero new dependencies.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. Replace the `Settings` placeholder (`src/ui/pages/settings.rs`) with a clean, native GTK4 application configuration page while keeping `Settings` strictly outside the 8 core system modules.
2. Make `src/config.rs` the single source of truth for refresh intervals, theme preferences, validation bounds, XDG path resolution, parser/serializer, and atomic persistence.
3. Allow live configuration of the **4 periodic polling modules** (`Dashboard`: `2..=30s`, default `4s`; `Device Health`: `2..=30s`, default `4s`; `Task Manager`: `2..=30s`, default `5s`; `Network Monitor`: `[1, 2, 5]s`, default `2s`) applied immediately without restarting the application or disrupting active workers.
4. Provide live **Theme Preferences** (`System`, `Dark`, `Light`) that cleanly adapt CSS surfaces, native GTK dark/light preference, cached SVG `IconTone` textures, transient modals, and the `Network Monitor` Cairo chart without breaking layout at `1280×800` or `1280×720`.
5. Persist preferences atomically to `$XDG_CONFIG_HOME/banyux-control-center/settings.conf` (`~/.config/banyux-control-center/settings.conf` fallback) with `O_NOFOLLOW` symlink guards, `64 KiB` size caps, partial-validity field recovery, and non-destructive `.bak` preservation of malformed files when saving.

### Non-Goals & Anti-Goals
- Adding a 9th core module, Software/Package Manager, background daemon, autostart hook, or Stage 10 features.
- Adding periodic polling timers to event-driven pages (`Storage Analyzer`, `Startup Manager`, `System Care`, `Backup & Recovery`, or `Settings`).
- Adding Cargo dependencies (`serde`, `toml`, `dirs`, `libadwaita`, etc.).
- Redesigning the Sidebar, Dashboard, or any of the 8 core modules.
- Using `.unwrap()` or `.expect()` in production Stage 9 code.

---

## 3. Architectural Approaches Considered

1. **Approach A (Selected): Zero-Dependency Key-Value `settings.conf` in `src/config.rs` + Shared `Rc<RefCell<AppConfig>>` in `BanyuxShell` + Display-Level Light CSS Override & Live `IconTone` Registry**
   - *How it works:* `src/config.rs` owns `AppConfig`, `ThemePreference`, `RefreshIntervals`, validation, XDG resolution, and `O_NOFOLLOW` atomic `settings.conf` I/O. `BanyuxShell` holds `Rc<RefCell<AppConfig>>` so route activation and active-page timer rescheduling always read validated intervals and keep `NetworkMonitorPage` (`1s / 2s / 5s`) and `SettingsPage` bidirectionally synced. `src/ui/theme.rs` manages `ThemePreference` → `ResolvedTheme` (`gio::SettingsSchemaSource` `org.gnome.desktop.interface` lookup for `System`, defaulting safely to `Dark` when absent), toggles a display-priority `CssProvider` (`resources/style_light.css`) on `gdk::Display`, updates `icons.rs` weak-referenced `gtk4::Image` paintables, and queues Cairo redraws.
   - *Trade-offs:* Zero external crates, zero changes to the 8 core modules' widget hierarchies, instant live switching (`< 1 ms`), and 100% immune to Dark-mode CSS regressions because `resources/style.css` remains the untouched base stylesheet.
2. **Approach B (Rejected): Add `toml` + `serde` Crates and Per-Widget Theme Callbacks Across All 9 Pages**
   - *Why rejected:* Violates the zero-unnecessary-dependency rule (`Cargo.toml` offline lock) and touches unrelated modules unnecessarily.
3. **Approach C (Rejected): Restart-Required Settings**
   - *Why rejected:* Violates Section 4 (*"Apply changes without restarting the entire application when technically safe"*).

---

## 4. Detailed Technical Specification

### 4.1 Configuration Data Model & Validation (`src/config.rs`)

- **Constants:**
  - `CONFIG_SCHEMA_VERSION: u32 = 1`
  - `CONFIG_DIR_NAME: &str = "banyux-control-center"`
  - `CONFIG_FILE_NAME: &str = "settings.conf"`
  - `CONFIG_BACKUP_FILE_NAME: &str = "settings.conf.bak"`
  - `MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024`
  - `MIN_POLL_INTERVAL_SECS: u32 = 2`
  - `MAX_POLL_INTERVAL_SECS: u32 = 30`
  - `DEFAULT_DASHBOARD_SECS: u32 = 4`
  - `DEFAULT_DEVICE_HEALTH_SECS: u32 = 4`
  - `DEFAULT_TASK_MANAGER_SECS: u32 = 5`
  - `DEFAULT_NETWORK_MONITOR_SECS: u32 = 2`
  - `NETWORK_MONITOR_ALLOWED_SECS: [u32; 3] = [1, 2, 5]`
- **`ThemePreference`:**
  - Variants: `System` (`"system"`), `Dark` (`"dark"`, `#[default]`), `Light` (`"light"`).
  - `Default` is `ThemePreference::Dark` to preserve BANYUX Control Center's signature Stitch dark-slate appearance on fresh launch unless the user selects `System` or `Light`.
- **`RefreshIntervals`:**
  - Fields: `dashboard_secs: u32` (`4`), `device_health_secs: u32` (`4`), `task_manager_secs: u32` (`5`), `network_monitor_secs: u32` (`2`).
  - Dead Stage 0 `storage_analyzer_secs` field is removed so `RefreshIntervals` represents only modules that actually poll. Legacy `storage_analyzer_secs` keys in `settings.conf` are silently accepted as deprecated no-ops during parsing for backward/migration safety.
- **Validation (`validate` & `sanitized`):**
  - `dashboard_secs`, `device_health_secs`, `task_manager_secs` must each be within `2..=30`. Values `< 2` (including `0`) or `> 30` fail `validate()` and reset to their per-module default (`4s`, `4s`, `5s`) in `sanitized()`. (Interactive UI steppers clamp within `2..=30`.)
  - `network_monitor_secs` must be in `[1, 2, 5]`. Any other value fails `validate()` and resets to `2` in `sanitized()` (`normalize_network_interval_secs` is reused by `NetworkMonitorPage` and `window.rs`).
  - `HealthThresholds::validate()` verifies percentage fields (`cpu_usage_*_pct`, `ram_*_pct`, `swap_*_pct`, `storage_*_pct`) are finite in `(0.0, 100.0]`, temperature fields (`cpu_temp_*_c`) are finite in `(0.0, 150.0]`, and each pair satisfies `warning < critical`; `sanitized()` falls back per invalid pair. (`HealthThresholds` remain internal defaults in `settings.conf` v1.)

### 4.2 File Format, Parsing, Migration & Safe Recovery (`settings.conf`)

- **Format (`schema_version = 1`):**
  ```ini
  # BANYUX Control Center Configuration (v1)
  schema_version = 1
  theme = dark
  dashboard_secs = 4
  device_health_secs = 4
  task_manager_secs = 5
  network_monitor_secs = 2
  ```
- **XDG Path Resolution (`resolve_config_dir_with_env`):**
  1. Test/CLI override env `BANYUX_CONFIG_DIR` if non-empty, absolute (`Path::is_absolute()`), not `"/"`, and free of `.` / `..` segments.
  2. `$XDG_CONFIG_HOME/banyux-control-center` if `$XDG_CONFIG_HOME` is non-empty, **absolute**, not `"/"`, and free of `.` / `..` segments (relative paths in `$XDG_CONFIG_HOME` are ignored per the XDG Base Directory Specification).
  3. `$HOME/.config/banyux-control-center` if `$HOME` is non-empty, absolute, not `"/"`, and free of `.` / `..`; otherwise `libc::getpwuid_r(libc::geteuid())` `pw_dir` + `/.config/banyux-control-center`.
- **Two-Pass Parsing & Sanitized Diagnostics (`parse_conf`):**
  - Pass 1 checks syntax across all non-empty/non-comment lines and validates `schema_version` (`1` or omitted; `0`, `> 1`, or malformed `schema_version` aborts the entire parse into `RecoveredDefaults` so bottom-of-file version mismatches never partially apply earlier lines). Empty/comment-only files return `LoadedClean` with defaults.
  - Pass 2 parses recognized keys (`theme`, `dashboard_secs`, `device_health_secs`, `task_manager_secs`, `network_monitor_secs`), treats legacy `storage_analyzer_secs` as a silent deprecated no-op, ignores unknown `snake_case` keys with a sanitized warning, and if duplicate keys appear, retains an earlier valid value when a later duplicate is invalid while recording a warning.
  - All untrusted keys, values, paths, and OS error messages are passed through `sanitize_display_text` (stripping C0/C1 controls and Unicode Bidi overrides `U+202A..=U+202E`, `U+2066..=U+2069`).
- **Safe Load Behavior (`load_config_from_dir`):**
  - Opens `config_dir` with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` and `settings.conf` with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`, verifying `S_ISREG` and `st_size <= MAX_CONFIG_FILE_BYTES` (bounded `take(MAX_CONFIG_FILE_BYTES + 1)` read).
  - **Missing `config_dir` or `settings.conf` (`ENOENT`):** Returns `ConfigLoadReport { config: AppConfig::default(), status: ConfigLoadStatus::DefaultMissingFile, warnings: vec![], preserve_existing_on_next_save: false }`. Does **not** write to disk on startup.
  - **Symlink (`ELOOP`), non-regular file (`!S_IFREG`), unreadable file, `> 64 KiB` size, NUL/non-UTF-8 bytes, syntax error, or unsupported `schema_version`:**
    - Returns `AppConfig::default()` with `status: ConfigLoadStatus::RecoveredDefaults` (`preserve_existing_on_next_save = true` when an existing regular file `<= 64 KiB` had malformed content or unsupported version) and sanitized `warnings`. Startup remains 100% read-only.
  - **Partially Invalid Values (`schema_version = 1` or omitted):**
    - Valid fields are kept; only invalid fields reset individually to their per-module defaults with `status: ConfigLoadStatus::LoadedWithWarnings` and `preserve_existing_on_next_save = true`.
- **Atomic Persistence (`save_config_to_dir`):**
  1. Calls `config.validate()?` first — invalid `AppConfig` structs cannot be written.
  2. Creates ancestor directories up to `config_dir.parent()`, opens `parent_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`), runs `libc::mkdirat(parent_fd, leaf_c, 0o700)` (allowing `EEXIST`), opens `leaf_fd` with `openat(parent_fd, leaf_c, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` (blocking symlinked `banyux-control-center` without TOCTOU `chmod`), and `fchmod(leaf_fd, 0o700)` + `fsync(parent_fd)` if newly created.
  3. Inspects `settings.conf` via `fstatat(leaf_fd, "settings.conf", AT_SYMLINK_NOFOLLOW)`: if it exists and is **not** `S_IFREG` (e.g., symlink, directory, FIFO), aborts with `ConfigSaveError::UnsafeTarget`.
  4. If `preserve_existing_backup` is true and `settings.conf` exists as `S_IFREG` (`<= MAX_CONFIG_FILE_BYTES`), inspects `settings.conf.bak` via `fstatat(AT_SYMLINK_NOFOLLOW)` (aborting with `UnsafeTarget` if `.bak` is non-regular/symlink!) and stages `.settings.conf.bak.tmp-<pid>-<seq>` (`0o600`) + `fdatasync` + `renameat` to `settings.conf.bak` before replacing `settings.conf`.
  5. Writes serialized UTF-8 bytes into `.settings.conf.tmp-<pid>-<seq>` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0o600`), flushes via `sync_data()`, atomically renames over `settings.conf` via `libc::renameat`, and `libc::fsync`s `leaf_fd` (unlinking `.tmp` on any intermediate write/sync/rename failure).

### 4.3 Live Theme Engine (`src/ui/theme.rs`, `src/ui/icons.rs`, `resources/style_light.css`)

- **System Theme Detection & Leak-Free Listener Lifecycle:**
  - Uses `gtk4::gio::SettingsSchemaSource::default().and_then(|s| s.lookup("org.gnome.desktop.interface", true))`, checking `schema.has_key("color-scheme")` and `schema.has_key("gtk-theme")` before calling `gio::Settings::new_full(&schema, None, None)` so stripped/missing schemas never emit `g_critical` aborts.
  - Pure helper `resolve_theme_from_system_values(color_scheme: Option<&str>, gtk_theme: Option<&str>, env_gtk_theme: Option<&str>) -> ResolvedTheme` checks `"prefer-dark"` / `"prefer-light"`, checks `-dark` and `:dark` suffixes (case-insensitive) on `"default"`, and falls back to `Dark` when no desktop schema exists.
  - `register_theme_listener` returns an RAII `ThemeListenerGuard(u64)` held inside `BanyuxShell`'s stack notification closure (mirroring `DrainGuard`); when the last `ThemeListenerGuard` drops or switches away from `ThemePreference::System`, both `gio::Settings` signal handlers are disconnected so zero closures or `GtkStack` references leak across shell drops.
  - `apply_theme_preference` installs the base stylesheet once on `gdk::Display` (even in `BanyuxShell::new` tests), short-circuits CSS/icon/listener work when `ResolvedTheme` is unchanged, and clones listener/icon handles before releasing `RefCell` borrows.
- **Light Theme Overrides (`resources/style_light.css`):**
  - Loaded into a dedicated `gtk4::CssProvider` at `STYLE_PROVIDER_PRIORITY_APPLICATION + 1` when `ResolvedTheme == Light`, paired with GTK 4.20+ `gtk-interface-color-scheme` (falling back to `GtkSettings::set_gtk_application_prefer_dark_theme(resolved == Dark)` on GTK 4.10–4.18).
  - Covers all surfaces, child button `label` rules (`nav-item.active label`, `tm-sort-btn.active label`, `nm-live-btn label`, `sm-filter-pill label`, `btn-primary/danger label` using `color: inherit` with `#475569` disabled contrast, `sa-open-btn label`), `.surface-panel scrolledwindow > viewport`, `textview.sm-source-view text`, `listview.tm-listview`, `searchentry.tm-search-entry`, semantic warning/danger/info boxes, WCAG AA darkened accents (`#0284C7`, `#15803D`, `#B45309`, `#DC2626`), dark `.brand-logo-box` (`#0C4A6E`) for the `#38BDF8` cube logo, and `window.banyux-modal`.
- **Live Icon & Cairo Updates:**
  - `src/ui/icons.rs` caches textures by `(IconName, IconTone, ResolvedTheme)`, replaces `panic!` with a 1×1 transparent `gdk::MemoryTexture` fallback, and stores `(glib::WeakRef<gtk4::Image>, Cell<IconName>, Cell<IconTone>)` (updating both cells in place inside `set_icon_tone` and pruning dead `WeakRef`s) so toggling Dark ↔ Light never reverts dynamic status icons (`VerifiedUser` ↔ `Warning`).
  - `NetworkMonitorPage` checks `ui::theme::current_resolved_theme()` inside `draw_traffic_chart` (`#F1F5F9` canvas, `#CBD5E1` grid, `#0284C7` RX, `#16A34A` TX in Light mode) and exposes `queue_chart_redraw()`.

### 4.4 Native GTK4 `SettingsPage` (`src/ui/pages/settings.rs`) & Shell Wiring (`src/ui/window.rs`)

- **Layout (Designed for `<= 580 px` natural height — zero clipping or forced scroll at `1280×800` & `1280×720`):**
  1. **Header (`PageHeader::new_simple`):** Title `"Settings"`, subtitle `"Application preferences, live refresh intervals, theme mode, and BANYUX Control Center metadata"`.
  2. **Conditional Startup Notice Banner (`sc-warning-box`):** Hidden when clean; capped to a concise summary + up to 2 sanitized items (`+ N more`) so total page height stays `<= 720 px` even when visible.
  3. **Two-Column Main Workspace (`Horizontal`, `14px` gap):**
     - **Left Card (`hexpand = true`): Live Monitoring Refresh Intervals** (`Dashboard` `2..=30s` default `4s`, `Device Health` `2..=30s` default `4s`, `Task Manager` `2..=30s` default `5s`, `Network Monitor` `[1, 2, 5]s` default `2s`, plus event-driven modules note).
     - **Right Column (`width_request = 380`):** **Appearance & Theme Card** (`System Default`, `Dark`, `Light` + `Active: Dark / Light` badge) and **Application & Configuration Card** (`APP_NAME`, `APP_VERSION`, `APP_ID`, `DEVELOPER`, `DEVELOPER_DOMAIN`, `SUPPORT_CONTACT`, `SECURITY_CONTACT`, `GPL-3.0-or-later`, and sanitized `settings.conf` path).
  4. **Bottom Action & Feedback Strip (`surface-card`):**
     - Status badge (`Saved`, `Unsaved`, `Defaults Restored`, `Save Error`) + feedback message + `Reset to Defaults`, `Discard Changes`, and `Save & Apply`.
- **Bidirectional Sync, Timer Rescheduling & Worker Invariants (`BanyuxShell`):**
  - `SettingsPage::new` receives `(startup_report, disk_saved_config, live_config)` so runtime `NetworkMonitorPage` interval changes made prior to opening `Settings` appear accurately as unsaved live changes, and `on_discard_to_saved` reverts both theme and `NetworkMonitorPage` / `BanyuxShell` state to `disk_saved_config` (while failed saves preserve draft + `preserve_existing_on_next_save`).
  - `BanyuxShell::new` sanitizes `config`, dynamically reads `HealthThresholds` from `Rc<RefCell<AppConfig>>`, uses `.max(1)` timer floors, and reschedules active-page intervals via `ActiveTimers::replace_periodic` (preserving `DashboardCollector` baselines, `ProcessRefreshWorker` / `NetworkMonitorWorker` epochs, and any active warmup without duplicate timers or touching `StorageScanWorker`, `StartupWorker`, `SystemCareWorker`, or `BackupRecoveryWorker`).
