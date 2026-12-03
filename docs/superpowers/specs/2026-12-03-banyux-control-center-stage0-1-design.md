# BANYUX Control Center (Stage 0 & Stage 1) — Design Specification

**Date:** 2026-12-03  
**Target OS:** BANYUX OS (Ubuntu-based Linux, Ubuntu 24.04 LTS baseline)  
**Development Scope:** Stage 0 (Project Skeleton & Shared Architecture) + Stage 1 (Live Dashboard) ONLY  

---

## 1. Intent and Purpose

**BANYUX Control Center** is the native desktop system-management application for **BANYUX OS**, an Ubuntu-based Linux distribution. It serves both everyday users checking overall computer health and power users inspecting system resources on modest consumer hardware (4–8 GB RAM, low-power Intel or AMD processors).

The application consolidates eight system-management modules plus an application `Settings` page into **one native GTK4 binary** with zero background daemons, zero automatic startup entries, and zero polling on inactive pages. Its visual identity preserves the **Stitch BANYUX Control Center** dark-slate specification: crisp tonal layering, `1px` low-contrast borders, restrained sky-cyan (`#38BDF8`) accents, semantic status pills, tabular numeric telemetry, and honest hardware reporting.

This document specifies **Stage 0 (initialization, shared UI shell, centralized configuration, and page placeholders)** and **Stage 1 (live Dashboard with real Linux telemetry)**. Development **must stop completely** after Stage 1 testing and verification to await explicit maintainer approval before Stage 2 (`Device Health`).

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. Deliver a modular Rust + `gtk4-rs` project (`banyux-control-center/`) structured for clean stage-by-stage expansion through Stage 9.
2. Preserve the Stitch visual identity faithfully in native GTK4 CSS, remaining usable at `1280×800`, `1280×720`, and resized desktop windows.
3. Keep the exact **8 core modules** (`Dashboard`, `Device Health`, `Task Manager`, `Storage Analyzer`, `Network Monitor`, `Startup Manager`, `System Care`, `Backup & Recovery`) while adding **`Settings`** as a separate application configuration route (not a 9th core module) at the bottom of the primary nav above the OS/kernel footer.
4. Centralize all page refresh intervals in `src/config.rs` (`Dashboard`: 4s, `Device Health`: 4s, `Task Manager`: 5s, `Storage Analyzer`: 10s, `Network Monitor`: 2s).
5. Implement **Dashboard (Stage 1)** using real Linux telemetry updated **in-place** on existing GTK widgets, with baseline-calibrated CPU and network RX/TX byte-delta throughput, optional CPU thermal sensor handling (`Unavailable` when absent), explicit root filesystem (`/`) identification, `/proc/loadavg` task count, and non-blocking Ubuntu/Linux advisory checks.
6. Maintain full build and runtime compatibility with **Ubuntu 24.04 LTS** (the BANYUX OS base) as well as non-Ubuntu Linux development hosts (such as Arch Linux).

### Non-Goals (Stage 0–1)
- Functional implementation of Modules 2–8 (`Device Health` through `Backup & Recovery`) — rendered as styled, informative placeholder views in Stage 0–1.
- Interactive `Settings` controls (refresh interval editors, theme switches) — rendered as navigation + placeholder view only in Stage 0–1.
- Privileged Polkit actions, package installation, service modification, process termination, or file deletion.
- Building the final `.deb` binary package (Stage 0 creates `packaging/debian/` metadata files; full `.deb` packaging and integration happen in Stage 9).

### Anti-Goals (Hard Failure Conditions)
- Calling `sysinfo::System::refresh_all()` or `sysinfo::System::refresh_processes()` on the Dashboard or application shell.
- Running a permanent background daemon, autostart entry, or permanent worker thread pool (including `sysinfo`'s default `rayon` multithread pool).
- Leaving any timer active when `Dashboard` is not the visible page or when closing the application window.
- Displaying a misleading initial `0.0%` CPU reading or bogus initial network throughput before two baseline-separated samples exist.
- Treating unavailable hardware sensors (e.g., missing `hwmon` CPU temperature) or absent Ubuntu-specific paths (e.g., `/var/cache/apt/archives` on non-APT hosts) as errors or failures.
- Claiming whole-disk storage analysis on the Dashboard when measuring only the root filesystem (`/`).
- Destroying and recreating GTK card/label widget trees on periodic refresh ticks.
- Using GTK `>= 4.16`-only symbols or Rust `edition = "2024"` features that break compilation on stock Ubuntu 24.04 LTS toolchains.

---

## 3. Master Performance, Security, and Stack Rules

### Mandatory Technology Stack
- **Language & Build:** Rust (`edition = "2021"`, `rust-version = "1.75"`), Cargo.
- **GUI:** `gtk4` (`0.9`, `features = ["v4_10"]` — compatible with Ubuntu 24.04's GTK `4.14` and GTK `4.24+`). Pure `gtk4-rs` without `libadwaita`, Electron, Tauri, WebView, React, or Python.
- **System Telemetry:**
  - `sysinfo` (`0.31`, `default-features = false, features = ["system"]` — disables `multithread`/`rayon` so zero background worker threads are spawned).
  - `libc` (`0.2`, for `statvfs` on `"/"`).
  - Direct Linux `/proc` and `/sys` pseudo-filesystem readers.
- **Dev Dependencies:** None required (`[dev-dependencies]` kept empty; integration tests use `std::env::temp_dir()` with an RAII cleanup struct).

### Twelve Performance Rules (Enforced Across All Stages)
1. No background daemon.
2. No automatic application startup.
3. No continuous polling when a page is inactive.
4. Avoid unnecessary heap allocations.
5. Avoid excessive GTK widget creation (construct once, mutate in place).
6. Do not scan the entire filesystem repeatedly.
7. Do not enumerate all processes unless Task Manager is active.
8. Do not refresh metrics more frequently than necessary.
9. Do not use heavy animations or visual effects.
10. Do not block the GTK main thread with expensive operations.
11. Use background workers only for genuinely expensive operations (none needed in Stage 1).
12. Cancel or stop unnecessary monitoring when leaving a page or closing the application.

### Security Rules
- Never run the GUI as root (detect `libc::geteuid() == 0` at startup and print a warning/refuse or display a non-root warning banner; specifically, refuse root GUI launch cleanly with an explanatory stderr message unless overridden in tests, or warn clearly—**Builder Call:** refuse running GUI as `euid == 0` in `main.rs` with a clear stderr message per *"Never run the entire GUI as root"*).
- Never use unrestricted shell execution (`sh -c`) for system management.
- Treat all `/proc`, `/sys`, and `/var` reads as potentially unavailable or `EACCES`-restricted.
- Require explicit user confirmation for any future destructive actions (Stages 3, 4, 6, 7, 8).

### Verification Gates (Stage 1)
All five commands must pass cleanly with zero warnings/errors:
- `cargo fmt --check`
- `cargo check`
- `cargo test`
- `cargo clippy -- -D warnings`
- `cargo build --release`

---

## 4. Architectural Approaches Considered

### Approach 1: Pure `gtk4-rs` + Page-Scoped Timer + Hybrid Granular `sysinfo` & Direct `/proc`/`/sys` Readers *(Selected)*
- **Structure:** Pure `gtk4` widget hierarchy styled by a single `CssProvider` (`resources/style.css`) and cached SVG textures (`resources/icons/`). Each page builds its GTK widgets once and exposes typed in-place update methods. `window.rs` owns an `ActiveTimers` controller tied to `Stack::connect_visible_child_name_notify` and `Window::connect_close_request`. Telemetry combines a single-threaded `sysinfo::System` (`CpuRefreshKind::nothing().with_cpu_usage()` and `MemoryRefreshKind::nothing().with_ram()`) with sub-millisecond `/proc`, `/sys`, and `statvfs("/")` readers.
- **Trade-offs:** Slightly more explicit widget-handle plumbing upfront, in exchange for exact Stitch CSS fidelity (no `libadwaita` style conflicts), zero background worker threads, minimal RSS, and 0% CPU when Dashboard is inactive.

### Approach 2: `gtk4-rs` + `libadwaita` (`AdwNavigationSplitView`) + Granular Telemetry *(Rejected)*
- **Trade-offs:** Adds an unrequested dependency outside the mandatory stack and requires heavy CSS overrides to flatten Adwaita's rounded/shadowed chrome into Stitch's crisp `1px`-bordered slate geometry.

### Approach 3: Pure `gtk4-rs` + Permanent Background Collector Thread via Channel *(Rejected)*
- **Trade-offs:** Violates Performance Rule #11 and Locked Decision #8 by keeping a permanent thread alive for kernel-RAM `/proc` reads that complete in `< 0.5 ms`.

---

## 5. Locked Technical Decisions & Stage Roadmap

### Locked Decisions (1–10)
1. **8 Core Modules + Separate `Settings` Route:**
   - **Core Modules (`CoreModule` / `PageId`):**
     - Stage 1: `Dashboard` (`"dashboard"`) — **Implemented in Stage 1**.
     - Stage 2: `Device Health` (`"device-health"`) — Placeholder: CPU/memory details, temperature sensors, SMART storage health, battery status, hardware overview, and on-demand diagnostic scan.
     - Stage 3: `Task Manager` (`"task-manager"`) — Placeholder: Live process table (PID, name, CPU%, RAM, status), search, sorting, inspection, and confirmed termination.
     - Stage 4: `Storage Analyzer` (`"storage-analyzer"`) — Placeholder: Mounted partitions, capacity breakdown, large file discovery, folder/cache analysis, and confirmed cleanup.
     - Stage 5: `Network Monitor` (`"network-monitor"`) — Placeholder: Network interfaces, link status, IP addresses, RX/TX counters, and live throughput graph.
     - Stage 6: `Startup Manager` (`"startup-manager"`) — Placeholder: Autostart entries, enabled/disabled state inspection, and confirmed startup toggling.
     - Stage 7: `System Care` (`"system-care"`) — Placeholder: Package update status, failed `systemd` services, system warnings, diagnostic recommendations, and log overview.
     - Stage 8: `Backup & Recovery` (`"backup-recovery"`) — Placeholder: Ubuntu-compatible backup locations, backup history, restore point overview, and backup/restore actions.
   - **Application Configuration Route:**
     - `Settings` (`"settings"`) — Placeholder (not counted as a 9th core module): Centralized refresh interval tuning, theme preference, and application settings (backed by `src/config.rs`).
   - *(Stage 9 covers full integration, `.deb` packaging, optimization, and final QA.)*
2. **CPU Baseline Calibration:**
   - `/proc/stat` reports cumulative boot ticks; a single sample cannot compute real CPU load.
   - At `t = 0ms` when Dashboard becomes active, `CpuCollector` records baseline ticks via `refresh_cpu_specifics(CpuRefreshKind::nothing().with_cpu_usage())` and returns `CpuUsage::Calibrating` (rendered as `"Measuring…"` with `0%` bar fill, never `"0.0%"`).
   - A tracked one-shot `250ms` warm-up timer (`glib::timeout_add_local_once`) captures Sample 1 so real CPU % settles within `250ms`, after which the `4s` periodic timer continues updating deltas.
   - Manual `"Refresh Snapshot"` clicks compute a fresh delta whenever `elapsed >= 200ms` since the previous CPU sample, or retain the last settled reading (or `Calibrating` if none yet) when clicked faster than `200ms`.
3. **Network RX/TX Byte-Delta Throughput:**
   - Active interface selection: parse `/proc/net/route` for the default route (`Destination == "00000000"` and `Flags & 0x1 != 0`), falling back to `/sys/class/net/<iface>/operstate == "up"` (preferring physical/wireless interfaces over `veth*`, `docker*`, `virbr*`, `lo`).
   - Read cumulative `rx_bytes` (field 0 after `:`) and `tx_bytes` (field 8 after `:`) from `/proc/net/dev`.
   - Store `prev: Option<(String, u64, u64, Instant)>`. On matching interface with `elapsed >= 0.1s` and monotonic counters (`curr >= prev`), compute `bytes_per_sec = ((curr - prev) as f64 / elapsed_secs) as u64` and return `NetworkState::Active { iface, rx_bytes_per_sec, tx_bytes_per_sec }`.
   - On first sample, interface change, or counter reset (`curr < prev`), store the new baseline and return `NetworkState::Calibrating { iface }` (rendered as `"Measuring…"`). When `elapsed < 0.1s` (rapid manual click), retain the last settled rate for that interface if available.
   - When no non-loopback interface is active, clear baseline and return `NetworkState::Offline` (badge `"Offline"` muted, Download/Upload `"—"`).
4. **Optional CPU Temperature Sensor:**
   - Probe `/sys/class/hwmon/hwmon*` (`name` + `temp*_label` + `temp*_input` in millidegrees Celsius within `(0, 150_000)`), prioritizing CPU package drivers (`k10temp`, `zenpower`, `coretemp`, `cpu_thermal`, `thinkpad`, `acpitz`), with fallback to `/sys/class/thermal/thermal_zone*` (`x86_pkg_temp`, `cpu-thermal`, `acpitz`).
   - Returns `Option<f32>`. When `None`, the CPU card badge renders `"Unavailable"` in muted text (`#9CA3AF`), and neither the card nor Overall System Status flags an error or warning.
5. **Explicit Root Filesystem (`/`) Storage Scope:**
   - Parse `/proc/mounts` (taking the **last** entry whose unescaped mount point is `"/"`, bypassing initial `rootfs`) to identify `(device, fs_type)`, paired with `libc::statvfs("/")` (`total = f_blocks * f_frsize`, `used = (f_blocks - f_bfree) * f_frsize`, `avail = f_bavail * f_frsize`).
   - Card title is **`Root Filesystem (/)`**; footer/detail line shows `<fs_type> • <short_device>` (e.g. `ext4 • nvme0n1p2`). Summary copy never claims whole-disk analysis.
6. **Task Count from `/proc/loadavg`:**
   - Parse the 4th whitespace token `<running>/<total>` of `/proc/loadavg` (`total: u32`) to render `"<total> active tasks • Inspect or end processes"` on the Task Manager Quick Access card (falling back to `"Inspect or end running processes"` if unreadable). Zero `/proc/[pid]` enumeration.
7. **Page-Scoped Timer Lifecycle:**
   - `ActiveTimers { warmup: Option<glib::SourceId>, periodic: Option<glib::SourceId> }` cancels both sources via `SourceId::remove()` immediately whenever `Stack::visible_child_name != Some("dashboard")` and inside `Window::connect_close_request`.
8. **Ubuntu / BANYUX OS Compatibility & Advisories:**
   - Non-blocking checks in `src/system/advisories.rs` (zero subprocesses):
     - Root filesystem (`/`) usage `>= 95.0%` (`Danger`) or `>= 85.0%` (`Warning`) → target `PageId::StorageAnalyzer` (`"Inspect"`).
     - RAM usage `>= 92.0%` (`Danger`) or `>= 85.0%` (`Warning`) → target `PageId::TaskManager` (`"Inspect"`).
     - CPU temperature `>= 90.0°C` (`Danger`) or `>= 80.0°C` (`Warning`, when `Some`) → target `PageId::DeviceHealth` (`"Inspect"`).
     - Ubuntu/Debian APT archive cache: single-directory `read_dir("/var/cache/apt/archives")` summing `.deb` file sizes; if `>= 512 MiB`, emit `Advisory` (`"APT package cache is using <X.X GiB>"`, target `PageId::StorageAnalyzer`, `"Inspect"`). Silently skipped if directory absent or `EACCES`.
     - Ubuntu pending updates stamp: read `/var/lib/update-notifier/updates-available` (up to 4 KiB); if non-empty lines indicate non-zero updates (excluding lines starting with `0 updates` / `0 `), emit `Update` info advisory (target `PageId::SystemCare`, `"View"`). Silently skipped if file absent.
     - Ubuntu reboot required: check `Path::new("/var/run/reboot-required").is_file()`; if true, emit `Advisory` (`"System restart required to finish updates"`, target `PageId::SystemCare`, `"View"`).

### Official Project Identity & Metadata *(Locked by Project Owner)*
- **Product Name:** `BANYUX Control Center`
- **Developer / Organization:** `Mukutist` (`mukutist.my.id`)
- **Application ID (D-Bus / Wayland / `.desktop`):** `org.banyux.ControlCenter`
- **Binary & Package Name:** `banyux-control-center` (`0.1.0`)
- **License:** `GPL-3.0-or-later` (`LICENSE` + `Cargo.toml` + `packaging/debian/copyright`)
- **Debian Maintainer & Cargo Author:** `Mukutist <banyux-dev@mukutist.my.id>`
- **Designated Project Contacts:** `support@mukutist.my.id` (support), `security@mukutist.my.id` (security) — reserved for display in `Settings` / About during their designated stage, not fully implemented in Stage 0–1.

---

## 6. Exact Stitch Visual Tokens & Widget Specifications

### Color Palette (`resources/style.css`)
| Token | Hex | Usage |
|---|---|---|
| `sidebar` | `#0B1220` | Persistent `220px` left sidebar background |
| `background` | `#111827` | Main scrollable window canvas & progress bar track |
| `surface` | `#1F2937` | Metric cards, status banner, alerts panel, quick-access cards |
| `surface-elevated` | `#273449` | Active sidebar row, interactive hover surfaces, secondary buttons |
| `outline` | `#334155` | `1px` card, active nav, and button borders |
| `outline-subtle` | `#1E293B` | `1px` sidebar right divider, header bottom divider, alert row dividers |
| `primary` / `accent` | `#38BDF8` | Active nav icon, progress bar fill, links, button hover border |
| `primary-container` | `#00354A` | Brand logo box, quick-access icon box, `Update` badge background (`#C4E7FF` text) |
| `text-primary` | `#F9FAFB` | Headings, primary metrics, active nav label |
| `text-muted` | `#9CA3AF` | Subtitles, inactive nav labels, secondary telemetry, `"Unavailable"` sensor text |
| `success` / container | `#22C55E` / `#003915` | Healthy status dot/temp text; container uses `#6BFF8F` text |
| `warning` / container | `#F59E0B` / `#472A00` | Warning/Advisory icons & text; container uses `#FFDDB8` text |
| `danger` / container | `#EF4444` / `#68000A` | Critical icons & text; container uses `#FFDAD7` text |

### Typography & Spacing
- **Headings (`headline-lg` 24px/600, `headline-md` 18px/600):** `"Red Hat Display", "Ubuntu", "Inter", "Cantarell", sans-serif`
- **Body & Labels (`title-md` 15px/600, `title-sm` 13px/600, `body-md` 14px/400, `body-sm` 13px/400, `label-lg` 13px/500, `label-sm` 11px/500):** `"Instrument Sans", "Ubuntu", "Inter", "Cantarell", sans-serif`
- **Monospace & Telemetry (`mono-md` 13px/500, `mono-sm` 12px/400):** `"Source Code Pro", "Ubuntu Mono", "DejaVu Sans Mono", monospace` with `font-variant-numeric: tabular-nums;` applied to `.tabular-nums` (including metric values, percentages, temperatures, timestamps, and throughput).
- **Geometry:** Sidebar `220px` fixed width (`16px` padding); main canvas `24px` margin and `24px` section spacing; card padding `16px`, `8px` (`rounded-md`) corner radius on cards, `6px` on buttons/nav items, `4px` on status badges. Transition duration `100ms ease-out` on hover/border color only.

### Exact Dashboard Component Hierarchy (`dashboard/code.html` Mapping)
1. **Sidebar (`src/ui/sidebar.rs`):**
   - Brand row: `32×32` `#00354A` bordered box with `banyux-logo.svg` (`#38BDF8` cube) + `BANYUX` (`15px` bold) / `Control Center` (`11px` muted).
   - Nav items (vertical `Box`, `4px` gap):
     1. `Dashboard` (`dashboard.svg`)
     2. `Device Health` (`monitor_heart.svg`)
     3. `Task Manager` (`memory.svg`)
     4. `Storage Analyzer` (`hard_drive.svg`)
     5. `Network Monitor` (`lan.svg`)
     6. `Startup Manager` (`rocket_launch.svg`)
     7. `System Care` (`build.svg`)
     8. `Backup & Recovery` (`backup.svg`)
     - *(Subtle visual separation before app config)* `Settings` (`settings.svg`)
   - Bottom footer (`border-t #1E293B`): `<hostname>` (`mono-sm #F9FAFB`, ellipsized), `<os_pretty_name>` (`label-sm #9CA3AF`), `Linux <kernel_release>` (`mono-sm #9CA3AF`).
2. **Dashboard Header (`src/ui/components/page_header.rs`):**
   - Left: `Welcome back, <username>` (`headline-lg`), subtitle `System overview for <hostname> • Uptime <formatted_uptime>` (`body-sm` muted).
   - Right: `Sampled HH:MM:SS` (`mono-sm` muted, `tabular-nums`) + secondary button `Refresh Snapshot` (`refresh.svg` + label).
3. **Overall System Status Banner (`src/ui/pages/dashboard.rs`):**
   - Left: `40×40` semantic icon box (`verified_user.svg`) + title (`System Healthy` / `System Advisories Active` / `Critical Resource Pressure`) + `StatusBadge` (`All Core Checks Passed` / `<N> Advisories` / `Immediate Review Recommended`) + honest 1-line summary naming CPU thermals (or noting thermal sensor unavailable), memory, and root filesystem (`/`).
   - Right: Secondary elevated button `Review Advisories` → switches stack to `PageId::SystemCare`.
4. **4 Metric Cards (`src/ui/components/metric_card.rs`):**
   - `MetricCard` supports two clean variants sharing the exact same outer card container (`#1F2937`, `1px #334155` border, `8px` radius, `16px` padding) and header row (accent icon + `title-sm` muted title on left, `mono-sm` right-aligned header tag):
     - **`ProgressMetricCard` (used for CPU, Memory, Root Filesystem `/`):**
       - Header: icon + title | right tag (`CPU`: `"46°C"` in semantic green/amber/red or `"Unavailable"` in muted `#9CA3AF`; `Memory (RAM)`: `"<total> GiB"` muted; `Root Filesystem (/)`: `"<total> GiB"` muted).
       - Middle baseline row: primary `headline-lg tabular-nums` value (`CPU`: `"18.4%"` or `"Measuring…"`; `Memory`: `"<used> GiB"`; `Root Filesystem (/)`: `"<used> GiB"`) | right secondary label (`CPU`: `"<N> logical cores"`; `Memory`: `"<pct>%"`; `Root Filesystem (/)`: `"<pct>% • <fs_type>"`).
       - Bottom: `6px`-high rounded progress bar (`gtk4::ProgressBar` styled with `#111827` trough and `#38BDF8` / semantic fill).
     - **`DualRateMetricCard` (used for Network Activity):**
       - Header: `wifi.svg` / `lan.svg` + `"Network Activity"` | right tag (`"<iface>"` in `#22C55E` when active/calibrating, `"Offline"` in `#9CA3AF` when disconnected).
       - Body rows (2 key-value rows):
         - `Download` (`body-sm` muted) | `<rate>` (`mono-md #F9FAFB tabular-nums`, e.g., `"1.42 MB/s"`, `"Measuring…"`, or `"—"`).
         - `Upload` (`body-sm` muted) | `<rate>` (`mono-md #9CA3AF tabular-nums`, e.g., `"240 KB/s"`, `"Measuring…"`, or `"—"`).
5. **Lower 2-Column Section (`gtk4::Box` / responsive layout):**
   - **Left (`hexpand`, weight 7) — Recent System Alerts:**
     - Header: `"Recent System Alerts"` (`headline-md`) | `"<N> active"` (`label-md` muted).
     - List body: Diff-checked against previous `Vec<SystemAdvisory>` so GTK child rows only rebuild when advisories actually change. Each row shows semantic icon, title, `StatusBadge` (`Advisory` / `Warning` / `Critical` / `Update`), 1-line description, and clickable link button (`"Inspect"` / `"View"`) switching to the target `PageId`. When empty, displays `"No active system alerts — memory, thermals, and root filesystem (/) are within normal limits."`
   - **Right (`hexpand`, weight 5) — Quick Access:**
     - Heading `"Quick Access"` (`headline-md`) + 3 interactive Stitch cards (`chevron_right.svg`):
       1. `Device Health` — `"Inspect hardware sensors & diagnostics"` → `PageId::DeviceHealth`
       2. `Task Manager` — `"<N> active tasks • Inspect or end processes"` (updated in-place from `/proc/loadavg`) → `PageId::TaskManager`
       3. `Backup & Recovery` — `"Configure system snapshots & restore points"` → `PageId::BackupRecovery`

---

## 7. Project Structure

See Section 6 directory tree:
- `Cargo.toml`, `README.md`, `LICENSE`
- `src/{main.rs, lib.rs, app.rs, config.rs}`
- `src/utils/{mod.rs, format.rs}`
- `src/system/{mod.rs, host.rs, cpu.rs, memory.rs, storage.rs, network.rs, process.rs, advisories.rs}`
- `src/ui/{mod.rs, icons.rs, sidebar.rs, window.rs}`
- `src/ui/components/{mod.rs, status_badge.rs, page_header.rs, metric_card.rs, placeholder_page.rs}`
- `src/ui/pages/{mod.rs, dashboard.rs, device_health.rs, task_manager.rs, storage_analyzer.rs, network_monitor.rs, startup_manager.rs, system_care.rs, backup_recovery.rs, settings.rs}`
- `resources/{style.css, icons/*.svg}`
- `packaging/debian/{control, banyux-control-center.desktop}`
- `tests/telemetry_integration.rs`
