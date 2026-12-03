# BANYUX Control Center (Stage 2: Device Health) — Design Specification

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Target OS:** BANYUX OS (Ubuntu 24.04 LTS baseline)  
**Target Hardware Baseline:** Entry-level Intel Celeron N4020 dual-core, 8 GB RAM, Intel UHD 600  
**Scope:** Stage 2 (`Device Health` module) ONLY — stop completely before Stage 3 (`Task Manager`).

---

## 1. Purpose & Scope

Stage 2 replaces the `Device Health` placeholder with a live, low-overhead Linux hardware and operating-system health monitor built in pure Rust + `gtk4-rs`. It reuses the Stage 0–1 collector engine, shared UI components, Stitch dark-slate stylesheet, and page-scoped GLib timer architecture without introducing background daemons, permanent worker threads, privileged root helpers, or whole-disk/process scans.

---

## 2. Telemetry & Honest Hardware Reporting

### A. Processor (`CPU Health` — `src/system/cpu.rs`)
- **CPU Model Name (`Option<String>`):** Parsed once and cached via `OnceLock<Option<String>>` from `/proc/cpuinfo` (`model name`, `Model`, or `Hardware` keys). Renders `"Unavailable"` if absent.
- **Logical CPUs (`usize`):** Active logical processor count (`sys.cpus().len()`, lazy `available_parallelism()` fallback only if `0`).
- **CPU Usage (`CpuUsage`):** Baseline-calibrated (`Calibrating` → `"Measuring…"`, settling after `250ms` warm-up via `CpuRefreshKind::new().with_cpu_usage()`).
- **CPU Temperature (`Option<f32>`):** Read from `/sys/class/hwmon` (`k10temp`, `zenpower`, `coretemp`, `x86_pkg_temp`, `cpu_thermal`, `thinkpad`, `acpitz`) and `/sys/class/thermal` within `(0.001°C .. 150.0°C)`, ignoring non-CPU sensors (`nvme`, GPUs) and bogus firmware values.
- **Thermal Sensor Status (`HealthStatus`):** `Healthy` (`< warning`), `AttentionNeeded` (`>= warning`), `Critical` (`>= critical`), or `Unavailable` when `temperature_celsius` is `None`.

### B. Memory & Swap (`Memory Health` — `src/system/memory.rs`)
- Refreshed via `MemoryRefreshKind::new().with_ram().with_swap()` (single `/proc/meminfo` read in `sysinfo`, zero process table touches).
- Exposes `total_bytes`, `used_bytes`, `available_bytes` (`sys.available_memory()`), `usage_percent`, `swap_total_bytes`, `swap_used_bytes`, and `swap_usage_percent: Option<f32>` (`None` when `swap_total_bytes == 0`).
- When `swap_total_bytes == 0`, UI displays `"Unavailable (Not configured)"` in muted text without raising any warning.

### C. Storage Health (`Root Filesystem /` — `src/system/storage.rs`)
- Reuses `collect_root_storage()` (`libc::statvfs("/")` + `/proc/mounts` last `"/"` mount + `libc::statfs` magic fallback):
  - Mount point (`/`), backing device & filesystem type (`ext4`, `btrfs`, `tmpfs`, etc.), `total_bytes`, `used_bytes`, `avail_bytes`, `usage_percent`.
- **Honest SMART Reporting:** Reading physical NVMe/ATA SMART health attributes on Linux requires `CAP_SYS_ADMIN` / root ioctls. Stage 2 never runs as root and never fabricates `"SMART Passed"`; the SMART status row explicitly reports `SmartHealthState::Unavailable` (`"Unavailable (requires privilege)"` in muted secondary styling) and never marks the drive unhealthy due to unavailable SMART telemetry.

### D. System Information (`src/system/host.rs`)
- Extends cached `StaticHostIdentity` with `cpu_arch: String` queried once via `libc::uname` (`utsname.machine`, e.g., `"x86_64"`, `"aarch64"`, falling back to `std::env::consts::ARCH`).
- Exposes `hostname`, `os_pretty_name`, `kernel_release`, `cpu_arch`, and live `uptime_secs`.

### E. Configurable Thresholds & Health Summary (`src/config.rs`, `src/system/health.rs`)
- Centralized `HealthThresholds` in `src/config.rs` (`AppConfig.thresholds`):
  - `cpu_temp_warning_c: 80.0`, `cpu_temp_critical_c: 90.0`
  - `cpu_usage_warning_pct: 85.0`, `cpu_usage_critical_pct: 95.0`
  - `ram_warning_pct: 85.0`, `ram_critical_pct: 92.0`
  - `swap_warning_pct: 80.0`, `swap_critical_pct: 95.0`
  - `storage_warning_pct: 85.0`, `storage_critical_pct: 95.0`
- `HealthStatus` enum:
  - `Healthy`
  - `AttentionNeeded`
  - `Critical`
  - `Unavailable`
- **Aggregation Rules:**
  - Missing optional sensors (`temperature_celsius == None`, `swap_total_bytes == 0`, `SMART Unavailable`) evaluate their individual sensor pill as `Unavailable` **without** degrading subsystem or overall device health.
  - Overall `HealthSummary.status` is `Unavailable` **only** when no primary subsystem (`CPU`, `Memory`, `Root Storage`) has usable quantitative telemetry; otherwise it takes the worst status among available metrics (`Critical > AttentionNeeded > Healthy`).

---

## 3. UI Architecture & Stitch Visual Mapping (`1280×800` & `1280×720`)

Following Stitch `device_health/code.html` and Stage 1 components:
1. **Header (`PageHeader::new_with_refresh`):** Title `"Device Health"`, subtitle `"Hardware specifications, thermal sensors, memory & swap, and root filesystem (/) health"`, `Sampled HH:MM:SS`, and manual refresh button.
2. **Health Summary Banner (`.surface-card`):**
   - Top row: `40×40` `CenterBox` semantic icon + headline (`"Device Health: Healthy"` / `"Device Health: Attention Needed"` / `"Device Health: Critical"` / `"Device Health: Unavailable"`) + `StatusBadge` + honest 1-line summary noting evaluated subsystems and any unavailable optional sensors.
   - Bottom 3-column indicator strip (`gtk4::Grid`, `column_homogeneous = true`, `12px` spacing) inside dark inset boxes (`#111827` background, `1px #1E293B` subtle border, `6px` radius):
     1. `CPU Thermal Sensor` → `"<temp>°C • Healthy/Attention/Critical"` or `"Unavailable"`
     2. `Memory & Swap` → `"<pct>% RAM • <status>"`
     3. `Storage & SMART` → `"/ (<pct>%) • SMART Unavailable"`
3. **2×2 Hardware Subsystem Grid (`gtk4::FlowBox`, `max_children_per_line = 2`, `min_children_per_line = 1`, `homogeneous = true`):**
   - Reusable `SubsystemCard` helper (`src/ui/pages/device_health.rs` / `src/ui/components/`) with card header (accent icon + `headline-md` title + semantic `StatusBadge`), crisp 5-row key-value grid (`dt` muted left, `dd` right-aligned `.tabular-nums` with semantic tone classes), and optional thin `ProgressBar` for bounded capacity cards (`Memory` & `Storage`):
     1. **Processor (CPU):** Model, Logical CPUs, CPU Usage, CPU Temperature, Thermal Sensor Status.
     2. **Memory (RAM & Swap):** Total RAM, Used RAM, Available RAM, RAM Usage %, Swap (Used / Total or `Unavailable`).
     3. **Storage Health (`Root /`):** Root Filesystem (`/`), Total Capacity, Used Capacity, Available Capacity, SMART Status (`Unavailable`).
     4. **System Information:** Hostname, Operating System, Kernel Version, CPU Architecture, System Uptime.
4. **In-Place Updates & Page-Scoped Timer (`src/ui/window.rs`):**
   - All labels, badges, and progress bars are constructed once in `DeviceHealthPage::new` and mutated in place via `DeviceHealthPage::apply_snapshot(&DeviceHealthSnapshot)`.
   - `BanyuxShell` shares a single `DashboardCollector` (extended with `collect_device_health(&HealthThresholds)`) so only one `sysinfo::System` exists in memory.
   - Navigating to `PageId::DeviceHealth` cancels any previous timer, resets the CPU baseline, renders Sample 0 immediately, schedules a `250ms` one-shot warm-up, and runs a `config.refresh.device_health_secs` (`4s`) repeating timer. Navigating away or closing the window cancels both timers immediately (`active_timer_count() == 0`).
