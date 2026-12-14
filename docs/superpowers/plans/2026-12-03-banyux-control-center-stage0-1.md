# BANYUX Control Center (Stage 0 & Stage 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Stage 0 modular GTK4 application shell (8 core modules + separate `Settings` configuration route + Stitch dark-slate theme) and the Stage 1 live Dashboard with baseline-calibrated, low-overhead Linux telemetry compatible with Ubuntu/BANYUX OS, then stop for maintainer review.

**Architecture:** Single native Rust + `gtk4-rs` (`0.9`, `v4_10` baseline) desktop binary without `libadwaita`, background daemons, or permanent worker threads. Widgets are built once and updated in-place from a single-threaded `DashboardCollector` combining granular `sysinfo` (`CpuRefreshKind::with_cpu_usage`, `MemoryRefreshKind::with_ram`) with direct `/proc`, `/sys`, and `statvfs("/")` readers, driven by page-scoped GLib timers that stop immediately when leaving Dashboard or closing the window.

**Tech Stack:** Rust (`edition = "2021"`, `rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = { version = "0.31", default-features = false, features = ["system"] }`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md`

## Global Constraints

- **Target & Toolchain Compatibility:** `edition = "2021"`, `rust-version = "1.75"`, `gtk4` feature floor `"v4_10"` (must compile cleanly on Ubuntu 24.04 LTS `libgtk-4-dev` 4.14 as well as GTK 4.24+ dev hosts).
- **Zero Background Threads / Daemons:** `sysinfo` MUST disable default features (`default-features = false, features = ["system"]`) so `rayon` (`multithread`) is never linked or spawned; no permanent `std::thread` or daemon allowed.
- **Forbidden Calls on Dashboard:** Never call `sysinfo::System::refresh_all()` or `sysinfo::System::refresh_processes()` anywhere in Stage 0-1.
- **Centralized Refresh Intervals (`src/config.rs`):** `dashboard_secs: 4`, `device_health_secs: 4`, `task_manager_secs: 5`, `storage_analyzer_secs: 10`, `network_monitor_secs: 2`.
- **Navigation Structure:** Exactly 8 core modules (`Dashboard`, `DeviceHealth`, `TaskManager`, `StorageAnalyzer`, `NetworkMonitor`, `StartupManager`, `SystemCare`, `BackupRecovery`) plus `Settings` as an application configuration route (`is_core_module() == false`), matching Stitch sidebar order above the hostname/OS/kernel footer.
- **Accurate Telemetry Rules:** CPU usage requires baseline calibration (`"Measuring…"` before second sample >= 200ms); network throughput uses RX/TX byte deltas (`"Measuring…"` on first sample/iface change, `"Offline"` when disconnected); missing CPU thermal sensor renders `"Unavailable"` in muted `#9CA3AF` (never an error); storage card explicitly names `Root Filesystem (/•<fs_type>)`; task count reads `/proc/loadavg` without `/proc/[pid]` enumeration.
- **In-Place GTK Mutation & Timer Teardown:** Never recreate metric card widgets on refresh; cancel both the `250ms` warm-up `SourceId` and `4s` periodic `SourceId` on leaving `"dashboard"` and on `Window::connect_close_request`.
- **Security & Code Hygiene (`code-humanizer` Guard Mode):** Refuse running GUI as root (`libc::geteuid() == 0`); never invoke `sh -c`; reuse `crate::utils::format` across all UI/advisory formatting; avoid single-implementation traits, dead `"for future use"` methods, broad silent error swallowing, and narrating comments.
- **Stage Gate:** Stop completely after Stage 1 verification (`cargo fmt --check`, `cargo check`, `cargo test`, `cargo clippy -- -D warnings`, `cargo build --release`, and resource measurement). Do not start Stage 2.

## Review Focus

1. **Overlaid `rootfs` and octal-escaped paths in `/proc/mounts`:** Linux lists `rootfs / rootfs` before the real `/` mount; `parse_root_mount` must return the **last** entry mounted at `"/"` and unescape `\040` spaces (tested in Task 3).
2. **Network counter rollback or interface switch (`/proc/net/dev`):** Reconnecting Wi-Fi or switching `wlp2s0` → `enp3s0` resets byte counters below the prior sample; `NetworkCollector` must reset baseline and return `NetworkState::Calibrating` without integer underflow or terabyte/s spikes (tested in Task 4).
3. **Bogus or unreadable firmware thermal values in `/sys/class/hwmon`:** Virtual/ACPI sensors reporting `<= 0` or `>= 150_000` millidegrees (e.g., `-273150` or `0`) or `EACCES` files must be ignored and yield `None` (`"Unavailable"`), never `-273°C` (tested in Task 2).
4. **Up-to-date Ubuntu `/var/lib/update-notifier/updates-available` file:** On patched Ubuntu 24.04 systems, this file exists and reads `"0 updates can be applied immediately."`; `evaluate_advisories` must parse leading integers and emit **zero** update alerts when counts are `0` (tested in Task 5).
5. **Quoted `/etc/os-release` values and malformed `/proc/loadavg`:** `PRETTY_NAME="BANYUX OS 24.04 LTS"` must strip surrounding quotes cleanly and fall back to `NAME` or `"Linux"`; truncated `/proc/loadavg` must return `None` without panicking (tested in Task 3).

---

### Task 1: Stage 0 Project Skeleton, Metadata, Config, and Formatting Utilities

**Files:**
- Create: `Cargo.toml`
- Create: `LICENSE`
- Create: `README.md`
- Create: `.gitignore`
- Create: `packaging/debian/control`
- Create: `packaging/debian/banyux-control-center.desktop`
- Create: `src/lib.rs`
- Create: `src/main.rs`
- Create: `src/config.rs`
- Create: `src/utils/mod.rs`
- Create: `src/utils/format.rs`

**Interfaces:**
- Consumes: none (root foundation task).
- Produces:
  - `banyux_control_center::config::{APP_ID, APP_NAME, APP_VERSION, DEVELOPER, DEVELOPER_DOMAIN, SUPPORT_CONTACT, SECURITY_CONTACT, AppConfig, RefreshIntervals}` (`APP_ID = "org.banyux.ControlCenter"`, `APP_NAME = "BANYUX Control Center"`, `DEVELOPER = "Mukutist"`, `RefreshIntervals { dashboard_secs: 4, device_health_secs: 4, task_manager_secs: 5, storage_analyzer_secs: 10, network_monitor_secs: 2 }`, `CPU_WARMUP_MS: u64 = 250`, `MIN_CPU_SAMPLE_GAP_MS: u64 = 200`).
  - `banyux_control_center::utils::format::{format_gib(bytes: u64) -> String, format_bytes_short(bytes: u64) -> String, format_rate_bytes_per_sec(bytes_per_sec: u64) -> String, format_percent(pct: f32) -> String, format_uptime(total_secs: u64) -> String, format_temp_celsius(celsius: f32) -> String}`.

- [ ] **Step 1: Initialize git repository in `/home/mukti/Projects/SO/banyux-control-center` and verify `Cargo.toml`, `.gitignore`, `LICENSE`, `README.md`, and `packaging/debian/` metadata**

Ensure `Cargo.toml` uses official project identity (`name = "banyux-control-center"`, `version = "0.1.0"`, `edition = "2021"`, `rust-version = "1.75"`, `license = "GPL-3.0-or-later"`, `authors = ["Mukutist <banyux-dev@mukutist.my.id>"]`, `homepage = "https://mukutist.my.id"`), with dependencies:
```toml
[dependencies]
gtk4 = { version = "0.9", features = ["v4_10"] }
sysinfo = { version = "0.31", default-features = false, features = ["system"] }
libc = "0.2"
```
Verify `packaging/debian/control` (`Maintainer: Mukutist <banyux-dev@mukutist.my.id>`, `Package: banyux-control-center`, `Architecture: amd64`, `Depends: ${shlibs:Depends}, ${misc:Depends}, libgtk-4-1 (>= 4.10)`), `packaging/debian/copyright` (`Copyright: 2026 Mukutist`, `License: GPL-3.0+`), and `packaging/debian/banyux-control-center.desktop` (`Exec=banyux-control-center`, `Icon=org.banyux.ControlCenter`, `StartupWMClass=org.banyux.ControlCenter`, `Categories=System;Monitor;Settings;GTK;`, `StartupNotify=true`, no autostart entry). Stub `src/lib.rs` (`pub mod config; pub mod utils;`).

- [ ] **Step 2: Write failing unit tests in `src/config.rs` and `src/utils/format.rs`**

```rust
// In src/config.rs #[cfg(test)]
#[test]
fn default_refresh_intervals_match_spec() {
    let cfg = AppConfig::default();
    assert_eq!(cfg.refresh.dashboard_secs, 4);
    assert_eq!(cfg.refresh.device_health_secs, 4);
    assert_eq!(cfg.refresh.task_manager_secs, 5);
    assert_eq!(cfg.refresh.storage_analyzer_secs, 10);
    assert_eq!(cfg.refresh.network_monitor_secs, 2);
}

// In src/utils/format.rs #[cfg(test)]
#[test]
fn formats_binary_storage_rates_and_uptime() {
    assert_eq!(format_gib(34_359_738_368), "32.0 GiB");
    assert_eq!(format_bytes_short(536_870_912), "512 MiB");
    assert_eq!(format_rate_bytes_per_sec(0), "0 B/s");
    assert_eq!(format_rate_bytes_per_sec(245_760), "240 KB/s");
    assert_eq!(format_rate_bytes_per_sec(1_488_978), "1.42 MB/s");
    assert_eq!(format_uptime(386_520), "4d 11h 22m");
    assert_eq!(format_uptime(245), "0d 0h 4m");
    assert_eq!(format_percent(18.44), "18.4%");
    assert_eq!(format_temp_celsius(46.2), "46°C");
}
```

- [ ] **Step 3: Run `cargo test` and verify tests fail to compile/pass before implementation**

Run: `cargo test --lib` (inside `/home/mukti/Projects/SO/banyux-control-center`)  
Expected: FAIL (missing items in `config` and `utils::format`). *(Note: if sandbox blocks initial crates.io index fetch, run `cargo fetch` once with `BypassSandbox: true`, then run all builds and tests sandboxed.)*

- [ ] **Step 4: Implement `src/config.rs` and `src/utils/format.rs` + verify `rayon` is absent**

Use binary IEC `1024` divisors (`KiB`/`MiB`/`GiB`; `KB/s` = `/ 1024.0` with 0 decimals, `MB/s` = `/ 1_048_576.0` with 2 decimals, `GB/s` with 2 decimals) so `245_760` → `"240 KB/s"` and `1_488_978` → `"1.42 MB/s"` matching Stitch.

- [ ] **Step 5: Run `cargo test --lib` and `cargo tree -i rayon` to verify pass and zero multithread dependency**

Run: `cargo test --lib && ! cargo tree | grep -q rayon`  
Expected: PASS (`0` occurrences of `rayon`).

- [ ] **Step 6: Commit Stage 0 foundation**

```bash
git add .gitignore Cargo.toml Cargo.lock LICENSE README.md docs/ packaging/ src/
git commit -m "chore: initialize Stage 0 crate, metadata, config, and formatters"
```

---

### Task 2: Baseline-Calibrated CPU, Optional Thermal Sensor, and RAM Collectors

**Files:**
- Create: `src/system/mod.rs`
- Create: `src/system/cpu.rs`
- Create: `src/system/memory.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `crate::config::MIN_CPU_SAMPLE_GAP_MS`, `sysinfo::{CpuRefreshKind, MemoryRefreshKind, System}`.
- Produces:
  - `system::cpu::{CpuUsage, CpuSnapshot, CpuCollector, read_cpu_temperature_from_roots}` where:
    - `pub enum CpuUsage { Calibrating, Ready(f32) }`
    - `pub struct CpuSnapshot { pub usage: CpuUsage, pub logical_cores: usize, pub temperature_celsius: Option<f32> }`
    - `CpuCollector::new() -> Self` (creates empty `State`), `CpuCollector::sample(&mut self, sys: &mut System) -> CpuSnapshot`
    - `pub fn read_cpu_temperature_from_roots(hwmon_root: &Path, thermal_root: &Path) -> Option<f32>`
  - `system::memory::{MemorySnapshot, collect_memory}` where:
    - `pub struct MemorySnapshot { pub used_bytes: u64, pub total_bytes: u64, pub usage_percent: f32 }`
    - `pub fn collect_memory(sys: &mut System) -> MemorySnapshot`

- [ ] **Step 1: Write failing unit tests in `src/system/cpu.rs` and `src/system/memory.rs`**

```rust
#[test]
fn first_cpu_sample_calibrates_then_settles_after_interval() {
    let mut sys = System::new();
    let mut cpu = CpuCollector::new();
    let first = cpu.sample(&mut sys);
    assert_eq!(first.usage, CpuUsage::Calibrating);
    assert!(first.logical_cores >= 1);

    // Rapid re-sample (< 200ms) keeps Calibrating rather than emitting misleading 0.0%
    let rapid = cpu.sample(&mut sys);
    assert_eq!(rapid.usage, CpuUsage::Calibrating);

    std::thread::sleep(std::time::Duration::from_millis(220));
    let settled = cpu.sample(&mut sys);
    match settled.usage {
        CpuUsage::Ready(pct) => assert!((0.0..=100.0).contains(&pct)),
        CpuUsage::Calibrating => panic!("expected Ready CPU usage after >= 200ms baseline"),
    }
}

#[test]
fn thermal_reader_handles_missing_and_bogus_firmware_values() {
    // Review Focus #3: bogus <= 0 or >= 150_000 millidegrees and missing dirs return None
    let tmp = make_test_dir("thermal_bogus");
    let hwmon0 = tmp.path().join("hwmon/hwmon0");
    std::fs::create_dir_all(&hwmon0).unwrap();
    std::fs::write(hwmon0.join("name"), "acpitz\n").unwrap();
    std::fs::write(hwmon0.join("temp1_input"), "-273150\n").unwrap();
    std::fs::write(hwmon0.join("temp2_input"), "2147483647\n").unwrap();
    assert_eq!(
        read_cpu_temperature_from_roots(&tmp.path().join("hwmon"), &tmp.path().join("thermal")),
        None
    );

    let hwmon1 = tmp.path().join("hwmon/hwmon1");
    std::fs::create_dir_all(&hwmon1).unwrap();
    std::fs::write(hwmon1.join("name"), "k10temp\n").unwrap();
    std::fs::write(hwmon1.join("temp1_input"), "46500\n").unwrap();
    let temp = read_cpu_temperature_from_roots(&tmp.path().join("hwmon"), &tmp.path().join("thermal"));
    assert_eq!(temp, Some(46.5));
}

#[test]
fn memory_collector_reads_ram_without_process_refresh() {
    let mut sys = System::new();
    let mem = collect_memory(&mut sys);
    assert!(mem.total_bytes > 0);
    assert!(mem.used_bytes <= mem.total_bytes);
    assert!(sys.processes().is_empty());
}
```

- [ ] **Step 2: Run `cargo test --lib system` to confirm failure**

Run: `cargo test --lib system`  
Expected: FAIL (unimplemented modules).

- [ ] **Step 3: Implement `src/system/cpu.rs` and `src/system/memory.rs`**

In `CpuCollector::sample`, use `CpuRefreshKind::nothing().with_cpu_usage()` only; track `last_sample_at: Option<Instant>` and `last_ready_pct: Option<f32>`. On `None`, refresh CPU ticks once, set `last_sample_at = Some(now)`, return `CpuUsage::Calibrating`. When `Some(prev)` and `now.duration_since(prev) < Duration::from_millis(MIN_CPU_SAMPLE_GAP_MS)`, return `last_ready_pct.map_or(CpuUsage::Calibrating, CpuUsage::Ready)` without clobbering the baseline. Otherwise refresh CPU specifics, clamp `sys.global_cpu_usage()` to `0.0..=100.0`, store `last_sample_at = Some(now)` and `last_ready_pct = Some(pct)`, and return `CpuUsage::Ready(pct)`. Prioritize `k10temp`, `zenpower`, `coretemp`, `cpu_thermal`, `thinkpad`, `acpitz` in `hwmon`, accepting only `(1..150_000)` millidegrees. In `collect_memory`, call `sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram())`.

- [ ] **Step 4: Run `cargo test --lib system` and verify all tests pass**

Run: `cargo test --lib system`  
Expected: PASS.

- [ ] **Step 5: Commit Task 2**

```bash
git add src/lib.rs src/system/
git commit -m "feat(system): add baseline-calibrated CPU, optional thermal, and RAM collectors"
```

---

### Task 3: Root Filesystem (`/`), Host Identity, and `/proc/loadavg` Task Counter

**Files:**
- Create: `src/system/storage.rs`
- Create: `src/system/host.rs`
- Create: `src/system/process.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Consumes: `libc::statvfs`, `sysinfo::System::uptime`.
- Produces:
  - `system::storage::{RootStorageSnapshot, collect_root_storage, parse_root_mount_from_str}` where:
    - `pub struct RootStorageSnapshot { pub mount_point: &'static str, pub device: String, pub fs_type: String, pub used_bytes: u64, pub avail_bytes: u64, pub total_bytes: u64, pub usage_percent: f32 }`
    - `pub fn parse_root_mount_from_str(mounts_content: &str) -> Option<(String, String)>`
    - `pub fn collect_root_storage() -> Option<RootStorageSnapshot>`
  - `system::host::{HostSummary, collect_host_summary, parse_os_release_str}` where:
    - `pub struct HostSummary { pub username: String, pub hostname: String, pub os_pretty_name: String, pub kernel_release: String, pub uptime_secs: u64 }`
  - `system::process::{read_kernel_task_count, parse_loadavg_total_tasks}` where:
    - `pub fn parse_loadavg_total_tasks(content: &str) -> Option<u32>`
    - `pub fn read_kernel_task_count() -> Option<u32>`

- [ ] **Step 1: Write failing unit tests for `/proc/mounts` overlay, `/etc/os-release` quotes, `statvfs("/")`, and `/proc/loadavg`**

```rust
#[test]
fn root_mount_parser_skips_initial_rootfs_overlay() {
    // Review Focus #1: Linux lists rootfs before real root mount
    let sample = "\
rootfs / rootfs rw 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/nvme0n1p2 / ext4 rw,relatime,errors=remount-ro 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0
";
    assert_eq!(
        parse_root_mount_from_str(sample),
        Some(("/dev/nvme0n1p2".to_string(), "ext4".to_string()))
    );
}

#[test]
fn os_release_and_loadavg_parsers_handle_quotes_and_malformed_inputs() {
    // Review Focus #5
    let os_rel = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nVERSION_ID=\"24.04\"\n";
    assert_eq!(parse_os_release_str(os_rel), "BANYUX OS 24.04 LTS");
    assert_eq!(parse_os_release_str("NAME='Ubuntu'\n"), "Ubuntu");
    assert_eq!(parse_os_release_str(""), "Linux");

    assert_eq!(parse_loadavg_total_tasks("0.42 0.38 0.31 2/845 19402\n"), Some(845));
    assert_eq!(parse_loadavg_total_tasks("corrupted"), None);
}

#[test]
fn live_root_storage_reports_valid_capacity() {
    let root = collect_root_storage().expect("root / statvfs must succeed on Linux");
    assert_eq!(root.mount_point, "/");
    assert!(root.total_bytes > 0);
    assert!(root.used_bytes <= root.total_bytes);
}
```

- [ ] **Step 2: Run `cargo test --lib system` to confirm failure**

Run: `cargo test --lib system`  
Expected: FAIL.

- [ ] **Step 3: Implement `storage.rs`, `host.rs`, and `process.rs`**

In `parse_root_mount_from_str`, iterate all lines, unescape `\040` → `' '`, match field 1 `== "/"` and keep the **last** matching `(device, fs_type)` (converting `/dev/nvme0n1p2` display helper via basename when needed while preserving full device or clean short device consistently: store raw device e.g. `"/dev/nvme0n1p2"` and expose `short_device(&self) -> &str` stripping `"/dev/"` unless `"/dev/mapper/"`). Query `libc::statvfs(c"/".as_ptr())` safely with `MaybeUninit::zeroed()`. Cache static host fields (`hostname`, `os_pretty_name`, `kernel_release`, `username`) in `HostCollector` or `OnceLock` so periodic ticks only update `System::uptime()`.

- [ ] **Step 4: Run `cargo test --lib system` to verify pass**

Run: `cargo test --lib system`  
Expected: PASS.

- [ ] **Step 5: Commit Task 3**

```bash
git add src/system/
git commit -m "feat(system): add root filesystem statvfs, host metadata, and loadavg task count"
```

---

### Task 4: Default-Route Network Interface & RX/TX Byte-Delta Collector

**Files:**
- Create: `src/system/network.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Consumes: `/proc/net/route`, `/proc/net/dev`, `/sys/class/net/<iface>/operstate`.
- Produces:
  - `system::network::{NetworkState, NetworkCollector, parse_default_route_iface, parse_proc_net_dev, select_fallback_iface}` where:
    - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum NetworkState { Offline, Calibrating { interface: String }, Active { interface: String, rx_bytes_per_sec: u64, tx_bytes_per_sec: u64 } }`
    - `NetworkCollector::new() -> Self`
    - `NetworkCollector::sample(&mut self) -> NetworkState`
    - `NetworkCollector::sample_from_inputs(&mut self, active_iface: Option<String>, counters: &[(String, u64, u64)], now: Instant) -> NetworkState`

- [ ] **Step 1: Write failing unit tests for route parsing, byte-delta rate, interface switch, and counter rollback**

```rust
#[test]
fn parses_default_route_and_computes_exact_rx_tx_deltas() {
    let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
    assert_eq!(parse_default_route_iface(route), Some("wlp2s0".to_string()));

    let mut collector = NetworkCollector::new();
    let t0 = Instant::now();
    // Sample 0: baseline only -> Calibrating
    let s0 = collector.sample_from_inputs(
        Some("wlp2s0".into()),
        &[("wlp2s0".into(), 1_000_000, 500_000)],
        t0,
    );
    assert_eq!(s0, NetworkState::Calibrating { interface: "wlp2s0".into() });

    // Sample 1 (+2.0s): +2,000,000 RX, +400,000 TX -> 1,000,000 B/s RX, 200,000 B/s TX
    let s1 = collector.sample_from_inputs(
        Some("wlp2s0".into()),
        &[("wlp2s0".into(), 3_000_000, 900_000)],
        t0 + Duration::from_secs(2),
    );
    assert_eq!(
        s1,
        NetworkState::Active {
            interface: "wlp2s0".into(),
            rx_bytes_per_sec: 1_000_000,
            tx_bytes_per_sec: 200_000,
        }
    );

    // Review Focus #2: counter rollback on Wi-Fi reconnect resets to Calibrating without underflow
    let s2 = collector.sample_from_inputs(
        Some("wlp2s0".into()),
        &[("wlp2s0".into(), 12_000, 4_000)],
        t0 + Duration::from_secs(4),
    );
    assert_eq!(s2, NetworkState::Calibrating { interface: "wlp2s0".into() });
}
```

- [ ] **Step 2: Run `cargo test --lib network` to confirm failure**

Run: `cargo test --lib network`  
Expected: FAIL.

- [ ] **Step 3: Implement `src/system/network.rs`**

Parse `/proc/net/route` matching hex `Destination == "00000000"` and `(flags & 0x1) != 0` (`RTF_UP`). If absent, scan `/sys/class/net` for `operstate == "up"`, ranking physical/wireless names (`en*`, `eth*`, `wl*`, `ww*`) ahead of bridges/tunnels and excluding `"lo"`, `"veth*"`, `"docker*"`, `"virbr*"`. In `sample_from_inputs`, require `elapsed >= Duration::from_millis(100)` and `curr_rx >= prev_rx && curr_tx >= prev_tx`; if `elapsed < 100ms` on the same interface, return the previous `NetworkState` without overwriting baseline.

- [ ] **Step 4: Run `cargo test --lib network` to verify pass**

Run: `cargo test --lib network`  
Expected: PASS.

- [ ] **Step 5: Commit Task 4**

```bash
git add src/system/
git commit -m "feat(system): add default-route network detector and RX/TX byte-delta collector"
```

---

### Task 5: Ubuntu/Linux Advisory Engine & Unified `DashboardCollector`

**Files:**
- Create: `src/system/advisories.rs`
- Modify: `src/system/mod.rs`
- Create: `tests/telemetry_integration.rs`

**Interfaces:**
- Consumes: `CpuSnapshot`, `MemorySnapshot`, `RootStorageSnapshot`, `NetworkState`, `HostSummary`, `crate::utils::format`.
- Produces:
  - `system::advisories::{AdvisorySeverity, AdvisoryTarget, SystemAdvisory, OverallHealth, AdvisoryPaths, evaluate_advisories}` where:
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum AdvisorySeverity { InfoUpdate, Advisory, Warning, Critical }`
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum AdvisoryTarget { DeviceHealth, TaskManager, StorageAnalyzer, SystemCare }`
    - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct SystemAdvisory { pub severity: AdvisorySeverity, pub title: String, pub description: String, pub action_label: &'static str, pub target: AdvisoryTarget }`
    - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct OverallStatus { pub health: OverallHealth, pub headline: &'static str, pub badge_text: String, pub summary: String }`
  - `system::{DashboardSnapshot, DashboardCollector}` where:
    - `DashboardCollector::new() -> Self`
    - `DashboardCollector::collect(&mut self) -> DashboardSnapshot` (captures `sampled_time_hms: String`, `host`, `cpu`, `memory`, `root_storage`, `network`, `kernel_tasks: Option<u32>`, `advisories: Vec<SystemAdvisory>`, `overall: OverallStatus`).

- [ ] **Step 1: Write failing integration tests in `tests/telemetry_integration.rs`**

```rust
#[test]
fn ubuntu_zero_updates_stamp_is_ignored_while_nonzero_and_apt_cache_trigger() {
    // Review Focus #4: Ubuntu writes "0 updates can be applied immediately." when fully patched
    let dir = TempFixture::new("ubuntu_advisories");
    let updates_file = dir.path().join("updates-available");
    std::fs::write(
        &updates_file,
        "0 updates can be applied immediately.\n0 of these updates are standard security updates.\n",
    )
    .unwrap();

    let paths = AdvisoryPaths {
        apt_archives_dir: dir.path().join("missing-apt"),
        updates_available_file: updates_file.clone(),
        reboot_required_file: dir.path().join("missing-reboot"),
    };

    let calm = evaluate_advisories(&healthy_cpu_none_temp(), &healthy_mem(), Some(&healthy_root()), &paths);
    assert!(calm.advisories.is_empty());
    assert_eq!(calm.overall.health, OverallHealth::Healthy);

    // Non-zero Ubuntu security updates + reboot-required flag
    std::fs::write(
        &updates_file,
        "5 updates can be applied immediately.\n3 of these updates are standard security updates.\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("reboot-required"), "*** System restart required ***\n").unwrap();
    let paths_active = AdvisoryPaths {
        reboot_required_file: dir.path().join("reboot-required"),
        ..paths
    };
    let active = evaluate_advisories(&healthy_cpu_none_temp(), &healthy_mem(), Some(&healthy_root()), &paths_active);
    assert_eq!(active.advisories.len(), 2);
    assert!(active.advisories.iter().any(|a| a.severity == AdvisorySeverity::InfoUpdate));
}

#[test]
fn live_dashboard_collector_never_enumerates_processes() {
    let mut collector = DashboardCollector::new();
    let snap = collector.collect();
    assert!(!snap.host.hostname.is_empty());
    assert!(snap.memory.total_bytes > 0);
    assert_eq!(collector.debug_tracked_process_count(), 0);
}
```

- [ ] **Step 2: Run `cargo test --test telemetry_integration` to confirm failure**

Run: `cargo test --test telemetry_integration`  
Expected: FAIL.

- [ ] **Step 3: Implement `src/system/advisories.rs` and `src/system/mod.rs`**

In `parse_ubuntu_updates_stamp(content: &str) -> Option<(u32, u32)>`, parse lines ending with `"updates can be applied immediately."` and `"are standard security updates."` by extracting the leading `u32`; emit `InfoUpdate` only when `total_updates > 0`. For `/var/cache/apt/archives`, sum `entry.metadata().len()` of files ending in `.deb` (non-recursive); emit `Advisory` when `>= 512 * 1024 * 1024`. Compute `OverallStatus::summary` explicitly naming `"root filesystem (/)"` and noting whether CPU thermals are normal or `"CPU thermal sensor unavailable"` without raising warning severity when `temperature_celsius == None`. Use `glib::DateTime::now_local()` formatted `"%H:%M:%S"` for `sampled_time_hms`.

- [ ] **Step 4: Run `cargo test` to verify all unit and integration tests pass**

Run: `cargo test`  
Expected: PASS.

- [ ] **Step 5: Commit Task 5**

```bash
git add src/system/ tests/telemetry_integration.rs
git commit -m "feat(system): add Ubuntu-compatible advisory engine and unified DashboardCollector"
```

---

### Task 6: Stage 0 GTK4 Visual Theme, Bundled SVG Icons, Shared Components, Sidebar, and Placeholders

**Files:**
- Create: `resources/style.css`
- Create: `resources/icons/{banyux_logo,dashboard,monitor_heart,memory,hard_drive,lan,rocket_launch,build,backup,settings,verified_user,refresh,developer_board,wifi,warning,update,chevron_right}.svg`
- Create: `src/ui/mod.rs`
- Create: `src/ui/icons.rs`
- Create: `src/ui/sidebar.rs`
- Create: `src/ui/components/mod.rs`
- Create: `src/ui/components/status_badge.rs`
- Create: `src/ui/components/page_header.rs`
- Create: `src/ui/components/metric_card.rs`
- Create: `src/ui/components/placeholder_page.rs`
- Create: `src/ui/pages/mod.rs`
- Create: `src/ui/pages/{device_health,task_manager,storage_analyzer,network_monitor,startup_manager,system_care,backup_recovery,settings}.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `HostSummary`, `AdvisorySeverity`, `gtk4::prelude::*`.
- Produces:
  - `ui::PageId` (`Dashboard`, `DeviceHealth`, `TaskManager`, `StorageAnalyzer`, `NetworkMonitor`, `StartupManager`, `SystemCare`, `BackupRecovery`, `Settings`) with `PageId::CORE_MODULES: [PageId; 8]`, `PageId::ALL_NAV: [PageId; 9]`, `stack_name(&self) -> &'static str`, `title(&self) -> &'static str`, `is_core_module(&self) -> bool`.
  - `ui::load_css_provider() -> gtk4::CssProvider` (loads `include_str!("../../resources/style.css")` via `load_from_bytes` so binary runs cleanly from both `cargo run` and `/usr/bin/banyux-control-center` without CWD path failures).
  - `ui::icons::{IconName, icon_image(name: IconName, size: i32) -> gtk4::Image}` (embeds `resources/icons/*.svg` via `include_bytes!` into a thread-local `HashMap<IconName, gdk4::Texture>` cache).
  - `ui::components::status_badge::{BadgeTone, StatusBadge}` with `new(tone: BadgeTone, text: &str) -> Self` and `set_state(&self, tone: BadgeTone, text: &str)`.
  - `ui::components::page_header::PageHeader` with `set_subtitle(&self, text: &str)` and `set_sampled_time(&self, text: &str)`.
  - `ui::components::metric_card::{ProgressMetricCard, DualRateMetricCard, MetricTagTone}` with in-place setters (`set_tag`, `set_primary_value`, `set_secondary_label`, `set_fraction`; `set_rates`).
  - `ui::sidebar::SidebarView` with `new(host: &HostSummary, on_select: impl Fn(PageId) + 'static) -> Self` and `set_active(&self, page: PageId)`.
  - 8 placeholder builders (`device_health::build_page()` .. `settings::build_page()`) delegating to `PlaceholderPageSpec` in `placeholder_page.rs`.

- [ ] **Step 1: Write failing tests for `PageId` invariants, CSS syntax parsing, and SVG texture decoding**

```rust
#[test]
fn page_ids_preserve_eight_core_modules_plus_separate_settings_route() {
    assert_eq!(PageId::CORE_MODULES.len(), 8);
    assert!(PageId::CORE_MODULES.iter().all(|p| p.is_core_module()));
    assert_eq!(PageId::ALL_NAV.len(), 9);
    assert_eq!(PageId::ALL_NAV[8], PageId::Settings);
    assert!(!PageId::Settings.is_core_module());
}

#[test]
fn stylesheet_and_all_svg_icons_load_without_errors() {
    let provider = gtk4::CssProvider::new();
    let errors = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let errors_clone = errors.clone();
    provider.connect_parsing_error(move |_, _, _| {
        errors_clone.set(errors_clone.get() + 1);
    });
    provider.load_from_bytes(&gtk4::glib::Bytes::from_static(
        include_str!("../../resources/style.css").as_bytes(),
    ));
    assert_eq!(errors.get(), 0, "style.css must produce zero GTK4 CSS parsing errors");

    for icon in IconName::ALL {
        let tex = load_icon_texture(icon);
        assert!(tex.width() > 0 && tex.height() > 0);
    }
}
```

- [ ] **Step 2: Run `cargo test --lib ui` to confirm failure**

Run: `cargo test --lib ui`  
Expected: FAIL.

- [ ] **Step 3: Create `resources/style.css`, `resources/icons/*.svg`, `src/ui/icons.rs`, `src/ui/components/*`, `src/ui/sidebar.rs`, and the 8 placeholder pages**

Follow the exact Stitch hex palette (`#0B1220`, `#111827`, `#1F2937`, `#273449`, `#334155`, `#1E293B`, `#38BDF8`, `#22C55E`, `#F59E0B`, `#EF4444`), `font-variant-numeric: tabular-nums;` on `.tabular-nums`, `220px` sidebar width, `1px` borders, and valid GTK4 CSS properties only (no Tailwind/Web-only `backdrop-filter` or `box-sizing`). Each placeholder page clearly states its Stage number (`Stage 2` through `Stage 8`, plus `Application Configuration` for `Settings`) and planned capabilities without fake metrics.

- [ ] **Step 4: Run `cargo test --lib ui` to verify zero CSS errors and valid SVG textures**

Run: `cargo test --lib ui`  
Expected: PASS (`0` CSS parsing errors, all 17 SVG textures decoded).

- [ ] **Step 5: Commit Task 6**

```bash
git add resources/ src/lib.rs src/ui/
git commit -m "feat(ui): add Stitch GTK4 stylesheet, bundled SVG icons, shared components, sidebar, and placeholders"
```

---

### Task 7: Stage 1 Live Dashboard, Page-Scoped Timer Controller, App Shell, and Verification

**Files:**
- Create: `src/ui/pages/dashboard.rs`
- Create: `src/ui/window.rs`
- Create: `src/app.rs`
- Modify: `src/ui/pages/mod.rs`
- Modify: `src/ui/mod.rs`
- Modify: `src/lib.rs`
- Modify: `src/main.rs`

**Interfaces:**
- Consumes: `AppConfig`, `DashboardCollector`, `DashboardSnapshot`, `SidebarView`, `PageId`, `PageHeader`, `ProgressMetricCard`, `DualRateMetricCard`, `StatusBadge`.
- Produces:
  - `ui::pages::dashboard::DashboardPage` with `new(host: &HostSummary, on_navigate: Rc<dyn Fn(PageId)>, on_manual_refresh: Rc<dyn Fn()>) -> Self` and `apply_snapshot(&mut self, snap: &DashboardSnapshot)` (updates header uptime/sampled timestamp, overall status banner, CPU/Memory/Root `/` `ProgressMetricCard`s, Network `DualRateMetricCard`, diff-guarded Recent System Alerts list, and Quick Access task count in-place).
  - `ui::window::{BanyuxWindow, TimerDiagnostics}` managing `Stack` switching, `SidebarView::set_active`, `250ms` baseline warm-up `SourceId`, `4s` periodic `SourceId`, immediate cancellation when `visible_child_name != Some("dashboard")` and inside `connect_close_request`.
  - `app::run() -> glib::ExitCode` and `main.rs` non-root guard (`if unsafe { libc::geteuid() } == 0` → exit `1` with clear stderr message).

- [ ] **Step 1: Write failing GTK4 lifecycle test verifying in-place Dashboard updates and timer cancellation on page switch**

```rust
// In tests/gtk_lifecycle.rs (executed under xvfb-run -a cargo test --test gtk_lifecycle)
#[test]
fn dashboard_timers_activate_on_dashboard_and_stop_immediately_on_tab_switch() {
    if gtk4::init().is_err() {
        eprintln!("Skipping GTK display test: no display available");
        return;
    }
    let app = gtk4::Application::builder()
        .application_id("org.banyux.ControlCenter.Test")
        .build();
    // Construct shell controller directly, verify timer active on Dashboard,
    // switch to PageId::DeviceHealth -> assert active_timer_count() == 0,
    // switch back to PageId::Dashboard -> assert active_timer_count() >= 1,
    // trigger stop_all_timers() (window close path) -> assert active_timer_count() == 0.
}
```

- [ ] **Step 2: Run `xvfb-run -a cargo test` to confirm failure**

Run: `xvfb-run -a cargo test`  
Expected: FAIL (`dashboard` / `window` / `app` not yet implemented).

- [ ] **Step 3: Implement `src/ui/pages/dashboard.rs`, `src/ui/window.rs`, `src/app.rs`, and `src/main.rs`**

Wire all Dashboard navigation links (`Review Advisories` → `PageId::SystemCare`, alert row buttons → `advisory.target` mapped to `PageId`, Quick Access cards → `DeviceHealth`, `TaskManager`, `BackupRecovery`) through a single `navigate_to(PageId)` callback that updates both `Stack` and `SidebarView::set_active`. Set default window size `1280×800`, minimum size `960×600`, wrap `Stack` in a vertical `ScrolledWindow` so `1280×720` scrolls smoothly without clipping, and apply `FlowBox` (`max_children_per_line(4)`, `min_children_per_line(1)`, `homogeneous(true)`, `selection_mode(SelectionMode::None)`) for the 4 metric cards.

- [ ] **Step 4: Run all five mandatory Stage 1 verification gates + headless GTK lifecycle test**

Run:
```bash
cargo fmt --check
cargo check
xvfb-run -a cargo test
cargo clippy -- -D warnings
cargo build --release
```
Expected: All five commands exit `0` with zero warnings or errors.

- [ ] **Step 5: Measure real runtime resource usage (`VmRSS`, thread count, active vs inactive-page CPU%) and perform `code-humanizer` Guard audit**

Launch `./target/release/banyux-control-center` under `xvfb-run -a` (and live display if `$DISPLAY`/`$WAYLAND_DISPLAY` is available), capture `/proc/<pid>/status` (`VmRSS`, `Threads`) and `/proc/<pid>/stat` CPU ticks over 10 seconds on Dashboard vs 10 seconds on an inactive placeholder tab, verify `sysinfo` process map remains empty (`0` enumerated processes) and thread count has no `rayon` pool, and audit the diff against the `code-humanizer` pattern catalog. Update `README.md` with exact setup, build, launch, and resource measurement commands and recorded measurements.

- [ ] **Step 6: Commit Task 7 and STOP for Stage 1 review**

```bash
git add README.md src/ tests/
git commit -m "feat(dashboard): implement Stage 1 live Dashboard, page-scoped timers, and runtime verification"
```
**STOP CONDITION:** Do NOT begin Stage 2 (`Device Health`). Present the Stage 1 deliverables, test output, and measured resource usage to the maintainer and wait for explicit approval.
