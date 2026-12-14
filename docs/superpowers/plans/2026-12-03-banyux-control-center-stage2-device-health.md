# BANYUX Control Center (Stage 2: Device Health) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan inline task-by-task under TDD (`RED → GREEN → REFACTOR`). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the Stage 2 `Device Health` page with live CPU, RAM/Swap, Root Filesystem (`/`), System Information, and configurable Health Summary telemetry using in-place GTK4 updates and strict page-scoped timers on branch `feat/stage-0-1-dashboard`.

**Architecture:** Extends existing Stage 0-1 collectors (`cpu`, `memory`, `storage`, `host`) and adds a pure, unit-tested health evaluator (`src/system/health.rs`) driven by `HealthThresholds` in `src/config.rs`. `BanyuxShell` reuses the single `DashboardCollector` instance and switches page-scoped GLib timers cleanly between `Dashboard` (`4s`), `Device Health` (`4s`), and idle placeholder pages (`0` timers).

**Tech Stack:** Rust (`edition = "2021"`, `rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = { version = "0.31", default-features = false, features = ["system"] }`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage2-device-health-design.md`

## Global Constraints

- **Toolchain & Distro Floor:** Maintain `edition = "2021"`, `rust-version = "1.75"` (no `c"..."` literals or `1.82+` `is_none_or`), and `gtk4` `v4_10` compatibility for Ubuntu 24.04 LTS.
- **Resource Discipline (Celeron N4020 / 8 GB RAM Target):** Zero `refresh_all()`, zero `refresh_processes()`, zero `/proc/[pid]` or full-filesystem scans, zero `rayon` / background threads, zero widget recreation on refresh, and immediate timer teardown on leaving `Device Health` or closing the window.
- **Explicit Hardware Semantics:** Missing CPU thermal sensor, unconfigured Swap (`0 B`), or unprivileged SMART status must display `Unavailable` in muted text without degrading overall health to `Critical` or `AttentionNeeded`. Never claim `"SMART Passed"` without real SMART reads.
- **Stage Gate:** Implement Stage 2 only on `feat/stage-0-1-dashboard`. Do NOT start Stage 3 (`Task Manager`) and do NOT merge to `main`.

## Review Focus

1. **Missing `/proc/cpuinfo` `model name` on ARM/minimal VMs or empty file:** `parse_cpu_model_from_str` must check `model name`, `Model`, and `Processor`/`Hardware`, trimming whitespace and returning `None` cleanly on empty/unknown content (tested in Task 1).
2. **Systems with `0 B` Swap (`SwapTotal: 0 kB`) vs active Swap:** `MemorySnapshot` must report `swap_usage_percent == None` when `swap_total_bytes == 0` (avoiding `0.0 / 0.0` `NaN`) and compute accurate percentage when `swap_total_bytes > 0` (tested in Task 1).
3. **Unavailable thermal sensor + unprivileged SMART must NOT penalize overall health, while all-unavailable telemetry returns `HealthStatus::Unavailable`:** `evaluate_device_health` must return `Healthy` when RAM/Root `/` are normal and temp is `None`, and return `Unavailable` when `cpu` is calibrating with `None` temp, `memory.total_bytes == 0`, and `root_storage == None` (tested in Task 2).
4. **Switching directly `Dashboard ↔ Device Health ↔ Task Manager`:** Navigating from `Dashboard` to `Device Health` must cancel Dashboard timers, reset CPU baseline (`Calibrating` at `t = 0ms`), and start Device Health timers; navigating to `Task Manager` must drop active timers to `0` (tested in Task 4).
5. **`Rc` cycle prevention on `DeviceHealthPage` manual refresh button:** `device_health_slot` must use `Rc::downgrade` inside its refresh closure just like `dashboard_slot` so widgets drop cleanly without reference cycles (checked in Task 4).

---

### Task 1: Configurable `HealthThresholds` & Extended CPU, Memory/Swap, and Host Telemetry

**Files:**
- Modify: `src/config.rs`
- Modify: `src/system/cpu.rs`
- Modify: `src/system/memory.rs`
- Modify: `src/system/host.rs`
- Modify: `src/system/advisories.rs`

**Interfaces:**
- Produces:
  - `config::HealthThresholds` (`cpu_temp_warning_c: 80.0`, `cpu_temp_critical_c: 90.0`, `cpu_usage_warning_pct: 85.0`, `cpu_usage_critical_pct: 95.0`, `ram_warning_pct: 85.0`, `ram_critical_pct: 92.0`, `swap_warning_pct: 80.0`, `swap_critical_pct: 95.0`, `storage_warning_pct: 85.0`, `storage_critical_pct: 95.0`) + `AppConfig::thresholds`.
  - `CpuSnapshot::model_name: Option<String>` + `parse_cpu_model_from_str(content: &str) -> Option<String>`.
  - `MemorySnapshot` extended with `available_bytes: u64`, `swap_total_bytes: u64`, `swap_used_bytes: u64`, `swap_usage_percent: Option<f32>` + `MemorySnapshot::from_raw(total: u64, used: u64, available: u64, swap_total: u64, swap_used: u64) -> Self`.
  - `HostSummary::cpu_arch: String` (via `libc::uname` cached in `OnceLock` with `std::env::consts::ARCH` fallback).

- [ ] **Step 1: Write failing unit tests in `config.rs`, `cpu.rs`, `memory.rs`, and `host.rs`**
- [ ] **Step 2: Run `cargo test --offline --lib` and confirm RED failure**
- [ ] **Step 3: Implement `HealthThresholds`, `parse_cpu_model_from_str` (`OnceLock`), `MemorySnapshot` RAM available + Swap, `HostSummary::cpu_arch`, and wire `advisories.rs` to `HealthThresholds::default()`**
- [ ] **Step 4: Run `cargo test --offline` and verify all existing Stage 0-1 tests and new Task 1 tests pass**
- [ ] **Step 5: Commit Task 1**

---

### Task 2: Device Health Evaluator & `DeviceHealthSnapshot` Orchestrator

**Files:**
- Create: `src/system/health.rs`
- Modify: `src/system/mod.rs`
- Modify: `tests/telemetry_integration.rs`

**Interfaces:**
- Consumes: `HealthThresholds`, `CpuSnapshot`, `MemorySnapshot`, `RootStorageSnapshot`, `HostSummary`.
- Produces:
  - `system::health::{HealthStatus, SmartHealthState, DeviceHealthReport, evaluate_device_health}` where:
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum HealthStatus { Healthy, AttentionNeeded, Critical, Unavailable }`
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum SmartHealthState { Unavailable }`
    - `pub struct DeviceHealthReport { pub overall_status: HealthStatus, pub headline: &'static str, pub badge_text: &'static str, pub summary: String, pub cpu_status: HealthStatus, pub thermal_sensor_status: HealthStatus, pub memory_status: HealthStatus, pub storage_status: HealthStatus, pub smart_state: SmartHealthState }`
  - `system::DeviceHealthSnapshot` & `DashboardCollector::collect_device_health(&mut self, thresholds: &HealthThresholds) -> DeviceHealthSnapshot`.

- [ ] **Step 1: Write failing unit & integration tests covering `Healthy`, `AttentionNeeded`, `Critical`, `Unavailable`, missing thermal sensor, `0` swap, custom thresholds, and zero process enumeration**
- [ ] **Step 2: Run `cargo test --offline` and confirm RED failure**
- [ ] **Step 3: Implement `src/system/health.rs` and `DashboardCollector::collect_device_health`**
- [ ] **Step 4: Run `cargo test --offline` and verify GREEN**
- [ ] **Step 5: Commit Task 2**

---

### Task 3: Stitch `DeviceHealthPage` GTK4 Implementation (In-Place Mutation)

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/device_health.rs`

**Interfaces:**
- Consumes: `HostSummary`, `DeviceHealthSnapshot`, `PageHeader`, `StatusBadge`, `IconName`, `crate::utils::format`.
- Produces:
  - `ui::pages::device_health::DeviceHealthPage` with `new(host: &HostSummary, on_manual_refresh: Rc<dyn Fn()>) -> Self`, `widget(&self) -> &gtk4::Box`, and `apply_snapshot(&self, snap: &DeviceHealthSnapshot)`.

- [ ] **Step 1: Write failing GTK UI test in `tests/gtk_lifecycle.rs` constructing `DeviceHealthPage` and applying both `Healthy` (with `Unavailable` sensors) and `Critical` `DeviceHealthSnapshot`s**
- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` and confirm RED failure**
- [ ] **Step 3: Add `.health-pill-box` / `.kv-row` styles to `resources/style.css` and implement `DeviceHealthPage` in `src/ui/pages/device_health.rs` with 100% in-place label/badge/bar mutation**
- [ ] **Step 4: Run `xvfb-run -a cargo test --offline` and verify zero CSS errors and GREEN tests**
- [ ] **Step 5: Commit Task 3**

---

### Task 4: Page-Scoped Timer Wiring, Full Verification, Code Review, Screenshots, and Benchmarks

**Files:**
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`
- Modify: `README.md`

**Interfaces:**
- Consumes: `DeviceHealthPage`, `DashboardCollector::collect_device_health`, `AppConfig`.
- Produces: Page-scoped `4s` (`config.refresh.device_health_secs`) + `250ms` warm-up monitoring on `PageId::DeviceHealth`, full cancellation on switching to `TaskManager`/`Settings` or `Dashboard` or closing the window.

- [ ] **Step 1: Add failing timer navigation lifecycle assertions (`Dashboard → DeviceHealth → TaskManager → DeviceHealth → shutdown`) in `tests/gtk_lifecycle.rs`**
- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` and confirm RED failure**
- [ ] **Step 3: Wire `DeviceHealthPage` and `activate_device_health_monitoring` in `src/ui/window.rs` using `Rc::downgrade` for manual refresh**
- [ ] **Step 4: Run `cargo fmt --check`, `cargo check`, `cargo test`, `xvfb-run -a cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release`**
- [ ] **Step 5: Capture `1280×800` & `1280×720` screenshots, benchmark real CPU & RAM across `Dashboard`, `Device Health`, and `Task Manager` (placeholder), run independent Final Code Review, fix any Critical/Important findings via TDD, update `README.md`, commit, and STOP on `feat/stage-0-1-dashboard`**
