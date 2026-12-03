# Stage 5: Network Monitor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the read-only, non-blocking GTK4 Network Monitor module with physical/virtual interface inventory, 5-layer connection assessment, `/proc/net/dev` per-interface RX/TX delta & bounded 30-sample history, Cairo throughput graph, routing/DNS inspection, and live monitoring controls.

**Architecture:** Preserve `src/system/network.rs` for Stage 1 Dashboard compatibility while adding `src/system/network_monitor.rs` for full interface enumeration (`/sys/class/net` + `libc::getifaddrs` + `/proc/net/dev` + `/proc/net/route` + `/proc/net/ipv6_route` + `/etc/resolv.conf` / `systemd-resolved`), per-interface delta/reset math, bounded `VecDeque` history, and coalescing `NetworkMonitorWorker`; implement `NetworkMonitorPage` with Cairo `DrawingArea` and virtualized `GtkListView` in `src/ui/pages/network_monitor.rs` and wire page-scoped timer/pause/shutdown lifecycle in `src/ui/window.rs`.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }` (incl. `gtk4::cairo`), `sysinfo = "0.31"`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage5-network-monitor-design.md`

## Global Constraints

- `rust-version = "1.75"` (no `c"..."` literals, `LazyLock`, `is_none_or`, or post-1.75 std APIs).
- `gtk4` `v4_10` API floor only (no GTK 4.12+ symbols).
- Zero new crate dependencies in `Cargo.toml`.
- Strictly read-only local observation: zero packet capture, external pings/probes, port/ARP scans, network mutations, or Wi-Fi secret access.
- Distinguish `Interface Up`, `Link Connected`, `IP Configured`, `Default Route Present`, and `Internet Reachability (Not Verified Passive)` — never claim internet connectivity from IP presence alone.
- Never report unavailable link speed (`-1`, `0`, `EINVAL`, `u32::MAX`) or missing MAC (`00:00:00:00:00:00` on `lo`/tunnels) as valid zeros or disconnected failures.
- Responsive without clipping or horizontal scrollbars at `1280×800` and `1280×720`.

## Review Focus

1. **Counter reset / `u64` rollback & sub-100ms manual refresh:** Must never underflow or emit spike speeds when an interface reloads (`curr < prev`) or when `Refresh Snapshot` is clicked rapidly (`elapsed < 100 ms`); pinned in Task 1 tests.
2. **Misleading link/speed/internet states on `lo`, `wg0`/`tun0`, unplugged Ethernet, and isolated LANs (IP without default route):** `lo` and `wg0` (`operstate = unknown`, `IFF_UP = 1`, `speed = -1`) must show `Up` + `Speed Unavailable` (not `Disconnected` / `0 Mbps`), and an interface with IPv4 but no default route must report `Local Network Only` / `No Default Route` (never `Internet Connected`); pinned in Task 1 tests.
3. **Hex endianness in `/proc/net/route` & `systemd-resolved` stub DNS (`127.0.0.53`):** Little-endian hex IPv4 gateways (`0101A8C0` -> `192.168.1.1`, `00000000` -> `On-link`) and `/run/systemd/resolve/resolv.conf` upstream fallback must parse accurately; pinned in Task 1 tests.
4. **Interface disappearance, recycled `GtkListView` row keys, & bounded history:** Vanished interfaces must be evicted from collector maps, UI selection must fall back cleanly to a valid surviving interface, `VecDeque` history must never exceed `30` points, and `GtkListView` rows must track `(view_gen, slot)` + `connect_teardown`; pinned in Task 1, Task 2, and Task 3 tests.
5. **Timer & worker lifecycle across `Live` / `Paused` toggle, interval changes (`1s`/`2s`/`5s`), page navigation, and window shutdown:** Pausing or leaving `Network Monitor` must leave `0` active timers and reject stale worker epochs without leaking threads or `GtkStack` cycles; pinned in Task 2 and Task 3 tests.

---

### Task 1: Linux Network Inventory, Routing/DNS Parsers & Stateful Rate Collector (`src/system/network_monitor.rs`)

**Files:**
- Create: `src/system/network_monitor.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Produces:
  - `pub const MAX_TRAFFIC_HISTORY: usize = 30;`
  - `pub enum InterfaceKind { Ethernet, Wifi, Cellular, Loopback, VpnTunnel, Bridge, Virtual }`
  - `pub enum InterfaceLocality { Physical, Virtual }`
  - `pub enum AdminState { Up, Down, Unknown }`
  - `pub enum LinkState { Connected, Disconnected, Dormant, Loopback, TunnelUp, Unavailable }`
  - `pub enum IpConfigState { GlobalAddressing, LinkLocalOnly, Unconfigured }`
  - `pub enum InternetReachability { NotVerifiedPassive, NoDefaultRoute, NoLinkOrIp }`
  - `pub enum SystemConnectivity { RoutedActive, LocalOnly, LinkOnlyNoIp, Offline }`
  - `pub enum ThroughputState { Calibrating, Active { rx_bytes_per_sec: u64, tx_bytes_per_sec: u64, rx_packets_per_sec: u64, tx_packets_per_sec: u64 } }`
  - `pub struct DevCounters { pub rx_bytes: u64, pub rx_packets: u64, pub rx_errs: u64, pub rx_drop: u64, pub tx_bytes: u64, pub tx_packets: u64, pub tx_errs: u64, pub tx_drop: u64 }`
  - `pub struct RouteEntry { pub iface: String, pub destination: String, pub gateway: Option<String>, pub metric: u32, pub is_default: bool }`
  - `pub struct DnsConfig { pub nameservers: Vec<String>, pub search_domains: Vec<String>, pub uses_systemd_stub: bool }`
  - `pub struct InterfaceSnapshot { ... }` & `pub struct NetworkMonitorSnapshot { ... }`
  - `pub struct NetworkMonitorCollector` with `new()`, `reset_baselines()`, `collect_live()`, and `collect_from_raw(...)`

- [ ] **Step 1: Write failing unit tests in `src/system/network_monitor.rs` (RED)**
  Cover:
  1. Sysfs interface classification (`Physical` vs `Virtual`, `Wifi`, `Ethernet`, `Loopback`, `VpnTunnel`, `Bridge`), invalid speed rejection (`-1`, `0`, `u32::MAX` -> `None`), and zero-MAC filtering (`00:00:00:00:00:00` -> `None`).
  2. Multi-layer state interpretation (`Up` + `Connected` + `GlobalAddressing` + `DefaultRoute` -> `RoutedActive` + `NotVerifiedPassive`; IP without default route -> `LocalOnly` + `NoDefaultRoute`; `wg0` with `operstate=unknown` + `IFF_UP` -> `TunnelUp`).
  3. `/proc/net/dev` full 8-counter parsing, `/proc/net/route` & `/proc/net/ipv6_route` default + subnet route parsing, and `/etc/resolv.conf` + `systemd-resolved` (`127.0.0.53`) upstream DNS parsing.
  4. `NetworkMonitorCollector` baseline calibration, RX/TX byte & packet delta calculation, `< 100 ms` rapid sample guard, counter reset/rollback recovery (zero negative/wrapped speeds), bounded `30`-sample history ring buffer, and vanished interface eviction.

- [ ] **Step 2: Run `cargo test --offline --lib system::network_monitor::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement parsers, `libc::getifaddrs` reader, and `NetworkMonitorCollector` in `src/system/network_monitor.rs`**
  Ensure zero `.unwrap()` in production code and safe `getifaddrs` / `freeifaddrs` RAII guard.

- [ ] **Step 4: Run `cargo test --offline` to verify GREEN**
  Expected: PASS.

---

### Task 2: Coalescing Off-Thread `NetworkMonitorWorker` (`src/system/network_monitor.rs`)

**Files:**
- Modify: `src/system/network_monitor.rs`

**Interfaces:**
- Produces:
  - `pub struct NetworkMonitorWorker` with `new(on_snapshot)`, `activate_new_epoch() -> u64`, `pause_keep_epoch()`, `deactivate_and_reset()`, `request_refresh(epoch)`, `active_epoch() -> u64`, `is_worker_spawned() -> bool`

- [ ] **Step 1: Write failing worker lifecycle & coalescing tests in `src/system/network_monitor.rs` (RED)**
  Verify lazy spawn (`!is_worker_spawned()` before first request), single reused `"banyux-net"` thread, coalescing overlapping requests (`pending_refresh`), `deactivate_and_reset()` zeroing `active_epoch` and resetting baselines, and clean `Drop` join.

- [ ] **Step 2: Run `cargo test --offline --lib system::network_monitor::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `NetworkMonitorWorker` in `src/system/network_monitor.rs`**

- [ ] **Step 4: Run `cargo test --offline` to verify GREEN**
  Expected: PASS.

---

### Task 3: GTK4 `NetworkMonitorPage`, Cairo Traffic Graph & Shell Lifecycle

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/network_monitor.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`

**Interfaces:**
- Produces:
  - `pub struct NetworkMonitorPage` in `src/ui/pages/network_monitor.rs`
  - Page-scoped timer + `Live Monitoring` (`ON`/`Paused`) + interval (`1s`/`2s`/`5s`) + `Refresh Snapshot` wiring in `src/ui/window.rs`

- [ ] **Step 1: Add Stage 5 GTK4 UI, selection fallback, pause/interval, and lifecycle tests in `tests/gtk_lifecycle.rs` (RED)**
  Verify:
  1. `NetworkMonitorPage` renders multi-interface snapshots (`wlp2s0`, `enp3s0`, `wg0`, `lo`), selects primary active interface by default, updates 3 summary cards + Cairo chart + details panel on interface click, and falls back gracefully when the selected interface disappears on a later snapshot.
  2. `BanyuxShell` starts `Network Monitor` timers only when `PageId::NetworkMonitor` is active, stops timers (`active_timer_count() == 0`) when `Live Monitoring` is toggled OFF (`Paused`), updates timer interval cleanly on `1s`/`2s`/`5s` changes, stops all timers when navigating away or calling `shutdown()`, and passes `weak_stack.upgrade().is_none()` leak verification.
  3. Realized `1280×800` GTK4 window refresh + Cairo draw + virtualized 32-interface list scroll-to-bottom completes in `< 25 ms` with accurate tail row labels.

- [ ] **Step 2: Run `xvfb-run -a cargo test --offline --test gtk_lifecycle` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `NetworkMonitorPage`, Cairo chart renderer, CSS styles, and `BanyuxShell` lifecycle**

- [ ] **Step 4: Run full quality gates (`fmt --check`, `check`, `test`, `xvfb-run cargo test`, `clippy -D warnings`, `build --release`) to verify GREEN**
  Expected: All PASS with zero warnings.
