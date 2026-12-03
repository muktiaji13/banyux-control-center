# BANYUX Control Center (Stage 5: Network Monitor) — Technical Specification

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Baseline Commit:** `b5e9b2e`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** BANYUX OS (Ubuntu 24.04 LTS baseline, GTK 4.10+ API floor, Rust MSRV 1.75)  
**Target Hardware:** Intel Celeron N4020 dual-core, Intel UHD Graphics 600, 8 GB RAM, 256 GB NVMe SSD + 500 GB HDD  
**Scope:** Stage 5 (`Network Monitor` module, strictly read-only) — stop completely before Stage 6 (`Startup Manager`).

---

## 1. Objectives, Non-Goals, and Hard Constraints

### Objectives
1. **Network Interface Inventory:** Enumerate all local Linux network interfaces (Ethernet, Wi-Fi, Cellular/WWAN, Loopback, VPN/Tunnel, Bridge, Virtual/Container) from `/sys/class/net`, `libc::getifaddrs`, and `/proc/net/dev`, distinguishing physical hardware NICs from virtual interfaces and surfacing operational state, link/carrier state, MAC address, IPv4/CIDR, IPv6/CIDR, MTU, kernel driver, and link speed where reliably available.
2. **Multi-Dimensional Connection Status:** Represent network state honestly across five distinct dimensions — **Interface Up (`IFF_UP`)**, **Link Connected (`carrier` / `operstate`)**, **IP Configured (IPv4 / IPv6 / Link-Local)**, **Default Route Present (`/proc/net/route` & `/proc/net/ipv6_route`)**, and **Internet Reachability (`Not Verified — Passive Local Monitor`)** — never claiming external internet access solely from local IP assignment and never issuing external network probes.
3. **Live RX/TX Traffic & Bounded History:** Compute per-interface RX/TX byte and packet throughput from `/proc/net/dev` monotonic counter deltas and elapsed wall time, safely handling counter resets/rollovers, rapid manual refreshes (`< 100 ms`), interface appearance/disappearance, and live interface switching, backed by a bounded `30`-sample (`60s` @ `2s`) ring buffer per active interface.
4. **Lightweight Native GTK4 Traffic Chart:** Render dual-line Download (`#38BDF8`) and Upload (`#22C55E`) throughput history on a single `gtk4::DrawingArea` using Cairo (`0` per-tick widget allocations, auto-scaled readable units, bounded `VecDeque`).
5. **Non-Blocking Lifecycle & Monitoring Controls:** Provide `Refresh Snapshot`, `Live Monitoring` (`Live` / `Paused`) toggle, sampling interval selector (`1s` / `2s` default / `5s`), and live status readout, driven by page-scoped GLib timers + a lazy, non-overlapping off-thread `NetworkMonitorWorker` that stops cleanly when paused, when leaving `Network Monitor`, or when closing the application.

### Security & Scope Boundaries (Strictly Read-Only)
- **No Packet Capture or Active Probing:** Zero raw sockets, `pcap`, ARP/port scans, ICMP/HTTP external pings, firewall/DNS/route mutations, `nmcli` mutations, or Wi-Fi PSK/secret reads.
- **Stack & Stack-Independent:** Works identically under NetworkManager, `systemd-networkd` + `systemd-resolved`, traditional `/etc/resolv.conf`, WireGuard/OpenVPN/Tailscale, and offline/loopback-only environments.
- **Hard Toolchain Constraints:** `edition = "2021"`, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, zero new crate dependencies in `Cargo.toml`.

---

## 2. System Telemetry Architecture (`src/system/network_monitor.rs`)

### 2.1 Interface Classification & Metadata

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Cellular,
    Loopback,
    VpnTunnel,
    Bridge,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceLocality {
    Physical,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Connected,
    Disconnected,
    Dormant,
    Loopback,
    TunnelUp,
    Unavailable,
}
```

- **Sysfs Inspection (`/sys/class/net/<iface>`):**
  - `Locality`: `Physical` when `<iface>/device` exists (e.g. PCI/USB hardware NIC), else `Virtual`.
  - `InterfaceKind`:
    - `Loopback` if `arphrd_type == 772` or `flags & 0x8 != 0` or `name == "lo"`.
    - `Wifi` if `<iface>/wireless` or `<iface>/phy80211` exists (or `wl*` prefix fallback).
    - `Bridge` if `<iface>/bridge` exists.
    - `VpnTunnel` if `<iface>/tun_flags` exists, `arphrd_type` is `65534` (`ARPHRD_NONE`), `512` (`PPP`), `768`/`769`/`778` (IP tunnels), `uevent` has `DEVTYPE=wireguard`, or prefix matches `wg*`/`tun*`/`tap*`/`tailscale*`/`ppp*`/`zt*`.
    - `Cellular` if `uevent` has `DEVTYPE=wwan` or `ww*` prefix.
    - `Ethernet` if `Physical` (`arphrd_type == 1`), else `Virtual` (`veth*`, `docker*`, `virbr*`, `dummy*`, etc.).
  - `AdminState`: Derived from `/sys/class/net/<iface>/flags` (`IFF_UP = 0x1`), falling back to `operstate`.
  - `LinkState`:
    - If `kind == Loopback` and `admin == Up` → `LinkState::Loopback`.
    - If `kind == VpnTunnel` and `admin == Up` and `carrier != Some(0)` → `LinkState::TunnelUp`.
    - If `operstate == "dormant"` → `LinkState::Dormant`.
    - If `carrier == Some(1)` or `operstate == "up"` → `LinkState::Connected`.
    - If `admin == Down` or `carrier == Some(0)` or `operstate` in `("down", "lowerlayerdown")` → `LinkState::Disconnected`.
    - Otherwise → `LinkState::Unavailable` (never falsely claiming disconnected or 0 speed when sysfs omits carrier).
  - `MAC Address`: Read from `address`; suppressed to `None` when empty, unreadable, or all-zero `00:00:00:00:00:00` (e.g. `lo` or L3 `wg0`/`tun0`).
  - `Link Speed`: Read from `speed` (`i64` Mbps); accepted **only** when `speed > 0 && speed <= 400_000` (rejecting `-1`, `0`, `EINVAL`, and `u32::MAX` driver placeholders as `None` → `"Unavailable"`).
  - `Driver`: Basename of `read_link("<iface>/device/driver")` when present.

### 2.2 IPv4/IPv6 Addressing, Routing, and DNS

- **Address Discovery (`collect_live_ifaddrs` via `libc::getifaddrs`):**
  - Single userspace `getifaddrs` call extracting `AF_INET` (`ipv4/prefix` via `u32::from_be_bytes(netmask).count_ones()`) and `AF_INET6` (`ipv6/prefix` via `s6_addr` leading bits, distinguishing global/ULA unicast from `fe80::` link-local).
  - Formatted cleanly via `std::net::{Ipv4Addr, Ipv6Addr}` (`Display`), zero subprocesses.
- **Routing (`/proc/net/route` & `/proc/net/ipv6_route`):**
  - Parses default IPv4 route (`dest == 00000000`, `flags & 0x1 != 0`, lowest metric), decoding hex little-endian gateway IP (`None` / `"On-link"` when `00000000`), plus per-interface IPv4 subnet routes (`dest/prefix`, `gateway`, `metric`).
  - Parses default IPv6 route (`dest == 0..0/00`, `flags & 0x1 != 0`, `iface != "lo"`).
- **DNS Configuration (`/etc/resolv.conf` + `/run/systemd/resolve/resolv.conf`):**
  - Parses `nameserver` and `search`/`domain` directives while ignoring comments (`#`, `;`).
  - When `/etc/resolv.conf` points only to a loopback stub (`127.0.0.53`, `127.0.0.1`, `::1`) and `/run/systemd/resolve/resolv.conf` provides upstream servers, surfaces the upstream DNS servers alongside `stub_resolver: true` so `systemd-resolved` (Ubuntu 24.04 default), NetworkManager, `systemd-networkd`, and static `/etc/resolv.conf` all report accurate DNS servers.

### 2.3 Five-Dimension Connection Assessment

For both the overall system and any selected interface, `evaluate_connection_status` computes:
1. `interface_up: bool` (`AdminState::Up`)
2. `link_connected: bool` (`LinkState` in `Connected | Loopback | TunnelUp`)
3. `ip_state: IpConfigState` (`GlobalAddressing` | `LinkLocalOnly` | `Unconfigured`)
4. `default_route_present: bool` (interface owns a default IPv4/IPv6 route; system-level checks whether any non-loopback default route exists)
5. `internet_reachability: InternetReachability` (`NotVerifiedPassive` when routed + global IP; `NoDefaultRoute` when local IP only; `NoLinkOrIp` when down/unconfigured)

Overall headline states:
- **`Routed Network Active`** (`BadgeTone::Success`) — non-loopback interface up + link + routable IP + default route present (explicitly noting internet reachability is passive/unverified).
- **`Local Network Only`** (`BadgeTone::Warning`) — interface up + link + IP configured, but **no** default route.
- **`Link Up — No IP Address`** (`BadgeTone::Warning`) — carrier connected, awaiting DHCP/IP configuration.
- **`Loopback Only / Offline`** (`BadgeTone::Muted`) — no external link or IP active.

### 2.4 Counter Deltas, Rollover Protection & Bounded Ring Buffer

- `/proc/net/dev` parser extracts all 8 key counters per interface: `rx_bytes`, `rx_packets`, `rx_errs`, `rx_drop`, `tx_bytes`, `tx_packets`, `tx_errs`, `tx_drop`.
- `NetworkMonitorCollector` maintains `baselines: HashMap<String, CounterBaseline>` and `history: HashMap<String, VecDeque<TrafficSample>>` (`MAX_HISTORY_POINTS = 30`):
  - Evicts any interface key not present in the current scan (`0` stale memory accumulation).
  - First sample for an interface → `ThroughputState::Calibrating`, baseline recorded.
  - Rapid sample (`elapsed < 100 ms`) → preserves previous `ThroughputState` without advancing baseline or pushing duplicate noise points.
  - Counter reset/rollback (`curr_rx_bytes < prev.rx_bytes || curr_tx_bytes < prev.tx_bytes || curr_rx_packets < prev.rx_packets || curr_tx_packets < prev.tx_packets`) → resets baseline cleanly, clears invalid delta, returns `ThroughputState::Calibrating` (**never** negative or wrapped `u64::MAX` speeds).
  - Normal monotonic sample (`elapsed >= 100 ms`) → `rx_bytes_per_sec = ((delta_rx as f64) / secs) as u64`, `tx_bytes_per_sec = ((delta_tx as f64) / secs) as u64`, pushes `(rx_bps, tx_bps)` into the interface's `30`-point `VecDeque` (popping oldest when `len() == 30`), and computes `peak_rx_bps` / `peak_tx_bps` over the 60s window.

### 2.5 Non-Blocking `NetworkMonitorWorker` Lifecycle

- Mirrors `ProcessRefreshWorker` (`src/system/process.rs`) with an added clean stop capability:
  - Spawns **0** threads on `BanyuxShell::new`.
  - When `Network Monitor` is entered (or `Refresh Snapshot` is clicked), requests a sample on a single coalescing worker thread (`"banyux-net"`, `in_flight` + `pending_refresh` + `active_epoch`).
  - Toggling `Live Monitoring` **Off (`Paused`)** stops GLib timers (`active_timer_count() == 0`!) while still allowing one-shot `Refresh Snapshot` clicks.
  - Navigating away from `Network Monitor` or calling `BanyuxShell::shutdown()` zeroes `active_epoch`, resets collector baselines/history if desired (or shuts down the worker thread cleanly on `Drop`), and leaves **`0` active timers**.

---

## 3. GTK4 UI Architecture (`src/ui/pages/network_monitor.rs`)

### Visual Layout (`1280×800` and `1280×720`)
1. **Top Header & Monitoring Control Bar:**
   - Standard `PageHeader` (`"Network Monitor"`, subtitle `"Inspect network interfaces, layered connection status, routing, DNS, and live RX/TX traffic"`, `Sampled HH:MM:SS`, `Refresh Snapshot` button).
   - Compact **Control Strip (`.surface-card`):**
     - Left: System connectivity badge + active default-route summary (`Default Route: wlp2s0 via 192.168.1.1` or `No Default Route`) + DNS summary (`DNS: 1.1.1.1, 8.8.8.8`).
     - Right: **`Live Monitoring`** toggle button (`● Live` `#22C55E`/`#38BDF8` active vs `Paused` muted) + **Interval selector pills** (`1s` | `2s` | `5s`).
2. **Three Summary Cards Row (`homogeneous = true`, `12px` spacing — matching Stitch `network_monitor/code.html`):**
   - **Card 1 — Selected Interface Status:** Selected interface name + `Physical`/`Virtual` & `Kind` tag, semantic state badge, and 5-dimension compact status line (`Up • Link OK • IPv4/v6 • Default Route • Internet: Unverified`).
   - **Card 2 — Download (RX):** Live RX speed (`headline-lg tabular-nums`, `#38BDF8` accent), `Peak (window)` + cumulative `Received: X GiB (N pkts)`.
   - **Card 3 — Upload (TX):** Live TX speed (`headline-lg tabular-nums`, `#22C55E` accent), `Peak (window)` + cumulative `Sent: Y MiB (M pkts)`.
3. **Lightweight Cairo Traffic History Panel (`.surface-card`):**
   - Header: `"Traffic History — <iface>"`, auto-scaled ceiling label (`Scale: 2.00 MB/s` or `64 KB/s` minimum floor so idle noise stays flat near bottom!), and `Download (#38BDF8)` / `Upload (#22C55E)` legend.
   - `gtk4::DrawingArea` (`content_height = 104`, hexpand): draws `#111827` background, 3 `#1E293B` horizontal grid lines, translucent area under Download, and crisp `2px` anti-aliased polylines from the `30`-sample bounded `VecDeque` (`0` widget churn).
4. **Two-Column Lower Workspace (`homogeneous = true`, `14px` spacing, `vexpand = true`):**
   - **Left Panel — Network Interfaces (`GtkListView` positional virtualization, `.surface-panel`):**
     - Header: `"Network Interfaces"` + count (`"N interfaces"`).
     - Selectable rows showing interface name, `Physical` / `Virtual` + `Kind` badge (`Ethernet`, `Wi-Fi`, `Loopback`, `VPN`, `Virtual`), `Up`/`Down` + `Link` badge, primary IPv4 (or `"No IPv4"`), and live RX/TX rate. Clicking a row switches the entire view, chart, and inspector to that interface!
   - **Right Panel — Interface & Routing Details (`.surface-card`):**
     - Structured key-value inspector updated in-place:
       - `Type & Scope`: e.g. `Wi-Fi (Physical • driver iwlwifi)` or `Loopback (Virtual)`
       - `State Breakdown`: `Admin Up • Link Connected • IP Configured • Default Route: Yes`
       - `Internet Reachability`: `Not verified (passive local monitor)` / `No default route`
       - `MAC & MTU / Speed`: `A4:5E:60:C1:8B:09 • MTU 1500 • 1000 Mbps` (or `Speed Unavailable`)
       - `IPv4 Addresses`: `192.168.1.42/24` (or `Unassigned`)
       - `IPv6 Addresses`: `2001:db8::1/64, fe80::1/64` (or `Unassigned`)
       - `Gateway & Routes`: `via 192.168.1.1 (metric 600)` + subnet routes
       - `DNS Servers`: `1.1.1.1, 9.9.9.9 (systemd-resolved)`
       - `Counters & Errors`: `RX 1,200 pkts (0 err, 0 drop) • TX 800 pkts (0 err, 0 drop)`
