# BANYUX Control Center — Stage 5: Network Monitor Report

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Target Platform:** Ubuntu 24.04 LTS / BANYUX OS (`rust-version = "1.75"`, GTK `v4_10`)  
**Benchmark Hardware:** Intel Celeron N4020 (2 cores @ 1.10 GHz), Intel UHD Graphics 600, 7.6 GiB RAM

---

## 1. Architecture & Features Implemented

1. **Stack-Independent Interface Inventory (`src/system/network_monitor.rs`):**
   - Enumerates Ethernet, Wi-Fi, Cellular/WWAN (`qmi_wwan` / raw-IP), Loopback, VPN/Tunnel (`wg*`, `tun*`, `tap*`, `tailscale*`, `ppp*`), Bridge (`virbr*`, `docker*`), and Virtual (`veth*`) interfaces via `/sys/class/net`, `libc::getifaddrs` (`read_unaligned` FFI reads with RAII `freeifaddrs` guard), and `/proc/net/dev`.
   - Distinguishes **Physical** (`<iface>/device` sysfs link + kernel driver basename) from **Virtual** interfaces, suppresses empty or all-zero MAC placeholders (`00:00:00:00:00:00`), rejects invalid kernel link speeds (`-1`, `0`, `u32::MAX`) as `Speed Unavailable`, and formats non-contiguous netmasks explicitly without fabricating CIDR prefixes.
2. **Five-Layer Honest Connection Assessment (`src/system/network_monitor.rs`, `src/ui/pages/network_monitor.rs`):**
   - Evaluates **Interface Up (`IFF_UP`)**, **Link Connected (`carrier` / `operstate` / `IFF_LOWER_UP`)**, **IP Configured (Routable IPv4/IPv6 vs Link-Local vs Unconfigured)**, **Default Route Present (`/proc/net/route` & `/proc/net/ipv6_route` excluding `RTF_REJECT` and unplugged NICs)**, and **Internet Reachability (`Not verified — passive local monitor`)**.
   - Never claims internet access solely from local IP assignment and never sends external ICMP/HTTP/DNS network probes.
3. **Stateful Per-Interface RX/TX Rate Engine & Cairo Throughput Graph (`src/system/network_monitor.rs`, `src/ui/pages/network_monitor.rs`):**
   - Parses `/proc/net/dev` 8-counter tuples (`bytes`, `packets`, `errs`, `drop` for RX and TX), computes byte/packet throughput from monotonic `Instant` deltas, guards `< 100 ms` rapid manual refreshes, resets baselines cleanly on counter rollbacks (`curr < prev`), evicts vanished interfaces immediately, and caps per-interface history at `MAX_TRAFFIC_HISTORY = 30` samples.
   - Renders dual-line Download (`#38BDF8` + 12% fill) and Upload (`#22C55E`) curves on a native `gtk4::DrawingArea` via Cairo (`#111827` surface, `#1E293B` gridlines, `64 KB/s` noise floor, auto-scaled ceiling, `0` per-tick widget allocations).
4. **Routing, `systemd-resolved` DNS & Lifecycle Controls (`src/ui/window.rs`, `src/ui/pages/network_monitor.rs`):**
   - Parses IPv4 and IPv6 default/subnet routes and `/etc/resolv.conf` + `/run/systemd/resolve/resolv.conf` (`127.0.0.53` stub resolution).
   - Provides `Refresh Snapshot`, `Live Monitoring` (`● Live ON` / `Paused`), and interval pills (`1s` | `2s` default | `5s`) backed by per-generation `NetworkMonitorWorker` threads that preserve 30-sample chart history across pause/resume, execute zero-parked-thread one-shot refreshes while `Paused`, and reset cleanly on page exit or `shutdown()`.

---

## 2. Benchmark Results (Intel Celeron N4020)

> **Measurement Environment Notes:**
> - **Synthetic benchmarks** exercise `NetworkMonitorCollector::collect_from_raw` and `NetworkMonitorPage::apply_snapshot` against deterministic 16-interface enterprise/container topologies (`lo`, `wlp2s0`, `enp3s0`, `wg0`, `docker0`, `virbr0`, plus `10` `veth*` pairs and transient interface churn).
> - **Xvfb + `GSK_RENDERER=cairo` benchmarks** execute full CPU software rasterization on the dual-core Celeron N4020 without GPU acceleration; on a native Wayland/X11 desktop with Intel UHD Graphics 600 (`GL`/`NGL` renderer), window compositing is offloaded to the GPU.

### A. Release Profiler & Extended Stability (`stage5_profiler --release`, Xvfb Cairo)

| Metric | Measured Result | Details & Invariants |
|---|---|---|
| **Release Binary Size** | **`1.73 MiB`** (`1,816,384` B) | Zero new crate dependencies (`gtk4`, `sysinfo`, `libc`) |
| **Page Opening Latency (`navigate_to`)** | **`141.75 ms`** | `660` allocs (`160.0 KiB`); includes lazy widget build + Xvfb SVG/Cairo realization |
| **Memory Before → After Opening Page** | **`+14.5 KiB` Rust heap** | `RustLiveHeap`: `9.5 → 24.0 KiB` (`VmRSS`: `97.7 → 105.2 MiB`, `Pss`: `67.0 → 74.5 MiB`) |
| **Sampling Latency — Live Host (`4` NICs)** | **`10.22 ms` median** (`20.46 ms` p95) | Off-thread `"banyux-net"` worker (`~238` allocs/sample; includes sysfs MII/PHY reads) |
| **Sampling Latency — Synthetic (`16` NICs)** | **`11.74 ms` median** (`18.99 ms` p95) | `100` consecutive `collect_from_raw` passes (`max 42.03 ms`) |
| **GTK `10 ms` Main-Loop Probe (`1s` Live)** | **`10.89 ms` median** (`14.16 ms` p95) | `207` main-loop ticks over `2.4s` (`max 41.55 ms`) — zero UI thread stalls |
| **UI `apply_snapshot` + Xvfb Cairo Draw** | **`19.25 ms` median** (`32.32 ms` p95) | Full `16`-interface diff + software `1280×800` Xvfb frame rasterization |
| **Extended Monitoring (`120` Cycles + Churn)** | **`-2.1 KiB` net heap drift** | Cycle 30 → 120: `RustLiveHeap` `92.3 → 90.2 KiB`, `RssAnon` `35,520 → 35,528 kB` (`+8 kB`), `tracked_ifaces = 16` (all transient `veth`s evicted), `max_history_len = 30` |
| **Pause / Page-Exit / Shutdown Cleanup** | **`0` timers, `0` workers** | Pause: `timers=0, worker=false`; Exit: `timers=0, worker=false`; Shutdown: `stack_freed=true` |

### B. Whole-Process OS CPU & Memory Benchmarks (`1280×800` & `1280×720`, Xvfb Cairo)

| Mode / Page | Startup CPU (`0..1.2s`) | Steady CPU (% of 1 Core) | `VmRSS` | `Pss` | `RssAnon` (Start → End) |
|---|---|---|---|---|---|
| **Network Monitor (`Paused` / Live OFF, `1280×800`)** | `320 ms` | **`0.000%`** (`0` ticks / `7.31s`) | `99.5 MiB` | `64.0 MiB` | `28.8 → 28.8 MiB` (`0 kB` drift, `15` threads) |
| **Network Monitor (`Live @ 2s`, `1280×800`)** | `340 ms` | **`0.409%`** (`3` ticks / `7.33s`) | `106.5 MiB` | `68.6 MiB` | `29.6 → 30.5 MiB` (`16` threads) |
| **Network Monitor (`Live @ 2s`, `1280×720`)** | `370 ms` | **`0.903%`** (`3` ticks / `3.32s`) | `107.1 MiB` | `68.7 MiB` | `30.5 → 30.5 MiB` (`+8 kB` drift) |
| **Dashboard (`4s` timer)** | `310 ms` | `0.000%` (between ticks) | `97.8 MiB` | `62.3 MiB` | `27.4 → 27.4 MiB` |
| **Device Health (`4s` timer)** | `330 ms` | `0.188%` | `95.1 MiB` | `60.7 MiB` | `26.1 → 26.7 MiB` |
| **Task Manager (`5s` timer)** | `330 ms` | `1.883%` | `122.3 MiB` | `78.2 MiB` | `37.4 → 38.0 MiB` |
| **Storage Analyzer (Idle, `0` timers)** | `410 ms` | **`0.000%`** | `108.9 MiB` | `66.7 MiB` | `28.3 → 28.3 MiB` |
| **Placeholder (`Startup Manager`, `0` timers)** | `360 ms` | **`0.000%`** | `93.8 MiB` | `59.5 MiB` | `25.0 → 25.0 MiB` |

---

## 3. Independent Code Review & Visual QA Summary

Independent reviewer `6234b4af-92f4-4926-8501-5dc39ce2d759` audited `b5e9b2e..3dc314c` and identified **3 Critical**, **5 Important**, and **3 Minor** findings — **all 11 resolved via TDD**, plus **3 Visual QA refinements**:

1. **Critical C1 (Worker generation race & thread reaping):** Isolated `WorkerGenState` (`epoch`, `in_flight`, `pending_refresh`, `stopped`) per worker generation and tracked `retired_handles` with `reap_finished_handles` + full `Drop` join.
2. **Critical C2 (Unplugged NIC default routes & IPv4 `RTF_REJECT`):** Rejected `RTF_REJECT` (`0x200`) in `parse_ipv4_routes`, restricted active `default_route` / `RoutedActive` / green `Primary` badge to `AdminState::Up && link_connected` interfaces, and removed cross-interface `any_default_route` false positives.
3. **Critical C3 (Zero `.expect()` / `.unwrap()` in production `src/`):** Replaced `.expect(...)` on worker thread spawn with graceful `Result` handling and added a static regression test enforcing zero `.expect(` / `.unwrap(` in production `network_monitor.rs`.
4. **Important I1 (`Paused` history retention, one-shot refresh & `PageHeader` restore):** Shared `Arc<Mutex<NetworkMonitorCollector>>` across `pause_monitoring()` (keeping 30-sample chart history) vs `deactivate_and_reset()` (clearing on page exit/shutdown), added `request_one_shot()` (`OneShotGuard`) so manual/initial refreshes while `Paused` exit their thread immediately, and restored `last_sampled_text` on `PageHeader::set_refreshing(false)`.
5. **Important I2–I5 & Minors M1–M3 + Visual QA:** Switched `getifaddrs` socket reads to `read_unaligned`, formatted non-contiguous netmasks explicitly, supported raw-IP `wwan0` (`IFF_LOWER_UP` / `IFF_POINTOPOINT`), retained unicast IPv6 subnet routes, cleared all 11 inspector fields when `interfaces` is empty, separated `user_selected_iface` from auto-followed `primary_iface`, avoided duplicate `250 ms` warmup bursts on interval change, added tooltips/ellipsize guards, and refined `Unavailable` counter labels and compact layer strings so zero text truncates at `1280×800` or `1280×720`.

---

## 4. Known Limitations

1. **Passive Internet Reachability Only:** By strict read-only security design, external internet access is never actively probed via ICMP/HTTP/DNS queries and is explicitly labeled `Not verified (passive local monitor)`.
2. **No Historical Multi-Day Traffic Database:** Cumulative RX/TX byte and packet counters reflect kernel `/proc/net/dev` totals since boot/driver load and live throughput covers the active `30`-sample window, adhering to the zero-background-daemon constraint.
3. **No Wi-Fi SSID / Signal Strength / Secrets:** Wireless interfaces are identified via sysfs (`wireless` / `phy80211`), without reading NetworkManager secrets or issuing `nl80211` scans.
