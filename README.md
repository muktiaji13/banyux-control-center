# BANYUX Control Center

**BANYUX Control Center** (`org.banyux.ControlCenter`) is the native GTK4 desktop system-management utility for **BANYUX OS**, an Ubuntu-based Linux distribution developed by **Mukutist**.

Engineered for entry-level and mainstream desktop/laptop hardware (4–8 GB RAM, dual-core and low-power Intel/AMD processors), it consolidates system monitoring and maintenance into a single native Rust + `gtk4-rs` binary with **zero permanent background daemons**, **zero automatic startup hooks**, and **zero polling on inactive pages**.

## Project Identity

| Field | Value |
|---|---|
| **Product Name** | BANYUX Control Center |
| **Package / Binary Name** | `banyux-control-center` |
| **Application ID** | `org.banyux.ControlCenter` |
| **Developer / Organization** | Mukutist |
| **Domain** | `mukutist.my.id` |
| **License** | GNU General Public License v3.0 or later (`GPL-3.0-or-later`) |

### Project Contact Metadata

*(Designated project contact metadata configured by the project owner)*

- **Developer:** `banyux-dev@mukutist.my.id`
- **Support:** `support@mukutist.my.id`
- **Security:** `security@mukutist.my.id`

## Current Implementation Status (Stage 0 & Stage 1)

- **Stage 0 (Complete):** Cargo crate (`edition = "2021"`, `rust-version = "1.75"`), centralized `src/config.rs`, Stitch GTK4 CSS theme (`resources/style.css`), 17 embedded vector icons (`resources/icons/`), shared UI components (`ProgressMetricCard`, `DualRateMetricCard`, `StatusBadge`, `PageHeader`, `PlaceholderPage`), 220px sidebar with OS/kernel identity footer, 8 core module routes, and separate `Settings` configuration route.
- **Stage 1 (Complete):** Live **Dashboard** with baseline-calibrated CPU usage (`250ms` warm-up, `4s` active interval), optional `/sys/class/hwmon` & thermal-zone CPU temperature (`Unavailable` when absent), granular RAM usage, explicit `Root Filesystem (/)` `statvfs` capacity & filesystem identification, default-route RX/TX byte-delta network throughput, `/proc/loadavg` kernel task count (zero `/proc/[pid]` enumeration), Ubuntu/Linux system advisories, and strict page-scoped timer cancellation on tab switch and window close.
- **Stages 2–8 (Placeholders Ready):** `Device Health`, `Task Manager`, `Storage Analyzer`, `Network Monitor`, `Startup Manager`, `System Care`, and `Backup & Recovery` (plus `Settings`).

## Prerequisites (Ubuntu 24.04 LTS / BANYUX OS)

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libgtk-4-dev cargo rustc
```

*(For headless automated UI testing in CI environments, also install `xvfb` and `dbus-x11`.)*

## Build, Verification, and Launch

Run all Stage 1 verification checks from the `banyux-control-center/` directory:

```bash
cargo fmt --check
cargo check
cargo test
xvfb-run -a cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

Launch the release binary as a standard desktop user (do **not** launch as `root`):

```bash
./target/release/banyux-control-center
```

## Resource Measurement Instructions

To measure real memory (`VmRSS`, `RssAnon`, `Pss`), thread count (`Threads`), and CPU usage on an active Dashboard versus an idle placeholder page:

```bash
# 1. Launch release binary in background on a desktop session
#    (Optional: set BANYUX_INITIAL_PAGE=device-health to measure idle placeholder overhead)
./target/release/banyux-control-center &
APP_PID=$!

# 2. Inspect RSS, private heap (RssAnon), and thread count
grep -E '^(VmRSS|RssAnon|RssFile|Threads):' "/proc/$APP_PID/status"
grep -E '^(Pss|Private_Dirty):' "/proc/$APP_PID/smaps_rollup"

# 3. Sample CPU usage over 10 seconds via /proc/$APP_PID/stat
python3 - "$APP_PID" << 'EOF'
import os, sys, time
pid = int(sys.argv[1])
clk = os.sysconf("SC_CLK_TCK")
def ticks(p):
    s = open(f"/proc/{p}/stat").read()
    f = s[s.rfind(")") + 2:].split()
    return int(f[11]) + int(f[12])
t0, w0 = ticks(pid), time.monotonic()
time.sleep(10.0)
t1, w1 = ticks(pid), time.monotonic()
print(f"CPU usage: {((t1 - t0) / clk) / (w1 - w0) * 100:.3f}% of 1 core")
EOF
```

### Recorded Stage 1 Measurements (Release Profile, `1280×800`)

- **Release Binary Size:** `1.04 MiB` (`target/release/banyux-control-center`)
- **Dashboard Active (`4s` page-scoped timer running):**
  - **CPU Usage:** `~0.35% – 0.59%` of 1 core across `4s` refresh intervals
  - **Private Heap (`RssAnon`):** `~28.4 – 30.0 MiB` (`VmRSS ~96.5 – 98.9 MiB` including shared `libgtk-4` / Pango / font libraries)
  - **Rayon / Background Collector Threads:** `0` (`sysinfo` `multithread` disabled)
- **Dashboard Inactive / Placeholder Page (`0` active timers):**
  - **CPU Usage:** `0.000%` (`0` CPU jiffies over `8.5s` window)
  - **Private Heap (`RssAnon`):** `~25.7 MiB` (`VmRSS ~93.0 MiB`), constant (`0 kB` drift)

## Architecture & Plan Documents

- **Stage 0–1 Design Specification:** [docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md](docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md)
- **Stage 0–1 Implementation Plan:** [docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md](docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md)

## License

Copyright (C) 2026 Mukutist.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) **any later version** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text.
