# BANYUX Control Center

**BANYUX Control Center** (`org.banyux.ControlCenter`) is the native GTK4 desktop system-management utility for **BANYUX OS**, an Ubuntu-based Linux distribution developed by **Mukutist**.

Engineered for entry-level and mainstream desktop/laptop hardware (such as Intel Celeron N4020 dual-core systems with 4–8 GB RAM and integrated graphics), it consolidates system monitoring and maintenance into a single native Rust + `gtk4-rs` binary with **zero permanent background daemons**, **zero automatic startup hooks**, and **zero polling on inactive pages**.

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

## Current Implementation Status (Stage 0, Stage 1, Stage 2 & Stage 3)

- **Stage 0 (Complete):** Cargo crate (`edition = "2021"`, `rust-version = "1.75"`), centralized `src/config.rs` (`RefreshIntervals` & `HealthThresholds`), Stitch GTK4 CSS theme (`resources/style.css`), 17 embedded vector icons (`resources/icons/`), shared UI components (`ProgressMetricCard`, `DualRateMetricCard`, `StatusBadge`, `PageHeader`, `PlaceholderPage`), 220px sidebar with OS/kernel identity footer, 8 core module routes, and separate `Settings` configuration route.
- **Stage 1 (Complete):** Live **Dashboard** with baseline-calibrated CPU usage (`250ms` warm-up, `4s` active interval), optional `/sys/class/hwmon` & thermal-zone CPU temperature (`Unavailable` when absent), granular RAM usage, explicit `Root Filesystem (/)` `statvfs` capacity & filesystem identification, default-route RX/TX byte-delta network throughput, `/proc/loadavg` kernel task count (zero `/proc/[pid]` enumeration), and Ubuntu/Linux system advisories.
- **Stage 2 (Complete):** Live **Device Health** with cached `/proc/cpuinfo` processor model detection, logical core count, CPU load & thermal sensor status, RAM total/used/available + Swap usage (`Unavailable` when unconfigured), `Root Filesystem (/)` capacity + honest unprivileged SMART reporting (`Unavailable`), System Information (`hostname`, OS, kernel, `uname` CPU architecture, uptime), configurable `HealthThresholds` (`Healthy`, `Attention Needed`, `Critical`, `Unavailable`), in-place GTK4 updates, and `4s` page-scoped timer teardown.
- **Stage 3 (Complete):** Live **Task Manager** with direct `/proc` enumeration, `(pid, starttime)`-calibrated CPU usage %, RSS memory, cached `/etc/passwd` owner resolution, virtualized GTK4 `ListView`, instant in-memory sorting (`CPU`, `Memory`, `Name`, `PID`) & search/scope filtering (`All System` / `User Processes`), Selected Process Details inspector with on-demand `/proc/[pid]/cmdline` inspection, TOCTOU-guarded `SIGTERM` termination for user-owned processes with modal confirmation, and `5s` page-scoped timer teardown.
- **Stages 4–8 (Placeholders Ready):** `Storage Analyzer`, `Network Monitor`, `Startup Manager`, `System Care`, and `Backup & Recovery` (plus `Settings`).

## Prerequisites (Ubuntu 24.04 LTS / BANYUX OS)

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libgtk-4-dev cargo rustc
```

*(For headless automated UI testing in CI environments, also install `xvfb` and `dbus-x11`.)*

## Build, Verification, and Launch

Run all verification checks from the `banyux-control-center/` directory:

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

To measure real memory (`VmRSS`, `RssAnon`, `Pss`), thread count (`Threads`), and CPU usage across `Dashboard`, `Device Health`, or an idle placeholder page:

```bash
# 1. Launch release binary in background on a desktop session
#    (Optional: BANYUX_INITIAL_PAGE=dashboard | device-health | task-manager)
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

## Architecture & Plan Documents

- **Stage 0–1 Design Specification:** [docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md](docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md)
- **Stage 0–1 Implementation Plan:** [docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md](docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md)
- **Stage 2 Design Specification:** [docs/superpowers/specs/2026-12-03-banyux-control-center-stage2-device-health-design.md](docs/superpowers/specs/2026-12-03-banyux-control-center-stage2-device-health-design.md)
- **Stage 2 Implementation Plan:** [docs/superpowers/plans/2026-12-03-banyux-control-center-stage2-device-health.md](docs/superpowers/plans/2026-12-03-banyux-control-center-stage2-device-health.md)
- **Stage 3 Design Specification:** [docs/superpowers/specs/2026-12-03-banyux-control-center-stage3-task-manager-design.md](docs/superpowers/specs/2026-12-03-banyux-control-center-stage3-task-manager-design.md)
- **Stage 3 Implementation Plan:** [docs/superpowers/plans/2026-12-03-banyux-control-center-stage3-task-manager.md](docs/superpowers/plans/2026-12-03-banyux-control-center-stage3-task-manager.md)
- **Stage 3 Completion Report:** [docs/superpowers/reports/2026-12-03-banyux-control-center-stage3-completion-report.md](docs/superpowers/reports/2026-12-03-banyux-control-center-stage3-completion-report.md)

## License

Copyright (C) 2026 Mukutist.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) **any later version** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text.
