# BANYUX Control Center

**BANYUX Control Center** (`org.banyux.ControlCenter`) is the native GTK4 desktop system-management utility for **BANYUX OS**, an Ubuntu-based Linux distribution developed by **Mukutist**.

Designed for modest consumer hardware (4–8 GB RAM, low-power Intel/AMD CPUs), it consolidates system monitoring and maintenance into one native Rust + `gtk4-rs` binary with **zero permanent background daemons** and **zero polling on inactive pages**.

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

## Architecture Overview

- **Stack:** Rust (`edition = "2021"`, `rust-version = "1.75"`), `gtk4-rs` (`0.9`, GTK `4.10` baseline for Ubuntu 24.04 LTS compatibility), single-threaded `sysinfo` (`0.31`), `libc`, and direct Linux `/proc` & `/sys` telemetry readers.
- **Core Modules (8):**
  1. Dashboard
  2. Device Health
  3. Task Manager
  4. Storage Analyzer
  5. Network Monitor
  6. Startup Manager
  7. System Care
  8. Backup & Recovery
- **Application Configuration Route:** `Settings` (centralized refresh intervals, theme preference, and application/developer information in its designated stage).
- **Default Active-Page Refresh Intervals:** Dashboard `4s`, Device Health `4s`, Task Manager `5s`, Storage Analyzer `10s` (or manual), Network Monitor `2s`.

## Documentation

- **Stage 0–1 Design Specification:** [docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md](docs/superpowers/specs/2026-12-03-banyux-control-center-stage0-1-design.md)
- **Stage 0–1 Implementation Plan:** [docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md](docs/superpowers/plans/2026-12-03-banyux-control-center-stage0-1.md)

## Build & Verification

```bash
cargo check
cargo test
```

## License

Copyright (C) 2026 Mukutist.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) **any later version** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text.
