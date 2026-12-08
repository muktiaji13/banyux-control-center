# BANYUX Control Center (`org.banyux.ControlCenter`)

**BANYUX Control Center** (`org.banyux.ControlCenter` `v0.2.1`, termasuk **BANYUX System Tuner** `banyux-tuner`) is the native GTK4 desktop system-management utility for **BANYUX OS**, **Ubuntu/Debian**, **Arch Linux**, and mainstream Linux desktops developed by **Mukutist**.

Engineered for entry-level and mainstream desktop/laptop hardware (such as Intel Celeron N4020 dual-core systems with 4–8 GB RAM and integrated graphics), it consolidates system monitoring and maintenance into a single native Rust + `gtk4-rs` binary with **zero permanent background daemons**, **zero automatic startup hooks**, and **zero polling on inactive pages**.

---

# ⚠️ REQUIREMENTS (WAJIB ADA SEBELUM PASANG!)

> [!IMPORTANT]
> **PASTIKAN PAKET & RUNTIME WAJIB DI BAWAH INI SUDAH TERPASANG DI LINUX KAMU:**

| No | Komponen / Aplikasi | Status | Keterangan & Fungsi |
| :-: | :--- | :---: | :--- |
| **1** | **GTK 4 Runtime (`libgtk-4-1 >= 4.10` & `librsvg2-common`)** | **WAJIB** | Library grafis utama (`x86_64`, `glibc >= 2.34`, berjalan di X11 maupun Wayland) + SVG icon loader. |
| **2** | **PolicyKit (`polkit` / `policykit-1` + Auth Agent)** | **WAJIB** *(untuk Apply System Tuner)* | Dipakai hanya saat kamu menekan tombol **Apply / Rollback** profil **BANYUX System Tuner** (`org.banyux.SystemTuner.policy`). Semua tab lain berjalan 100% user biasa tanpa `sudo`. |
| **3** | **`xdg-desktop-portal-gtk` & `gsettings-desktop-schemas`** | **Disarankan** | Untuk dialog pilih file/folder native pada **Backup & Recovery** serta sinkronisasi tema *Dark / Light* sistem. |
| **4** | **`desktop-file-utils` & `gtk-update-icon-cache`** | **Opsional** | Memperbarui menu aplikasi desktop & cache ikon `hicolor` secara instan saat instalasi. |

### Perintah Pasang Paket Wajib per Distro:

- **Ubuntu 24.04 / BANYUX OS / Debian 13+ / Linux Mint 22** *(otomatis ditarik jika pasang lewat `.deb`!)*:
  ```bash
  sudo apt update
  sudo apt install -y libgtk-4-1 librsvg2-common policykit-1 desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```
- **Arch Linux**:
  ```bash
  sudo pacman -Sy --needed gtk4 librsvg polkit desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```
- **Fedora Workstation (38+)**:
  ```bash
  sudo dnf install -y gtk4 librsvg2 polkit desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```

---

# 📦 TUTORIAL PASANG & CARA PAKAI

Unduh file rilis dari halaman **[GitHub Releases](https://github.com/muktiaji13/banyux-control-center/releases/latest)**:
- **`banyux-control-center_0.2.1_amd64.deb`** -> Ubuntu 24.04 / BANYUX OS / Debian 13+ / Linux Mint 22
- **`install.sh`** atau **`banyux-control-center-linux-amd64.tar.gz`** -> Arch Linux / Fedora / semua distro `x86_64`

### 1. Cara Pasang

- **Cara A: Pakai File `.deb` (Ubuntu / BANYUX OS / Debian / Mint — Direkomendasikan)**
  ```bash
  sudo apt update
  sudo apt install -y ./banyux-control-center_0.2.1_amd64.deb
  ```

- **Cara B: Pakai Script `install.sh` Otomatis (Arch Linux / Ubuntu / Semua Distro)**
  ```bash
  curl -fsSLO https://github.com/muktiaji13/banyux-control-center/releases/latest/download/install.sh
  chmod +x install.sh
  sudo ./install.sh
  ```

- **Cara C: Pakai Bundle `.tar.gz` Portable (System-wide `/usr` atau Tanpa Root `~/.local`)**
  ```bash
  tar -xzf banyux-control-center-linux-amd64.tar.gz
  cd banyux-control-center-0.2.1-linux-amd64
  sudo ./install.sh          # Pasang ke /usr (termasuk Polkit helper System Tuner)
  # atau tanpa sudo:
  ./install.sh --user        # Pasang ke ~/.local
  ```

### 2. Cara Jalankan

> [!WARNING]
> **JANGAN jalankan `banyux-control-center` pakai `sudo`!** Aplikasi wajib dijalankan sebagai user desktop biasa.

```bash
# Buka GUI BANYUX Control Center (atau cari "BANYUX Control Center" di menu aplikasi):
banyux-control-center

# Atau cek diagnostik hardware & bottleneck lewat CLI System Tuner:
banyux-tuner inspect
banyux-tuner analyze
```

---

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

## Current Implementation Status (Stages 0–9 — Feature Complete)

- **Stage 0 (Complete):** Cargo crate (`edition = "2021"`, `rust-version = "1.75"`), centralized `src/config.rs`, Stitch GTK4 CSS theme (`resources/style.css`), 17 embedded vector icons (`resources/icons/`), shared UI components, 220px sidebar, 8 core module routes, and separate `Settings` route.
- **Stage 1 (Complete):** Live **Dashboard** with baseline-calibrated CPU usage, optional thermal sensor reading, RAM usage, `Root Filesystem (/)` `statvfs` capacity, default-route RX/TX throughput, `/proc/loadavg` task count, and Ubuntu/Linux advisories.
- **Stage 2 (Complete):** Live **Device Health** with `/proc/cpuinfo` processor detection, logical core count, CPU load & thermal status, RAM + Swap usage, `Root Filesystem (/)` capacity, System Information, and configurable `HealthThresholds`.
- **Stage 3 & 3.1 (Complete):** Live **Task Manager** with off-thread `/proc` process collection, `(pid, starttime)`-calibrated CPU %, tiered RAM visual badges, virtualized `ListView`, instant sorting/filtering, process details inspector, and safe `SIGTERM` termination with confirmation.
- **Stage 4 (Complete):** **Storage Analyzer** with mounted volume enumeration, cancellable background `O_NOFOLLOW` filesystem scanner, bounded directory arena, directory tree explorer, and top-K large file inspector.
- **Stage 5 (Complete):** **Network Monitor** with physical/virtual interface classification, connection health assessment, RX/TX rolling history chart, routes & DNS inspection, and user-pausable live monitoring (`1s` / `2s` / `5s`).
- **Stage 6 (Complete):** **Startup Manager** with XDG autostart `.desktop` inspection & non-destructive enable/disable/restore overrides, user `systemd` unit & timer inspection, `crontab` & shell profile startup auditing, and secret-redacted command previews.
- **Stage 7 (Complete):** **System Care** with read-only diagnostic scanning and opt-in, symlink-safe user-space cleanup across Trash (`files` + `info` pairing), user thumbnails, aged `/tmp` items, browser/app caches, and developer caches with open-FD & running-process guards.
- **Stage 8 & 8.1 (Complete):** **Backup & Recovery (Selective File, Folder & Mixed Multi-Source)** with incremental **Add Files…** (`FileDialog::open_multiple`) and **Add Folders…** (`FileDialog::select_multiple_folders`), duplicate prevention, reachability-verified parent/child overlap deduplication, explicit invalid-selection retention, case-folded collision-safe `payload/` layout (`<name>` or `source-NN-<slug>/<name>`), `64 KiB` streaming into `.banyux-staging-*`, self-sealed `BANYUX-BACKUP-MANIFEST-V1` (`manifest.v1.banyux`), standalone SHA-256 payload verification, and non-destructive two-phase restore (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`) with 100% backward compatibility with Stage 8 snapshots.
- **Stage 9 (Complete):** **Settings & Application Configuration** with live page-scoped refresh interval controls (`Dashboard` `2–30s`, `Device Health` `2–30s`, `Task Manager` `2–30s`, `Network Monitor` `1s/2s/5s`), live theme switching (`System Default`, `Dark`, `Light` across GTK4 stylesheets, SVG icons, and Cairo charts), application metadata & config path display, corruption-tolerant config loading, and `O_NOFOLLOW` atomic XDG persistence (`~/.config/banyux-control-center/settings.conf`).
- **BANYUX System Tuner (Complete):** Separate Rust crate (`crates/banyux-tuner`), standalone CLI (`banyux-tuner`), narrowly-scoped Polkit helper (`banyux-tuner-helper`), and integrated GTK4 **System Tuner** module providing unprivileged `/proc` & `/sys` hardware/PSI/ZRAM inspection, multi-sample bottleneck & deterministic rule diagnostics, hardware-checked profiles (`Balanced`, `Low Memory`, `Power Saving`, `Performance`), atomic backup/verification/conflict-aware rollback transactions, and honest before/after benchmarking (`0` background daemons, `0` idle timers). See [docs/SYSTEM_TUNER.md](docs/SYSTEM_TUNER.md) and [docs/SYSTEM_TUNER_DEV.md](docs/SYSTEM_TUNER_DEV.md).

## Prerequisites (Ubuntu 24.04 LTS / BANYUX OS)

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libgtk-4-dev cargo rustc
```

*(For headless automated UI testing in CI environments, also install `xvfb` and `dbus-x11`.)*

## Native Linux Installation & Launch

Install **BANYUX Control Center** as a native Linux desktop application (binary, `16×16`–`512×512` PNG + scalable SVG `hicolor` icons, and `org.banyux.ControlCenter.desktop` launcher):

```bash
# Build path-remapped optimized release binary (or let scripts/install.sh --build run it)
./scripts/install.sh --user --build    # Per-user install into ~/.local (no sudo required)

# Or build as your normal user and install system-wide into /usr (recommended)
RUSTFLAGS="--remap-path-prefix=$HOME=~ --remap-path-prefix=$(pwd)=." cargo build --release --locked
sudo ./scripts/install.sh

# Or build & install a native Ubuntu/Debian .deb package
./scripts/build-deb.sh
sudo apt install -y ./target/debian/banyux-control-center_0.2.1_amd64.deb
```

Once installed, launch **BANYUX Control Center** directly from GNOME Application Search / Ubuntu's Application Menu, or run `banyux-control-center` as a standard desktop user (do **not** launch as `root`).

To uninstall cleanly while preserving user configuration (`~/.config/banyux-control-center/settings.conf`) and personal backup snapshots (`banyux-backup-*`):

```bash
sudo ./scripts/uninstall.sh          # or: ./scripts/uninstall.sh --user
```

## Development Verification

Run all verification checks from the `banyux-control-center/` directory:

```bash
cargo fmt --check
cargo check
cargo test
xvfb-run -a cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
```

## Selective Backup & Restore Workflow (Stage 8.1)

1. **Select Sources:** Open **Backup & Recovery** and click **Add Files…** and/or **Add Folders…** to add one or more files, directories, or a mixed set incrementally. Use **Remove Selected** (via row checkboxes or row highlight) or **Clear All** to adjust the list.
2. **Validation & Deduplication:** Invalid items (symlinks, special files, missing paths, forbidden system roots, or destination overlaps) remain visible with an **Invalid** badge and block backup until removed. Nested files/subfolders already covered by a selected parent folder show an **Overlap** badge and are backed up once.
3. **Collision-Safe Archive Layout:** Unique source names are stored directly under `payload/<name>`. When two or more selected items share the same name (case-insensitively, e.g., `~/work/Report.pdf` and `~/personal/report.pdf`), each colliding item is placed inside `payload/source-NN-<parent>/<name>` so files and folders never overwrite or merge accidentally.
4. **Verify & Restore:** Select any `banyux-backup-*` snapshot (created in Stage 8 or Stage 8.1), click **Verify Integrity** to re-hash every payload file against `manifest.v1.banyux`, or choose a **Restore To** folder and click **Restore Snapshot…** to preview conflicts and restore using **Skip Existing**, **Restore Only Missing**, or **Restore Into New Directory**.

## Settings & Application Configuration (Stage 9)

- **Configuration Path:** `$XDG_CONFIG_HOME/banyux-control-center/settings.conf` (defaults to `~/.config/banyux-control-center/settings.conf`, overridable for isolated testing via `BANYUX_CONFIG_DIR`).
- **Live Refresh Intervals:** Configure polling intervals for the 4 periodic monitoring pages (`Dashboard`: `2–30s`, default `4s`; `Device Health`: `2–30s`, default `4s`; `Task Manager`: `2–30s`, default `5s`; `Network Monitor`: `1s`, `2s`, or `5s`, default `2s`). Event-driven modules (`Storage Analyzer`, `Startup Manager`, `System Care`, `Backup & Recovery`) and `Settings` maintain strictly `0` background timers.
- **Theme Modes:** Switch live between **System Default** (tracks GNOME `org.gnome.desktop.interface` `color-scheme` / `gtk-theme`), **Dark (BANYUX Slate)** (default), and **Light** without restarting.
- **Safe Recovery & Atomic Persistence:** Startup never creates or overwrites files implicitly. Malformed or out-of-range configurations fall back safely with a non-blocking notice on `Settings`, and **Save & Apply** writes atomically (`O_NOFOLLOW` + `.tmp` + `fdatasync` + `renameat` + directory `fsync`), preserving a prior malformed file as `settings.conf.bak`.

## Resource Measurement Instructions

```bash
# 1. Launch release binary in background on a desktop session
#    (Optional: BANYUX_INITIAL_PAGE=dashboard | device-health | task-manager | storage-analyzer | network-monitor | startup-manager | system-care | backup-recovery | settings)
./target/release/banyux-control-center &
APP_PID=$!

# 2. Inspect RSS, private heap (RssAnon), and thread count
grep -E '^(VmRSS|RssAnon|RssFile|Threads):' "/proc/$APP_PID/status"
grep -E '^(Pss|Private_Dirty):' "/proc/$APP_PID/smaps_rollup"
```

## Cross-Device Installation & Distribution Guide

See **[docs/INSTALL.md](docs/INSTALL.md)** for complete instructions on:
- Building and installing a native `.deb` package on Ubuntu 24.04 LTS, BANYUX OS, Linux Mint 22, and Debian 13+
- Copying and installing the standalone `target/release/banyux-control-center` binary (with `.desktop` launcher and icon) without recompiling
- Building from source on clean Linux machines (`rustc >= 1.85` via `rustup`, `libgtk-4-dev`, `librsvg2-common`)
- Runtime dependency matrix, `.deb` vs raw binary vs AppImage vs Flatpak comparison, safe uninstall steps, and XDG configuration/backup paths

## Architecture, Specs, Plans & Engineering Reports

- **Native Linux Installation & Distribution Guide:** [docs/INSTALL.md](docs/INSTALL.md)
- **Native Linux Installation & Branding Report:** [docs/superpowers/reports/2026-12-04-banyux-control-center-linux-installation-report.md](docs/superpowers/reports/2026-12-04-banyux-control-center-linux-installation-report.md)
- **Final Stage 0–9 Audit & Readiness Report:** [docs/superpowers/reports/2026-12-04-banyux-control-center-final-audit-report.md](docs/superpowers/reports/2026-12-04-banyux-control-center-final-audit-report.md)
- **Stage 8 Design Specification:** [docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-backup-recovery-design.md](docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-backup-recovery-design.md)
- **Stage 8 Engineering Report:** [docs/superpowers/reports/2026-12-04-banyux-control-center-stage8-backup-recovery-report.md](docs/superpowers/reports/2026-12-04-banyux-control-center-stage8-backup-recovery-report.md)
- **Stage 8.1 Selective Backup Design Specification:** [docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-1-selective-backup-design.md](docs/superpowers/specs/2026-12-04-banyux-control-center-stage8-1-selective-backup-design.md)
- **Stage 8.1 Implementation Plan:** [docs/superpowers/plans/2026-12-04-banyux-control-center-stage8-1-selective-backup.md](docs/superpowers/plans/2026-12-04-banyux-control-center-stage8-1-selective-backup.md)
- **Stage 8.1 Selective Backup Engineering Report:** [docs/superpowers/reports/2026-12-04-banyux-control-center-stage8-1-selective-backup-report.md](docs/superpowers/reports/2026-12-04-banyux-control-center-stage8-1-selective-backup-report.md)
- **Stage 9 Settings Design Specification:** [docs/superpowers/specs/2026-12-04-banyux-control-center-stage9-settings-design.md](docs/superpowers/specs/2026-12-04-banyux-control-center-stage9-settings-design.md)
- **Stage 9 Implementation Plan:** [docs/superpowers/plans/2026-12-04-banyux-control-center-stage9-settings.md](docs/superpowers/plans/2026-12-04-banyux-control-center-stage9-settings.md)
- **Stage 9 Settings Engineering Report:** [docs/superpowers/reports/2026-12-04-banyux-control-center-stage9-settings-report.md](docs/superpowers/reports/2026-12-04-banyux-control-center-stage9-settings-report.md)

## License

Copyright (C) 2026 Mukutist.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) **any later version** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text.
