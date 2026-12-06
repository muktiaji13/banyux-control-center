# BANYUX System Tuner — Milestone 0: Repository Audit & Linux Technical Feasibility Report

- **Project:** BANYUX System Tuner (`banyux-tuner` / integrated into `banyux-control-center`)
- **Repository:** `/home/mukti/Projects/SO/banyux-control-center`
- **Baseline Commit Audited:** `9c1b3a5` (`main`, tag `v0.1.0`)
- **License:** `GPL-3.0-or-later` (`Copyright (C) 2026 Mukutist`)
- **Date:** 2026-12-06

---

## 1. Repository Audit (`banyux-control-center`)

### 1.1 Current Crate & Workspace Architecture
- **Single-crate root (`Cargo.toml`):** `banyux-control-center` `v0.1.0`, `edition = "2021"`, `rust-version = "1.75"`.
- **Release profile:** `lto = "thin"`, `codegen-units = 1` (producing a stripped ~3.29 MiB ELF binary).
- **Minimal dependency footprint (`Cargo.toml`):**
  - `gtk4 = { version = "0.9", features = ["v4_10"] }`
  - `sysinfo = { version = "0.31", default-features = false, features = ["system"] }`
  - `libc = "0.2"`
  - Zero runtime bloat: no Electron/WebView, no `tokio`, no `serde_json` proc-macro chains, no ML runtimes, no network clients.

### 1.2 Strict Codebase Invariants Discovered
Auditing `src/**/*.rs` and `tests/*.rs` revealed mandatory engineering invariants enforced by automated tests:
1. **Zero `.unwrap()` and Zero `.expect()` in Production Code:** `tests/gtk_lifecycle.rs` statically scans every `.rs` file under `src/` (prior to `#[cfg(test)]`) and fails the build if `.unwrap(` or `.expect(` appears anywhere. We will enforce this same invariant across both `src/` and `crates/banyux-tuner/src/`.
2. **Rust 1.75 Compatibility:** `src/system/storage.rs` enforces zero Rust 1.77+ `c"..."` C-string literals.
3. **Zero Developer `/home/` Path Leakage:** `scripts/build-deb.sh` and `tests/release_packaging.rs` verify via `strings` that compiled binaries never embed `/home/` paths.
4. **Root Execution Guard:** `src/main.rs` checks `libc::geteuid() == 0` and refuses to run the GTK4 desktop process as `root`.
5. **Descriptor-Pinned `O_NOFOLLOW` Atomic Persistence:** `src/config.rs`, `src/system/startup.rs`, `src/system/system_care.rs`, and `src/system/backup_recovery.rs` strip trailing slashes before `lstat`/`open`, open directories with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, write temporary files via `openat`, flush with `fdatasync`, atomically replace via `renameat`, and `fsync` parent directories.
6. **Zero Background Daemons & Zero Idle Polling:** Event-driven pages (`StorageAnalyzer`, `StartupManager`, `SystemCare`, `BackupRecovery`, `Settings`) maintain `0` active GLib timers (`active_timer_count() == 0` verified across 30 full navigation cycles in `tests/gtk_lifecycle.rs`).
7. **Packaging & Release Asset Contracts:** `tests/installer_workflow.rs` and `tests/release_packaging.rs` validate `scripts/install.sh`, `scripts/build-deb.sh`, and `scripts/build-release-assets.sh` against exact `v0.1.0` `.deb` and `.tar.gz` layouts. Turning the root `Cargo.toml` into a Cargo workspace (`[workspace] members = [".", "crates/banyux-tuner"]` placed *after* `[package]`) keeps `${REPO_ROOT}/target/release/banyux-control-center` and `VERSION` parsing 100% intact.

### 1.3 Existing Modules & Non-Duplication Matrix

| Existing Module | What Exists Today | What BANYUX System Tuner Reuses / Avoids Duplicating | What BANYUX System Tuner Adds Uniquely |
|---|---|---|---|
| **Dashboard & Device Health** (`cpu.rs`, `memory.rs`, `storage.rs`, `host.rs`, `health.rs`) | Instantaneous CPU %, thermal sensor scan, total/used/avail RAM & Swap, `/` `statvfs`, static thresholds (`80°C/90°C`, `85%/92%`). | Reuses formatting (`utils/format.rs`), UI cards/badges (`ui/components/*`), and avoids duplicating generic live gauges. | Inspects CPU topology (cores/threads/SMT), cpufreq driver/governor/EPP/min-max kHz, Linux PSI (`/proc/pressure/*`), `vmstat` swap-in/out rates, ZRAM/zswap devices, block rotational/scheduler/diskstats I/O, GPU/DRM driver, AC/Battery & power profiles. |
| **Task Manager** (`process.rs`) | Live `/proc` process table, sorting/filtering, `pidfd`-guarded `SIGTERM`. | **Never** duplicates a process table or auto-kills processes. | References top memory/CPU pressure context only as read-only diagnostic guidance ("Inspect heavy processes in Task Manager"). |
| **Storage Analyzer & System Care** (`storage_scan.rs`, `system_care.rs`) | Directory size tree, large files, opt-in user cache/trash cleanup. | **Never** implements generic cache/junk cleaner features or `drop_caches`. | Evaluates storage device class (NVMe/SSD vs HDD `rotational`), I/O pressure (`io` PSI + `diskstats`), I/O scheduler, and root free-space bottleneck impact. |
| **Startup Manager** (`startup.rs`) | XDG autostart `.desktop` overrides (`~/.config/autostart`), `systemd` user/system unit listing, cron/session audit. | Avoids building a second full startup editor table. | Analyzes boot timing (`systemd-analyze` / `/proc/uptime` + slow startup chains) and supports safe, reversible user-level XDG autostart tuning inside structured transactions with conflict detection. |
| **Backup & Recovery** (`backup_recovery.rs`) | User personal file/folder archive snapshots (`BANYUX-BACKUP-MANIFEST-V1`) + SHA-256. | Keeps user document backups separate from tuning configuration state. | Implements dedicated entry-level **Configuration Backup & Rollback** (`~/.local/share/banyux-tuner/` & `/var/lib/banyux-tuner/`) recording exact prior key/file state, SHA-256 digest, ownership/mode, and external-modification conflict checks. |

---

## 2. Linux Technical Feasibility Audit

Inspected directly against the Linux kernel interfaces and verified on target-class hardware (`Intel(R) Celeron(R) N4020 CPU @ 1.10GHz`, 2 cores / 2 threads, 800–2800 MHz, `intel_cpufreq`, Intel UHD Graphics 600 `i915` `8086:3185`, 8 GiB RAM, `nvme0n1` + rotational `sda`, `AC0` + `BAT0`):

### 2.1 Unprivileged Inspection Interfaces (`EUID != 0`, Read-Only)

| Domain | Primary Linux Interface | Root Needed? | Kernel / Distro / Hardware Caveats |
|---|---|---|---|
| **OS & Kernel** | `/etc/os-release`, `/usr/lib/os-release`, `libc::uname`, `/proc/cmdline`, `$XDG_CURRENT_DESKTOP`, `$XDG_SESSION_TYPE` | No | `PRETTY_NAME`, `ID`, `ID_LIKE`, `VERSION_ID` differ across Ubuntu 22.04 / 24.04, BANYUX OS, Debian, and Arch derivatives. |
| **CPU Topology & Freq** | `/proc/cpuinfo`, `/sys/devices/system/cpu/online`, `/sys/devices/system/cpu/smt/active`, `/sys/devices/system/cpu/cpufreq/policy*/{scaling_driver,scaling_governor,scaling_available_governors,scaling_cur_freq,cpuinfo_min_freq,cpuinfo_max_freq,energy_performance_preference,energy_performance_available_preferences}` | No | On Celeron N4020 with `intel_cpufreq` (passive mode), `scaling_governor` + `scaling_available_governors` exist (`schedutil`, `powersave`, `performance`, etc.), whereas `energy_performance_preference` does **not** exist (`intel_pstate` active mode only). VMs/containers often lack `cpufreq` entirely. |
| **CPU Load & Utilization** | `/proc/stat`, `/proc/loadavg`, `/proc/pressure/cpu` | No | `/proc/stat` requires two samples ($\ge 200\text{ ms}$ apart) to compute delta utilization. `/proc/pressure/cpu` requires `CONFIG_PSI=y` (enabled by default on Ubuntu 22.04/24.04+ and Arch). |
| **Memory, Reclaim & PSI** | `/proc/meminfo`, `/proc/vmstat` (`pswpin`, `pswpout`, `pgmajfault`, `pgscan_direct`, `pgscan_kswapd`), `/proc/pressure/memory` | No | High `MemTotal - MemFree` is normal Linux page caching; true pressure requires low `MemAvailable`, elevated `memory` PSI (`some`/`full` avg10/avg60), and/or non-zero `pswpin`/`pswpout`/`pgscan_direct` deltas across samples. |
| **Swap, ZRAM & Zswap** | `/proc/swaps`, `/sys/block/zram*/{disksize,comp_algorithm,mm_stat}`, `/sys/module/zswap/parameters/enabled`, `/proc/sys/vm/{swappiness,vfs_cache_pressure}` | No | Many systems have `0` swap configured (`SwapTotal: 0`) or use `zswap` instead of `zram`. `/sys/module/zswap/parameters/enabled` may be unreadable or absent if `CONFIG_ZSWAP` is disabled. |
| **Storage & I/O** | `/proc/mounts`, `libc::statvfs`, `/sys/block/<dev>/queue/{rotational,scheduler}`, `/proc/diskstats`, `/proc/pressure/io` | No | Partition mounts (`/dev/nvme0n1p3`) must map back to parent block queue (`/sys/block/nvme0n1/queue/rotational`). Virtual/loop/ram/network mounts have no physical rotational queue. |
| **GPU & Driver** | `/sys/class/drm/card*/device/{vendor,device,uevent}` (`DRIVER=`, `PCI_ID=`) | No | Connector subdirectories (`card1-eDP-1`, `card1-HDMI-A-1`) also appear under `/sys/class/drm/` and must be filtered out (`card[0-9]+` only). Headless/VM environments may expose `virtio_gpu`, `bochs-drm`, or no DRM nodes. |
| **Power Source & Profile** | `/sys/class/power_supply/*/{type,online,status,capacity}`, `/sys/firmware/acpi/platform_profile`, `/sys/firmware/acpi/platform_profile_choices`, `powerprofilesctl get/list` (or D-Bus/CLI when installed) | No | Desktop PCs have no `Battery` supply. `power-profiles-daemon` (`powerprofilesctl`) is standard on Ubuntu Desktop 22.04/24.04, but may be absent on minimal installations, TLP systems, or Arch/KDE setups without `power-profiles-daemon`. |
| **Boot & Startup Timing** | `systemd-analyze time` / `systemd-analyze blame` (bounded timeout, non-root), `~/.config/autostart/*.desktop`, `/etc/xdg/autostart/*.desktop` | No | `systemd-analyze` requires an active `systemd` PID 1 and may report "Bootup is not yet finished" right after login; container environments lack `systemd` PID 1. |

### 2.2 Configuration Mutation Interfaces: Privilege, Persistence & Reboot Matrix

| Candidate Optimization | Interface / Target | Privilege Required | Persistence | Reboot Required? | MVP Decision |
|---|---|---|---|---|---|
| **1. User XDG Autostart App Disable/Restore** | `~/.config/autostart/<id>.desktop` (`Hidden=true` override) | **Unprivileged User** (`EUID != 0`) | Persistent across logins | No (takes effect next session login) | **SELECTED FOR MVP** — Zero root risk, measurable reduction in post-login RAM/CPU contention on 4–8 GB systems, 100% reversible entry-level backup. |
| **2. Power Profile Switching (`power-profiles-daemon`)** | `/usr/bin/powerprofilesctl set <power-saver\|balanced\|performance>` | Unprivileged on active local seat (Polkit desktop rule) or Helper fallback | Persistent via `power-profiles-daemon` state | No | **SELECTED FOR MVP (Conditional)** — Enabled strictly when `powerprofilesctl` is installed and target profile is advertised; skipped cleanly otherwise. |
| **3. CPU Scaling Governor Selection** | `/sys/devices/system/cpu/cpufreq/policy*/scaling_governor` | **Elevated (`root` via `banyux-tuner-helper` + Polkit)** | **Temporary** (sysfs resets on reboot unless paired with state service) | No (immediate) | **SELECTED FOR MVP (Temporary Sysfs + Helper)** — Strictly limited to governors present in `scaling_available_governors` (`schedutil`, `powersave`, `ondemand`, `performance`); never touches min/max frequency ceilings or thermal throttling. |
| **4. CPU Energy Performance Preference (EPP)** | `/sys/devices/system/cpu/cpufreq/policy*/energy_performance_preference` | **Elevated (`root` via `banyux-tuner-helper` + Polkit)** | **Temporary** (sysfs resets on reboot) | No (immediate) | **SELECTED FOR MVP (Conditional)** — Applied only when `intel_pstate`/`amd-pstate-epp` exposes `energy_performance_available_preferences`; automatically skipped on `intel_cpufreq` (e.g. passive N4020) with clear explanation. |
| **5. Controlled VM Memory/Swap Sysctl Drop-in** | `/etc/sysctl.d/90-banyux-tuner.conf` + `/proc/sys/vm/{swappiness,vfs_cache_pressure}` | **Elevated (`root` via `banyux-tuner-helper` + Polkit)** | **Persistent** (`/etc/sysctl.d/90-banyux-tuner.conf`) + immediate runtime `/proc/sys/vm/*` | No | **SELECTED FOR MVP** — Narrowly bounded (`vm.swappiness` `10..=100`, `vm.vfs_cache_pressure` `50..=150`). Particularly effective when ZRAM is active (`swappiness=100` vs rotational swap `swappiness=20`). |
| **6. ZRAM Inspection & Controlled Guidance / Drop-in** | Inspect `/sys/block/zram*` & `/etc/default/zramswap`; recommend `zram-tools` / `systemd-zram-generator` when RAM $\le 8\text{ GiB}$ and swap is absent/HDD | Inspection: Unprivileged; Drop-in `/etc/default/zramswap`: Elevated (only if `zramswap` installed) | Persistent if `zram-tools` installed | No (service reload) or next boot | **INSPECTION + DIAGNOSTIC/RECOMMENDATION IN MVP** (plus safe `/etc/default/zramswap` key-value tuning only when `/etc/default/zramswap` already exists on Ubuntu/BANYUX OS; never reformats block devices or forces raw `mkswap` on unknown devices). |
| **7. Forcible `/proc/sys/vm/drop_caches`** | `/proc/sys/vm/drop_caches` | Root | Ephemeral | No | **REJECTED** — Anti-pattern; destroys warm page cache, causes immediate disk I/O thrashing, and fabricates misleading "free RAM" numbers. |
| **8. Automatic Process Killing / OOM Tweaking** | `kill` / `oom_score_adj` | User/Root | Ephemeral | No | **REJECTED** — Risks user data loss; violates safety-by-default philosophy. |
| **9. Disabling Kernel Mitigations / Security (`mitigations=off`, AppArmor, ASLR)** | `/etc/default/grub`, `/proc/sys/kernel/randomize_va_space` | Root | Persistent | Yes | **REJECTED** — Strictly forbidden by security policy; trades away critical system security boundaries. |

---

## 3. Audit Conclusion & Readiness for Implementation

1. **Workspace Strategy:** Convert `/home/mukti/Projects/SO/banyux-control-center` into a backward-compatible Cargo workspace keeping `banyux-control-center` at the root and adding `crates/banyux-tuner` as a pure-Rust, GTK-independent library + CLI (`banyux-tuner`) + narrowly-scoped privileged helper (`banyux-tuner-helper`).
2. **Zero External Bloat:** `crates/banyux-tuner` requires **only `libc = "0.2"`** (already vendored/locked in `Cargo.lock`), guaranteeing sub-second incremental builds, tiny binary footprint, zero supply-chain attack surface, and offline reproducibility.
3. **Strict Host Safety:** All automated tests for transactions, backups, rollbacks, conflict detection, and helper validation will execute exclusively inside isolated temporary sysroots (`/tmp/banyux_tuner_test_*`), never mutating the developer's host machine.
