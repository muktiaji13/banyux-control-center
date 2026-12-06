# BANYUX Control Center v0.2.0

**BANYUX Control Center** (`org.banyux.ControlCenter`) v0.2.0 introduces **BANYUX System Tuner** (`banyux-tuner`), a lightweight, hardware-aware, evidence-based, and fully reversible Linux system diagnostic and tuning engine seamlessly integrated into the native Rust + GTK4 desktop suite.

It runs strictly as a standard desktop user application with **zero background daemons**, **zero idle polling on inactive pages**, and narrowly-scoped PolicyKit (`org.banyux.SystemTuner.policy`) elevation exclusively when the user explicitly confirms a privileged tuning plan or rollback.

---

## What's New in v0.2.0 — BANYUX System Tuner

- **Hardware-Aware System Inspector (`banyux-tuner inspect`):** Read-only inspection across `/proc` and `/sys` (CPU topology, `intel_cpufreq` vs `intel_pstate` scaling drivers/governors/EPP, RAM/PSI/sysctl, Swap/ZRAM/zswap, NVMe/SATA/rotational block queues, DRM GPUs, power supply/profiles, and XDG Autostart) in `< 20 ms` on Intel Celeron N4020 hardware.
- **Deterministic Bottleneck Analyzer (`banyux-tuner analyze`):** Multi-sample delta collector distinguishing healthy Linux page cache from real memory thrashing, single-sample transient spikes, hardware core limits, and governor mismatches (`MEM-001`..`003`, `CPU-001`..`002`, `IO-001`, `DISK-001`, `BOOT-001`).
- **Compatibility-Gated Recommendations & Optimization Profiles (`recommend` / `profiles`):** `Balanced`, `Low Memory`, `Power Saving`, and `Performance` profiles that automatically skip unsupported hardware knobs with transparent explanations—never running `drop_caches`, killing user processes, or disabling security/thermal protections.
- **Transactional Apply, Entry-Level Backup & Conflict-Aware Rollback (`plan` / `apply` / `rollback`):** Atomic `O_NOFOLLOW` entry-level backups, live post-apply kernel verification, automatic emergency rollback on partial failure, and SHA-256 external-modification conflict guards so manual user edits are never overwritten.
- **Honest Before/After Benchmark (`benchmark`):** Captures system-wide and bounded micro-workload metrics with AC/battery and background load drift warnings—zero fake speedup scores.
- **Integrated GTK4 Module (`System Tuner`):** Native Control Center view backed by an off-thread worker (`0` active GLib timers when idle) plus standalone `banyux-tuner` CLI and `/usr/libexec/banyux-tuner-helper`.

---

## Included Modules (v0.2.0)

- **Dashboard**, **Device Health**, **Task Manager**, **Storage Analyzer**, **Network Monitor**, **Startup Manager**, **System Care**, **Backup & Recovery**, **System Tuner**, and **Settings**.

---

## Downloadable Release Assets (`x86_64` / `amd64`)

| Asset File | Target Audience | Description |
|---|---|---|
| `banyux-control-center_0.2.0_amd64.deb` | **Ubuntu 24.04 LTS, BANYUX OS, Linux Mint 22, Debian 13+** *(Recommended)* | Native Debian package installing `banyux-control-center`, `banyux-tuner`, `banyux-tuner-helper`, Polkit policy, 8 PNG + scalable SVG `hicolor` icons, and `.desktop` launcher. |
| `banyux-control-center-linux-amd64.tar.gz` | **Fedora 38+, Arch Linux, openSUSE, or `~/.local` per-user installs** | Portable `x86_64` bundle containing stripped binaries, Polkit policy, `hicolor` icons, `.desktop` launcher, `install.sh` / `uninstall.sh`, `INSTALL.md`, and `GPL-3.0-or-later` `LICENSE`. |
| `SHA256SUMS` | All users | Standard `sha256sum` manifest covering `.deb`, `.tar.gz`, and `INSTALL.md`. |
| `INSTALL.md` | All users | Concise end-user installation, dependency, launch, and safe uninstallation instructions. |

---

## Verify Downloaded Assets with SHA-256

```bash
sha256sum -c --ignore-missing SHA256SUMS
# Or verify all 3 files (.deb, .tar.gz, INSTALL.md) together:
sha256sum -c SHA256SUMS
```

---

## Quick Installation

### Option 1 — Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13+ (`.deb`)

```bash
sudo apt update
sudo apt install -y ./banyux-control-center_0.2.0_amd64.deb
```

### Option 2 — Portable Tarball (`.tar.gz` — System-Wide `/usr` or Per-User `~/.local`)

```bash
tar -xzf banyux-control-center-linux-amd64.tar.gz
cd banyux-control-center-0.2.0-linux-amd64

sudo ./install.sh          # System-wide install into /usr (includes Polkit helper)
# OR:
./install.sh --user        # Per-user install into ~/.local (no sudo)
```
