# BANYUX Control Center v0.1.0

**BANYUX Control Center** (`org.banyux.ControlCenter`) is a lightweight, native Rust + GTK4 system-management desktop application engineered for **BANYUX OS**, **Ubuntu 24.04 LTS**, and compatible Linux desktops—including entry-level hardware such as Intel Celeron N4020 dual-core laptops with integrated graphics and 4–8 GB RAM.

It runs strictly as a standard desktop user application with **zero background daemons**, **zero root (`pkexec`) escalation**, and **zero idle polling on inactive pages**.

---

## Included Modules (v0.1.0)

- **Dashboard:** Calibrated CPU load, optional thermal sensors, RAM usage, `Root Filesystem (/)` capacity, default-route RX/TX throughput, task count, and Linux system advisories.
- **Device Health:** Processor topology, thermal status, RAM + Swap diagnostics, filesystem health, OS/kernel summary, and configurable health thresholds.
- **Task Manager:** Off-thread `/proc` collector, virtualized `GtkListView`, `(pid, starttime)`-calibrated CPU %, tiered RAM badges, live search/sorting, process inspector, and confirmed `SIGTERM` termination.
- **Storage Analyzer:** Mounted volume overview, cancellable `O_NOFOLLOW` filesystem scanner, bounded directory tree explorer, and top-K large file inspector.
- **Network Monitor:** Physical/virtual interface classification, connection state assessment, live rolling RX/TX Cairo chart (`1s` / `2s` / `5s`), routes, and DNS configuration.
- **Startup Manager:** Non-destructive XDG `~/.config/autostart` enable/disable/restore overrides, `systemd --user` service/timer inspection, and secret-redacted `crontab`/shell startup auditing.
- **System Care:** Read-only diagnostic scan and opt-in, symlink-safe user-space cleanup across Trash, thumbnails, aged `/tmp` items, and developer caches with open-FD & running-process guards.
- **Backup & Recovery:** Incremental selective file, folder, and mixed multi-source backups with collision-safe `payload/` layout, `BANYUX-BACKUP-MANIFEST-V1` SHA-256 integrity sealing, standalone verification, and conflict-aware two-phase restore (`Skip Existing`, `Restore Only Missing`, `Restore Into New Directory`).
- **Settings:** Page-scoped refresh intervals, live `System Default` / `Dark` / `Light` theme switching, corruption-tolerant recovery, and `O_NOFOLLOW` atomic persistence (`~/.config/banyux-control-center/settings.conf`).

---

## Downloadable Release Assets (`x86_64` / `amd64`)

| Asset File | Target Audience | Description |
|---|---|---|
| `banyux-control-center_0.1.0_amd64.deb` | **Ubuntu 24.04 LTS, BANYUX OS, Linux Mint 22, Debian 13+** *(Recommended)* | Native Debian package installing binary, 8 PNG + scalable SVG `hicolor` icons, and `.desktop` launcher with automatic `apt` dependency resolution. |
| `banyux-control-center-linux-amd64.tar.gz` | **Fedora 38+, Arch Linux, openSUSE, or `~/.local` per-user installs** | Portable `x86_64` bundle containing the stripped binary, `hicolor` icons, `.desktop` launcher, `install.sh` / `uninstall.sh`, `INSTALL.md`, and `GPL-3.0-or-later` `LICENSE`. |
| `SHA256SUMS` | All users | Standard `sha256sum` manifest covering `.deb`, `.tar.gz`, and `INSTALL.md`. |
| `INSTALL.md` | All users | Concise end-user installation, dependency, launch, and safe uninstallation instructions. |

---

## Verify Downloaded Assets with SHA-256

Download `SHA256SUMS` alongside your chosen package into the same folder, then run:

```bash
# Verify whichever asset(s) you downloaded:
sha256sum -c --ignore-missing SHA256SUMS

# Or verify all 3 files (.deb, .tar.gz, INSTALL.md) together:
sha256sum -c SHA256SUMS
```

Confirm that the output prints **`OK`** before installing.

---

## Quick Installation

### Option 1 — Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13+ (`.deb`)

```bash
sudo apt update
sudo apt install -y ./banyux-control-center_0.1.0_amd64.deb
```

### Option 2 — Portable Tarball (`.tar.gz` — System-Wide `/usr` or Per-User `~/.local`)

```bash
# Install GTK4 & SVG runtime packages first if not already present (see INSTALL.md)
tar -xzf banyux-control-center-linux-amd64.tar.gz
cd banyux-control-center-0.1.0-linux-amd64

sudo ./install.sh          # System-wide install into /usr
# OR:
./install.sh --user        # Per-user install into ~/.local (no sudo)
```

Launch **BANYUX Control Center** from your desktop Application Menu / GNOME Search, or run `banyux-control-center` as your normal non-root user.

---

## Platform Support Matrix (Tested vs. Theoretical Compatibility)

### Directly Verified in Build & Automated Test Environments
- **Local Release Build & Automated QA Host (`x86_64` Arch/Nyarch Linux, Kernel `7.3.6`, `glibc 2.44`, `GTK 4.24.2`):** Full unit, telemetry, `Xvfb` GTK4 lifecycle, GIO `GDesktopAppInfo` search, `desktop-file-validate`, installer/uninstaller, and `.deb`/`.tar.gz` packaging suites verified (`0` failures).
- **Automated CI Release Runner (`ubuntu-24.04` `x86_64`, when built via `.github/workflows/release.yml`):** Native Ubuntu 24.04 LTS compile, test suite, `dpkg-deb` package build, and `apt-get install` smoke verification.

### ABI-Verified Compatible Distributions (Theoretical / Binary-Symbol Verified)
Direct ELF inspection confirms `banyux-control-center` links only against `libc.so.6` (`GLIBC_2.34` maximum required version; `GLIBC_2.39` weak), `libgtk-4.so.1` (`GTK >= 4.10` symbols only), `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0`, `libcairo.so.2`, and `libgcc_s.so.1`:
- **BANYUX OS & Ubuntu 24.04 LTS (Noble Numbat)** (`glibc 2.39`, `GTK 4.14.2`) — `.deb` or `.tar.gz`
- **Ubuntu 24.10+** (`glibc >= 2.40`, `GTK >= 4.16`) — `.deb` or `.tar.gz`
- **Linux Mint 22.x (Wilma / Xia)** (`glibc 2.39`, `GTK 4.14.2`) — `.deb` or `.tar.gz`
- **Debian 13 (Trixie)** (`glibc >= 2.40`, `GTK >= 4.16`) — `.deb` or `.tar.gz`
- **Fedora Workstation 38+ / openSUSE Tumbleweed** (`glibc >= 2.37`, `GTK >= 4.10`) — `.tar.gz`

### Unsupported Distributions
- **Ubuntu 22.04 LTS (Jammy)** (`GTK 4.6`) and **Debian 12 (Bookworm)** (`GTK 4.8.3`): Unsupported because selective multi-file/folder backup dialogs require `GtkFileDialog` (`GTK >= 4.10`).
- **Non-Linux OSes (Windows, macOS, BSD) & 32-bit `i686`:** Out of scope (`aarch64` Linux requires building from source).

---

## Known Limitations

1. **Dynamic System Libraries Required:** The prebuilt binary is **not** statically linked; target systems must provide `glibc >= 2.34` and `GTK4 >= 4.10` (`libgtk-4-1`), plus `librsvg2-common` (or `librsvg` / `glycin-loaders`) for crisp vector UI icons.
2. **Standard User Execution Only:** Launching as `root` (`sudo banyux-control-center`) is intentionally blocked to protect user XDG configs, Trash, and backup ownership.
3. **Unprivileged Maintenance Scope:** By design, `Task Manager`, `Startup Manager`, and `System Care` act strictly on resources owned by the current desktop user without installing root daemons or PolicyKit (`pkexec`) helpers.
4. **First-Time `--user` Menu Registration:** On GNOME sessions where `~/.local/share/applications` did not exist at login, `--user` tarball installs may require logging out and back in once for GNOME Shell to watch the new directory (`.deb` and `sudo ./install.sh` installs into `/usr` appear immediately).
