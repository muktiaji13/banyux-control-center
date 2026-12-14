# BANYUX Control Center v0.2.3

**BANYUX Control Center** (`org.banyux.ControlCenter`) **v0.2.3** improves low-resolution and VM display compatibility so multi-column pages never force the main window wider than compact screens or block maximize/fullscreen (`F11`).

It runs strictly as a standard desktop user application with **zero background daemons**, **zero idle polling on inactive pages**, and narrowly-scoped PolicyKit (`org.banyux.SystemTuner.policy`) elevation exclusively when the user confirms a privileged **BANYUX System Tuner** (`banyux-tuner`) tuning plan or rollback.

---

## What's New in v0.2.3

- **VM & Low-Resolution Layout Compatibility:** Lowered minimum window request (`760x480`), clamped default size to primary monitor geometry, switched page container horizontal scrolling to `PolicyType::Automatic` (`propagate_natural_width = false`), and made internal `GtkStack` widgets non-homogeneous in Storage Analyzer and Task Manager.
- **Fullscreen Shortcut:** Added `F11` fullscreen toggle on the main application window.

---

## Included Modules (v0.2.3)

- **Dashboard**, **Device Health**, **Task Manager**, **Storage Analyzer**, **Network Monitor**, **Startup Manager**, **System Care**, **Backup & Recovery**, **System Tuner** (`banyux-tuner` + `banyux-tuner-helper`), and **Settings**.

---

## Downloadable Release Assets (`x86_64` / `amd64`)

| Asset File | Target Audience | Description |
|---|---|---|
| `banyux-control-center_0.2.3_amd64.deb` | **Ubuntu 24.04 LTS, BANYUX OS, Linux Mint 22, Debian 13+** *(Recommended)* | Native Debian package installing `banyux-control-center`, `banyux-tuner`, `banyux-tuner-helper`, Polkit policy, 8 PNG + scalable SVG `hicolor` icons, and `.desktop` launcher. |
| `install.sh` | **Arch Linux, Ubuntu, Fedora, or `~/.local` per-user installs** | Standalone SHA-256-verifying installer script that automatically downloads & installs the `.deb` or `.tar.gz` release asset. |
| `banyux-control-center-linux-amd64.tar.gz` | **Fedora 38+, Arch Linux, openSUSE, or offline installs** | Portable `x86_64` bundle containing stripped binaries, Polkit policy, `hicolor` icons, `.desktop` launcher, `install.sh` / `uninstall.sh`, `INSTALL.md`, and `GPL-3.0-or-later` `LICENSE`. |
| `SHA256SUMS` | All users | Standard `sha256sum` manifest covering `.deb`, `.tar.gz`, `install.sh`, and `INSTALL.md`. |
| `INSTALL.md` | All users | Concise end-user installation, dependency, launch, and safe uninstallation instructions. |

---

## Verify Downloaded Assets with SHA-256

```bash
sha256sum -c --ignore-missing SHA256SUMS
# Or verify all 4 files (.deb, .tar.gz, install.sh, INSTALL.md) together:
sha256sum -c SHA256SUMS
```

---

## Quick Installation

### Option 1: Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13+ (`.deb`)

```bash
sudo apt update
sudo apt install -y ./banyux-control-center_0.2.3_amd64.deb
```

### Option 2: Automatic Script (`install.sh`, Arch Linux / Ubuntu / All Distros)

```bash
curl -fsSLO https://github.com/muktiaji13/banyux-control-center/releases/latest/download/install.sh
chmod +x install.sh
sudo ./install.sh
```

### Option 3: Portable Tarball (`.tar.gz`, System-Wide `/usr` or Per-User `~/.local`)

```bash
tar -xzf banyux-control-center-linux-amd64.tar.gz
cd banyux-control-center-0.2.3-linux-amd64

sudo ./install.sh          # System-wide install into /usr (includes Polkit helper)
# OR:
./install.sh --user        # Per-user install into ~/.local (no sudo)
```
