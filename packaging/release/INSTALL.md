# BANYUX Control Center v0.2.1 — End-User Installation Guide

This guide covers installing, verifying, launching, and uninstalling prebuilt **BANYUX Control Center** (`org.banyux.ControlCenter` v0.2.1, including **BANYUX System Tuner** `banyux-tuner`) release packages on `x86_64` (`amd64`) Linux systems—no Rust compiler or source repository clone required.

> **Important:** Always run `banyux-control-center` as your **normal desktop user** (never via `sudo` or as `root`). Only system-wide installation/removal commands use `sudo`.

---

## 1. Verify Downloaded Release Files (Recommended)

Download `SHA256SUMS` into the same directory as your `.deb`, `install.sh`, or `.tar.gz` file and run:

```bash
# Verify whichever release file(s) you downloaded:
sha256sum -c --ignore-missing SHA256SUMS

# Or, if you downloaded all release assets (.deb, .tar.gz, install.sh, and INSTALL.md):
sha256sum -c SHA256SUMS
```

Proceed only when every downloaded file reports **`OK`**.

---

## 2. Install BANYUX Control Center

Choose **Option A** (Debian/Ubuntu `.deb` package), **Option B** (standalone `install.sh` auto-installer), or **Option C** (portable `.tar.gz` bundle).

### Option A — Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13+ (`.deb` Package)

`apt` installs the binary, `banyux-tuner`, Polkit helper policy, `hicolor` application icons (`16×16`–`512×512` PNG + scalable SVG), and the desktop launcher while resolving runtime libraries automatically:

```bash
sudo apt update
sudo apt install -y ./banyux-control-center_0.2.1_amd64.deb
```

### Option B — Standalone `install.sh` Script (Arch Linux / Ubuntu / Fedora / Any `x86_64` Distro)

`install.sh` automatically verifies `SHA256SUMS` and installs via `.deb` (`apt-get`) on Ubuntu/Debian or via the portable `.tar.gz` bundle on Arch Linux, Fedora, and other distros:

```bash
curl -fsSLO https://github.com/muktiaji13/banyux-control-center/releases/latest/download/install.sh
chmod +x install.sh
sudo ./install.sh          # System-wide install into /usr
# OR per-user install into ~/.local (no sudo required):
./install.sh --user
```

### Option C — Portable Linux Bundle (`banyux-control-center-linux-amd64.tar.gz`)

Use this archive on Fedora Workstation 38+, Arch Linux, openSUSE Tumbleweed, or for unprivileged per-user installation (`~/.local`) without `sudo`:

1. **Ensure runtime libraries are installed** (see Section 3 below).
2. **Extract and run the installer:**
   ```bash
   tar -xzf banyux-control-center-linux-amd64.tar.gz
   cd banyux-control-center-0.2.1-linux-amd64

   # System-wide install into /usr (recommended):
   sudo ./install.sh

   # OR per-user install into ~/.local (no sudo required):
   ./install.sh --user
   ```

---

## 3. System Runtime Dependencies

`banyux-control-center` dynamically links against native host GTK4 (`>= 4.10`) and GNU `glibc` (`>= 2.34`):

- **Required:** `glibc >= 2.34`, `GTK4 >= 4.10` (`libgtk-4.so.1`), `GLib/GIO >= 2.76`, `Cairo`, `libgcc_s`.
- **Strongly Recommended:** `librsvg` (`librsvg2-common`) SVG GdkPixbuf loader (renders crisp vector icons in the UI; automatically installed by the `.deb` package) and **Polkit** (`polkitd` + authentication agent) for privileged **System Tuner** apply/rollback actions.
- **Optional:** `xdg-desktop-portal-gtk` (native file/folder pickers in Backup & Recovery) and `gsettings-desktop-schemas` (automatic System Default Dark/Light theme tracking).

Install runtime dependencies manually only when using `install.sh` or `.tar.gz` on non-Debian distros:

- **Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13+:**
  ```bash
  sudo apt update
  sudo apt install -y libgtk-4-1 librsvg2-common policykit-1 desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -Sy --needed gtk4 librsvg polkit desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```
- **Fedora Workstation (38+):**
  ```bash
  sudo dnf install -y gtk4 librsvg2 polkit desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
  ```

---

## 4. Launch the Application

- **From Desktop Menu / Search:** Press **Super** (Activities / Application Menu), search **`BANYUX`** or **`Control Center`**, and click **BANYUX Control Center**.
- **From Terminal (as normal user):**
  ```bash
  banyux-control-center
  ```

---

## 5. Safe Uninstallation

Uninstalling removes only application binaries, icons, Polkit policy, and the `.desktop` launcher. **Your personal backup snapshots (`banyux-backup-*`) and user configuration (`~/.config/banyux-control-center/settings.conf`) are preserved by default.**

- **If installed via `.deb` (`apt`):**
  ```bash
  sudo apt remove -y banyux-control-center
  ```
- **If installed system-wide (`/usr`) via `install.sh` / `.tar.gz`:**
  ```bash
  cd banyux-control-center-0.2.1-linux-amd64
  sudo ./uninstall.sh
  ```
- **If installed per-user (`~/.local`) via `install.sh --user` / `.tar.gz`:**
  ```bash
  cd banyux-control-center-0.2.1-linux-amd64
  ./uninstall.sh --user
  ```
