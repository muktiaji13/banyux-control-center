# Native Linux Installation & Distribution Guide: BANYUX Control Center

This guide explains how to build, install, launch, package, and safely uninstall **BANYUX Control Center** (`org.banyux.ControlCenter` v0.1.0) on Ubuntu 24.04 LTS, BANYUX OS, and compatible Linux distributions.

> **User-Session Safety Rule:** Always launch `banyux-control-center` as a **standard desktop user** (never as `root` or via `sudo`). Only system-wide installation (`sudo ./scripts/install.sh` or `sudo apt install ...`) uses `sudo`. At runtime, the app refuses `EUID == 0` so user config, Trash, XDG autostart overrides, and personal backups stay owned by your normal user account.

---

## Quick End-User Installation Commands

Choose **one** of the following methods depending on your setup:

### Option A: System-Wide Native Install (`/usr`, Recommended from Repository or Release Bundle)
Installs the binary, all 8 PNG sizes (`16×16` to `512×512`) + scalable SVG into `/usr/share/icons/hicolor`, and the validated desktop launcher into `/usr/share/applications` for all desktop users on the machine:

```bash
sudo ./scripts/install.sh
```

*(If `target/release/banyux-control-center` has not been built yet and `cargo` is in `root`'s `PATH`, `install.sh` builds it automatically; if `rustup` is installed under your user account, run `cargo build --release --locked` first as your normal user, then run `sudo ./scripts/install.sh`.)*

### Option B: Per-User Install (`~/.local`, No `sudo` Required)
Installs into `~/.local/bin`, `~/.local/share/icons/hicolor`, and `~/.local/share/applications` for the current user only:

```bash
./scripts/install.sh --user
```

### Option C: Native Debian / Ubuntu `.deb` Package (Recommended for Multi-PC Distribution)
Build once on Ubuntu 24.04 LTS / Debian 13, then install on any compatible machine with automatic `apt` dependency resolution:

```bash
# 1. Build the .deb package (outputs target/debian/banyux-control-center_0.1.0_amd64.deb)
./scripts/build-deb.sh

# 2. Install on the target Ubuntu 24.04 LTS / BANYUX OS / Mint 22 / Debian 13 machine
sudo apt update
sudo apt install -y ./target/debian/banyux-control-center_0.1.0_amd64.deb
```

---

## 1. Installation Prerequisites

### A. Runtime Prerequisites (Target Machine Running Prebuilt Binary or `.deb`)

**Ubuntu 24.04 LTS / BANYUX OS / Linux Mint 22 / Debian 13:**
```bash
sudo apt update
sudo apt install -y libgtk-4-1 librsvg2-common desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
```

**Fedora Workstation (38+):**
```bash
sudo dnf install -y gtk4 librsvg2 desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
```

**Arch Linux:**
```bash
sudo pacman -Syu --needed gtk4 librsvg desktop-file-utils xdg-desktop-portal-gtk gsettings-desktop-schemas
```

### B. Build Prerequisites (Only Needed When Compiling from Source)

1. **System development headers & linker:**
   - **Ubuntu 24.04 LTS / Debian 13 / Mint 22:**
     ```bash
     sudo apt update
     sudo apt install -y build-essential pkg-config libgtk-4-dev librsvg2-common desktop-file-utils curl git
     ```
   - **Fedora 38+:**
     ```bash
     sudo dnf install -y gcc pkgconf-pkg-config gtk4-devel librsvg2 desktop-file-utils curl git
     ```
   - **Arch Linux:**
     ```bash
     sudo pacman -S --needed base-devel pkgconf gtk4 librsvg desktop-file-utils curl git
     ```
   - *(Optional, for building `.deb` archives on Ubuntu/Debian: `sudo apt install -y dpkg-dev`.)*

2. **Rust Toolchain (`rustc >= 1.85` and `cargo`):**
   Check your installed compiler version:
   ```bash
   rustc --version
   ```
   While the crate itself targets Rust Edition 2021 (`rust-version = "1.75"`), building with `--locked` against `Cargo.lock` requires `rustc >= 1.85` (used by locked transitive crate `indexmap 2.14.2`). If Ubuntu's apt `rustc` is older than `1.85`, install the stable toolchain via `rustup`:
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   . "$HOME/.cargo/env"
   rustc --version
   ```

---

## 2. Release Build Instructions

From the `banyux-control-center` directory, build an optimized, stripped, path-sanitized release binary:

```bash
cd banyux-control-center

RUSTFLAGS="--remap-path-prefix=$HOME=~ --remap-path-prefix=$(pwd)=." \
  cargo build --release --locked
```

- Output binary: `target/release/banyux-control-center` (~`3.3 MiB` `x86_64` ELF with `lto = "thin"` and `codegen-units = 1`, stripped to ~`2.8 MiB` during `.deb` / `.tar.gz` packaging).
- `--remap-path-prefix` ensures zero developer home-directory paths (`/home/<user>/...`) are embedded inside binary panic/diagnostic strings (`scripts/install.sh --build` and `scripts/build-deb.sh` apply these flags automatically).
- All in-app stylesheets (`resources/style.css`, `resources/style_light.css`) and all 17 in-app vector icons (`resources/icons/*.svg`) are compiled directly into the binary via `include_str!`, so the binary never reads assets from a source-tree path at runtime.

---

## 3. Native Installation Procedure

`scripts/install.sh` performs pre-flight runtime dependency checks (`ldd` + `librsvg` / `glycin` SVG loader detection), atomically installs the binary, installs all 9 `hicolor` icon assets, renders and validates `org.banyux.ControlCenter.desktop`, removes any legacy duplicate `banyux-control-center.desktop` entry owned by BANYUX, and updates desktop/icon caches.

### System-Wide Installation (`/usr`, Recommended)
```bash
# Build as normal user first (especially when Rust is installed via ~/.cargo/bin)
cargo build --release --locked

# Install into /usr/bin, /usr/share/icons/hicolor, and /usr/share/applications
sudo ./scripts/install.sh
```

### Per-User Installation (`~/.local`, Unprivileged)
```bash
./scripts/install.sh --user
```

### Custom Prefix Installation (e.g., `/opt/banyux-control-center` or `/usr/local`)
```bash
sudo ./scripts/install.sh --prefix /usr/local
```

### Installed Filesystem Layout (for `--prefix /usr`)

| Installed Path | Mode | Purpose |
|---|---|---|
| `/usr/bin/banyux-control-center` | `0755` | Native Rust + GTK4 executable |
| `/usr/share/applications/org.banyux.ControlCenter.desktop` | `0644` | FreeDesktop launcher (`Exec=` & `TryExec=` bound to installed binary) |
| `/usr/share/icons/hicolor/16x16/apps/org.banyux.ControlCenter.png` | `0644` | `16×16` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/24x24/apps/org.banyux.ControlCenter.png` | `0644` | `24×24` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/32x32/apps/org.banyux.ControlCenter.png` | `0644` | `32×32` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/48x48/apps/org.banyux.ControlCenter.png` | `0644` | `48×48` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/64x64/apps/org.banyux.ControlCenter.png` | `0644` | `64×64` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/128x128/apps/org.banyux.ControlCenter.png` | `0644` | `128×128` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/256x256/apps/org.banyux.ControlCenter.png` | `0644` | `256×256` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/512x512/apps/org.banyux.ControlCenter.png` | `0644` | `512×512` RGBA BANYUX emblem icon |
| `/usr/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg` | `0644` | Pure-vector scalable BANYUX emblem SVG |

*(When `--user` is used, `/usr` is replaced with `~/.local`.)*

---

## 4. Desktop Launcher Integration

The canonical FreeDesktop launcher template lives at `resources/desktop/org.banyux.ControlCenter.desktop` and is installed as `<PREFIX>/share/applications/org.banyux.ControlCenter.desktop`:

- **Display Name (`Name=`):** `BANYUX Control Center`
- **Application ID & Desktop Filename:** `org.banyux.ControlCenter` (`org.banyux.ControlCenter.desktop`)
- **Launch Mode:** `Terminal=false` and `StartupNotify=true`: launches directly as a native GUI window without opening a terminal or prompting for root privileges.
- **Executable Resolution (`Exec=` / `TryExec=`):** Written with the exact installed binary path (`<PREFIX>/bin/banyux-control-center`, properly quoted per the FreeDesktop Desktop Entry Specification if `<PREFIX>` contains spaces), so launching from the desktop menu works even when `~/.local/bin` is not exported in the session's login `PATH`.
- **Single Menu Entry Guarantee (`Categories=System;Monitor;GTK;`):** Uses a single FreeDesktop main category (`System`) with `Monitor;GTK;` subcategories (`0` errors and `0` hints under `desktop-file-validate`) and automatically cleans up any legacy `banyux-control-center.desktop` file owned by BANYUX so the application never appears twice in menus.
- **Wayland & X11 Window/Dock Matching:**
  - `gtk4::Application` registers `application_id = "org.banyux.ControlCenter"`.
  - `glib::set_prgname(Some("org.banyux.ControlCenter"))` and `glib::set_application_name("BANYUX Control Center")` align the X11 `WM_CLASS` and Wayland `xdg_toplevel` `app_id` with `StartupWMClass=org.banyux.ControlCenter`.
  - `gtk4::Window::set_default_icon_name("org.banyux.ControlCenter")` and `ApplicationWindow::icon_name("org.banyux.ControlCenter")` bind the window, dock icon, and Alt-Tab switcher to the installed BANYUX `hicolor` icon set.

---

## 5. Application Search Integration (GNOME / Ubuntu Desktop)

Once installed into `/usr/share/applications` or `~/.local/share/applications` and indexed via `update-desktop-database`:

- Pressing the **Super** key in GNOME / Ubuntu Desktop and typing **`banyux`**, **`control center`**, **`system monitor`**, **`health`**, **`storage`**, **`network`**, **`startup`**, **`cleanup`**, or **`backup`** matches `org.banyux.ControlCenter.desktop` via its `Name`, `GenericName`, `Comment`, and `Keywords` fields.
- Clicking **BANYUX Control Center** in GNOME Activities Overview, Ubuntu App Grid, KDE Application Launcher, Cinnamon Menu, or XFCE Whisker Menu opens the application directly in your normal user session.

---

## 6. Icon Installation & Theme Cache

All icons use the official BANYUX geometric futuristic blue emblem with a clean transparent alpha channel:

- **Raster PNGs (`hicolor/<size>/apps/org.banyux.ControlCenter.png`):** Installed at `16×16`, `24×24`, `32×32`, `48×48`, `64×64`, `128×128`, `256×256`, and `512×512` using premultiplied-alpha Lanczos downsampling for crisp edges on both standard (`1×`) and HiDPI (`2×`) panels, docks, and app grids across Dark and Light desktops.
- **Vector Master (`hicolor/scalable/apps/org.banyux.ControlCenter.svg`):** Installed into `scalable/apps/` for resolution-independent shell scaling.
- **Custom-Prefix Icon Discovery:** At startup, `src/app.rs` inspects `std::env::current_exe()` (`<PREFIX>/bin/banyux-control-center`) and dynamically registers `<PREFIX>/share/icons` with `gtk4::IconTheme::for_display` if present, so even custom `--prefix` installations resolve `org.banyux.ControlCenter` cleanly with zero hardcoded paths.
- **Cache Refresh:** `scripts/install.sh`, `scripts/uninstall.sh`, and `.deb` `postinst`/`postrm` automatically invoke `gtk-update-icon-cache -q -f -t <PREFIX>/share/icons/hicolor` when `index.theme` is present.

---

## 7. Safe Uninstallation Procedure

Uninstalling removes **only** installer-owned files (`banyux-control-center` binary, `org.banyux.ControlCenter.desktop`, and the 9 `org.banyux.ControlCenter.{png,svg}` icon files) and refreshes the desktop and icon caches.

**By default, user configuration (`~/.config/banyux-control-center/settings.conf*`), XDG autostart overrides, and personal backup snapshots (`banyux-backup-*`) are preserved untouched.**

### If Installed System-Wide (`/usr`) via `install.sh`
```bash
sudo ./scripts/uninstall.sh
```

### If Installed Per-User (`~/.local`) via `install.sh --user`
```bash
./scripts/uninstall.sh --user
```

### If Installed Under a Custom Prefix
```bash
sudo ./scripts/uninstall.sh --prefix /usr/local
```

### If Installed via `.deb` Package (`apt`)
```bash
sudo apt remove -y banyux-control-center
```

### Optional: Explicitly Purge Application Settings (`settings.conf`)
If you also want to delete `~/.config/banyux-control-center/settings.conf` and `settings.conf.bak` during uninstallation (**personal backup snapshots `banyux-backup-*` are NEVER deleted**):
```bash
# Per-user install:
./scripts/uninstall.sh --user --purge-config

# System-wide install:
sudo ./scripts/uninstall.sh --purge-config
```

---

## 8. Runtime Dependency Requirements

Direct ELF inspection (`readelf -d`, `readelf -V`, `ldd`) of `target/release/banyux-control-center` confirms that the binary links against **only 7 standard system shared libraries**:

| Shared Library / Component | Ubuntu 24.04 Package | Requirement Level | Role & Fallback Behavior |
|---|---|---|---|
| `libc.so.6` (`glibc >= 2.34`) | `libc6` | **Required** | Standard C library & Linux syscalls (`pidfd_open` / `pidfd_send_signal` invoked via direct kernel syscall numbers with safe `SIGTERM` fallback). |
| `libgtk-4.so.1` (`GTK >= 4.10`) | `libgtk-4-1` | **Required** | Native GTK4 widget toolkit and `GtkFileDialog` multi-file/folder pickers. |
| `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0` | `libglib2.0-0t64` / `libglib2.0-0` | **Required** | GLib main loop, GApplication single-instance activation, and XDG desktop integration. |
| `libcairo.so.2` | `libcairo2` | **Required** | Hardware/software 2D rendering for live network throughput charts. |
| `libgcc_s.so.1` | `libgcc-s1` | **Required** | Stack unwinding/runtime support (`GCC_4.2.0`). |
| `librsvg-2.so` / `glycin` SVG loader | `librsvg2-common` | **Strongly Recommended** (`Depends` in `.deb`) | Renders embedded crisp vector SVG icons in the sidebar and cards. If absent on minimal setups, the app **does not crash** and renders built-in `24×24` RGBA geometric fallback icons. |
| XDG Desktop Portal | `xdg-desktop-portal-gtk` | **Recommended** | Provides native desktop file/folder chooser dialogs in **Backup & Recovery** (falls back to GTK4's built-in chooser if absent). |
| GNOME Desktop Schemas | `gsettings-desktop-schemas` | **Optional** | Enables automatic Dark/Light detection in **System Default** theme mode (falls back cleanly to **Dark** if absent). |
| `systemd` user manager | `systemd` | **Optional** | Enables toggling user units in **Startup Manager** (marks units `Read-Only` on non-systemd sessions). |

> **Portability Note:** Because `banyux-control-center` dynamically links to the host's native `libgtk-4.so.1` and `libc.so.6` (for GPU driver compatibility, native font rendering, and direct host `/proc`, `/sys`, `statvfs`, and `systemctl --user` visibility), it is **not** a statically linked zero-dependency binary. Target machines must provide `glibc >= 2.34` and `GTK4 >= 4.10`.

### Why Native `.deb` + `install.sh` Was Chosen Over Flatpak or AppImage
- **Native `.deb` + `scripts/install.sh` (Selected):** Runs directly in the user's host session without container namespace isolation, allowing accurate `/proc` process inspection & `SIGTERM` control (`Task Manager`), real host mount capacity (`Storage Analyzer`), host `systemctl --user` inspection (`Startup Manager`), and host `/tmp` & `~/.cache` inspection (`System Care`), while integrating cleanly with `/usr/share/applications` and `/usr/share/icons/hicolor`.
- **Flatpak (Not Suitable):** Flatpak's PID, filesystem, and D-Bus sandbox hides host processes in `/proc`, virtualizes `/tmp` and `~/.cache`, and blocks standard `systemctl --user` management.
- **AppImage (Not Recommended):** Bundling `libgtk-4` + Mesa/EGL/Vulkan inside an AppImage frequently breaks against newer host GPU drivers and `xdg-desktop-portal` file choosers across distributions.

---

## 9. Supported Linux Distributions (`x86_64` Release Binary; `aarch64` via Source Build)

| Distribution | `glibc` & `GTK4` Version | Support Status | Installation Method |
|---|---|---|---|
| Distribution | `glibc` & `GTK4` Version | Support Status | Installation Method |
|---|---|---|---|
| **Ubuntu 24.04 LTS (Noble Numbat)** | `glibc 2.39`, `GTK 4.14.2` | **Primary Target (Fully Supported)** | `sudo ./scripts/install.sh` or `.deb` (`scripts/build-deb.sh`) |
| **BANYUX OS** (Ubuntu 24.04 base) | `glibc 2.39`, `GTK 4.14.x` | **Primary Target (Fully Supported)** | `sudo ./scripts/install.sh` or `.deb` |
| **Linux Mint 22.x (Wilma / Xia)** | `glibc 2.39`, `GTK 4.14.2` | **Compatible Out of the Box** | `sudo ./scripts/install.sh` or `.deb` |
| **Debian 13 (Trixie) / Ubuntu 24.10+** | `glibc >= 2.40`, `GTK >= 4.16` | **Compatible Out of the Box** | `sudo ./scripts/install.sh` or `.deb` |
| **Fedora Workstation 38+ / Arch Linux / openSUSE Tumbleweed** | `glibc >= 2.37`, `GTK >= 4.10` | **Supported** | `sudo ./scripts/install.sh` or `./scripts/install.sh --user` |
| **Ubuntu 22.04 LTS / Debian 12 (Bookworm)** | `GTK 4.6` / `GTK 4.8.3` | **Unsupported** | System GTK4 is older than `4.10` (`GtkFileDialog` API unavailable) |

---

## 10. Troubleshooting

1. **Application does not appear in GNOME / Ubuntu search immediately after `--user` install:**
   - Ensure `~/.local/share` is included in `XDG_DATA_DIRS` or `~/.local/share/applications` exists prior to login. Run:
     ```bash
     update-desktop-database ~/.local/share/applications
     gtk-update-icon-cache -q -f -t ~/.local/share/icons/hicolor
     ```
   - If `~/.local/share/applications` was created for the very first time in your session, log out and log back in once (or on X11 press `Alt+F2`, type `r`, and press `Enter`) so GNOME Shell watches the new directory. System-wide installation (`sudo ./scripts/install.sh` into `/usr`) appears immediately without re-login because `/usr/share/applications` is always watched.

2. **`Error: Refusing to run BANYUX Control Center as root (EUID 0)` when launching:**
   - Do **not** run `sudo banyux-control-center`. Launch it from your desktop application menu or run `banyux-control-center` directly as your normal desktop user.

3. **`cargo` not found when running `sudo ./scripts/install.sh --build`:**
   - `sudo` resets `PATH` and does not include `~/.cargo/bin`. Build first as your normal user (`cargo build --release --locked`), then run `sudo ./scripts/install.sh` (which automatically detects and installs `target/release/banyux-control-center`).

4. **Missing shared libraries (`error while loading shared libraries: libgtk-4.so.1`):**
   - Install runtime packages on the target machine:
     ```bash
     sudo apt update && sudo apt install -y libgtk-4-1 librsvg2-common xdg-desktop-portal-gtk gsettings-desktop-schemas
     ```

5. **In-app icons look simplified on a minimal server/window-manager install:**
   - Install `librsvg2-common` (Debian/Ubuntu) or `librsvg` / `glycin-loaders` (Arch/Fedora) so `GdkPixbuf` can rasterize embedded vector SVGs instead of falling back to built-in `24×24` geometric textures.

---

## 11. Known Limitations

1. **Requires `GTK4 >= 4.10` and `glibc >= 2.34`:** Older LTS releases shipping GTK 4.6-4.8 (such as Ubuntu 22.04 LTS and Debian 12) cannot run the binary without a newer GTK4 runtime because Stage 8.1 uses native `GtkFileDialog` multi-selection APIs introduced in GTK 4.10.
2. **Linux Desktop Environment Only:** BANYUX Control Center reads Linux kernel pseudo-filesystems (`/proc`, `/sys`, `/etc/os-release`, `statvfs`) and is strictly a Linux GTK4 desktop application (Windows, macOS, and BSD are out of scope).
3. **`.deb` Packaging & Installation:** `scripts/build-deb.sh` uses `dpkg-deb` natively on Debian/Ubuntu hosts and falls back to a deterministic `deb(5)` v2.0 `ar + tar` builder on non-Debian Linux hosts, while installing `.deb` packages requires `apt`/`dpkg` on Debian/Ubuntu derivatives (on Fedora, Arch, or openSUSE, install directly with `sudo ./scripts/install.sh` or `./scripts/install.sh --user`).
4. **No Privileged Root Daemon (`pkexec`):** By design, all operations run strictly within the current user's privileges (`System Care` cleans current-user caches/Trash/aged `/tmp` items; `Task Manager` sends `SIGTERM` to user-owned processes; `Startup Manager` manages `~/.config/autostart` and `systemctl --user`). System-wide `/etc` services and `apt` caches are inspected or reported safely as read-only advisories.
