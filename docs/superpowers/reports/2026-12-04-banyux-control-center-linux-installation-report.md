# BANYUX Control Center: Native Linux Installation, Application Launcher Integration & Branding Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`banyux-control-center` v0.1.0)
- **Application Name:** `BANYUX Control Center`
- **Application ID:** `org.banyux.ControlCenter`
- **Developer / Organization:** Mukutist (`mukutist.my.id`)
- **License:** `GPL-3.0-or-later`
- **Branch:** `feat/stage-0-1-dashboard`
- **Implementation Commit Hash:** `fbf7134` (`fbf7134f660ecd87f0c0b124a07e2ce105befb48`, following Stage 9 `d1739e8` and Final Audit `2fcfd87`)

---

## 1. Installation Architecture

To make **BANYUX Control Center** behave like a standard installed Linux desktop application while preserving full host system visibility across all 8 core modules and the separate `Settings` page, a dual native installation architecture was implemented:

1. **Universal Native Installer & Uninstaller (`scripts/install.sh` & `scripts/uninstall.sh`):**
   - Installs directly into `/usr` (default under `sudo`), `~/.local` (`--user`), or any safe absolute prefix (`--prefix <DIR>`).
   - Performs pre-flight `ldd` shared-library and ABI checks (`glibc >= 2.34`, `GTK4 >= 4.10`) plus `librsvg2-common` / `glycin` SVG loader detection before touching destination directories.
   - Stages every installed file atomically (`<dst>.banyux-tmp.$$` → `mv -f`) with explicit permissions (`0755` binary, `0644` icons & desktop file) while refusing symlinked targets or relative path traversal.
   - Rewrites `Exec=` and `TryExec=` in `org.banyux.ControlCenter.desktop` to the exact installed executable path (quoting `Exec=` cleanly per the FreeDesktop Desktop Entry Specification when a custom prefix contains spaces or reserved shell characters) and validates the generated entry via `desktop-file-validate`.
   - Automatically removes any legacy `banyux-control-center.desktop` entry owned by BANYUX so the application never appears twice in menus, while leaving unrelated system `.desktop` files untouched.
   - Refreshes `gtk-update-icon-cache` and `update-desktop-database` automatically when present.

2. **Native Ubuntu / Debian `.deb` Package Builder (`scripts/build-deb.sh` + `packaging/debian/`):**
   - Stages the same release binary, 8 PNG sizes, scalable SVG, `org.banyux.ControlCenter.desktop`, and `GPL-3.0-or-later` `copyright` file into a root-owned Debian package tree (`dpkg-deb --root-owner-group --build`) with `DEBIAN/control`, `DEBIAN/postinst`, and `DEBIAN/postrm` cache triggers.
   - Declares `Depends: libc6 (>= 2.34), libgtk-4-1 (>= 4.10), libcairo2, libglib2.0-0, librsvg2-common` and `Recommends: xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas` so `sudo apt install ./banyux-control-center_0.1.0-1_amd64.deb` resolves runtime dependencies automatically on Ubuntu 24.04 LTS, BANYUX OS, Linux Mint 22, and Debian 13+.

3. **Why Native Installation + `.deb` Was Selected Over Flatpak or AppImage:**
   - **Flatpak** sandboxes `/proc`, `/sys`, `/tmp`, `~/.cache`, mount namespaces, and `systemctl --user`, breaking accurate host process inspection/termination (`Task Manager`), real volume scanning (`Storage Analyzer`), user `systemd` control (`Startup Manager`), and safe host cache cleanup (`System Care`).
   - **AppImage** bundling of `libgtk-4` + Mesa/EGL frequently clashes with host GPU drivers and `xdg-desktop-portal` file choosers across distributions.
   - **Native installation (`install.sh` + `.deb`)** runs with zero container overhead, zero background daemons, native host GTK4/GPU acceleration, and clean FreeDesktop menu/icon integration.

4. **Zero Hardcoded Developer Paths:**
   - All in-app CSS (`resources/style.css`, `resources/style_light.css`) and 17 UI SVGs (`resources/icons/*.svg`) are compiled into the binary via `include_str!`.
   - `src/app.rs` resolves `<PREFIX>/share/icons` dynamically at runtime from `std::env::current_exe()` (`<PREFIX>/bin/banyux-control-center`) and registers it with `gtk4::IconTheme::for_display` if present.
   - Release builds apply `--remap-path-prefix=<repo>=.` and `--remap-path-prefix=$HOME=~`; `strings target/release/banyux-control-center | grep -c "/home/mukti"` is verified as **`0`**.

---

## 2. Logo Integration Details

The user-provided official BANYUX brand emblem (`1024×1024` RGBA PNG featuring a royal-blue futuristic geometric `"B"`, electric-blue left triangle accent, sky-cyan `>_` prompt glyph, and sky-cyan bottom-left diagonal ribbon) was integrated as the primary visual identity across both desktop launcher icons and the in-app sidebar:

1. **Alpha Noise Stripping & White-Matte Decontamination:**
   - Raw pixel analysis of the uploaded `1024×1024` source identified `22,232` faint background noise pixels (`0 < alpha <= 16`) around the emblem. Those noise pixels were zeroed cleanly, semi-transparent anti-aliased edge pixels were un-matted against white (`#FFFFFF`) to eliminate bright halos on Dark desktops, and the `727×621` emblem bounding box was centered on a square transparent canvas with a `6.5%` FreeDesktop optical margin.
2. **Premultiplied-Alpha Raster Downsampling (`16×16` through `512×512`):**
   - Each PNG size was downsampled in premultiplied RGBA space using Lanczos resampling (with crisp micro-sharpening at `16×16` to `32×32`), preserving clear legibility of the `"B"` silhouette, left triangle, diagonal cyan ribbon, and `>_` prompt even at `16×16` and `24×24` panel sizes.
3. **Pure-Vector Master SVG Tracing (`99.52%` IoU):**
   - All 5 geometric components of the emblem were traced into clean SVG `<path>` geometry with matched royal-blue (`#0B77FA` → `#0242EB`) and sky-cyan (`#4CC6FB` → `#7BD4FD`) linear gradients (`2.6 KiB` total, verified against the cleaned raster master at `512×512` via `rsvg-convert` with `IoU = 0.99516`).
4. **In-App Sidebar & Fallback Alignment:**
   - `resources/icons/banyux_logo.svg` was updated to render the official two-tone BANYUX emblem inside `.brand-logo-box` (`34×34` rounded container, `24px` emblem) in `src/ui/sidebar.rs` across both Dark (`resources/style.css`) and Light (`resources/style_light.css`) themes.
   - `src/ui/icons.rs` (`draw_fallback_rgba` for `AppIcon::BanyuxLogo`) was updated so even minimal environments without `librsvg2-common` draw a recognizable geometric `"B"` fallback texture rather than a generic box.

---

## 3. Icon Asset List

All application icon assets are tracked in the repository with `0644` permissions and zero external file paths:

| Asset Path | Format | Dimensions | Color Mode | Size | Purpose |
|---|---|---|---|---|---|
| `resources/icons/hicolor/16x16/apps/org.banyux.ControlCenter.png` | PNG | `16×16` | 8-bit RGBA (transparent) | `682 B` | Compact menus, window lists, legacy trays |
| `resources/icons/hicolor/24x24/apps/org.banyux.ControlCenter.png` | PNG | `24×24` | 8-bit RGBA (transparent) | `1.3 KiB` | Panel menus, compact task switchers |
| `resources/icons/hicolor/32x32/apps/org.banyux.ControlCenter.png` | PNG | `32×32` | 8-bit RGBA (transparent) | `1.8 KiB` | Taskbars, `16×16@2x` HiDPI lists |
| `resources/icons/hicolor/48x48/apps/org.banyux.ControlCenter.png` | PNG | `48×48` | 8-bit RGBA (transparent) | `3.1 KiB` | Standard FreeDesktop application menus |
| `resources/icons/hicolor/64x64/apps/org.banyux.ControlCenter.png` | PNG | `64×64` | 8-bit RGBA (transparent) | `4.5 KiB` | Ubuntu Dock / Dash, Alt-Tab switcher |
| `resources/icons/hicolor/128x128/apps/org.banyux.ControlCenter.png` | PNG | `128×128` | 8-bit RGBA (transparent) | `12 KiB` | GNOME App Grid (`1×`), desktop launchers |
| `resources/icons/hicolor/256x256/apps/org.banyux.ControlCenter.png` | PNG | `256×256` | 8-bit RGBA (transparent) | `36 KiB` | HiDPI GNOME App Grid (`2×`), Software details |
| `resources/icons/hicolor/512x512/apps/org.banyux.ControlCenter.png` | PNG | `512×512` | 8-bit RGBA (transparent) | `120 KiB` | Ultra-HiDPI displays & AppStream catalogs |
| `resources/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg` | SVG | Scalable (`512×512` `viewBox`) | Vector RGBA | `2.6 KiB` | Resolution-independent `hicolor` vector master |
| `resources/icons/banyux_logo.svg` | SVG | Scalable (`512×512` `viewBox`) | Vector RGBA | `2.6 KiB` | Embedded in-app sidebar header emblem |

---

## 4. Installed Filesystem Paths

### System-Wide Installation (`sudo ./scripts/install.sh` or `.deb` Package → `/usr`)

- **Executable (`0755`):** `/usr/bin/banyux-control-center`
- **Desktop Launcher (`0644`):** `/usr/share/applications/org.banyux.ControlCenter.desktop`
- **Raster Icons (`0644`):**
  - `/usr/share/icons/hicolor/16x16/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/24x24/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/32x32/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/48x48/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/64x64/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/128x128/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/256x256/apps/org.banyux.ControlCenter.png`
  - `/usr/share/icons/hicolor/512x512/apps/org.banyux.ControlCenter.png`
- **Scalable Icon (`0644`):** `/usr/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg`
- **Debian Copyright (`.deb` only, `0644`):** `/usr/share/doc/banyux-control-center/copyright`

### Per-User Installation (`./scripts/install.sh --user` → `~/.local`)

- **Executable (`0755`):** `~/.local/bin/banyux-control-center`
- **Desktop Launcher (`0644`):** `~/.local/share/applications/org.banyux.ControlCenter.desktop`
- **Icons (`0644`):** `~/.local/share/icons/hicolor/{16x16,24x24,32x32,48x48,64x64,128x128,256x256,512x512,scalable}/apps/org.banyux.ControlCenter.{png,svg}`

### User Runtime Data Paths (Never Modified by Installer; Preserved on Uninstall)

- **Settings Configuration:** `${XDG_CONFIG_HOME:-~/.config}/banyux-control-center/settings.conf` (and `.bak` recovery backup if created)
- **User Startup Overrides:** `${XDG_CONFIG_HOME:-~/.config}/autostart/*.desktop`
- **Personal Backup Snapshots:** `<UserSelectedDestination>/banyux-backup-YYYYMMDD-HHMMSS-NNNN/`

---

## 5. Dependency Requirements

Direct ELF inspection (`readelf -d`, `readelf -V`, `ldd`) of `target/release/banyux-control-center` (`3.3 MiB` stripped `x86_64` ELF) confirms **zero new Cargo dependencies** were added and only **7 standard shared libraries** are dynamically linked:

| Requirement | Ubuntu 24.04 Package | Minimum ABI / Version | Required? | Notes |
|---|---|---|---|---|
| `libc.so.6` | `libc6` | `glibc >= 2.34` | **Yes** | `GLIBC_2.39` symbols are weak; runs across Ubuntu 24.04 LTS, Mint 22, Debian 13+, Fedora 38+, and Arch. |
| `libgtk-4.so.1` | `libgtk-4-1` | `GTK >= 4.10` | **Yes** | Required for GTK4 UI & `GtkFileDialog` multi-file/folder selection. |
| `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0` | `libglib2.0-0t64` | `GLib >= 2.76` | **Yes** | Single-instance `GApplication`, XDG discovery, and worker channels. |
| `libcairo.so.2` | `libcairo2` | Standard | **Yes** | Live rolling network throughput chart rendering. |
| `libgcc_s.so.1` | `libgcc-s1` | `GCC_4.2.0` | **Yes** | Compiler runtime support. |
| SVG Pixbuf/Glycin loader | `librsvg2-common` | Standard | **Recommended** (`Depends` in `.deb`) | Renders crisp embedded UI SVGs; built-in `24×24` RGBA fallback prevents crashes if absent. |
| XDG Desktop Portal | `xdg-desktop-portal-gtk` | Standard | **Recommended** | Native file/folder chooser integration in Backup & Recovery. |
| GNOME Desktop Schemas | `gsettings-desktop-schemas` | Standard | **Optional** | Automatic Dark/Light detection in `System Default` mode. |

---

## 6. Launcher Integration Results

### A. Automated Verification Executed in This Environment (Headless Linux + Xvfb + GLib/GIO)

Because the automated verification environment runs without a live interactive GNOME Shell session, desktop registration, search indexing, icon resolution, and window-class binding were verified programmatically against the real FreeDesktop and GLib/GIO/GTK4 libraries:

1. **FreeDesktop Specification Validation (`desktop-file-validate`):**
   - Both `resources/desktop/org.banyux.ControlCenter.desktop` and installed `<PREFIX>/share/applications/org.banyux.ControlCenter.desktop` (including prefixes with spaces and `&`) passed `desktop-file-validate` with **0 errors and 0 hints**.
   - Single main category (`Categories=System;Monitor;GTK;`) + automatic removal of legacy `banyux-control-center.desktop` guarantees **zero duplicate menu entries**.
2. **GLib / GIO `GDesktopAppInfo` Menu & Search Engine Verification (`libgio-2.0.so.0`):**
   - `g_desktop_app_info_new("org.banyux.ControlCenter.desktop")` resolved cleanly from `XDG_DATA_HOME`.
   - `g_app_info_get_display_name` returned `"BANYUX Control Center"`; `g_app_info_should_show` returned `1` (`true`).
   - `g_desktop_app_info_search` (the exact C API backing GNOME Shell's `Shell.AppSystem` search provider) matched `org.banyux.ControlCenter.desktop` across queries `"banyux"`, `"control"`, and `"backup"`.
3. **GTK4 Application Identity, `GtkIconTheme` & X11 `WM_CLASS` Verification (`Xvfb`):**
   - `glib::prgname()` == `"org.banyux.ControlCenter"`, `glib::application_name()` == `"BANYUX Control Center"`, `gtk4::Window::default_icon_name()` == `"org.banyux.ControlCenter"`, `window.icon_name()` == `"org.banyux.ControlCenter"`.
   - `gtk4::IconTheme::has_icon("org.banyux.ControlCenter")` returned `true` after loading the installed `hicolor` tree, and `lookup_icon` resolved non-empty paintables across sizes (`16`, `24`, `32`, `48`, `64`, `128`, `256`, `512`).
   - Launching the installed binary directly from the desktop file's `Exec=` line as a normal unprivileged user under `Xvfb` mapped the top-level window `"BANYUX Control Center"` (`xwininfo -root -tree`) with `WM_CLASS(STRING) = "org.banyux.ControlCenter", "org.banyux.ControlCenter"` (`xprop`), matching `StartupWMClass=org.banyux.ControlCenter` with zero `CRITICAL` warnings and zero root requirement (`Terminal=false`).

### B. Manual Live GNOME / Ubuntu Desktop Session Checklist (For Target Desktop Machine)

To complete visual confirmation inside a live interactive Ubuntu 24.04 LTS / GNOME Shell session after running `sudo ./scripts/install.sh` (or `sudo apt install ./target/debian/banyux-control-center_0.1.0-1_amd64.deb`):

1. Press **Super** and type `banyux`, then confirm **BANYUX Control Center** appears with the blue geometric BANYUX emblem.
2. Open **Show Apps** (Ubuntu App Grid) and confirm a single **BANYUX Control Center** icon appears without duplicates.
3. Click the launcher and confirm the window opens without a terminal or root prompt and the Ubuntu Dock / Alt-Tab switcher binds the running window to the BANYUX emblem icon.

---

## 7. Test Results

Every verification gate passed with exit code `0`:

| Verification Gate | Command | Result |
|---|---|---|
| Rust Formatting | `cargo fmt -- --check` | **PASS** (0 diffs) |
| Strict Clippy Lint | `cargo clippy --offline --all-targets -- -D warnings` | **PASS** (0 warnings, 0 errors) |
| Library Unit Tests | `cargo test --offline --lib` | **PASS** (`83 passed; 0 failed`) |
| Binary Metadata & License Tests | `cargo test --offline --bins` | **PASS** (`3 passed; 0 failed`) |
| Telemetry Integration Tests | `cargo test --offline --test telemetry_integration` | **PASS** (`4 passed; 0 failed`) |
| GTK4 Lifecycle, Theme & Branding Tests | `xvfb-run -a cargo test --offline --test gtk_lifecycle` | **PASS** (All Stage 0-9 + desktop identity & `GtkIconTheme` checks ok) |
| End-to-End Linux Installer Workflow (12 Steps + Edge Cases) | `cargo test --offline --test installer_workflow` | **PASS** (`1 passed; 0 failed`: covers install, binary `0755`, `.desktop`, 8 PNGs + SVG, `icon-theme.cache`, GIO search, idempotent reinstall, Xvfb `Exec=` launch + `WM_CLASS`, config preservation, uninstall, `--purge-config` backup preservation, missing-binary error, and space/`&` prefix quoting) |
| Desktop Entry Validation | `desktop-file-validate resources/desktop/org.banyux.ControlCenter.desktop` & `packaging/debian/org.banyux.ControlCenter.desktop` | **PASS** (0 errors, 0 hints) |
| Shell Script Syntax Check | `bash -n scripts/install.sh scripts/uninstall.sh scripts/build-deb.sh` | **PASS** |
| Icon Asset Validation | Python `PIL` + `rsvg-convert` check across 8 PNG sizes (`16` to `512` RGBA) + 2 SVGs | **PASS** (`ALL 10 ICON ASSETS VALIDATED OK`) |
| Remapped Release Build & Leak Audit | `RUSTFLAGS="--remap-path-prefix=..." cargo build --offline --release --locked` + `strings` check | **PASS** (`3.3 MiB` ELF, **`0`** `/home/mukti` strings) |
| Per-User `--user` Smoke Test | Isolated `HOME` `./scripts/install.sh --user` + `./scripts/uninstall.sh --user` | **PASS** |

---

## 8. Installation Instructions

```bash
# 1. Build optimized release binary as your normal user
cargo build --release --locked

# 2A. System-wide installation into /usr (recommended)
sudo ./scripts/install.sh

# 2B. Or per-user installation into ~/.local (no sudo required)
./scripts/install.sh --user

# 2C. Or build & install a native Ubuntu 24.04 / Debian 13 .deb package
./scripts/build-deb.sh
sudo apt install -y ./target/debian/banyux-control-center_0.1.0-1_amd64.deb
```

See [docs/INSTALL.md](../../INSTALL.md) for full distribution matrices and troubleshooting.

---

## 9. Uninstallation Instructions

```bash
# Remove system-wide installation (preserves settings.conf and personal backups)
sudo ./scripts/uninstall.sh

# Remove per-user installation (preserves settings.conf and personal backups)
./scripts/uninstall.sh --user

# Remove .deb package installation
sudo apt remove -y banyux-control-center

# Optional: also delete ~/.config/banyux-control-center/settings.conf* (personal backups are NEVER deleted)
sudo ./scripts/uninstall.sh --purge-config
```

---

## 10. Known Limitations

1. **System Shared Libraries Required (`glibc >= 2.34`, `GTK4 >= 4.10`):** The binary dynamically links against native host GTK4 and glibc rather than statically bundling GUI/GPU drivers; older distributions with GTK 4.6-4.8 (Ubuntu 22.04 LTS, Debian 12) are not supported.
2. **`.deb` Packaging Host Requirement:** `scripts/build-deb.sh` requires `dpkg-deb` (`dpkg-dev` on Ubuntu/Debian). On Fedora, Arch, or openSUSE hosts without `dpkg-deb`, `scripts/install.sh` and `scripts/uninstall.sh` provide full native installation and uninstallation directly.
3. **First-Time `~/.local/share/applications` Creation:** On some GNOME sessions where `~/.local/share/applications` did not exist at login, `--user` installs may require logging out and back in once for GNOME Shell's directory monitor to attach; system-wide `/usr` installs (`sudo ./scripts/install.sh` or `.deb`) appear immediately.
4. **Unprivileged User-Session Design:** The application intentionally refuses `root` execution (`EUID == 0`) and never runs background daemons or `pkexec` root helpers.

---

## 11. Latest Commit Hash

- **Implementation Commit (`feat/stage-0-1-dashboard`):** `fbf7134` (`fbf7134f660ecd87f0c0b124a07e2ce105befb48`): *"feat(linux-install): implement native Linux installer, launcher integration, and BANYUX icon suite"*
- **Branch Protection Confirmed:** `main` remains untouched at `2fcfd87`; no merge to `main` and no push to remote were performed.
