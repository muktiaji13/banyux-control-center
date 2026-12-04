# Panduan Instalasi & Distribusi Lintas Perangkat — BANYUX Control Center

Dokumen ini menjelaskan cara memasang, menjalankan, mendistribusikan, dan menghapus **BANYUX Control Center** (`org.banyux.ControlCenter` v0.1.0) pada perangkat Linux lain—baik melalui paket `.deb`, penyalinan *release binary* langsung tanpa kompilasi ulang, maupun kompilasi dari *source code*.

> **Aturan Keamanan Eksekusi:** Selalu jalankan `banyux-control-center` sebagai **pengguna desktop biasa** (bukan `root` dan tanpa `sudo`). Aplikasi secara sengaja menolak berjalan dengan `EUID == 0` demi melindungi direktori sesi pengguna, Trash, dan konfigurasi XDG.

---

## Ringkasan Audit Dependensi Lintas Perangkat

Berdasarkan inspeksi langsung simbol ELF (`readelf -d`, `readelf -V`, `ldd`, dan `objdump -T`) terhadap `target/release/banyux-control-center` (`x86_64`, ukuran ~`3,29 MiB`):

### 1. Komponen yang Sudah Menyatu di Dalam Binary (*Statically Linked / Embedded*)
Tidak perlu disalin sebagai file eksternal saat memindahkan *binary*:
- Seluruh *crate* Rust (`sysinfo`, *binding* `gtk4-rs`, parser manifest & mesin SHA-256 FIPS 180-4, pemindai `O_NOFOLLOW`).
- Seluruh **17 ikon vektor SVG** (`resources/icons/*.svg`) dan *fallback* ikon geometris `24×24` bawaan.
- Seluruh **stylesheet GTK4** mode Gelap (`resources/style.css`) dan Terang (`resources/style_light.css`).

### 2. Pustaka Dinamis Wajib Saat Runtime (`DT_NEEDED`)
Binary hanya menautkan **7 pustaka sistem standar**:
- `libgtk-4.so.1` — membutuhkan **GTK >= 4.10** (menggunakan API `GtkFileDialog`).
- `libcairo.so.2`, `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0`.
- `libgcc_s.so.1` (`GCC_3.0`, `GCC_3.3`, `GCC_4.2.0`).
- `libc.so.6` — membutuhkan **GNU `glibc >= 2.34`** (simbol `GLIBC_2.39` bersifat *weak* sehingga tidak menggagalkan pemuatan pada `glibc 2.35–2.38`, dan modul `Task Manager` menggunakan *syscall* kernel `pidfd_open`/`pidfd_send_signal` langsung dengan *fallback* aman ke `kill(pid, SIGTERM)`).

### 3. Plugin Runtime & Layanan Sistem (Tidak Muncul di `ldd`)
| Komponen / Paket Ubuntu | Sifat | Fungsi & Perilaku Jika Tidak Tersedia |
|---|---|---|
| `librsvg2-common` (GTK 4.14/4.16) atau `glycin-loaders` (GTK 4.20+) | **Sangat Direkomendasikan** (Wajib di `.deb`) | Memuat ikon vektor SVG tajam melalui `GdkPixbuf`. Jika absen pada instalasi minimal, aplikasi **tidak crash** dan otomatis menggambar ikon geometris bawaan `24×24` sesuai warna tema. |
| `xdg-desktop-portal` + `xdg-desktop-portal-gtk` (atau `-gnome`/`-kde`) | **Opsional (Direkomendasikan)** | Menampilkan dialog pemilih file/folder native desktop pada **Backup & Recovery**. Jika tidak tersedia, GTK4 menggunakan pemilih file internalnya. |
| `gsettings-desktop-schemas` | **Opsional** | Mendukung deteksi tema otomatis mode **System Default** (`org.gnome.desktop.interface`). Jika absen, aplikasi jatuh kembali dengan aman ke tema **Dark**. |
| `systemd` (`systemctl --user`) | **Opsional** | Mengaktifkan/menonaktifkan *user service* pada **Startup Manager**. Pada sesi non-systemd, unit ditandai `Read-Only` secara transparan. |

### 4. Dependensi Khusus Kompilasi (*Build-Only* — Tidak Diperlukan Pengguna Akhir)
Hanya dibutuhkan saat membangun dari *source code*:
- Paket sistem: `build-essential`, `pkg-config`, `libgtk-4-dev`.
- Toolchain Rust: **`rustc >= 1.85` dan `cargo`** (catatan penting: `Cargo.toml` menetapkan `rust-version = "1.75"`, tetapi resolusi terkunci pada `Cargo.lock` menyertakan pustaka pembantu `indexmap 2.14.2` yang mensyaratkan `rustc >= 1.85` saat menjalankan `--locked`).

### 5. Matriks Kompatibilitas Distro Linux (`x86_64`)

| Distribusi Target | Versi `glibc` & `GTK4` | Kompatibilitas Binary Rilis Ubuntu 24.04 | Catatan |
|---|---|---|---|
| **BANYUX OS / Ubuntu 24.04 LTS** (Desktop & Minimal) | `glibc 2.39`, `GTK 4.14.2` | **Kompatibel Langsung** | Pastikan `libgtk-4-1` dan `librsvg2-common` terpasang pada varian Minimal/Server. |
| **Linux Mint 22.x** (Wilma / Xia) | `glibc 2.39`, `GTK 4.14.2` | **Kompatibel Langsung** | Berbasis Ubuntu 24.04 LTS; berjalan tanpa kompilasi ulang. |
| **Debian 13 (Trixie)** / Ubuntu 24.10+ | `glibc >= 2.40`, `GTK >= 4.16` | **Kompatibel Langsung** | Seluruh simbol `GLIBC_2.34` dan `GTK 4.10` terpenuhi. |
| **Debian 12 (Bookworm)** / Ubuntu 22.04 LTS | `GTK 4.8.3` / `GTK 4.6` | **Tidak Kompatibel** | Versi GTK4 bawaan masih di bawah `4.10` (`gtk_file_dialog_*` belum tersedia). Gunakan distro dengan `GTK >= 4.10`. |
| **Fedora 38+ / Arch Linux / openSUSE Tumbleweed** | `glibc >= 2.37`, `GTK >= 4.10` | **Kompatibel (Raw Binary / Source)** | Pasang paket padanan `gtk4` dan `librsvg2` / `glycin-loaders`. |

---

## Bagian A — Instalasi dari Source Code (Perangkat Baru)

Gunakan metode ini jika Anda ingin mengompilasi sendiri di perangkat baru (misalnya pada arsitektur `aarch64` atau distro non-Debian).

### 1. Pasang Paket Build Sistem

**Ubuntu 24.04 LTS / Linux Mint 22 / Debian 13:**
```bash
sudo apt update
sudo apt install -y build-essential pkg-config libgtk-4-dev librsvg2-common xdg-desktop-portal-gtk gsettings-desktop-schemas curl git
```

**Fedora Workstation (38+):**
```bash
sudo dnf install -y gcc pkgconf-pkg-config gtk4-devel librsvg2 xdg-desktop-portal-gtk gsettings-desktop-schemas curl git
```

**Arch Linux:**
```bash
sudo pacman -S --needed base-devel pkgconf gtk4 librsvg xdg-desktop-portal-gtk gsettings-desktop-schemas curl git
```

### 2. Pasang Toolchain Rust (`rustc >= 1.85`)
Periksa versi Rust terlebih dahulu:
```bash
rustc --version
```
Jika `rustc` belum terpasang atau versinya di bawah `1.85.0` (umum terjadi pada paket `apt` bawaan Ubuntu 24.04), pasang toolchain stabil melalui `rustup`:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
rustc --version
```

### 3. Kompilasi & Verifikasi
Masuk ke direktori proyek `banyux-control-center`:
```bash
cd banyux-control-center

# Opsional: jalankan pengujian unit untuk memastikan lingkungan sehat
cargo test --locked --lib

# Bangun binary release teroptimasi
cargo build --release --locked
```
Binary hasil kompilasi akan tersedia di `./target/release/banyux-control-center`.

### 4. Pasang ke Sistem (Pilih Salah Satu)

#### Opsi 1: Instalasi Sistem (`/usr/local` — untuk semua pengguna di PC tersebut)
```bash
sudo install -Dm755 target/release/banyux-control-center /usr/local/bin/banyux-control-center
sudo install -Dm644 resources/icons/banyux_logo.svg /usr/local/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg
sudo mkdir -p /usr/local/share/applications
sudo sed 's|^Exec=.*|Exec=/usr/local/bin/banyux-control-center|' \
  packaging/debian/banyux-control-center.desktop \
  | sudo tee /usr/local/share/applications/org.banyux.ControlCenter.desktop >/dev/null
sudo chmod 644 /usr/local/share/applications/org.banyux.ControlCenter.desktop
sudo update-desktop-database /usr/local/share/applications 2>/dev/null || true
```

#### Opsi 2: Instalasi Pengguna Lokal (`~/.local` — tanpa `sudo`)
```bash
install -Dm755 target/release/banyux-control-center "$HOME/.local/bin/banyux-control-center"
install -Dm644 resources/icons/banyux_logo.svg "$HOME/.local/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg"
mkdir -p "$HOME/.local/share/applications"
sed "s|^Exec=.*|Exec=$HOME/.local/bin/banyux-control-center|" \
  packaging/debian/banyux-control-center.desktop \
  > "$HOME/.local/share/applications/org.banyux.ControlCenter.desktop"
chmod 644 "$HOME/.local/share/applications/org.banyux.ControlCenter.desktop"
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
```
*(Pastikan `$HOME/.local/bin` sudah masuk ke dalam variabel `$PATH` sesi Anda.)*

---

## Bagian B — Instalasi Tanpa Compile Ulang (Paket `.deb` atau Release Binary)

### Metode 1 (Paling Direkomendasikan): Membangun & Memasang Paket `.deb`

Pada mesin pembangun Ubuntu 24.04 LTS / BANYUX OS, Anda dapat merakit satu file `.deb` siap sebar dari *release binary* menggunakan `dpkg-deb`:

```bash
# Di mesin pembangun (setelah cargo build --release --locked):
cd banyux-control-center
rm -rf pkg-staging
install -Dm755 target/release/banyux-control-center pkg-staging/usr/bin/banyux-control-center
install -Dm644 resources/icons/banyux_logo.svg pkg-staging/usr/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg
install -Dm644 packaging/debian/banyux-control-center.desktop pkg-staging/usr/share/applications/org.banyux.ControlCenter.desktop
install -Dm644 packaging/debian/copyright pkg-staging/usr/share/doc/banyux-control-center/copyright
mkdir -p pkg-staging/DEBIAN
cat << 'EOF' > pkg-staging/DEBIAN/control
Package: banyux-control-center
Version: 0.1.0-1
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Mukutist <banyux-dev@mukutist.my.id>
Depends: libc6 (>= 2.34), libgtk-4-1 (>= 4.10), libcairo2, libglib2.0-0, librsvg2-common
Recommends: xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas
Description: Native GTK4 system management utility for BANYUX OS
 Lightweight native GTK4 desktop utility for hardware diagnostics, process
 management, storage analysis, network monitoring, startup control, system
 care, and selective SHA-256 verified backup/restore.
EOF
dpkg-deb --root-owner-group --build pkg-staging ../banyux-control-center_0.1.0-1_amd64.deb
rm -rf pkg-staging
```

File paket `../banyux-control-center_0.1.0-1_amd64.deb` kini dapat disalin ke perangkat Ubuntu 24.04 LTS, Linux Mint 22, atau Debian 13 mana pun dan dipasang dengan satu perintah (otomatis mengunduh `libgtk-4-1` dan `librsvg2-common` bila belum ada):

```bash
# Di perangkat target:
sudo apt update
sudo apt install -y ./banyux-control-center_0.1.0-1_amd64.deb
```

Jalankan dari menu aplikasi desktop (**BANYUX Control Center**) atau terminal:
```bash
banyux-control-center
```

### Metode 2: Menyalin `target/release/banyux-control-center` Secara Langsung

Jika Anda menyalin file `banyux-control-center` (dan opsional `resources/icons/banyux_logo.svg`) menggunakan flashdisk atau `scp` ke perangkat Linux `x86_64` lain:

#### 1. Pastikan Syarat Kompatibilitas Terpenuhi
Periksa arsitektur CPU (`x86_64`) dan versi `glibc` (`>= 2.34`) di perangkat tujuan:
```bash
uname -m
ldd --version | head -n 1
```

#### 2. Pasang Dependensi Runtime di Perangkat Tujuan
Pada Ubuntu 24.04 LTS / Linux Mint 22 / Debian 13:
```bash
sudo apt update
sudo apt install -y libgtk-4-1 librsvg2-common xdg-desktop-portal-gtk gsettings-desktop-schemas
```

#### 3. Beri Izin Eksekusi & Verifikasi Pustaka Dinamis
```bash
chmod +x ./banyux-control-center
ldd ./banyux-control-center | grep "not found" || echo "Semua pustaka dinamis terpenuhi."
```
*(Jika tidak ada baris `not found`, binary siap dijalankan.)*

#### 4. Pasang Binary & Buat Shortcut Menu Aplikasi (`.desktop`)
Salin binary ke `/usr/local/bin` (atau `~/.local/bin`):
```bash
sudo install -Dm755 ./banyux-control-center /usr/local/bin/banyux-control-center
```
Jika Anda ikut menyalin `banyux_logo.svg`, pasang ikonnya:
```bash
sudo install -Dm644 ./banyux_logo.svg /usr/local/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg
```
Buat berkas launcher `/usr/local/share/applications/org.banyux.ControlCenter.desktop`:
```bash
cat << 'EOF' | sudo tee /usr/local/share/applications/org.banyux.ControlCenter.desktop >/dev/null
[Desktop Entry]
Type=Application
Version=1.0
Name=BANYUX Control Center
GenericName=System Monitor and Control Center
Comment=Lightweight system health, hardware diagnostics, and maintenance center for BANYUX OS
Exec=/usr/local/bin/banyux-control-center
Icon=org.banyux.ControlCenter
Terminal=false
Categories=System;Monitor;Settings;GTK;
Keywords=system;monitor;health;cpu;memory;storage;network;startup;backup;banyux;
StartupNotify=true
StartupWMClass=org.banyux.ControlCenter
EOF
sudo chmod 644 /usr/local/share/applications/org.banyux.ControlCenter.desktop
sudo update-desktop-database /usr/local/share/applications 2>/dev/null || true
```

---

## Bagian C — Prosedur Uninstall yang Aman

Menghapus aplikasi **tidak akan pernah menghapus snapshot cadangan (`banyux-backup-*`)** milik pengguna maupun override autostart sesi Anda.

- **Jika dipasang via paket `.deb`:**
  ```bash
  sudo apt remove -y banyux-control-center
  ```
- **Jika dipasang ke `/usr/local`:**
  ```bash
  sudo rm -f /usr/local/bin/banyux-control-center \
             /usr/local/share/applications/org.banyux.ControlCenter.desktop \
             /usr/local/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg
  sudo update-desktop-database /usr/local/share/applications 2>/dev/null || true
  ```
- **Jika dipasang ke `~/.local`:**
  ```bash
  rm -f "$HOME/.local/bin/banyux-control-center" \
        "$HOME/.local/share/applications/org.banyux.ControlCenter.desktop" \
        "$HOME/.local/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg"
  update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
  ```
- **Opsional — Menghapus hanya file pengaturan aplikasi:**
  ```bash
  rm -rf "${XDG_CONFIG_HOME:-$HOME/.config}/banyux-control-center"
  ```

---

## Bagian D — Perbandingan & Rekomendasi Metode Distribusi

| Metode Distribusi | Kesesuaian Teknis | Kelebihan | Keterbatasan Nyata |
|---|---|---|---|
| **1. Paket `.deb` Native** *(Rekomendasi Utama)* | **Terbaik** untuk BANYUX OS, Ubuntu 24.04 LTS, Linux Mint 22, dan Debian 13+ | Menarik otomatis `libgtk-4-1 (>= 4.10)` & `librsvg2-common`, memasang `.desktop` + ikon dengan rapi, mendukung `apt remove`, dan berjalan tanpa sandbox sehingga seluruh modul sistem berfungsi penuh. | Terikat pada keluarga Debian/Ubuntu dengan `GTK >= 4.10` & `glibc >= 2.34`. |
| **2. Raw Release Binary + `.desktop`** | **Sangat Baik** untuk pengujian cepat, Fedora 38+, Arch Linux, atau instalasi `~/.local` tanpa `sudo` | Hanya menyalin 1 file `3,29 MiB` (seluruh CSS & SVG sudah tertanam di dalam binary). | Pengguna harus memastikan `gtk4` dan `librsvg` sudah terpasang secara manual. |
| **3. AppImage** | **Kurang Direkomendasikan** | Satu file portabel. | Bundling GTK4 + Mesa/EGL + GdkPixbuf loader sering memicu konflik driver GPU host, ketidakcocokan tema/font, atau kegagalan portal dialog file lintas distro. |
| **4. Flatpak** | **Tidak Cocok** untuk aplikasi utilitas sistem ini | Isolasi sandbox tinggi untuk aplikasi dokumen/media biasa. | Namespace sandbox Flatpak menyembunyikan proses host di `/proc` (`Task Manager` tidak melihat proses asli & tidak dapat mengirim `SIGTERM`), membatasi `/sys` & mount poin asli, memutus `systemctl --user` host (`Startup Manager`), serta memisahkan `/tmp` dan `Trash` host (`System Care`). |

**Kesimpulan Rekomendasi:** Gunakan **paket `.deb` native** (dibangun di Ubuntu 24.04 LTS menggunakan `packaging/debian/`) sebagai jalur distribusi utama ke pengguna BANYUX OS / Ubuntu 24.04 LTS / Linux Mint 22, dan sediakan **arsip `tar.gz` berisi *release binary* + skrip instalasi `~/.local`** untuk pengguna Fedora/Arch.

---

## Bagian E — Lokasi Konfigurasi, Data, dan Artefak Runtime

BANYUX Control Center tidak memasang *daemon* latar belakang, tidak membuat *service* sistem otomatis, dan tidak menulis ke direktori sistem. Seluruh berkas yang dapat disentuh selama penggunaan normal adalah:

1. **Konfigurasi Aplikasi (`Settings`):**
   - Path utama: `${XDG_CONFIG_HOME:-~/.config}/banyux-control-center/settings.conf` (izin direktori `0700`, izin berkas `0600`).
   - Cadangan otomatis konfigurasi rusak: `${XDG_CONFIG_HOME:-~/.config}/banyux-control-center/settings.conf.bak` (dibuat secara atomik saat pengguna menekan **Save & Apply** setelah pemulihan konfigurasi korup).
   - *Override* direktori konfigurasi untuk pengujian terisolasi: variabel lingkungan `BANYUX_CONFIG_DIR=/path/absolut`.
   - Aplikasi **tidak pernah** membuat file konfigurasi saat baru dibuka (*startup*); file baru ditulis hanya ketika pengguna mengklik **Save & Apply** atau **Reset to Defaults**.

2. **Snapshot Cadangan & Staging (`Backup & Recovery`):**
   - Bundle snapshot tersimpan di direktori tujuan pilihan pengguna: `<FolderTujuan>/banyux-backup-YYYYMMDD-HHMMSS-NNNN/` yang berisi:
     - `manifest.v1.banyux` — manifes teks UTF-8 bersegel SHA-256 (`BANYUX-BACKUP-MANIFEST-V1`).
     - `payload/` — salinan utuh berkas/direktori biasa tanpa kompresi proprietari (dapat dibuka langsung lewat pengelola berkas Linux standar).
   - Direktori *staging* sementara saat pencadangan berlangsung: `<FolderTujuan>/.banyux-staging-<timestamp>-<pid>-<seq>/` (dihapus otomatis jika dibatalkan atau gagal; hanya diganti nama menjadi `banyux-backup-*` setelah `fsync` penuh berhasil).
   - Direktori *staging* sementara saat pemulihan (*restore*): `<TargetRestore>/.banyux-restore-<timestamp>-<pid>-<seq>/` (dihapus otomatis setelah pemulihan selesai atau dibatalkan).

3. **Konfigurasi Startup Sesi Pengguna (`Startup Manager`):**
   - Override XDG Autostart pengguna: `${XDG_CONFIG_HOME:-~/.config}/autostart/<nama>.desktop` (berkas vendor di `/etc/xdg/autostart` tidak pernah diubah).
   - Layanan `systemd --user`: dikelola melalui `systemctl --user enable/disable` di `${XDG_CONFIG_HOME:-~/.config}/systemd/user/`.

4. **Cakupan Pembersihan Opsional (`System Care`):**
   - Hanya berjalan atas konfirmasi eksplisit pengguna pada kategori milik pengguna saat ini (`UID` aktif): berkas sementara `/tmp` berusia `>= 24 jam` yang tidak sedang dibuka proses, `~/.cache/thumbnails`, cache developer terizinkan (`pip`, `go-build`, `deno`, `npm`, `yarn`, `pnpm`, `matplotlib`) yang tidak sedang aktif, serta `~/.local/share/Trash/{files,info,expunged}`. Symlink dan batas *mount point* (termasuk *bind mount* satu partisi) selalu dilewati demi keamanan data.
