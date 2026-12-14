# Laporan Audit Akhir, Verifikasi Perbaikan & Kesiapan Distribusi Lintas Perangkat: BANYUX Control Center

- **Proyek:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Repository:** `/home/mukti/Projects/SO/banyux-control-center`
- **Branch Aktif:** `feat/stage-0-1-dashboard`
- **Commit Baseline Stage 9:** `d1739e8`
- **Commit Perbaikan Hasil Audit:** `2c2b817` (`fix(audit): resolve Stage 0-9 safety, concurrency, lifecycle, and theme bugs`)
- **Platform Target:** Ubuntu 24.04 LTS / BANYUX OS (`x86_64`, Intel Celeron N4020 dual-core, RAM 8 GB, NVMe SSD + HDD)
- **Tanggal Laporan:** 2026-12-04

---

## 1. Ringkasan Eksekutif

Seluruh implementasi aktual **Stage 0 sampai Stage 9** sudah diaudit baris demi baris tanpa mengasumsikan laporan tahap sebelumnya bebas bug. Audit memeriksa seluruh **41 file source code, test, stylesheet GTK4, aset ikon SVG, dan metadata packaging Debian** di repository, lalu mereproduksi temuan lewat *failing regression test* (`RED`), menerapkan perbaikan minimal yang fokus ke akar masalah (`GREEN`), menjalankan regresi penuh, menguji *smoke test* binary `--release` di mode Dark dan Light, serta memeriksa simbol ELF agar aman dipakai lintas perangkat Linux.

Hasil utama audit:
- Ditemukan, direproduksi, dan diperbaiki **12 temuan nyata (`BUG-01` s/d `BUG-12`)**: **1 Critical**, **10 Important**, dan **1 kelompok Minor telemetri**, tanpa menambah fitur baru dan tanpa mengubah struktur `8 modul inti + 1 halaman Settings`.
- Seluruh kode produksi di `src/**/*.rs` dipastikan lewat *static test assertion* memiliki **0 pemanggilan `.unwrap()` dan 0 pemanggilan `.expect()`**.
- Seluruh pengecekan lulus bersih: `cargo fmt --check` (`0` selisih), `cargo clippy --all-targets -- -D warnings` (`0` peringatan), **83 unit test** (`ok`), **4 integration test** (`ok`), **Xvfb GTK4 lifecycle & 30-siklus navigasi 9 halaman** (`ok`), serta **14 skenario live release smoke test** lintas halaman pada mode `Dark` dan `Light` (`0` crash, `0` peringatan `GtkGizmo`/`CRITICAL`, ukuran release binary `3,29 MiB`).
- Status proyek: **SIAP DIPAKAI HARIAN DAN DIDISTRIBUSIKAN LINTAS PERANGKAT LINUX YANG KOMPATIBEL**.

---

## 2. Cakupan Audit Stage 0-9

Audit dilakukan langsung ke source code aktual dalam tiga domain paralel ditambah verifikasi langsung:

1. **Domain Telemetri, Proses, Penyimpanan & Jaringan (`12` file):**
   `src/system/mod.rs`, `src/system/host.rs`, `src/system/cpu.rs`, `src/system/memory.rs`, `src/system/health.rs`, `src/system/advisories.rs`, `src/system/process.rs`, `src/system/storage.rs`, `src/system/storage_scan.rs`, `src/system/network.rs`, `src/system/network_monitor.rs`, dan `src/utils/format.rs`.
2. **Domain Config, Startup, System Care & Backup/Restore (`4` file engine utama):**
   `src/config.rs`, `src/system/startup.rs`, `src/system/system_care.rs`, dan `src/system/backup_recovery.rs`.
3. **Domain GTK4 Shell, Siklus Hidup Worker/Timer, Tema, Aset & Packaging (`25+` file):**
   `src/main.rs`, `src/app.rs`, `src/lib.rs`, `src/ui/mod.rs`, `src/ui/window.rs`, `src/ui/sidebar.rs`, `src/ui/theme.rs`, `src/ui/icons.rs`, `src/ui/components/*`, seluruh 9 halaman di `src/ui/pages/*`, `resources/style.css`, `resources/style_light.css`, `resources/icons/*.svg`, `packaging/debian/*`, serta `tests/*`.

---

## 3. Daftar Seluruh Temuan Bug

| ID | Keparahan | Modul / File | Ringkasan Masalah | Status |
|---|---|---|---|---|
| `BUG-01` | **Critical** | `src/system/system_care.rs` | *Bind mount* pada partisi yang sama (`st_dev` identik dengan `root_dev`) di bawah `Trash/files`, `/tmp`, atau `~/.cache` tidak dicek ke `/proc/mounts` saat scan maupun penghapusan rekursif. | **Diperbaiki & Diuji** |
| `BUG-02` | **Important** | `src/system/network_monitor.rs` | `decode_proc_ipv6_hex` melakukan *slice* `&hex32[i*2..i*2+2]` pada string non-ASCII sepanjang 32 byte sehingga memicu *panic* batas karakter UTF-8. | **Diperbaiki & Diuji** |
| `BUG-03` | **Important** | `process.rs`, `storage_scan.rs`, `device_health.rs` | Pemanggilan `.expect()` pada `thread::Builder::spawn` (risiko *panic* saat `EAGAIN`) dan 23 `.unwrap()` pada konstruktor `DeviceHealthPage`. | **Diperbaiki & Diuji** |
| `BUG-04` | **Important** | `backup_recovery.rs`, `system_care.rs`, `config.rs`, `startup.rs` | Akhiran garis miring (`/`) di path folder symlink membuat kernel me-resolve target symlink sebelum `lstat` / `open(O_NOFOLLOW)`, ditambah ketidakselarasan cek symlink perantara & UID `Trash/files` antara scan dan cleanup. | **Diperbaiki & Diuji** |
| `BUG-05` | **Important** | `src/system/storage_scan.rs` | Path seperti `//proc` lolos deteksi *pseudo-FS*, `fs::metadata(root)` mengikuti symlink root ke `/proc`, dan traversal folder belum memakai `O_NOFOLLOW` + verifikasi `(st_dev, st_ino)`. | **Diperbaiki & Diuji** |
| `BUG-06` | **Important** | `src/system/process.rs` | *Race condition* sinyal pada `ProcessRefreshWorker` (`cur_ep == 0` menghapus `pending_refresh` milik epoch baru dan ordering `Acquire`/`Release` pada pola Dekker). | **Diperbaiki & Diuji** |
| `BUG-07` | **Important** | `src/system/process.rs` | Nama thread `/proc/<pid>/stat` (`comm`) non-UTF-8 gagal diparse sehingga proses tersembunyi; `terminate_process_sigterm` belum memakai `pidfd` untuk mencegah *PID reuse TOCTOU*; `uid_str_cache` belum dibatasi. | **Diperbaiki & Diuji** |
| `BUG-08` | **Important** | `src/system/startup.rs` | Mengaktifkan override `.desktop` parsial tanpa `Exec=` menimpa atribut kustom user (`Name=`, `X-GNOME-Autostart-Delay=`), `StartupWorker::shutdown` belum memanggil `join()`, aksi paralel bisa bertumpuk, dan unit `ReadOnly` global belum dicegat sebelum `systemctl --user`. | **Diperbaiki & Diuji** |
| `BUG-09` | **Important** | `packaging/debian/control`, `src/ui/icons.rs` | Paket `.deb` belum mencantumkan `librsvg2-common` (diperlukan `GdkPixbuf` GTK 4.14 untuk merender SVG di Ubuntu 24.04 Minimal), dan kegagalan decode SVG sebelumnya jatuh ke tekstur transparan `1×1`. | **Diperbaiki & Diuji** |
| `BUG-10` | **Important** | `storage.rs`, `advisories.rs`, `window.rs` | `collect_mounted_volumes()` belum mengecualikan mount jaringan (`nfs4`, `cifs`, `sshfs`, `fuse.*`) yang berpotensi memblokir `statvfs`, folder APT belum dibatasi iterasinya, dan indikator `"Refreshing…"` di `NetworkMonitor` tertinggal saat pindah halaman dalam keadaan `Paused`. | **Diperbaiki & Diuji** |
| `BUG-11` | **Important** | `style.css`, `style_light.css`, `startup_manager.rs`, `system_care.rs` | Peringatan GTK4 `GtkGizmo min width -2` pada `ProgressBar` 0%, teks gelap tidak terbaca di `textview.sm-source-view` saat tema desktop terang + tema app gelap, salah ketik kelas `"tm-scope-group"`, aturan `:disabled` & warna bar mode Terang belum lengkap, dan `mark_cleanup_dispatch_failed` mematikan indikator scan aktif. | **Diperbaiki & Diuji** |
| `BUG-12` | **Minor** | `network.rs`, `network_monitor.rs`, `cpu.rs`, `memory.rs`, `storage.rs`, `config.rs` | Rute `RTF_REJECT` / mask non-nol di `/proc/net/route`, interface `operstate == down` terpilih sebagai rute default Dashboard, jeda kalibrasi CPU 180 ms terlalu rapat ke batas `sysinfo`, fallback sensor suhu CPU, hitung RAM/Swap saturating, dan gagal-tertutup saat `settings.conf` membesar `> 64 KiB` sebelum `.bak`. | **Diperbaiki & Diuji** |

---

## 4. Detail Akar Masalah dan Perbaikan Tiap Bug

1. **`BUG-01`: Proteksi Bind Mount Satu Partisi pada System Care (`src/system/system_care.rs`)**
   - *Akar Masalah:* Cek batas mount di `walk_subtree_for_scan` dan `clean_pinned_dir_contents` sebelumnya hanya mengandalkan perbandingan `dev != root_dev`. Di Linux, `mount --bind ~/Documents ~/.local/share/Trash/files/mnt_docs` memiliki `st_dev` yang **identik** dengan partisi root sehingga berisiko dimasuki saat pembersihan. Selain itu, objek `OwnedDirStream` (`DIR*`) tertahan selama pemanggilan rekursif.
   - *Perbaikan:* `parse_mount_points(&paths.mounts_file)` sekarang diparse di awal `collect_system_care_snapshot` dan `execute_category_cleanup`, lalu diteruskan ke seluruh scanner kategori, `open_descendant_nofollow`, `open_child_dir_pinned`, dan `clean_pinned_dir_contents`. Setiap `child_path` yang terdaftar sebagai mount point langsung dilewati (`CrossMountSkipped` / `items_skipped += 1`), dan `OwnedDirStream` langsung di-`drop` sebelum rekursi subfolder.

2. **`BUG-02`: Keamanan UTF-8 pada Parser IPv6 Hex (`src/system/network_monitor.rs`)**
   - *Akar Masalah:* `hex32.len() != 32` bernilai `false` untuk string UTF-8 multi-byte yang kebetulan berukuran 32 byte (mis. `16 × "é"`), sehingga `&hex32[0..2]` memotong di tengah kode UTF-8 dan memicu *panic*.
   - *Perbaikan:* Ditambahkan guard `if hex32.len() != 32 || !hex32.is_ascii() { return None; }` sebelum slicing indeks byte.

3. **`BUG-03`: Eliminasi Total `.expect()` / `.unwrap()` di Kode Produksi (`process.rs`, `storage_scan.rs`, `device_health.rs`, `window.rs`)**
   - *Akar Masalah:* `ProcessRefreshWorker::ensure_sender` dan `StorageScanWorker::start_scan` memanggil `.expect(...)` saat membuat thread, dan `DeviceHealthPage::new` memakai `Vec::pop().unwrap()`.
   - *Perbaikan:* Kegagalan *spawn* thread sekarang ditangani aman (`bool` / `scan_id == 0` yang mereset status UI di `window.rs`), konstruktor kartu `DeviceHealthPage` diubah memakai array ukuran tetap `[gtk4::Label; N]` berbasis `std::array::from_fn`, dan test `gtk_lifecycle` memindai seluruh file `src/**/*.rs` untuk menjamin `0` `.unwrap(` dan `0` `.expect(` di luar `#[cfg(test)]`.

4. **`BUG-04`: Normalisasi Trailing Slash terhadap Symlink & Konsistensi Scan/Cleanup (`backup_recovery.rs`, `system_care.rs`, `config.rs`, `startup.rs`)**
   - *Akar Masalah:* Di POSIX/Linux, path berakhiran `/` seperti `"/path/ke/symlink/"` memaksa kernel me-resolve target folder sebelum `lstat` maupun `open(..., O_NOFOLLOW)`. Selain itu, scanner `System Care` belum memeriksa symlink perantara dari *anchor* (`has_symlink_from_anchor`) maupun kepemilikan UID folder `Trash/files`, dan `backup_recovery.rs` belum mengizinkan `$HOME` berbasis `/var/home/<user>` (layout Linux immutable/ostree).
   - *Perbaikan:* Seluruh pintu masuk validasi folder (`clean_safe_abs_dir`, `open_validated_root_with_mounts`, `strip_trailing_slashes_startup`, `strip_trailing_slashes_care`) sekarang memangkas `/` di akhir (kecuali root `"/"`) sebelum `symlink_metadata` atau `open(O_NOFOLLOW)`, menyelaraskan validasi scan dengan cleanup, menyanitasi `abbreviate_path`, serta mengizinkan `/var/home/<user>` bila cocok dengan `$HOME`.

5. **`BUG-05`: Penguatan `O_NOFOLLOW`, Normalisasi Pseudo-FS, dan `fstatfs` Magic pada Storage Analyzer (`src/system/storage_scan.rs`)**
   - *Akar Masalah:* `is_virtual_pseudo_root` mengecek string mentah sehingga `//proc` lolos, `fs::metadata(root)` mengikuti symlink root ke `/proc`, dan pembacaan folder memakai `fs::read_dir` berbasis path.
   - *Perbaikan:* Ditambahkan normalisasi leksikal komponen path, pembukaan folder via `open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, pengecekan *magic number* kernel (`PROC_SUPER_MAGIC`, `SYSFS_MAGIC`, `DEVPTS_SUPER_MAGIC`, `CGROUP2_SUPER_MAGIC`, `BPF_FS_MAGIC`, dll.) memakai `fstatfs`, pembacaan isi folder melalui `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)`, serta verifikasi identitas `(st_dev, st_ino)` di setiap langkah traversal untuk mencegah *TOCTOU directory swap*.

6. **`BUG-06` & `BUG-07`: Sinkronisasi `SeqCst`, Nama Proses Non-UTF-8, dan `pidfd` SIGTERM (`src/system/process.rs`)**
   - *Akar Masalah:* Saat worker bangun pada `cur_ep == 0`, `pending_refresh` terhapus tanpa dieksekusi sehingga berisiko menelan permintaan epoch baru; `/proc/<pid>/stat` dibaca via `read_to_string` yang menolak byte non-UTF-8 di dalam `(<comm>)`; dan pengiriman `SIGTERM` hanya memeriksa ulang `/proc/<pid>/stat` sebelum `libc::kill` (masih menyisakan celah kecil daur ulang PID).
   - *Perbaikan:* Pertukaran sinyal worker dinaikkan ke `Ordering::SeqCst` tanpa menghapus `pending_refresh` saat tidak aktif; parser diubah menjadi `parse_proc_stat_bytes(&[u8])` + `sanitize_display_text`; ukuran `uid_str_cache` dibatasi (`4096`); dan `terminate_process_sigterm` sekarang membuka `SYS_pidfd_open`, mengecek ulang `(uid, starttime)` selagi `pidfd` memegang referensi proses kernel, lalu mengirim sinyal via `SYS_pidfd_send_signal` (dengan fallback ke `libc::kill` di kernel lama).

7. **`BUG-08`: Pelestarian Atribut Override `.desktop`, I/O `O_NOFOLLOW`, dan Join Shutdown pada Startup Manager (`src/system/startup.rs`)**
   - *Akar Masalah:* Saat user mengaktifkan ulang file override parsial di `~/.config/autostart` yang tidak memiliki baris `Exec=`, kode lama menimpanya dengan teks vendor sehingga atribut kustom user (`Name=`, `X-GNOME-Autostart-Delay=`) hilang. Selain itu, `StartupWorker::shutdown` belum memanggil `join()` ke thread aktif, aksi ganda belum ditolak di level worker, dan I/O override belum memakai `O_NOFOLLOW` + `renameat` berbasis file descriptor.
   - *Perbaikan:* Override user yang sudah ada tetap dipertahankan utuh saat `Hidden=` diperbarui (sementara penggabungan `Exec=` vendor tetap ditangani oleh `merge_desktop_override`), pembacaan dan penulisan memakai `O_NOFOLLOW` + `openat`/`renameat`, unit `systemd --user` berstatus `ReadOnly` dicegat sebelum memanggil `systemctl --user`, aksi tumpang-tindih ditolak saat `in_flight_actions > 0`, guard dilepas sebelum callback, dan `shutdown()` menjalankan `join()` penuh.

8. **`BUG-09`: Dependensi `librsvg2-common` & Fallback Ikon Geometris `24×24` (`packaging/debian/control`, `src/ui/icons.rs`)**
   - *Akar Masalah:* GTK 4.14 di Ubuntu 24.04 LTS mendekode aset SVG melalui plugin `GdkPixbuf` dari paket `librsvg2-common`. Di instalasi Ubuntu Minimal yang belum memasang paket ini, semua 17 ikon jatuh ke tekstur transparan `1×1` piksel.
   - *Perbaikan:* `librsvg2-common` ditambahkan ke `Depends:` (serta `xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas` ke `Recommends:`) di `packaging/debian/control`, dan `src/ui/icons.rs` dilengkapi `render_fallback_icon_texture` untuk menggambar ikon geometris tajam `24×24` sesuai warna tema + catatan diagnostik sekali-cetak di `stderr` bila loader SVG sistem tidak tersedia.

9. **`BUG-10`, `BUG-11` & `BUG-12`: Non-Blocking Mount Filter, Konsistensi UI Dark-Light, dan Akurasi Telemetri**
   - *Perbaikan:* `storage.rs` mengecualikan filesystem jaringan/remote (`nfs*`, `cifs`, `smb*`, `sshfs`, `fuse.*` selain FUSE blok local) sebelum `statvfs`; `advisories.rs` membatasi pembacaan `/var/cache/apt/archives` maksimal `512` entri dengan cache TTL `60 detik`; `window.rs` mereset `set_refreshing(false)` saat keluar dari `TaskManager` atau `NetworkMonitor` (termasuk saat `Paused`); `style.css` & `style_light.css` menambahkan `min-width: 0px; margin: 0;` pada `progressbar` (menghilangkan semua peringatan `GtkGizmo min width -2`), menata `textview.sm-source-view text`, `.banyux-canvas checkbutton > check`, tombol `:disabled`, dan warna bar mode Terang; `startup_manager.rs` & `system_care.rs` memakai `modal.downgrade()` + tombol `Escape`; serta `network.rs`, `cpu.rs`, `memory.rs`, dan `config.rs` diperketat di kasus batas telemetri dan `.bak` config.

---

## 5. Catatan Batasan Teknis & Hal yang Sengaja Tidak Diubah

Sesuai aturan audit (tanpa fitur baru dan tanpa perombakan arsitektur besar), batasan berikut didokumentasikan secara terbuka:

1. **Tanpa Polkit / Eksekusi Root (`EUID != 0`):** Pembersihan cache APT sistem (`/var/cache/apt/archives`), pembacaan SMART disk yang memerlukan `CAP_SYS_RAWIO`, dan pengubahan unit `systemd` level sistem sengaja dipertahankan **Read-Only** karena aplikasi berjalan murni di user-space tanpa agen hak tinggi. *(Pembaruan v0.2.0 menambahkan helper Polkit khusus hanya untuk modul System Tuner).*
2. **Batas Minimum GTK 4.10 pada Distro Lama (Debian 12 Bookworm):** Stage 8 & 8.1 menggunakan API modern `gtk4::FileDialog` (`GTK >= 4.10`) untuk pemilihan multi-file/multi-folder non-blocking melalui portal desktop. Menurunkan batas ke GTK 4.8 (Debian 12) butuh penulisan ulang ke API usang `GtkFileChooserNative`, jadi target kompatibilitas ditetapkan pada distro ber-`GTK >= 4.10` (Ubuntu 24.04 LTS, Linux Mint 22, Debian 13+, Fedora 38+, Arch).
3. **Versi Toolchain Rust Saat Build dari Source (`rustc >= 1.85`):** Walaupun kode proyek kompatibel dengan edisi Rust 2021, *lockfile* `Cargo.lock` mengunci dependensi transitif `indexmap 2.14.2` yang butuh `rustc >= 1.85` saat memakai flag `--locked`. Hal ini ditulis jelas di `docs/INSTALL.md` beserta langkah pemasangan `rustup`.
4. **Satu Peringatan Ukuran Minimum `GtkBox` (`884 px` vs `860 px`) pada Pengujian Lebar Sempit Debug:** Saat window dipersempit mendekati lebar minimum `960 px`, satu baris toolbar padat butuh ruang horizontal `24 px` ekstra tetapi tetap dirender utuh tanpa memotong teks atau crash.

---

## 6. Hasil Regresi Seluruh Stage 0-9

Seluruh kontrak fungsional dan keselamatan Stage 0-9 sudah diuji ulang dan terkonfirmasi utuh:
- **Stage 0 (Fondasi & Navigasi):** 8 modul utama + 1 halaman `Settings` terpisah, aplikasi menolak `EUID == 0`, konstruksi halaman *lazy*, dan `0` daemon background.
- **Stage 1 & 2 (Dashboard & Device Health):** Kalibrasi CPU dua-sampel akurat, deteksi model CPU & suhu aman saat sensor absen, perhitungan RAM/Swap `saturating_sub`, kapasitas `/` akurat, dan `HealthThresholds` kustom langsung berlaku.
- **Stage 3 & 3.1 (Task Manager):** Enumerasi `/proc` di background thread menangani nama proses non-UTF-8, sorting & search instan di `ListView` tervirtualisasi, visualisasi RAM bertingkat, serta terminasi `SIGTERM` aman berpenjaga `pidfd`.
- **Stage 4 (Storage Analyzer):** Volume local tampil tanpa risiko gantung pada mount NFS/CIFS/SSHFS, scan hanya berjalan saat diminta user, patuh `O_NOFOLLOW` + `fstatfs` + `(dev, ino)`, dan bisa dibatalkan seketika.
- **Stage 5 (Network Monitor):** Klasifikasi network interface fisik/virtual, evaluasi konektivitas pasif, grafik riwayat RX/TX Cairo responsif saat pindah tema, serta kontrol `Live ON / Paused` dan interval `1s / 2s / 5s` bebas kebocoran status `"Refreshing…"`.
- **Stage 6 (Startup Manager):** Penemuan XDG Autostart, `systemd` user/system, `cron`, dan script sesi akurat; sensor rahasia di preview; override `~/.config/autostart` menjaga atribut kustom user; dan fitur *Restore Default* / *Undo* berjalan atomik.
- **Stage 7 (System Care):** Scan awal murni *read-only*, pasangan `Trash/files` dan `Trash/info` terjaga, file yang sedang aktif/terbuka dikecualikan, serta symlink dan *bind mount* satu partisi terlindungi penuh.
- **Stage 8 & 8.1 (Backup & Recovery: Selektif Multi-Sumber):** Pemilihan satu file, banyak file, satu folder, banyak folder, dan campuran; pencegahan duplikat & dedup tumpang-tindih berbasis keterjangkauan nyata; isolasi tabrakan nama *case-insensitive*; streaming `64 KiB` ke `.banyux-staging-*`; segel SHA-256 `manifest.v1.banyux`; kompatibilitas penuh dengan snapshot Stage 8; dan tiga kebijakan restore non-destruktif (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`).
- **Stage 9 (Settings & Application Configuration):** Sinkronisasi dua arah interval refresh, pergantian tema langsung (`Dark`, `Light`, `System Default`), pemuatan toleran korupsi dengan backup `settings.conf.bak`, dan penyimpanan atomik `O_NOFOLLOW`.

---

## 7. Hasil Pengujian Unit, Integrasi, UI/Xvfb, Linter & Release Build

Semua perintah verifikasi dijalankan langsung terhadap working tree bersih di commit `2c2b817`:

| Pemeriksaan | Perintah | Hasil Aktual |
|---|---|---|
| Format Kode | `cargo fmt -- --check` | **Lulus (`exit 0`, 0 selisih)** |
| Analisis Statis | `cargo clippy --offline --all-targets -- -D warnings` | **Lulus (`exit 0`, 0 peringatan, 0 error)** |
| Unit Tests (Lib) | `cargo test --offline --lib` | **Lulus (`83 passed; 0 failed`)** |
| Integration Tests | `cargo test --offline --test telemetry_integration` | **Lulus (`4 passed; 0 failed`)** |
| GTK4 UI & Lifecycle Tests | `xvfb-run -a cargo test --offline --test gtk_lifecycle` | **Lulus (`exit 0`, mencakup 30 siklus penuh navigasi 9 halaman & audit statis 0 `.unwrap()`/`.expect()`)** |
| Release Build | `cargo build --offline --release` | **Lulus (`exit 0`, ukuran binary `3.444.792 byte` / `3,29 MiB`)** |

---

## 8. Hasil Verifikasi Fungsional Lintas Modul & Smoke Test Release Binary

Pengujian *smoke test* langsung dijalankan memakai `./target/release/banyux-control-center` di bawah virtual display `1280×800` untuk mengecek pembukaan halaman nyata, pemakaian memori RSS, jumlah *file descriptor* (`/proc/<pid>/fd`), jumlah thread, dan penutupan bersih lewat `SIGTERM`:

| Tema | Halaman Awal (`BANYUX_INITIAL_PAGE`) | VmRSS (MiB) | Open FDs | Threads | Peringatan `GtkGizmo` / `CRITICAL` |
|---|---|---:|---:|---:|---:|
| `Dark` | `dashboard` | 148,64 | 26 | 17 | 0 |
| `Dark` | `task-manager` | 153,28 | 27 | 19 | 0 |
| `Dark` | `network-monitor` | 154,12 | 26 | 18 | 0 |
| `Dark` | `startup-manager` | 124,15 | 27 | 19 | 0 |
| `Dark` | `system-care` | 122,87 | 29 | 19 | 0 |
| `Dark` | `backup-recovery` | 150,27 | 26 | 17 | 0 |
| `Dark` | `settings` | 153,27 | 26 | 17 | 0 |
| `Light` | `dashboard` | 144,94 | 26 | 17 | 0 |
| `Light` | `task-manager` | 126,20 | 27 | 18 | 0 |
| `Light` | `network-monitor` | 151,49 | 26 | 18 | 0 |
| `Light` | `startup-manager` | 149,26 | 27 | 18 | 0 |
| `Light` | `system-care` | 122,50 | 29 | 18 | 0 |
| `Light` | `backup-recovery` | 147,70 | 26 | 17 | 0 |
| `Light` | `settings` | 154,25 | 26 | 17 | 0 |

*(Catatan: ~95-110 MiB dari `VmRSS` di bawah Xvfb merupakan pemetaan memori bersama Mesa/LLVMpipe software rasterizer; alokasi heap privat aplikasi sendiri sangat kecil dan jumlah FD stabil di `26-29` tanpa kebocoran.)*

---

## 9. Hasil Verifikasi Tema Dark, Light & System Default

- **Konsistensi Kontras & Keterbacaan:** Penambahan selektor `textview.sm-source-view text`, `.banyux-canvas checkbutton > check`, status `:disabled` pada `sa-open-btn` / `sc-audit-btn` / `br-policy-btn` / `br-row-remove-btn`, serta warna semantik `bar-warning` / `bar-danger` / `tm-mem-bar` di `resources/style_light.css` membuat teks, lencana, kotak centang, modal preview, dan progress bar terbaca jelas di mode **Dark**, **Light**, maupun saat tema aplikasi berbeda dari tema desktop GNOME host.
- **Pergantian Langsung Tanpa Restart:** Pengujian `Dark -> Light -> System Default -> Dark` pada window aktif membuktikan pembaruan instan pada stylesheet, 17 ikon vektor SVG (`LiveIconSlot`), dan kanvas grafik Cairo `Network Monitor` tanpa kebocoran *listener*.

---

## 10. Hasil Audit Dependensi Lintas Perangkat

- **Arsitektur ELF:** 64-bit LSB PIE executable (`x86-64`), ditautkan dinamis ke `/lib64/ld-linux-x86-64.so.2`.
- **`DT_NEEDED` Langsung (7 library):** `libgtk-4.so.1`, `libcairo.so.2`, `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0`, `libgcc_s.so.1`, `libc.so.6`.
- **Batas ABI Minimum:** `GLIBC_2.34` dan `GTK 4.10`.
- **Dependensi Paket Runtime Ubuntu 24.04 LTS / Mint 22 / Debian 13:** `libgtk-4-1 (>= 4.10)` dan `librsvg2-common` (wajib di `packaging/debian/control`), ditambah rekomendasi `xdg-desktop-portal-gtk | xdg-desktop-portal` dan `gsettings-desktop-schemas`.

---

## 11. Ringkasan Panduan Instalasi Lintas Perangkat (`docs/INSTALL.md`)

File panduan lengkap di `docs/INSTALL.md` mencakup:
1. Pemisahan tegas antara komponen yang sudah tertanam di binary, shared library wajib (`DT_NEEDED`), plugin runtime opsional/penting (`librsvg2-common`, portal XDG, skema GSettings, `systemd --user`), dan paket khusus build (`build-essential`, `pkg-config`, `libgtk-4-dev`, `rustup` `rustc >= 1.85`).
2. Matriks kompatibilitas untuk Ubuntu 24.04 LTS, Linux Mint 22, Debian 13, Debian 12 (tidak kompatibel karena `GTK 4.8`), Fedora 38+, dan Arch Linux.
3. Instruksi langkah demi langkah install dari *source code* maupun install langsung tanpa rebuild (paket `.deb` dan menyalin *release binary* ke `/usr/local/bin` atau `~/.local/bin` lengkap dengan `.desktop` dan ikon).
4. Prosedur *uninstall* aman yang menjaga keutuhan folder backup user, serta daftar lengkap lokasi file config dan artefak staging.

---

## 12. Rekomendasi Metode Distribusi

Metode distribusi terbaik untuk **BANYUX Control Center** adalah **Paket `.deb` Native** yang dibuild di Ubuntu 24.04 LTS memakai folder `packaging/debian/`. Metode ini menjamin ketersediaan `libgtk-4-1 (>= 4.10)` dan `librsvg2-common`, mendaftarkan launcher menu desktop standar, dan menjalankan aplikasi **tanpa sandbox** sehingga akses ke `/proc` host, sinyal `SIGTERM`, pembacaan `/sys` & `/proc/mounts`, `systemctl --user`, serta pembersihan `/tmp` dan `Trash` berjalan penuh (berbeda dengan Flatpak yang mengisolasi host, atau AppImage yang rawan konflik library grafis Mesa/GTK4). Untuk distro non-Debian modern (Fedora 38+, Arch Linux), tarball *release binary* + file `.desktop`/ikon atau build dari *source* menjadi pelengkap yang paling rapi.

---

## 13. Status Kesiapan Proyek

Seluruh Stage 0-9 sudah diaudit di level kode aktual, seluruh temuan keamanan, konkurensi, siklus hidup GTK4, tema, dan packaging sudah diperbaiki serta dibuktikan melalui pengujian otomatis dan *live release smoke test*.

**Status Akhir: SIAP DIGUNAKAN HARIAN DAN SIAP DIDISTRIBUSIKAN KE PERANGKAT LINUX LAIN YANG KOMPATIBEL.**