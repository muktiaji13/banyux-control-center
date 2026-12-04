# Laporan Audit Akhir, Verifikasi Perbaikan & Kesiapan Distribusi Lintas Perangkat — BANYUX Control Center

- **Proyek:** BANYUX Control Center (`org.banyux.ControlCenter` v0.1.0, `GPL-3.0-or-later`)
- **Repositori:** `/home/mukti/Projects/SO/banyux-control-center`
- **Branch Aktif:** `feat/stage-0-1-dashboard`
- **Commit Baseline Stage 9:** `d1739e8`
- **Commit Perbaikan Hasil Audit:** `2c2b817` (`fix(audit): resolve Stage 0-9 safety, concurrency, lifecycle, and theme bugs`)
- **Platform Target:** Ubuntu 24.04 LTS / BANYUX OS (`x86_64`, Intel Celeron N4020 dual-core, RAM 8 GB, NVMe SSD + HDD)
- **Tanggal Laporan:** 2026-12-04

---

## 1. Ringkasan Eksekutif

Audit kode menyeluruh (*adversarial line-by-line audit*) telah dilaksanakan terhadap seluruh implementasi aktual **Stage 0 hingga Stage 9** tanpa mengasumsikan laporan tahap sebelumnya sudah bebas cacat. Audit menginspeksi seluruh **41 berkas sumber, pengujian, stylesheet GTK4, aset ikon SVG, dan metadata pemaketan Debian** di repositori, diikuti reproduksi berbasis *failing regression test* (`RED`), penerapan perbaikan minimal yang terarah (`GREEN`), pengujian regresi penuh, *smoke test* *binary* `--release` pada mode Gelap dan Terang, serta audit simbol ELF untuk distribusi lintas perangkat Linux.

Hasil utama audit:
- Ditemukan, direproduksi, dan diperbaiki **12 temuan nyata (`BUG-01` s/d `BUG-12`)**: **1 Critical**, **10 Important**, dan **1 kelompok Minor telemetri**, tanpa menambah fitur baru dan tanpa mengubah arsitektur `8 modul inti + 1 halaman Settings`.
- Seluruh kode produksi di `src/**/*.rs` kini terbukti melalui *static test assertion* memiliki **0 pemanggilan `.unwrap()` dan 0 pemanggilan `.expect()`**.
- Seluruh rangkaian verifikasi lulus bersih: `cargo fmt --check` (`0` selisih), `cargo clippy --all-targets -- -D warnings` (`0` peringatan), **83 unit test** (`ok`), **4 integration test** (`ok`), **Xvfb GTK4 lifecycle & 30-siklus navigasi 9 halaman** (`ok`), serta **14 skenario live release smoke test** lintas halaman pada mode `Dark` dan `Light` (`0` crash, `0` peringatan `GtkGizmo`/`CRITICAL`, ukuran *release binary* `3,29 MiB`).
- Proyek dinyatakan **SIAP DIGUNAKAN HARIAN DAN SIAP DIDISTRIBUSIKAN LINTAS PERANGKAT LINUX YANG KOMPATIBEL**.

---

## 2. Cakupan Audit Stage 0–9

Audit dilakukan langsung pada kode sumber aktual yang terbagi dalam tiga domain pemeriksaan paralel ditambah verifikasi langsung:

1. **Domain Telemetri, Proses, Penyimpanan & Jaringan (`12` berkas):**
   `src/system/mod.rs`, `src/system/host.rs`, `src/system/cpu.rs`, `src/system/memory.rs`, `src/system/health.rs`, `src/system/advisories.rs`, `src/system/process.rs`, `src/system/storage.rs`, `src/system/storage_scan.rs`, `src/system/network.rs`, `src/system/network_monitor.rs`, dan `src/utils/format.rs`.
2. **Domain Konfigurasi, Startup, System Care & Backup/Restore (`4` berkas mesin utama):**
   `src/config.rs`, `src/system/startup.rs`, `src/system/system_care.rs`, dan `src/system/backup_recovery.rs`.
3. **Domain GTK4 Shell, Siklus Hidup Worker/Timer, Tema, Aset & Pemaketan (`25+` berkas):**
   `src/main.rs`, `src/app.rs`, `src/lib.rs`, `src/ui/mod.rs`, `src/ui/window.rs`, `src/ui/sidebar.rs`, `src/ui/theme.rs`, `src/ui/icons.rs`, `src/ui/components/*`, seluruh 9 halaman di `src/ui/pages/*`, `resources/style.css`, `resources/style_light.css`, `resources/icons/*.svg`, `packaging/debian/*`, serta `tests/*`.

---

## 3. Daftar Seluruh Temuan Bug

| ID | Keparahan | Modul / Berkas | Ringkasan Masalah | Status |
|---|---|---|---|---|
| `BUG-01` | **Critical** | `src/system/system_care.rs` | *Bind mount* pada partisi yang sama (`st_dev` identik dengan `root_dev`) di bawah `Trash/files`, `/tmp`, atau `~/.cache` tidak diperiksa terhadap `/proc/mounts` saat pemindaian maupun penghapusan rekursif. | **Diperbaiki & Diuji** |
| `BUG-02` | **Important** | `src/system/network_monitor.rs` | `decode_proc_ipv6_hex` melakukan *slice* `&hex32[i*2..i*2+2]` pada string non-ASCII sepanjang 32 byte sehingga memicu *panic* batas karakter UTF-8. | **Diperbaiki & Diuji** |
| `BUG-03` | **Important** | `process.rs`, `storage_scan.rs`, `device_health.rs` | Pemanggilan `.expect()` pada `thread::Builder::spawn` (risiko *panic* saat `EAGAIN`) dan 23 `.unwrap()` pada konstruktor `DeviceHealthPage`. | **Diperbaiki & Diuji** |
| `BUG-04` | **Important** | `backup_recovery.rs`, `system_care.rs`, `config.rs`, `startup.rs` | Akhiran garis miring (`/`) pada path direktori symlink membuat kernel me-resolve target symlink sebelum `lstat` / `open(O_NOFOLLOW)`, serta ketidakselarasan pemeriksaan symlink perantara & UID `Trash/files` antara scan dan cleanup. | **Diperbaiki & Diuji** |
| `BUG-05` | **Important** | `src/system/storage_scan.rs` | Path seperti `//proc` melewati deteksi *pseudo-FS*, `fs::metadata(root)` mengikuti symlink root ke `/proc`, dan traversal direktori belum memakai `O_NOFOLLOW` + verifikasi `(st_dev, st_ino)`. | **Diperbaiki & Diuji** |
| `BUG-06` | **Important** | `src/system/process.rs` | *Race condition* sinyal pada `ProcessRefreshWorker` (`cur_ep == 0` menghapus `pending_refresh` milik epoch baru dan urutan memori `Acquire`/`Release` pada pola Dekker). | **Diperbaiki & Diuji** |
| `BUG-07` | **Important** | `src/system/process.rs` | Nama thread `/proc/<pid>/stat` (`comm`) non-UTF-8 gagal diparse sehingga proses tersembunyi; `terminate_process_sigterm` belum memakai `pidfd` untuk mencegah daur ulang PID (*PID reuse TOCTOU*); `uid_str_cache` belum dibatasi. | **Diperbaiki & Diuji** |
| `BUG-08` | **Important** | `src/system/startup.rs` | Mengaktifkan override `.desktop` parsial tanpa `Exec=` menimpa atribut kustom pengguna (`Name=`, `X-GNOME-Autostart-Delay=`), `StartupWorker::shutdown` belum melakukan `join()`, aksi paralel dapat bertumpuk, dan unit `ReadOnly` global belum dicegat sebelum `systemctl --user`. | **Diperbaiki & Diuji** |
| `BUG-09` | **Important** | `packaging/debian/control`, `src/ui/icons.rs` | Paket `.deb` belum mencantumkan `librsvg2-common` (diperlukan `GdkPixbuf` GTK 4.14 untuk merender SVG di Ubuntu 24.04 Minimal), dan kegagalan decode SVG sebelumnya menghasilkan tekstur transparan `1×1` tak terlihat. | **Diperbaiki & Diuji** |
| `BUG-10` | **Important** | `storage.rs`, `advisories.rs`, `window.rs` | `collect_mounted_volumes()` belum mengecualikan mount jaringan (`nfs4`, `cifs`, `sshfs`, `fuse.*`) yang berpotensi memblokir `statvfs`, direktori APT belum dibatasi iterasinya, dan indikator `"Refreshing…"` di `NetworkMonitor` tertinggal saat berpindah halaman dalam keadaan `Paused`. | **Diperbaiki & Diuji** |
| `BUG-11` | **Important** | `style.css`, `style_light.css`, `startup_manager.rs`, `system_care.rs` | Peringatan GTK4 `GtkGizmo min width -2` pada `ProgressBar` 0%, teks gelap tak terbaca pada `textview.sm-source-view` saat tema desktop terang + tema aplikasi gelap, kelas salah ketik `"tm-scope-group"`, aturan `:disabled` & warna bar mode Terang belum lengkap, serta `mark_cleanup_dispatch_failed` mematikan indikator scan aktif. | **Diperbaiki & Diuji** |
| `BUG-12` | **Minor** | `network.rs`, `network_monitor.rs`, `cpu.rs`, `memory.rs`, `storage.rs`, `config.rs` | Rute `RTF_REJECT` / mask non-nol di `/proc/net/route`, antarmuka `operstate == down` terpilih sebagai rute default Dashboard, jeda kalibrasi CPU 180 ms rapat ke batas `sysinfo`, fallback sensor suhu CPU, penghitungan RAM/Swap saturating, dan gagal-tertutup saat `settings.conf` membesar `> 64 KiB` sebelum `.bak`. | **Diperbaiki & Diuji** |

---

## 4. Detail Akar Masalah dan Perbaikan Tiap Bug

1. **`BUG-01` — Proteksi Bind Mount Satu Partisi pada System Care (`src/system/system_care.rs`):**
   - *Akar Masalah:* Pemeriksaan batas mount di `walk_subtree_for_scan` dan `clean_pinned_dir_contents` sebelumnya mengandalkan perbandingan `dev != root_dev`. Pada Linux, `mount --bind ~/Documents ~/.local/share/Trash/files/mnt_docs` memiliki `st_dev` yang **identik** dengan partisi root sehingga berisiko dimasuki saat pembersihan. Selain itu, objek `OwnedDirStream` (`DIR*`) tertahan selama pemanggilan rekursif.
   - *Perbaikan:* `parse_mount_points(&paths.mounts_file)` kini diparse pada awal `collect_system_care_snapshot` dan `execute_category_cleanup`, lalu diteruskan ke seluruh pemindai kategori, `open_descendant_nofollow`, `open_child_dir_pinned`, dan `clean_pinned_dir_contents`. Setiap `child_path` yang terdaftar sebagai titik mount langsung dilewati (`CrossMountSkipped` / `items_skipped += 1`), dan `OwnedDirStream` langsung di-`drop` sebelum rekursi subdirektori.

2. **`BUG-02` — Keamanan UTF-8 pada Parser IPv6 Hex (`src/system/network_monitor.rs`):**
   - *Akar Masalah:* `hex32.len() != 32` bernilai `false` untuk string UTF-8 multi-byte yang kebetulan berukuran 32 byte (mis. `16 × "é"`), sehingga `&hex32[0..2]` memotong di tengah kode UTF-8 dan memicu *panic*.
   - *Perbaikan:* Ditambahkan penjaga `if hex32.len() != 32 || !hex32.is_ascii() { return None; }` sebelum pemotongan indeks byte.

3. **`BUG-03` — Eliminasi Total `.expect()` / `.unwrap()` di Kode Produksi (`process.rs`, `storage_scan.rs`, `device_health.rs`, `window.rs`):**
   - *Akar Masalah:* `ProcessRefreshWorker::ensure_sender` dan `StorageScanWorker::start_scan` memanggil `.expect(...)` saat membuat thread, dan `DeviceHealthPage::new` menggunakan `Vec::pop().unwrap()`.
   - *Perbaikan:* Kegagalan *spawn* thread kini ditangani secara *graceful* (`bool` / `scan_id == 0` yang mereset status UI di `window.rs`), konstruktor kartu `DeviceHealthPage` diubah memakai konstanta generik `[gtk4::Label; N]` berbasis `std::array::from_fn`, dan tes `gtk_lifecycle` kini memindai seluruh berkas `src/**/*.rs` untuk menjamin `0` `.unwrap(` dan `0` `.expect(` di luar `#[cfg(test)]`.

4. **`BUG-04` — Normalisasi Trailing Slash terhadap Symlink & Konsistensi Scan/Cleanup (`backup_recovery.rs`, `system_care.rs`, `config.rs`, `startup.rs`):**
   - *Akar Masalah:* Di POSIX/Linux, path berakhiran `/` seperti `"/path/ke/symlink/"` memaksa kernel me-resolve target direktori sebelum `lstat` maupun `open(..., O_NOFOLLOW)`. Selain itu, pemindai `System Care` belum memeriksa symlink perantara dari *anchor* (`has_symlink_from_anchor`) maupun kepemilikan UID direktori `Trash/files`, dan `backup_recovery.rs` belum mengizinkan `$HOME` berbasis `/var/home/<user>` (layout Linux immutable/ostree).
   - *Perbaikan:* Seluruh pintu masuk validasi direktori (`clean_safe_abs_dir`, `open_validated_root_with_mounts`, `strip_trailing_slashes_startup`, `strip_trailing_slashes_care`) kini memangkas `/` di akhir (kecuali root `"/"`) sebelum `symlink_metadata` atau `open(O_NOFOLLOW)`, menyelaraskan validasi scan dengan cleanup, menyanitasi `abbreviate_path`, serta mengizinkan `/var/home/<user>` bila cocok dengan `$HOME`.

5. **`BUG-05` — Penguatan `O_NOFOLLOW`, Normalisasi Pseudo-FS, dan `fstatfs` Magic pada Storage Analyzer (`src/system/storage_scan.rs`):**
   - *Akar Masalah:* `is_virtual_pseudo_root` memeriksa string mentah sehingga `//proc` lolos, `fs::metadata(root)` mengikuti symlink root ke `/proc`, dan pembacaan direktori menggunakan `fs::read_dir` berbasis path.
   - *Perbaikan:* Ditambahkan normalisasi leksikal komponen path, pembukaan direktori via `open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, pemeriksaan *magic number* kernel (`PROC_SUPER_MAGIC`, `SYSFS_MAGIC`, `DEVPTS_SUPER_MAGIC`, `CGROUP2_SUPER_MAGIC`, `BPF_FS_MAGIC`, dll.) menggunakan `fstatfs`, pembacaan isi direktori melalui `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)`, serta verifikasi identitas `(st_dev, st_ino)` pada setiap langkah traversal untuk mencegah *TOCTOU directory swap*.

6. **`BUG-06` & `BUG-07` — Sinkronisasi `SeqCst`, Nama Proses Non-UTF-8, dan `pidfd` SIGTERM (`src/system/process.rs`):**
   - *Akar Masalah:* Saat worker bangun pada `cur_ep == 0`, `pending_refresh` dihapus tanpa eksekusi sehingga berisiko menelan permintaan epoch baru; `/proc/<pid>/stat` dibaca via `read_to_string` yang menolak byte non-UTF-8 di dalam `(<comm>)`; dan pengiriman `SIGTERM` hanya memeriksa ulang `/proc/<pid>/stat` sebelum `libc::kill` (masih menyisakan jendela kecil daur ulang PID).
   - *Perbaikan:* Pertukaran sinyal worker ditingkatkan ke `Ordering::SeqCst` tanpa menghapus `pending_refresh` saat tidak aktif; parser diubah menjadi `parse_proc_stat_bytes(&[u8])` + `sanitize_display_text`; ukuran `uid_str_cache` dibatasi (`4096`); dan `terminate_process_sigterm` kini membuka `SYS_pidfd_open`, memverifikasi ulang `(uid, starttime)` selagi `pidfd` menahan referensi proses kernel, lalu mengirim sinyal via `SYS_pidfd_send_signal` (dengan *fallback* aman ke `libc::kill` pada kernel lama).

7. **`BUG-08` — Pelestarian Atribut Override `.desktop`, I/O `O_NOFOLLOW`, dan Join Shutdown pada Startup Manager (`src/system/startup.rs`):**
   - *Akar Masalah:* Saat pengguna mengaktifkan kembali berkas override parsial di `~/.config/autostart` yang tidak memiliki baris `Exec=`, kode lama menggantinya dengan teks vendor sehingga menghapus penyesuaian pengguna (`Name=`, `X-GNOME-Autostart-Delay=`). Selain itu, `StartupWorker::shutdown` belum melakukan `join()` atas thread aktif, aksi ganda belum ditolak di level worker, dan I/O override belum memakai `O_NOFOLLOW` + `renameat` berbasis deskriptor.
   - *Perbaikan:* Override pengguna yang sudah ada kini dipertahankan utuh saat `Hidden=` diperbarui (sementara penggabungan `Exec=` vendor tetap ditangani oleh `merge_desktop_override`), pembacaan/penulisan memakai `O_NOFOLLOW` + `openat`/`renameat`, unit `systemd --user` berstatus `ReadOnly` dicegat sebelum memanggil `systemctl --user`, aksi tumpang-tindih ditolak ketika `in_flight_actions > 0`, penjaga dilepas sebelum callback, dan `shutdown()` melakukan `join()` penuh.

8. **`BUG-09` — Dependensi `librsvg2-common` & Fallback Ikon Geometris 24×24 (`packaging/debian/control`, `src/ui/icons.rs`):**
   - *Akar Masalah:* GTK 4.14 pada Ubuntu 24.04 LTS mendekode aset SVG melalui plugin `GdkPixbuf` dari paket `librsvg2-common`. Pada instalasi Ubuntu Minimal yang belum memasang paket tersebut, seluruh 17 ikon sebelumnya jatuh ke tekstur transparan `1×1` piksel.
   - *Perbaikan:* `librsvg2-common` ditambahkan ke `Depends:` (serta `xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas` ke `Recommends:`) di `packaging/debian/control`, dan `src/ui/icons.rs` dilengkapi `render_fallback_icon_texture` yang menggambar ikon geometris tajam `24×24` berwarna sesuai tema + catatan diagnostik sekali-cetak di `stderr` apabila loader SVG sistem tidak tersedia.

9. **`BUG-10`, `BUG-11` & `BUG-12` — Non-Blocking Mount Filter, Konsistensi UI/Tema Dark-Light, dan Akurasi Telemetri:**
   - *Perbaikan:* `storage.rs` kini mengecualikan filesystem jaringan/remote (`nfs*`, `cifs`, `smb*`, `sshfs`, `fuse.*` selain FUSE blok lokal) sebelum `statvfs`; `advisories.rs` membatasi pembacaan `/var/cache/apt/archives` maksimal `512` entri dengan cache TTL `60 detik`; `window.rs` mereset `set_refreshing(false)` saat keluar dari `TaskManager` atau `NetworkMonitor` (termasuk saat `Paused`); `style.css` & `style_light.css` menambahkan `min-width: 0px; margin: 0;` pada `progressbar` (menghilangkan seluruh peringatan `GtkGizmo min width -2`), menata `textview.sm-source-view text`, `.banyux-canvas checkbutton > check`, tombol `:disabled`, dan warna bar mode Terang; `startup_manager.rs` & `system_care.rs` menggunakan `modal.downgrade()` + tombol `Escape`; serta `network.rs`, `cpu.rs`, `memory.rs`, dan `config.rs` diperketat pada kasus batas telemetri dan `.bak` konfigurasi.

---

## 5. Catatan Batasan Teknis & Hal yang Sengaja Tidak Diubah

Sesuai aturan audit (tanpa fitur baru dan tanpa perombakan arsitektur besar), hal-hal berikut didokumentasikan secara transparan sebagai batasan desain yang disengaja:

1. **Tanpa Polkit / Eksekusi Root (`EUID != 0`):** Pembersihan cache APT sistem (`/var/cache/apt/archives`), pembacaan SMART disk yang memerlukan `CAP_SYS_RAWIO`, dan pengubahan unit `systemd` level sistem sengaja dipertahankan **Read-Only** karena aplikasi dirancang berjalan murni di ruang pengguna tanpa agen hak tinggi.
2. **Batas Minimum GTK 4.10 pada Distro Lama (Debian 12 Bookworm):** Stage 8 & 8.1 menggunakan API modern `gtk4::FileDialog` (`GTK >= 4.10`) untuk pemilihan multi-file/multi-folder non-blocking melalui portal desktop. Menurunkan batas ke GTK 4.8 (Debian 12) akan membutuhkan penulisan ulang ke API usang `GtkFileChooserNative`, sehingga kompatibilitas ditetapkan secara jujur pada distro ber-`GTK >= 4.10` (Ubuntu 24.04 LTS, Linux Mint 22, Debian 13+, Fedora 38+, Arch).
3. **Versi Toolchain Rust Saat Build dari Source (`rustc >= 1.85`):** Walaupun kode proyek kompatibel dengan edisi Rust 2021, *lockfile* `Cargo.lock` mengunci dependensi transitif `indexmap 2.14.2` yang membutuhkan `rustc >= 1.85` ketika menggunakan flag `--locked`. Hal ini didokumentasikan secara jelas di `docs/INSTALL.md` beserta langkah pemasangan `rustup`.
4. **Satu Peringatan Ukuran Minimum `GtkBox` (884 px vs 860 px) pada Pengujian Lebar Sempit Debug:** Saat jendela dipersempit mendekati lebar minimum `960 px`, satu baris toolbar padat memerlukan ruang horizontal `24 px` ekstra namun tetap dirender utuh tanpa memotong teks atau memicu *crash*.

---

## 6. Hasil Regresi Seluruh Stage 0–9

Seluruh kontrak fungsional dan keselamatan Stage 0–9 telah diuji ulang dan terkonfirmasi utuh:
- **Stage 0 (Fondasi & Navigasi):** 8 modul utama + 1 halaman `Settings` terpisah, aplikasi menolak `EUID == 0`, konstruksi halaman *lazy*, dan 0 *daemon* latar belakang.
- **Stage 1 & 2 (Dashboard & Device Health):** Kalibrasi CPU dua-sampel akurat, deteksi model CPU & suhu aman terhadap ketiadaan sensor, perhitungan RAM/Swap `saturating_sub`, kapasitas `/` akurat, dan `HealthThresholds` kustom diterapkan secara langsung.
- **Stage 3 & 3.1 (Task Manager):** Enumerasi `/proc` di thread latar belakang menangani nama proses non-UTF-8, pengurutan & pencarian instan pada `ListView` tervirtualisasi, visualisasi RAM bertingkat, serta penghentian `SIGTERM` aman berpenjaga `pidfd`.
- **Stage 4 (Storage Analyzer):** Volume lokal ditampilkan tanpa risiko gantung pada mount NFS/CIFS/SSHFS, pemindaian hanya berjalan saat diminta pengguna, patuh `O_NOFOLLOW` + `fstatfs` + `(dev, ino)`, dan dapat dibatalkan seketika.
- **Stage 5 (Network Monitor):** Klasifikasi antarmuka fisik/virtual, penilaian konektivitas pasif yang jujur, grafik riwayat RX/TX Cairo responsif terhadap pergantian tema, serta kontrol `Live ON / Paused` dan interval `1s / 2s / 5s` bebas kebocoran status `"Refreshing…"`.
- **Stage 6 (Startup Manager):** Penemuan XDG Autostart, `systemd` user/system, `cron`, dan skrip sesi akurat; penyensoran rahasia pada pratinjau; override `~/.config/autostart` mempertahankan atribut kustom pengguna; dan fitur *Restore Default* / *Undo* bekerja atomik.
- **Stage 7 (System Care):** Pemindaian awal murni *read-only*, pasangan `Trash/files` dan `Trash/info` terjaga, berkas aktif/terbuka dikecualikan, serta symlink dan *bind mount* satu partisi terlindungi penuh.
- **Stage 8 & 8.1 (Backup & Recovery — Selektif Multi-Sumber):** Pemilihan file tunggal, banyak file, folder tunggal, banyak folder, dan campuran; pencegahan duplikat & dedup tumpang-tindih berbasis keterjangkauan nyata; isolasi tabrakan nama *case-insensitive*; streaming `64 KiB` ke `.banyux-staging-*`; segel SHA-256 `manifest.v1.banyux`; kompatibilitas mundur penuh dengan snapshot Stage 8; dan tiga kebijakan pemulihan non-destruktif (`SkipExisting`, `RestoreOnlyMissing`, `RestoreIntoNewDirectory`).
- **Stage 9 (Settings & Application Configuration):** Sinkronisasi dua arah interval refresh, pergantian tema langsung (`Dark`, `Light`, `System Default`), pemuatan toleran korupsi dengan pencadangan `settings.conf.bak`, dan penyimpanan atomik `O_NOFOLLOW`.

---

## 7. Hasil Pengujian Unit, Integrasi, UI/Xvfb, Linter & Release Build

Seluruh perintah verifikasi dijalankan langsung terhadap pohon kerja bersih pada `2c2b817`:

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

Pengujian *smoke test* langsung dijalankan menggunakan `./target/release/banyux-control-center` di bawah server grafis virtual `1280×800` untuk menguji pembukaan halaman nyata, konsumsi memori RSS, jumlah *file descriptor* (`/proc/<pid>/fd`), jumlah thread, dan penghentian bersih `SIGTERM`:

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

*(Catatan: ~95–110 MiB dari `VmRSS` di bawah Xvfb merupakan pemetaan memori bersama Mesa/LLVMpipe software rasterizer; alokasi heap privat aplikasi sendiri sangat ringan dan jumlah FD stabil di `26–29` tanpa kebocoran.)*

---

## 9. Hasil Verifikasi Tema Dark, Light & System Default

- **Konsistensi Kontras & Keterbacaan:** Penambahan selektor `textview.sm-source-view text`, `.banyux-canvas checkbutton > check`, status `:disabled` pada `sa-open-btn` / `sc-audit-btn` / `br-policy-btn` / `br-row-remove-btn`, serta warna semantik `bar-warning` / `bar-danger` / `tm-mem-bar` di `resources/style_light.css` memastikan seluruh teks, lencana, kotak centang, modal pratinjau, dan bar progres terbaca jelas baik di mode **Dark**, **Light**, maupun ketika tema aplikasi berbeda dari tema desktop GNOME host.
- **Pergantian Langsung Tanpa Restart:** Pengujian `Dark -> Light -> System Default -> Dark` pada jendela aktif memverifikasi pembaruan instan pada stylesheet, 17 ikon vektor SVG (`LiveIconSlot`), dan kanvas grafik Cairo `Network Monitor` tanpa kebocoran *listener*.

---

## 10. Hasil Audit Dependensi Lintas Perangkat

- **Arsitektur ELF:** 64-bit LSB PIE executable (`x86-64`), ditautkan dinamis ke `/lib64/ld-linux-x86-64.so.2`.
- **`DT_NEEDED` Langsung (7 pustaka):** `libgtk-4.so.1`, `libcairo.so.2`, `libgio-2.0.so.0`, `libgobject-2.0.so.0`, `libglib-2.0.so.0`, `libgcc_s.so.1`, `libc.so.6`.
- **Batas ABI Minimum:** `GLIBC_2.34` dan `GTK 4.10`.
- **Dependensi Paket Runtime Ubuntu 24.04 LTS / Mint 22 / Debian 13:** `libgtk-4-1 (>= 4.10)` dan `librsvg2-common` (wajib di `packaging/debian/control`), ditambah rekomendasi `xdg-desktop-portal-gtk | xdg-desktop-portal` dan `gsettings-desktop-schemas`.

---

## 11. Ringkasan Panduan Instalasi Lintas Perangkat (`docs/INSTALL.md`)

Berkas panduan lengkap telah disusun di `docs/INSTALL.md` mencakup:
1. Pemisahan tegas antara komponen yang sudah tertanam di binary, pustaka dinamis wajib (`DT_NEEDED`), plugin runtime opsional/penting (`librsvg2-common`, portal XDG, skema GSettings, `systemd --user`), dan paket khusus kompilasi (`build-essential`, `pkg-config`, `libgtk-4-dev`, `rustup` `rustc >= 1.85`).
2. Matriks kompatibilitas jujur untuk Ubuntu 24.04 LTS, Linux Mint 22, Debian 13, Debian 12 (tidak kompatibel karena `GTK 4.8`), Fedora 38+, dan Arch Linux.
3. Instruksi langkah demi langkah instalasi dari *source code* maupun instalasi tanpa kompilasi ulang (paket `.deb` dan penyalinan *release binary* ke `/usr/local/bin` atau `~/.local/bin` lengkap dengan `.desktop` dan ikon).
4. Prosedur *uninstall* aman yang menjaga keutuhan folder backup pengguna, serta dokumentasi lengkap seluruh lokasi berkas konfigurasi dan artefak staging.

---

## 12. Rekomendasi Metode Distribusi

Metode distribusi terbaik untuk **BANYUX Control Center** adalah **Paket `.deb` Native** yang dibangun pada Ubuntu 24.04 LTS menggunakan direktori `packaging/debian/`. Metode ini menjamin ketersediaan `libgtk-4-1 (>= 4.10)` dan `librsvg2-common`, mendaftarkan peluncur menu desktop secara standar, dan menjalankan aplikasi **tanpa sandbox** sehingga visibilitas `/proc` host, sinyal `SIGTERM`, inspeksi `/sys` & `/proc/mounts`, `systemctl --user`, serta pembersihan `/tmp` dan `Trash` berfungsi 100% akurat (berbeda dengan Flatpak yang memutus akses host tersebut, atau AppImage yang rawan konflik pustaka grafis Mesa/GTK4). Untuk distro non-Debian modern (Fedora 38+, Arch Linux), distribusi berupa *tarball release binary* + berkas `.desktop`/ikon atau kompilasi *source* adalah pelengkap paling bersih.

---

## 13. Status Kesiapan Proyek

Seluruh Stage 0–9 telah diaudit pada level kode aktual, seluruh temuan keamanan, konkurensi, siklus hidup GTK4, tema, dan pemaketan telah diperbaiki serta dibuktikan melalui pengujian otomatis dan *live release smoke test*.

**Status Akhir: SIAP DIGUNAKAN HARIAN DAN SIAP DIDISTRIBUSIKAN KE PERANGKAT LINUX LAIN YANG KOMPATIBEL.**
