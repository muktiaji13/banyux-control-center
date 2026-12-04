// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const REQUIRED_ICON_SIZES: [u32; 8] = [16, 24, 32, 48, 64, 128, 256, 512];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn find_prebuilt_binary() -> PathBuf {
    let release = repo_root().join("target/release/banyux-control-center");
    if release.is_file() {
        return release;
    }
    let debug = repo_root().join("target/debug/banyux-control-center");
    if debug.is_file() {
        return debug;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_banyux-control-center"))
}

fn parse_desktop_key<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    content
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
}

#[test]
fn complete_linux_install_desktop_registration_reinstall_and_safe_uninstall_workflow() {
    let root = repo_root();
    let install_script = root.join("scripts/install.sh");
    let uninstall_script = root.join("scripts/uninstall.sh");
    let deb_script = root.join("scripts/build-deb.sh");

    assert!(install_script.is_file(), "scripts/install.sh must exist");
    assert!(
        uninstall_script.is_file(),
        "scripts/uninstall.sh must exist"
    );
    assert!(deb_script.is_file(), "scripts/build-deb.sh must exist");

    let sandbox = std::env::temp_dir().join(format!("banyux_install_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);
    let prefix = sandbox.join("usr");
    let user_cfg_home = sandbox.join("xdg_config");
    let user_backup_dir = sandbox.join("PersonalBackups/banyux-backup-20261204-120000-0001");
    let unrelated_file = prefix.join("share/applications/org.example.Unrelated.desktop");

    fs::create_dir_all(prefix.join("share/applications")).unwrap();
    fs::create_dir_all(prefix.join("share/icons/hicolor")).unwrap();
    if Path::new("/usr/share/icons/hicolor/index.theme").is_file() {
        fs::copy(
            "/usr/share/icons/hicolor/index.theme",
            prefix.join("share/icons/hicolor/index.theme"),
        )
        .unwrap();
    }

    fs::write(
        &unrelated_file,
        "[Desktop Entry]\nType=Application\nName=Unrelated App\nExec=/bin/true\n",
    )
    .unwrap();

    // Plant a legacy duplicate launcher owned by BANYUX to verify deduplication on install
    let legacy_dup = prefix.join("share/applications/banyux-control-center.desktop");
    fs::write(
        &legacy_dup,
        "[Desktop Entry]\nType=Application\nName=BANYUX Control Center\nExec=banyux-control-center\nX-Banyux-AppId=org.banyux.ControlCenter\n",
    )
    .unwrap();

    // Plant user configuration and personal backup data to verify uninstall never deletes them
    let app_cfg_dir = user_cfg_home.join("banyux-control-center");
    fs::create_dir_all(&app_cfg_dir).unwrap();
    let conf_file = app_cfg_dir.join("settings.conf");
    fs::write(
        &conf_file,
        "schema_version = 1\ntheme = light\ndashboard_secs = 6\ndevice_health_secs = 4\ntask_manager_secs = 5\nnetwork_monitor_secs = 2\n",
    )
    .unwrap();
    fs::create_dir_all(user_backup_dir.join("payload")).unwrap();
    let backup_payload = user_backup_dir.join("payload/important_thesis.pdf");
    fs::write(&backup_payload, b"%PDF-1.7 user precious backup data").unwrap();

    let bin_src = find_prebuilt_binary();

    // 1 & 2. Install into isolated test prefix
    let install_out = Command::new("bash")
        .arg(&install_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--binary")
        .arg(&bin_src)
        .output()
        .expect("run scripts/install.sh");
    assert!(
        install_out.status.success(),
        "install.sh failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr)
    );

    // 3. Verify binary placement & executable mode
    let installed_bin = prefix.join("bin/banyux-control-center");
    assert!(installed_bin.is_file(), "installed binary missing");
    let bin_mode = fs::metadata(&installed_bin).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        bin_mode, 0o755,
        "installed binary must have 0755 permissions"
    );

    // 4. Verify desktop launcher, FreeDesktop spec validation, & deduplication
    let installed_desktop = prefix.join("share/applications/org.banyux.ControlCenter.desktop");
    assert!(
        installed_desktop.is_file(),
        "org.banyux.ControlCenter.desktop missing"
    );
    assert!(
        !legacy_dup.exists(),
        "legacy banyux-control-center.desktop must be removed so menu is never duplicated"
    );
    assert!(
        unrelated_file.is_file(),
        "unrelated system .desktop files must never be modified or removed"
    );

    let desktop_txt = fs::read_to_string(&installed_desktop).unwrap();
    assert_eq!(
        parse_desktop_key(&desktop_txt, "Name"),
        Some("BANYUX Control Center")
    );
    assert_eq!(
        parse_desktop_key(&desktop_txt, "Icon"),
        Some("org.banyux.ControlCenter")
    );
    assert_eq!(parse_desktop_key(&desktop_txt, "Terminal"), Some("false"));
    assert_eq!(
        parse_desktop_key(&desktop_txt, "StartupWMClass"),
        Some("org.banyux.ControlCenter")
    );
    let expected_exec = installed_bin.to_string_lossy();
    assert_eq!(
        parse_desktop_key(&desktop_txt, "Exec"),
        Some(expected_exec.as_ref())
    );
    assert_eq!(
        parse_desktop_key(&desktop_txt, "TryExec"),
        Some(expected_exec.as_ref())
    );

    if Command::new("desktop-file-validate")
        .arg("--version")
        .output()
        .is_ok()
    {
        let dfv = Command::new("desktop-file-validate")
            .arg(&installed_desktop)
            .output()
            .unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&dfv.stdout),
            String::from_utf8_lossy(&dfv.stderr)
        );
        assert!(
            dfv.status.success() && combined.trim().is_empty(),
            "desktop-file-validate must report 0 errors and 0 hints, got: {combined}"
        );
    }

    // 5. Verify all 8 hicolor PNG sizes + scalable SVG icon installation + icon-theme.cache
    for sz in REQUIRED_ICON_SIZES {
        let icon_p = prefix.join(format!(
            "share/icons/hicolor/{sz}x{sz}/apps/org.banyux.ControlCenter.png"
        ));
        assert!(icon_p.is_file(), "missing installed {sz}x{sz} PNG icon");
        let bytes = fs::read(&icon_p).unwrap();
        assert_eq!(&bytes[0..8], b"\x89PNG\r\n\x1a\n", "invalid PNG header");
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        assert_eq!(
            (w, h),
            (sz, sz),
            "installed PNG size mismatch for {sz}x{sz}"
        );
    }
    let svg_p = prefix.join("share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg");
    assert!(svg_p.is_file(), "missing installed scalable SVG icon");
    if Command::new("gtk-update-icon-cache")
        .arg("--version")
        .output()
        .is_ok()
        && prefix.join("share/icons/hicolor/index.theme").is_file()
    {
        assert!(
            prefix
                .join("share/icons/hicolor/icon-theme.cache")
                .is_file(),
            "gtk-update-icon-cache must generate icon-theme.cache"
        );
    }

    // Re-running install over an existing installation succeeds cleanly (idempotent upgrade)
    let reinstall_out = Command::new("bash")
        .arg(&install_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--binary")
        .arg(&bin_src)
        .output()
        .expect("re-run scripts/install.sh");
    assert!(
        reinstall_out.status.success(),
        "idempotent reinstall failed"
    );

    // 6. Verify real GLib/GIO DesktopAppInfo menu registration, search ("banyux", "control center"), icon, & non-duplication
    let gio_out = Command::new("python3")
        .env("XDG_DATA_HOME", prefix.join("share"))
        .env("XDG_DATA_DIRS", "/usr/share")
        .arg("-c")
        .arg(
            r#"
import ctypes, os

gio = ctypes.CDLL("libgio-2.0.so.0")
gobj = ctypes.CDLL("libgobject-2.0.so.0")
glib = ctypes.CDLL("libglib-2.0.so.0")

gio.g_desktop_app_info_new.argtypes = [ctypes.c_char_p]
gio.g_desktop_app_info_new.restype = ctypes.c_void_p
gio.g_app_info_get_display_name.argtypes = [ctypes.c_void_p]
gio.g_app_info_get_display_name.restype = ctypes.c_char_p
gio.g_app_info_should_show.argtypes = [ctypes.c_void_p]
gio.g_app_info_should_show.restype = ctypes.c_int
gio.g_desktop_app_info_get_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
gio.g_desktop_app_info_get_string.restype = ctypes.c_char_p
gio.g_desktop_app_info_search.argtypes = [ctypes.c_char_p]
gio.g_desktop_app_info_search.restype = ctypes.POINTER(ctypes.POINTER(ctypes.c_char_p))

info = gio.g_desktop_app_info_new(b"org.banyux.ControlCenter.desktop")
assert info, "GIO g_desktop_app_info_new failed to resolve org.banyux.ControlCenter.desktop"
assert gio.g_app_info_get_display_name(info) == b"BANYUX Control Center"
assert gio.g_app_info_should_show(info) == 1
assert gio.g_desktop_app_info_get_string(info, b"Icon") == b"org.banyux.ControlCenter"
assert gio.g_desktop_app_info_get_string(info, b"StartupWMClass") == b"org.banyux.ControlCenter"

for query in (b"banyux", b"control", b"backup"):
    groups = gio.g_desktop_app_info_search(query)
    found = False
    gi = 0
    while groups[gi]:
        grp = groups[gi]
        ii = 0
        while grp[ii]:
            if grp[ii] == b"org.banyux.ControlCenter.desktop":
                found = True
            ii += 1
        gi += 1
    assert found, f"GIO DesktopAppInfo search({query!r}) did not match org.banyux.ControlCenter.desktop"

desktop_dir = os.path.join(os.environ["XDG_DATA_HOME"], "applications")
matches = [
    f for f in os.listdir(desktop_dir)
    if f.endswith(".desktop") and "BANYUX Control Center" in open(os.path.join(desktop_dir, f)).read()
]
assert matches == ["org.banyux.ControlCenter.desktop"], f"Duplicate launchers found: {matches}"
"#,
        )
        .output()
        .unwrap();
    assert!(
        gio_out.status.success(),
        "GIO DesktopAppInfo registration/search check failed:\n{}",
        String::from_utf8_lossy(&gio_out.stderr)
    );

    // 7, 8 & 9. Launch through the desktop entry Exec command under Xvfb, verify X11 WM_CLASS/title/icon & config persistence
    if Command::new("xvfb-run").arg("--help").output().is_ok() {
        let exec_cmd = parse_desktop_key(&desktop_txt, "Exec").unwrap().to_string();
        let has_dbus_bus =
            std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        let can_wrap_dbus = !has_dbus_bus
            && Command::new("dbus-run-session")
                .arg("--version")
                .output()
                .is_ok();

        let mut launch_cmd = if can_wrap_dbus {
            let mut c = Command::new("dbus-run-session");
            c.args(["--", "xvfb-run"]);
            c
        } else {
            Command::new("xvfb-run")
        };
        let launch_check = launch_cmd
            .args(["-a", "-s", "-screen 0 1280x800x24", "python3", "-c"])
            .env("GDK_BACKEND", "x11")
            .env("GSK_RENDERER", "cairo")
            .env("GTK_A11Y", "none")
            .env("NO_AT_BRIDGE", "1")
            .env("XDG_DATA_HOME", prefix.join("share"))
            .env(
                "XDG_DATA_DIRS",
                format!("{}:/usr/share", prefix.join("share").display()),
            )
            .env("XDG_CONFIG_HOME", &user_cfg_home)
            .env("BANYUX_INITIAL_PAGE", "settings")
            .arg(format!(
                r#"
import os, shutil, signal, subprocess, time

bin_exec = {exec_cmd:?}
proc = subprocess.Popen([bin_exec], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

# If xprop + xwininfo are available, poll up to 8s for X11 window mapping (avoids brittle fixed sleep under llvmpipe)
if shutil.which("xwininfo") and shutil.which("xprop"):
    win_ids = []
    tree = ""
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"Installed app exited prematurely: {{proc.stderr.read()}}"
        tree = subprocess.check_output(["xwininfo", "-root", "-tree"], text=True)
        win_ids = [
            line.strip().split()[0]
            for line in tree.splitlines()
            if "BANYUX Control Center" in line and line.strip().startswith("0x")
        ]
        if win_ids:
            break
        time.sleep(0.15)
    assert win_ids, f"Expected mapped 'BANYUX Control Center' X11 window within 8s, got:\n{{tree}}"
    props = subprocess.check_output(["xprop", "-id", win_ids[0]], text=True)
    assert '"org.banyux.ControlCenter"' in props, f"WM_CLASS missing org.banyux.ControlCenter:\n{{props}}"
else:
    time.sleep(1.0)
    assert proc.poll() is None, f"Installed app exited prematurely: {{proc.stderr.read()}}"

proc.send_signal(signal.SIGTERM)
_, err_txt = proc.communicate(timeout=5)
assert "CRITICAL" not in err_txt, f"Unexpected GTK CRITICAL during installed launch:\n{{err_txt}}"
"#
            ))
            .output()
            .unwrap();
        assert!(
            launch_check.status.success(),
            "Desktop Exec launch & WM_CLASS check failed:\n{}",
            String::from_utf8_lossy(&launch_check.stderr)
        );
    }
    assert!(
        conf_file.is_file(),
        "User settings.conf must remain intact across installed desktop launch"
    );

    // 10, 11 & 12. Uninstall and verify application files are removed while user config & backups remain intact
    let uninstall_out = Command::new("bash")
        .arg(&uninstall_script)
        .arg("--prefix")
        .arg(&prefix)
        .output()
        .expect("run scripts/uninstall.sh");
    assert!(
        uninstall_out.status.success(),
        "uninstall.sh failed:\n{}",
        String::from_utf8_lossy(&uninstall_out.stderr)
    );

    assert!(
        !installed_bin.exists(),
        "uninstalled binary must be removed"
    );
    assert!(
        !installed_desktop.exists(),
        "uninstalled .desktop file must be removed"
    );
    for sz in REQUIRED_ICON_SIZES {
        let icon_p = prefix.join(format!(
            "share/icons/hicolor/{sz}x{sz}/apps/org.banyux.ControlCenter.png"
        ));
        assert!(
            !icon_p.exists(),
            "uninstalled {sz}x{sz} PNG icon must be removed"
        );
    }
    assert!(!svg_p.exists(), "uninstalled SVG icon must be removed");
    assert!(
        unrelated_file.is_file(),
        "uninstall must never remove unrelated system .desktop files"
    );
    assert!(
        conf_file.is_file(),
        "uninstall must preserve user settings.conf by default"
    );
    assert!(
        backup_payload.is_file(),
        "uninstall must NEVER delete personal backup data"
    );

    // Verify optional --purge-config removes settings.conf* while STILL preserving personal backups
    let purge_out = Command::new("bash")
        .arg(&uninstall_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--purge-config")
        .env("HOME", &sandbox)
        .env("XDG_CONFIG_HOME", &user_cfg_home)
        .output()
        .unwrap();
    assert!(purge_out.status.success());
    assert!(
        !conf_file.exists(),
        "--purge-config must remove settings.conf when explicitly requested"
    );
    assert!(
        backup_payload.is_file(),
        "even with --purge-config, personal backup bundles must remain untouched"
    );

    // Verify failure handling when binary path does not exist
    let bad_install = Command::new("bash")
        .arg(&install_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--binary")
        .arg(Path::new("/nonexistent/banyux-control-center"))
        .output()
        .unwrap();
    assert!(
        !bad_install.status.success(),
        "install.sh must fail clearly when binary is missing"
    );

    // Verify prefix containing spaces & '&' renders valid FreeDesktop Exec quoting without sed corruption
    let spaced_prefix = sandbox.join("opt/BANYUX & Tools");
    let spaced_install = Command::new("bash")
        .arg(&install_script)
        .arg("--prefix")
        .arg(&spaced_prefix)
        .arg("--binary")
        .arg(&bin_src)
        .output()
        .unwrap();
    assert!(
        spaced_install.status.success(),
        "install.sh must safely handle prefixes with spaces and '&':\n{}",
        String::from_utf8_lossy(&spaced_install.stderr)
    );
    let spaced_desktop = spaced_prefix.join("share/applications/org.banyux.ControlCenter.desktop");
    let spaced_txt = fs::read_to_string(&spaced_desktop).unwrap();
    let expected_spaced_bin = spaced_prefix.join("bin/banyux-control-center");
    assert_eq!(
        parse_desktop_key(&spaced_txt, "Exec"),
        Some(format!("\"{}\"", expected_spaced_bin.display()).as_str()),
        "FreeDesktop Exec= with spaces must be quoted cleanly without '&' expansion"
    );
    assert_eq!(
        parse_desktop_key(&spaced_txt, "TryExec"),
        Some(expected_spaced_bin.to_string_lossy().as_ref()),
        "TryExec= must contain literal unquoted executable path without '&' expansion"
    );
    let spaced_uninstall = Command::new("bash")
        .arg(&uninstall_script)
        .arg("--prefix")
        .arg(&spaced_prefix)
        .output()
        .unwrap();
    assert!(spaced_uninstall.status.success());
    assert!(!spaced_desktop.exists());

    let _ = fs::remove_dir_all(&sandbox);
}
