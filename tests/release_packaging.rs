// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const REQUIRED_ICON_SIZES: [u32; 8] = [16, 24, 32, 48, 64, 128, 256, 512];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn find_clean_release_binary() -> Option<PathBuf> {
    let release = repo_root().join("target/release/banyux-control-center");
    if !release.is_file() {
        return None;
    }
    if let Ok(out) = Command::new("strings").arg(&release).output() {
        if out.status.success() && !String::from_utf8_lossy(&out.stdout).contains("/home/") {
            return Some(release);
        }
    }
    None
}

fn assert_safe_tar_member_line(line: &str, archive_label: &str) {
    assert!(
        line.contains(" root/root ") || line.contains(" 0/0 "),
        "All {archive_label} tar entries must be owned by root/root (0/0), got: {line}"
    );
    let mode = line.split_whitespace().next().unwrap_or("");
    let chars: Vec<char> = mode.chars().collect();
    assert!(
        chars.len() >= 10,
        "Unexpected tar permission column in {archive_label}: {line}"
    );
    // Group write (index 5), other write (index 8), and setuid/setgid ('s'/'S' at 3 or 6) must never be set
    assert!(
        chars[5] == '-'
            && chars[8] == '-'
            && !matches!(chars[3], 's' | 'S')
            && !matches!(chars[6], 's' | 'S'),
        "Unsafe group/world-writable or setuid/setgid mode in {archive_label}: {line}"
    );
}

#[test]
fn release_assets_deb_tarball_checksums_docs_and_ci_workflow_are_valid() {
    if std::env::consts::ARCH != "x86_64" {
        // amd64 asset naming check applies specifically on x86_64 build hosts
        return;
    }

    let root = repo_root();
    let release_script = root.join("scripts/build-release-assets.sh");
    let deb_script = root.join("scripts/build-deb.sh");
    let workflow_file = root.join(".github/workflows/release.yml");
    let release_notes_file = root.join("packaging/release/RELEASE_NOTES_v0.2.1.md");

    assert!(
        release_script.is_file(),
        "scripts/build-release-assets.sh must exist"
    );
    assert!(deb_script.is_file(), "scripts/build-deb.sh must exist");
    assert!(
        workflow_file.is_file(),
        ".github/workflows/release.yml must exist"
    );
    assert!(
        release_notes_file.is_file(),
        "packaging/release/RELEASE_NOTES_v0.2.1.md must exist"
    );

    let sandbox = std::env::temp_dir().join(format!("banyux_release_pkg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);
    let out_dir = sandbox.join("assets");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Build all release assets into isolated directory
    let mut build_cmd = Command::new("bash");
    build_cmd
        .arg(&release_script)
        .arg("--out-dir")
        .arg(&out_dir);
    if let Some(clean_bin) = find_clean_release_binary() {
        build_cmd.arg("--binary").arg(clean_bin);
    } else {
        build_cmd.arg("--build");
    }
    let build_out = build_cmd
        .output()
        .expect("run scripts/build-release-assets.sh");
    assert!(
        build_out.status.success(),
        "build-release-assets.sh failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );

    let deb_path = out_dir.join("banyux-control-center_0.2.1_amd64.deb");
    let tar_path = out_dir.join("banyux-control-center-linux-amd64.tar.gz");
    let install_sh_path = out_dir.join("install.sh");
    let sums_path = out_dir.join("SHA256SUMS");
    let install_md_path = out_dir.join("INSTALL.md");

    for required in [
        &deb_path,
        &tar_path,
        &install_sh_path,
        &sums_path,
        &install_md_path,
    ] {
        assert!(
            required.is_file() && fs::metadata(required).unwrap().len() > 0,
            "missing or empty release asset: {}",
            required.display()
        );
    }

    // 2. Verify SHA256SUMS format (bare filenames, zero directory prefixes) & sha256sum -c
    let sums_txt = fs::read_to_string(&sums_path).unwrap();
    let sum_lines: Vec<&str> = sums_txt.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        sum_lines.len(),
        4,
        "SHA256SUMS must list the 4 downloadable payload files (.deb, .tar.gz, install.sh, INSTALL.md), got:\n{sums_txt}"
    );
    assert!(sums_txt.contains("  banyux-control-center_0.2.1_amd64.deb"));
    assert!(sums_txt.contains("  banyux-control-center-linux-amd64.tar.gz"));
    assert!(sums_txt.contains("  install.sh"));
    assert!(sums_txt.contains("  INSTALL.md"));
    assert!(
        !sums_txt.contains('/'),
        "SHA256SUMS must use bare filenames without directory paths:\n{sums_txt}"
    );

    let sha_check = Command::new("sha256sum")
        .current_dir(&out_dir)
        .arg("-c")
        .arg("SHA256SUMS")
        .output()
        .expect("run sha256sum -c");
    assert!(
        sha_check.status.success(),
        "sha256sum -c SHA256SUMS failed:\n{}",
        String::from_utf8_lossy(&sha_check.stderr)
    );

    // 3. Inspect & validate .deb binary package (deb(5) v2.0 ar container + control + data + md5sums)
    let deb_bytes = fs::read(&deb_path).unwrap();
    assert_eq!(
        &deb_bytes[0..8],
        b"!<arch>\n",
        ".deb must start with standard ar magic !<arch>\\n"
    );
    // First ar member header (bytes 8..24) must be "debian-binary   " without GNU '/' suffix
    assert_eq!(
        &deb_bytes[8..24],
        b"debian-binary   ",
        "first ar member must be exact 'debian-binary' without trailing '/'"
    );

    let deb_unpack = sandbox.join("deb_unpack");
    fs::create_dir_all(&deb_unpack).unwrap();
    let ar_list = Command::new("ar")
        .arg("t")
        .arg(&deb_path)
        .output()
        .expect("ar t .deb");
    assert!(ar_list.status.success());
    let members: Vec<String> = String::from_utf8_lossy(&ar_list.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .collect();
    assert_eq!(members.len(), 3, "deb(5) must have exactly 3 ar members");
    assert_eq!(members[0], "debian-binary");
    assert!(
        members[1].starts_with("control.tar."),
        "second ar member must be control.tar.*, got {}",
        members[1]
    );
    assert!(
        members[2].starts_with("data.tar."),
        "third ar member must be data.tar.*, got {}",
        members[2]
    );

    let ar_extract = Command::new("ar")
        .current_dir(&deb_unpack)
        .arg("x")
        .arg(&deb_path)
        .output()
        .expect("ar x .deb");
    assert!(ar_extract.status.success());
    assert_eq!(
        fs::read_to_string(deb_unpack.join("debian-binary")).unwrap(),
        "2.0\n"
    );

    let ctrl_dir = deb_unpack.join("control_root");
    let data_dir = deb_unpack.join("data_root");
    fs::create_dir_all(&ctrl_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    // Check root:root (0/0) ownership and strict non-writable modes in both .deb tar archives
    for tar_member in [&members[1], &members[2]] {
        let tv = Command::new("tar")
            .arg("-tvf")
            .arg(deb_unpack.join(tar_member))
            .output()
            .unwrap();
        assert!(tv.status.success());
        let listing = String::from_utf8_lossy(&tv.stdout);
        for line in listing.lines() {
            assert_safe_tar_member_line(line, tar_member);
        }
    }

    assert!(Command::new("tar")
        .arg("-xf")
        .arg(deb_unpack.join(&members[1]))
        .arg("-C")
        .arg(&ctrl_dir)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("tar")
        .arg("-xf")
        .arg(deb_unpack.join(&members[2]))
        .arg("-C")
        .arg(&data_dir)
        .status()
        .unwrap()
        .success());

    let control_txt = fs::read_to_string(ctrl_dir.join("control")).unwrap();
    assert!(control_txt.contains("Package: banyux-control-center\n"));
    assert!(control_txt.contains("Version: 0.2.1\n"));
    assert!(control_txt.contains("Architecture: amd64\n"));
    assert!(control_txt.contains("libc6 (>= 2.34)"));
    assert!(control_txt.contains("libgtk-4-1 (>= 4.10)"));
    assert!(control_txt.contains("librsvg2-common"));
    assert!(ctrl_dir.join("postinst").is_file());
    assert!(ctrl_dir.join("postrm").is_file());
    assert!(ctrl_dir.join("md5sums").is_file());

    // Verify md5sums inside control.tar matches extracted data_root
    if Command::new("md5sum").arg("--version").output().is_ok() {
        let md5_chk = Command::new("md5sum")
            .current_dir(&data_dir)
            .arg("-c")
            .arg(ctrl_dir.join("md5sums"))
            .output()
            .unwrap();
        assert!(
            md5_chk.status.success(),
            ".deb md5sums verification failed:\n{}",
            String::from_utf8_lossy(&md5_chk.stderr)
        );
    }

    let deb_bin = data_dir.join("usr/bin/banyux-control-center");
    let deb_tuner = data_dir.join("usr/bin/banyux-tuner");
    let deb_helper = data_dir.join("usr/libexec/banyux-tuner-helper");
    let deb_policy = data_dir.join("usr/share/polkit-1/actions/org.banyux.SystemTuner.policy");
    let deb_desktop = data_dir.join("usr/share/applications/org.banyux.ControlCenter.desktop");
    assert!(
        deb_bin.is_file(),
        ".deb missing usr/bin/banyux-control-center"
    );
    assert!(deb_tuner.is_file(), ".deb missing usr/bin/banyux-tuner");
    assert!(
        deb_helper.is_file(),
        ".deb missing usr/libexec/banyux-tuner-helper"
    );
    assert!(
        deb_policy.is_file(),
        ".deb missing usr/share/polkit-1/actions/org.banyux.SystemTuner.policy"
    );
    assert!(
        deb_desktop.is_file(),
        ".deb missing org.banyux.ControlCenter.desktop"
    );
    assert!(
        data_dir
            .join("usr/share/doc/banyux-control-center/copyright")
            .is_file(),
        ".deb missing copyright file"
    );
    for sz in REQUIRED_ICON_SIZES {
        assert!(data_dir
            .join(format!(
                "usr/share/icons/hicolor/{sz}x{sz}/apps/org.banyux.ControlCenter.png"
            ))
            .is_file());
    }
    assert!(data_dir
        .join("usr/share/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg")
        .is_file());

    // Regression C1: .deb must NEVER ship generated host cache files (mimeinfo.cache, intent.cache, icon-theme.cache)
    for forbidden_cache in [
        "usr/share/applications/mimeinfo.cache",
        "usr/share/applications/intent.cache",
        "usr/share/icons/hicolor/icon-theme.cache",
    ] {
        assert!(
            !data_dir.join(forbidden_cache).exists(),
            ".deb must not ship generated cache file {forbidden_cache}"
        );
    }

    if Command::new("strings").arg("--version").output().is_ok() {
        for elf_p in [&deb_bin, &deb_tuner, &deb_helper] {
            let str_out = Command::new("strings").arg(elf_p).output().unwrap();
            let all_strings = String::from_utf8_lossy(&str_out.stdout);
            assert!(
                !all_strings.contains("/home/"),
                "packaged binary {} must not contain any '/home/' developer path",
                elf_p.display()
            );
        }
    }

    // 4. Verify portable .tar.gz bundle installs & uninstalls standalone without Cargo or source repo
    let tar_tv = Command::new("tar")
        .arg("-tvzf")
        .arg(&tar_path)
        .output()
        .unwrap();
    assert!(tar_tv.status.success());
    let tar_listing = String::from_utf8_lossy(&tar_tv.stdout);
    for line in tar_listing.lines() {
        assert_safe_tar_member_line(line, "linux-amd64.tar.gz");
    }

    let tar_extract_dir = sandbox.join("tar_extract");
    fs::create_dir_all(&tar_extract_dir).unwrap();
    assert!(Command::new("tar")
        .arg("-xzf")
        .arg(&tar_path)
        .arg("-C")
        .arg(&tar_extract_dir)
        .status()
        .unwrap()
        .success());

    let bundle_root = tar_extract_dir.join("banyux-control-center-0.2.1-linux-amd64");
    assert!(
        bundle_root.is_dir(),
        "expected top-level folder banyux-control-center-0.2.1-linux-amd64 inside tar.gz"
    );
    for expected_rel in [
        "banyux-control-center",
        "banyux-tuner",
        "banyux-tuner-helper",
        "packaging/polkit/org.banyux.SystemTuner.policy",
        "install.sh",
        "uninstall.sh",
        "scripts/install.sh",
        "scripts/uninstall.sh",
        "INSTALL.md",
        "README.md",
        "LICENSE",
        "resources/desktop/org.banyux.ControlCenter.desktop",
        "resources/icons/hicolor/scalable/apps/org.banyux.ControlCenter.svg",
    ] {
        assert!(
            bundle_root.join(expected_rel).is_file(),
            "tar.gz bundle missing {expected_rel}"
        );
    }

    let standalone_prefix = sandbox.join("standalone_usr");
    let standalone_install = Command::new("bash")
        .current_dir(&bundle_root)
        .env("PATH", "/usr/bin:/bin")
        .arg("./install.sh")
        .arg("--prefix")
        .arg(&standalone_prefix)
        .output()
        .expect("run bundle ./install.sh without cargo");
    assert!(
        standalone_install.status.success(),
        "standalone tar.gz ./install.sh failed:\n{}",
        String::from_utf8_lossy(&standalone_install.stderr)
    );
    assert!(standalone_prefix
        .join("bin/banyux-control-center")
        .is_file());
    assert!(standalone_prefix
        .join("share/applications/org.banyux.ControlCenter.desktop")
        .is_file());

    let standalone_uninstall = Command::new("bash")
        .current_dir(&bundle_root)
        .env("PATH", "/usr/bin:/bin")
        .arg("./uninstall.sh")
        .arg("--prefix")
        .arg(&standalone_prefix)
        .output()
        .expect("run bundle ./uninstall.sh");
    assert!(standalone_uninstall.status.success());
    assert!(!standalone_prefix.join("bin/banyux-control-center").exists());

    // 5. Verify INSTALL.md, RELEASE_NOTES_v0.2.1.md, and .github/workflows/release.yml content
    let install_doc = fs::read_to_string(&install_md_path).unwrap();
    for topic in [
        "banyux-control-center_0.2.1_amd64.deb",
        "banyux-control-center-linux-amd64.tar.gz",
        "install.sh",
        "SHA256SUMS",
        "libgtk-4-1",
        "librsvg2-common",
        "banyux-control-center",
        "uninstall",
    ] {
        assert!(
            install_doc.to_lowercase().contains(&topic.to_lowercase()),
            "Release INSTALL.md missing required topic: {topic}"
        );
    }

    let notes_doc = fs::read_to_string(&release_notes_file).unwrap();
    for required_note in [
        "BANYUX Control Center v0.2.1",
        "v0.2.1",
        "banyux-control-center_0.2.1_amd64.deb",
        "banyux-control-center-linux-amd64.tar.gz",
        "install.sh",
        "SHA256SUMS",
        "sha256sum -c SHA256SUMS",
        "Ubuntu 24.04",
    ] {
        assert!(
            notes_doc.contains(required_note),
            "RELEASE_NOTES_v0.2.1.md missing required section/item: {required_note}"
        );
    }

    let wf_txt = fs::read_to_string(&workflow_file).unwrap();
    assert!(wf_txt.contains("tags:"));
    assert!(
        wf_txt.contains("v[0-9]+.[0-9]+.[0-9]*")
            || wf_txt.contains("'v*'")
            || wf_txt.contains("\"v*\"")
    );
    assert!(wf_txt.contains("ubuntu-24.04"));
    assert!(wf_txt.contains("cargo fmt"));
    assert!(wf_txt.contains("clippy"));
    assert!(wf_txt.contains("cargo test"));
    assert!(wf_txt.contains("permissions:"));
    assert!(wf_txt.contains("contents: write"));
    assert!(
        !wf_txt.contains("ghp_") && !wf_txt.contains("github_pat_"),
        "workflow must never contain hardcoded personal access tokens"
    );

    let _ = fs::remove_dir_all(&sandbox);
}
