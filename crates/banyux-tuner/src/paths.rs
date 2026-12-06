// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunerPaths {
    pub root: PathBuf,
    pub proc_dir: PathBuf,
    pub sys_dir: PathBuf,
    pub etc_dir: PathBuf,
    pub usr_bin_dir: PathBuf,
    pub user_config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub is_synthetic_sysroot: bool,
}

impl TunerPaths {
    pub fn real_system() -> Self {
        let uid = unsafe { libc::geteuid() };
        let home =
            resolve_user_home_dir().unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
        let user_config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .and_then(|v| clean_abs_dir(&v))
            .unwrap_or_else(|| home.join(".config"));
        let base_data_dir = std::env::var_os("BANYUX_TUNER_STATE_DIR")
            .and_then(|v| clean_abs_dir(&v))
            .or_else(|| {
                std::env::var_os("XDG_DATA_HOME")
                    .and_then(|v| clean_abs_dir(&v))
                    .map(|p| p.join("banyux-tuner"))
            })
            .unwrap_or_else(|| home.join(".local/share/banyux-tuner"));

        Self {
            root: PathBuf::from("/"),
            proc_dir: PathBuf::from("/proc"),
            sys_dir: PathBuf::from("/sys"),
            etc_dir: PathBuf::from("/etc"),
            usr_bin_dir: PathBuf::from("/usr/bin"),
            user_config_dir,
            state_dir: base_data_dir,
            is_synthetic_sysroot: false,
        }
    }

    pub fn from_sysroot(base: &Path) -> Self {
        Self {
            root: base.to_path_buf(),
            proc_dir: base.join("proc"),
            sys_dir: base.join("sys"),
            etc_dir: base.join("etc"),
            usr_bin_dir: base.join("usr/bin"),
            user_config_dir: base.join("home/.config"),
            state_dir: base.join("home/.local/share/banyux-tuner"),
            is_synthetic_sysroot: true,
        }
    }

    pub fn user_autostart_dir(&self) -> PathBuf {
        self.user_config_dir.join("autostart")
    }

    pub fn system_autostart_dir(&self) -> PathBuf {
        self.etc_dir.join("xdg/autostart")
    }

    pub fn sysctl_dropin_dir(&self) -> PathBuf {
        self.etc_dir.join("sysctl.d")
    }

    pub fn sysctl_dropin_file(&self) -> PathBuf {
        self.sysctl_dropin_dir().join("90-banyux-tuner.conf")
    }

    pub fn plans_dir(&self) -> PathBuf {
        self.state_dir.join("plans")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.state_dir.join("backups")
    }

    pub fn transactions_dir(&self) -> PathBuf {
        self.state_dir.join("transactions")
    }
}

pub fn clean_abs_dir(raw: &OsStr) -> Option<PathBuf> {
    let mut bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes[0] != b'/' {
        return None;
    }
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    if bytes == b"/" {
        return Some(PathBuf::from("/"));
    }
    for seg in bytes[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." {
            return None;
        }
    }
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

fn resolve_user_home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").and_then(|v| clean_abs_dir(&v)) {
        if h != Path::new("/") {
            return Some(h);
        }
    }
    // SAFETY: `geteuid` and `getpwuid_r` are thread-safe POSIX interfaces writing into stack/vec memory.
    unsafe {
        let uid = libc::geteuid();
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        let rc = libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() {
            return None;
        }
        let pwd = pwd.assume_init();
        if pwd.pw_dir.is_null() {
            return None;
        }
        let c_dir = CStr::from_ptr(pwd.pw_dir);
        clean_abs_dir(OsStr::from_bytes(c_dir.to_bytes())).filter(|p| p != Path::new("/"))
    }
}
