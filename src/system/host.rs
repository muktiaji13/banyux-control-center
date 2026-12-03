// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::env;
use std::ffi::CStr;
use std::fs;
use std::mem::MaybeUninit;
use std::sync::OnceLock;
use sysinfo::System;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSummary {
    pub username: String,
    pub hostname: String,
    pub os_pretty_name: String,
    pub kernel_release: String,
    pub cpu_arch: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone)]
struct StaticHostIdentity {
    username: String,
    hostname: String,
    os_pretty_name: String,
    kernel_release: String,
    cpu_arch: String,
}

static HOST_IDENTITY: OnceLock<StaticHostIdentity> = OnceLock::new();

pub fn parse_os_release_str(content: &str) -> String {
    let mut pretty_name = None;
    let mut name = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let cleaned = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        if cleaned.is_empty() {
            continue;
        }
        match k.trim() {
            "PRETTY_NAME" => pretty_name = Some(cleaned),
            "NAME" => name = Some(cleaned),
            _ => {}
        }
    }

    pretty_name.or(name).unwrap_or_else(|| "Linux".to_string())
}

fn read_trimmed_or(path: &str, fallback: &str) -> String {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn detect_username() -> String {
    for key in ["USER", "LOGNAME"] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "user".to_string()
}

fn detect_cpu_arch() -> String {
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: `uts` points to valid writable stack memory for `libc::uname`.
    if unsafe { libc::uname(uts.as_mut_ptr()) } == 0 {
        // SAFETY: `uname` succeeded and `machine` is a NUL-terminated fixed-size buffer.
        let uts = unsafe { uts.assume_init() };
        // SAFETY: `uts.machine` is NUL-terminated by POSIX `uname`.
        let machine = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        if !machine.is_empty() {
            return machine;
        }
    }
    env::consts::ARCH.to_string()
}

pub fn collect_host_summary() -> HostSummary {
    let identity = HOST_IDENTITY.get_or_init(|| {
        let os_pretty_name = fs::read_to_string("/etc/os-release")
            .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
            .map(|c| parse_os_release_str(&c))
            .unwrap_or_else(|_| "Linux".to_string());

        let hostname = read_trimmed_or("/proc/sys/kernel/hostname", "localhost");
        let kernel_release = read_trimmed_or("/proc/sys/kernel/osrelease", "unknown");

        StaticHostIdentity {
            username: detect_username(),
            hostname,
            os_pretty_name,
            kernel_release,
            cpu_arch: detect_cpu_arch(),
        }
    });

    HostSummary {
        username: identity.username.clone(),
        hostname: identity.hostname.clone(),
        os_pretty_name: identity.os_pretty_name.clone(),
        kernel_release: identity.kernel_release.clone(),
        cpu_arch: identity.cpu_arch.clone(),
        uptime_secs: System::uptime(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_parser_handles_quotes_comments_and_fallbacks() {
        let os_rel = "# Comment\nNAME=\"Ubuntu\"\nPRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nVERSION_ID=\"24.04\"\n";
        assert_eq!(parse_os_release_str(os_rel), "BANYUX OS 24.04 LTS");
        assert_eq!(parse_os_release_str("NAME='Ubuntu'\n"), "Ubuntu");
        assert_eq!(parse_os_release_str(""), "Linux");

        let host = collect_host_summary();
        assert!(!host.hostname.is_empty());
        assert!(!host.kernel_release.is_empty());
        assert!(!host.cpu_arch.is_empty());
    }
}
