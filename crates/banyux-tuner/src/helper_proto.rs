// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::compatibility::{
    ALLOWED_EPP_VALUES, ALLOWED_GOVERNORS, ALLOWED_POWER_PROFILES, MAX_SAFE_SWAPPINESS,
    MAX_SAFE_VFS_CACHE_PRESSURE, MIN_SAFE_SWAPPINESS, MIN_SAFE_VFS_CACHE_PRESSURE,
};
use crate::error::TunerError;
use crate::fs_safe::{
    open_existing_regular_write_nofollow, read_regular_file_nofollow, sanitize_text,
    unlink_regular_file_nofollow, write_regular_file_atomic,
};
use crate::paths::TunerPaths;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const HELPER_SCHEMA_V1: &str = "BANYUX-TUNER-HELPER-V1";
pub const MAX_HELPER_REQ_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlKey {
    VmSwappiness,
    VmVfsCachePressure,
}

impl SysctlKey {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VmSwappiness => "vm.swappiness",
            Self::VmVfsCachePressure => "vm.vfs_cache_pressure",
        }
    }

    pub fn proc_rel_path(self) -> &'static str {
        match self {
            Self::VmSwappiness => "sys/vm/swappiness",
            Self::VmVfsCachePressure => "sys/vm/vfs_cache_pressure",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, TunerError> {
        match raw.trim() {
            "vm.swappiness" => Ok(Self::VmSwappiness),
            "vm.vfs_cache_pressure" => Ok(Self::VmVfsCachePressure),
            other => Err(TunerError::SafetyViolation(format!(
                "Forbidden or unknown sysctl key '{}'",
                sanitize_text(other)
            ))),
        }
    }

    /// Strict policy bounds enforced when applying NEW optimizations.
    pub fn validate_value(self, val: u32) -> Result<(), TunerError> {
        match self {
            Self::VmSwappiness => {
                if !(MIN_SAFE_SWAPPINESS..=MAX_SAFE_SWAPPINESS).contains(&val) {
                    return Err(TunerError::SafetyViolation(format!(
                        "vm.swappiness={val} out of allowed tuning bounds ({MIN_SAFE_SWAPPINESS}..={MAX_SAFE_SWAPPINESS})"
                    )));
                }
            }
            Self::VmVfsCachePressure => {
                if !(MIN_SAFE_VFS_CACHE_PRESSURE..=MAX_SAFE_VFS_CACHE_PRESSURE).contains(&val) {
                    return Err(TunerError::SafetyViolation(format!(
                        "vm.vfs_cache_pressure={val} out of allowed tuning bounds ({MIN_SAFE_VFS_CACHE_PRESSURE}..={MAX_SAFE_VFS_CACHE_PRESSURE})"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Kernel-valid bounds allowed when rolling back a user's pre-existing system configuration
    /// (e.g., `vm.swappiness` in `0..=200`, `vm.vfs_cache_pressure` in `0..=10_000`).
    pub fn validate_restore_value(self, val: u32) -> Result<(), TunerError> {
        match self {
            Self::VmSwappiness if val <= 200 => Ok(()),
            Self::VmVfsCachePressure if val <= 10_000 => Ok(()),
            _ => Err(TunerError::SafetyViolation(format!(
                "{}={val} exceeds Linux kernel restore bounds",
                self.as_str()
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperOp {
    SetSysctl {
        key: SysctlKey,
        value: u32,
    },
    RestoreSysctl {
        key: SysctlKey,
        dropin_prev: Option<u32>,
        dropin_existed_before: bool,
        runtime_prev: u32,
    },
    SetGovernor {
        governor: String,
    },
    SetEpp {
        preference: String,
    },
    SetPowerProfile {
        profile: String,
    },
}

impl HelperOp {
    pub fn serialize_request(&self) -> String {
        let mut s = format!("schema = {HELPER_SCHEMA_V1}\n");
        match self {
            Self::SetSysctl { key, value } => {
                s.push_str("op = set_sysctl\n");
                s.push_str(&format!("key = {}\n", key.as_str()));
                s.push_str(&format!("value = {value}\n"));
            }
            Self::RestoreSysctl {
                key,
                dropin_prev,
                dropin_existed_before,
                runtime_prev,
            } => {
                s.push_str("op = restore_sysctl\n");
                s.push_str(&format!("key = {}\n", key.as_str()));
                s.push_str(&format!(
                    "dropin_prev = {}\n",
                    dropin_prev
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string())
                ));
                s.push_str(&format!(
                    "dropin_existed = {}\n",
                    if *dropin_existed_before { "1" } else { "0" }
                ));
                s.push_str(&format!("runtime_prev = {runtime_prev}\n"));
            }
            Self::SetGovernor { governor } => {
                s.push_str("op = set_governor\n");
                s.push_str(&format!("value = {governor}\n"));
            }
            Self::SetEpp { preference } => {
                s.push_str("op = set_epp\n");
                s.push_str(&format!("value = {preference}\n"));
            }
            Self::SetPowerProfile { profile } => {
                s.push_str("op = set_power_profile\n");
                s.push_str(&format!("value = {profile}\n"));
            }
        }
        s
    }
}

fn is_strict_ascii_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn parse_helper_request(raw: &str) -> Result<HelperOp, TunerError> {
    if raw.is_empty() || raw.len() > MAX_HELPER_REQ_BYTES || raw.as_bytes().contains(&0) {
        return Err(TunerError::SafetyViolation(
            "Invalid or oversized helper request payload".to_string(),
        ));
    }

    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once('=') else {
            return Err(TunerError::SafetyViolation(
                "Malformed line in helper request".to_string(),
            ));
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        if !is_strict_ascii_token(k) || !is_strict_ascii_token(v) {
            return Err(TunerError::SafetyViolation(format!(
                "Disallowed characters in helper request field '{}'",
                sanitize_text(k)
            )));
        }
        kv.insert(k, v);
    }

    if kv.get("schema").copied() != Some(HELPER_SCHEMA_V1) {
        return Err(TunerError::SafetyViolation(
            "Unsupported or missing helper request schema".to_string(),
        ));
    }

    let Some(&op) = kv.get("op") else {
        return Err(TunerError::SafetyViolation(
            "Missing helper operation field".to_string(),
        ));
    };

    match op {
        "set_sysctl" => {
            let key_str = kv
                .get("key")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing sysctl key".to_string()))?;
            let val_str = kv
                .get("value")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing sysctl value".to_string()))?;
            let key = SysctlKey::parse_str(key_str)?;
            let value = val_str.parse::<u32>().map_err(|_| {
                TunerError::SafetyViolation("Non-numeric sysctl value rejected".to_string())
            })?;
            key.validate_value(value)?;
            Ok(HelperOp::SetSysctl { key, value })
        }
        "restore_sysctl" => {
            let key_str = kv
                .get("key")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing sysctl key".to_string()))?;
            let key = SysctlKey::parse_str(key_str)?;
            let dropin_prev = match kv.get("dropin_prev").copied().unwrap_or("none") {
                "none" => None,
                num => {
                    let v = num.parse::<u32>().map_err(|_| {
                        TunerError::SafetyViolation("Invalid dropin_prev value".to_string())
                    })?;
                    key.validate_restore_value(v)?;
                    Some(v)
                }
            };
            let dropin_existed_before = kv.get("dropin_existed").copied() == Some("1");
            let runtime_prev = kv
                .get("runtime_prev")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing runtime_prev".to_string()))?
                .parse::<u32>()
                .map_err(|_| {
                    TunerError::SafetyViolation("Invalid runtime_prev value".to_string())
                })?;
            key.validate_restore_value(runtime_prev)?;
            Ok(HelperOp::RestoreSysctl {
                key,
                dropin_prev,
                dropin_existed_before,
                runtime_prev,
            })
        }
        "set_governor" => {
            let gov = kv
                .get("value")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing governor value".to_string()))?;
            if !ALLOWED_GOVERNORS.contains(&gov) {
                return Err(TunerError::SafetyViolation(format!(
                    "Governor '{}' rejected by allowlist",
                    sanitize_text(gov)
                )));
            }
            Ok(HelperOp::SetGovernor {
                governor: gov.to_string(),
            })
        }
        "set_epp" => {
            let pref = kv
                .get("value")
                .copied()
                .ok_or_else(|| TunerError::SafetyViolation("Missing EPP value".to_string()))?;
            if !ALLOWED_EPP_VALUES.contains(&pref) {
                return Err(TunerError::SafetyViolation(format!(
                    "EPP '{}' rejected by allowlist",
                    sanitize_text(pref)
                )));
            }
            Ok(HelperOp::SetEpp {
                preference: pref.to_string(),
            })
        }
        "set_power_profile" => {
            let prof = kv.get("value").copied().ok_or_else(|| {
                TunerError::SafetyViolation("Missing power profile value".to_string())
            })?;
            if !ALLOWED_POWER_PROFILES.contains(&prof) {
                return Err(TunerError::SafetyViolation(format!(
                    "Power profile '{}' rejected by allowlist",
                    sanitize_text(prof)
                )));
            }
            Ok(HelperOp::SetPowerProfile {
                profile: prof.to_string(),
            })
        }
        other => Err(TunerError::SafetyViolation(format!(
            "Unknown helper operation '{}'",
            sanitize_text(other)
        ))),
    }
}

pub fn execute_helper_request_str(paths: &TunerPaths, raw: &str) -> Result<(), TunerError> {
    let op = parse_helper_request(raw)?;
    execute_helper_op(paths, &op)
}

pub fn execute_helper_op(paths: &TunerPaths, op: &HelperOp) -> Result<(), TunerError> {
    match op {
        HelperOp::SetSysctl { key, value } => {
            key.validate_value(*value)?;
            let (existed_before, prev_dropin) = read_sysctl_dropin_key(paths, *key)?;
            upsert_sysctl_dropin_key(paths, *key, *value)?;
            if let Err(rt_err) = write_kernel_attr_leaf(
                &paths.proc_dir.join(key.proc_rel_path()),
                &value.to_string(),
            ) {
                // Roll back drop-in on mid-operation runtime write failure
                let _ = match prev_dropin {
                    Some(pv) => upsert_sysctl_dropin_key(paths, *key, pv),
                    None => remove_sysctl_dropin_key(paths, *key, existed_before),
                };
                return Err(rt_err);
            }
            Ok(())
        }
        HelperOp::RestoreSysctl {
            key,
            dropin_prev,
            dropin_existed_before,
            runtime_prev,
        } => {
            key.validate_restore_value(*runtime_prev)?;
            match dropin_prev {
                Some(prev_v) => {
                    key.validate_restore_value(*prev_v)?;
                    upsert_sysctl_dropin_key(paths, *key, *prev_v)?;
                }
                None => {
                    remove_sysctl_dropin_key(paths, *key, *dropin_existed_before)?;
                }
            }
            write_kernel_attr_leaf(
                &paths.proc_dir.join(key.proc_rel_path()),
                &runtime_prev.to_string(),
            )?;
            Ok(())
        }
        HelperOp::SetGovernor { governor } => {
            if !ALLOWED_GOVERNORS.contains(&governor.as_str()) {
                return Err(TunerError::SafetyViolation(
                    "Disallowed governor value".to_string(),
                ));
            }
            let policies = list_cpufreq_policy_dirs(&paths.sys_dir)?;
            if policies.is_empty() {
                return Err(TunerError::Unsupported(
                    "No cpufreq policy directories present".to_string(),
                ));
            }
            let mut prev_per_policy: Vec<(PathBuf, String)> = Vec::with_capacity(policies.len());
            for pdir in &policies {
                let avail = fs::read_to_string(pdir.join("scaling_available_governors"))
                    .map_err(|e| TunerError::Io(format!("Cannot read available governors: {e}")))?;
                if !avail.split_whitespace().any(|g| g == governor) {
                    return Err(TunerError::Unsupported(format!(
                        "Governor '{governor}' is not advertised in scaling_available_governors"
                    )));
                }
                let prev = fs::read_to_string(pdir.join("scaling_governor"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                prev_per_policy.push((pdir.clone(), prev));
            }
            for (applied_count, (pdir, _)) in prev_per_policy.iter().enumerate() {
                if let Err(err) = write_kernel_attr_leaf(&pdir.join("scaling_governor"), governor) {
                    for (done_dir, old_val) in prev_per_policy.iter().take(applied_count).rev() {
                        if !old_val.is_empty() {
                            let _ =
                                write_kernel_attr_leaf(&done_dir.join("scaling_governor"), old_val);
                        }
                    }
                    return Err(err);
                }
            }
            Ok(())
        }
        HelperOp::SetEpp { preference } => {
            if !ALLOWED_EPP_VALUES.contains(&preference.as_str()) {
                return Err(TunerError::SafetyViolation(
                    "Disallowed EPP value".to_string(),
                ));
            }
            let policies = list_cpufreq_policy_dirs(&paths.sys_dir)?;
            if policies.is_empty() {
                return Err(TunerError::Unsupported(
                    "No cpufreq policy directories present".to_string(),
                ));
            }
            let mut prev_per_policy: Vec<(PathBuf, String)> = Vec::with_capacity(policies.len());
            for pdir in &policies {
                let avail =
                    fs::read_to_string(pdir.join("energy_performance_available_preferences"))
                        .map_err(|_| {
                            TunerError::Unsupported(
                                "energy_performance_available_preferences not supported"
                                    .to_string(),
                            )
                        })?;
                if !avail.split_whitespace().any(|p| p == preference) {
                    return Err(TunerError::Unsupported(format!(
                        "EPP '{preference}' is not supported by hardware"
                    )));
                }
                let prev = fs::read_to_string(pdir.join("energy_performance_preference"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                prev_per_policy.push((pdir.clone(), prev));
            }
            for (applied_count, (pdir, _)) in prev_per_policy.iter().enumerate() {
                if let Err(err) =
                    write_kernel_attr_leaf(&pdir.join("energy_performance_preference"), preference)
                {
                    for (done_dir, old_val) in prev_per_policy.iter().take(applied_count).rev() {
                        if !old_val.is_empty() {
                            let _ = write_kernel_attr_leaf(
                                &done_dir.join("energy_performance_preference"),
                                old_val,
                            );
                        }
                    }
                    return Err(err);
                }
            }
            Ok(())
        }
        HelperOp::SetPowerProfile { profile } => {
            if !ALLOWED_POWER_PROFILES.contains(&profile.as_str()) {
                return Err(TunerError::SafetyViolation(
                    "Disallowed power profile".to_string(),
                ));
            }
            if paths.is_synthetic_sysroot {
                let acpi_path = paths.sys_dir.join("firmware/acpi/platform_profile");
                if acpi_path.exists() {
                    write_kernel_attr_leaf(&acpi_path, profile)?;
                    return Ok(());
                }
            }
            let ppctl = paths.usr_bin_dir.join("powerprofilesctl");
            let meta = fs::symlink_metadata(&ppctl).map_err(|_| {
                TunerError::Unsupported("powerprofilesctl binary not installed".to_string())
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(TunerError::SafetyViolation(
                    "powerprofilesctl binary is not a regular file".to_string(),
                ));
            }
            let out = Command::new(&ppctl)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .args(["set", profile.as_str()])
                .output()
                .map_err(|e| TunerError::HelperFailed(format!("powerprofilesctl failed: {e}")))?;
            if !out.status.success() {
                return Err(TunerError::HelperFailed(format!(
                    "powerprofilesctl exited with error: {}",
                    sanitize_text(&String::from_utf8_lossy(&out.stderr))
                )));
            }
            Ok(())
        }
    }
}

pub fn dispatch_privileged_op(paths: &TunerPaths, op: &HelperOp) -> Result<(), TunerError> {
    let euid = unsafe { libc::geteuid() };
    if paths.is_synthetic_sysroot || euid == 0 {
        return execute_helper_op(paths, op);
    }

    if let HelperOp::SetPowerProfile { .. } = op {
        if execute_helper_op(paths, op).is_ok() {
            return Ok(());
        }
    }

    let helper_bin = resolve_helper_binary()?;
    let pkexec = Path::new("/usr/bin/pkexec");
    if !pkexec.is_file() {
        return Err(TunerError::PermissionDenied(
            "Polkit '/usr/bin/pkexec' is not installed to elevate privileges safely".to_string(),
        ));
    }

    let mut child = Command::new(pkexec)
        .arg(&helper_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TunerError::HelperFailed(format!("Failed launching pkexec helper: {e}")))?;

    let payload = op.serialize_request();
    let mut write_err = None;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(payload.as_bytes()) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                write_err = Some(e);
            }
        }
    }

    // Always reap child so a denied/cancelled pkexec never leaves a <defunct> zombie!
    let out = child
        .wait_with_output()
        .map_err(|e| TunerError::HelperFailed(format!("Failed waiting for helper: {e}")))?;
    if let Some(we) = write_err {
        return Err(TunerError::HelperFailed(format!(
            "Failed sending request to helper: {we}"
        )));
    }
    if !out.status.success() {
        return Err(TunerError::HelperFailed(format!(
            "Privileged helper rejected or failed operation: {}",
            sanitize_text(&String::from_utf8_lossy(&out.stderr))
        )));
    }
    Ok(())
}

pub fn resolve_helper_binary() -> Result<PathBuf, TunerError> {
    // Prioritize canonical root-owned system helper paths matching Polkit policy first!
    for candidate in [
        "/usr/libexec/banyux-tuner-helper",
        "/usr/lib/banyux/banyux-tuner-helper",
        "/usr/bin/banyux-tuner-helper",
    ] {
        let p = Path::new(candidate);
        if let Ok(meta) = fs::symlink_metadata(p) {
            if !meta.file_type().is_symlink() && meta.file_type().is_file() && meta.uid() == 0 {
                return Ok(p.to_path_buf());
            }
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        if let Some(parent) = cur.parent() {
            let sibling = parent.join("banyux-tuner-helper");
            if let Ok(meta) = fs::symlink_metadata(&sibling) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() && meta.uid() == 0 {
                    return Ok(sibling);
                }
            }
        }
    }
    Err(TunerError::HelperFailed(
        "Installed root-owned 'banyux-tuner-helper' binary was not found".to_string(),
    ))
}

pub fn read_sysctl_dropin_key(
    paths: &TunerPaths,
    key: SysctlKey,
) -> Result<(bool, Option<u32>), TunerError> {
    let dir = paths.sysctl_dropin_dir();
    let Some((bytes, _)) = read_regular_file_nofollow(&dir, "90-banyux-tuner.conf", 65_536)? else {
        return Ok((false, None));
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut found = None;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            if k.trim() == key.as_str() {
                found = v.trim().parse::<u32>().ok();
            }
        }
    }
    Ok((true, found))
}

fn upsert_sysctl_dropin_key(
    paths: &TunerPaths,
    key: SysctlKey,
    value: u32,
) -> Result<(), TunerError> {
    let dir = paths.sysctl_dropin_dir();
    let existing = read_regular_file_nofollow(&dir, "90-banyux-tuner.conf", 65_536)?;
    let mut lines: Vec<String> = Vec::new();
    let mut updated = false;

    if let Some((bytes, _)) = existing {
        let raw = String::from_utf8_lossy(&bytes);
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') && !t.starts_with(';') {
                if let Some((k, _)) = t.split_once('=') {
                    if k.trim() == key.as_str() {
                        if !updated {
                            lines.push(format!("{} = {value}", key.as_str()));
                            updated = true;
                        }
                        continue;
                    }
                }
            }
            lines.push(line.to_string());
        }
    } else {
        lines.push(
            "# Managed by BANYUX System Tuner — Entry-level safe sysctl configuration".to_string(),
        );
    }

    if !updated {
        lines.push(format!("{} = {value}", key.as_str()));
    }

    let mut rendered = lines.join("\n");
    rendered.push('\n');
    write_regular_file_atomic(
        &dir,
        "90-banyux-tuner.conf",
        rendered.as_bytes(),
        0o644,
        0o755,
    )
}

fn remove_sysctl_dropin_key(
    paths: &TunerPaths,
    key: SysctlKey,
    existed_before: bool,
) -> Result<(), TunerError> {
    let dir = paths.sysctl_dropin_dir();
    let Some((bytes, _)) = read_regular_file_nofollow(&dir, "90-banyux-tuner.conf", 65_536)? else {
        return Ok(());
    };
    let raw = String::from_utf8_lossy(&bytes);
    let mut kept_lines: Vec<String> = Vec::new();
    let mut remaining_kv_count = 0usize;

    for line in raw.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((k, _)) = t.split_once('=') {
                if k.trim() == key.as_str() {
                    continue;
                }
                remaining_kv_count += 1;
            }
        }
        kept_lines.push(line.to_string());
    }

    if remaining_kv_count == 0 && !existed_before {
        let _ = unlink_regular_file_nofollow(&dir, "90-banyux-tuner.conf")?;
        return Ok(());
    }

    let mut rendered = kept_lines.join("\n");
    if !rendered.is_empty() {
        rendered.push('\n');
    }
    write_regular_file_atomic(
        &dir,
        "90-banyux-tuner.conf",
        rendered.as_bytes(),
        0o644,
        0o755,
    )
}

fn list_cpufreq_policy_dirs(sys_dir: &Path) -> Result<Vec<PathBuf>, TunerError> {
    let base = sys_dir.join("devices/system/cpu/cpufreq");
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&base) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(num) = name.strip_prefix("policy") {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn write_kernel_attr_leaf(leaf_path: &Path, value: &str) -> Result<(), TunerError> {
    let mut file = open_existing_regular_write_nofollow(leaf_path)?;
    file.write_all(format!("{value}\n").as_bytes())
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                TunerError::PermissionDenied(format!(
                    "Permission denied writing '{}'",
                    sanitize_text(&leaf_path.display().to_string())
                ))
            } else {
                TunerError::Io(format!(
                    "Failed writing '{}': {}",
                    sanitize_text(&leaf_path.display().to_string()),
                    e
                ))
            }
        })
}
