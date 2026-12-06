// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::compatibility::TuningTarget;
use crate::error::TunerError;
use crate::fs_safe::{read_regular_file_nofollow, write_regular_file_atomic};
use crate::hash::sha256_hex;
use crate::helper_proto::{read_sysctl_dropin_key, SysctlKey};
use crate::paths::TunerPaths;
use std::fs;

const BACKUP_SCHEMA_V1: &str = "BANYUX-TUNER-BACKUP-V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryBackup {
    Sysctl {
        key: SysctlKey,
        dropin_existed_before: bool,
        dropin_prev_value: Option<u32>,
        runtime_prev_value: u32,
        applied_value: u32,
    },
    CpuGovernor {
        previous_governor: String,
        applied_governor: String,
    },
    CpuEpp {
        previous_epp: String,
        applied_epp: String,
    },
    PowerProfile {
        previous_profile: String,
        applied_profile: String,
    },
    UserAutostart {
        desktop_id: String,
        user_file_existed_before: bool,
        prev_bytes_hex: String,
        prev_sha256: String,
        applied_sha256: String,
    },
}

impl EntryBackup {
    pub fn target_summary(&self) -> String {
        match self {
            Self::Sysctl { key, .. } => key.as_str().to_string(),
            Self::CpuGovernor { .. } => "cpufreq.scaling_governor".to_string(),
            Self::CpuEpp { .. } => "cpufreq.energy_performance_preference".to_string(),
            Self::PowerProfile { .. } => "power_profile".to_string(),
            Self::UserAutostart { desktop_id, .. } => format!("autostart:{desktop_id}"),
        }
    }

    pub fn serialize_line(&self) -> String {
        match self {
            Self::Sysctl {
                key,
                dropin_existed_before,
                dropin_prev_value,
                runtime_prev_value,
                applied_value,
            } => format!(
                "entry = sysctl|{}|{}|{}|{}|{}",
                key.as_str(),
                if *dropin_existed_before { 1 } else { 0 },
                dropin_prev_value
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                runtime_prev_value,
                applied_value
            ),
            Self::CpuGovernor {
                previous_governor,
                applied_governor,
            } => format!("entry = governor|{previous_governor}|{applied_governor}"),
            Self::CpuEpp {
                previous_epp,
                applied_epp,
            } => format!("entry = epp|{previous_epp}|{applied_epp}"),
            Self::PowerProfile {
                previous_profile,
                applied_profile,
            } => format!("entry = power|{previous_profile}|{applied_profile}"),
            Self::UserAutostart {
                desktop_id,
                user_file_existed_before,
                prev_bytes_hex,
                prev_sha256,
                applied_sha256,
            } => format!(
                "entry = autostart|{}|{}|{}|{}|{}",
                desktop_id,
                if *user_file_existed_before { 1 } else { 0 },
                prev_bytes_hex,
                prev_sha256,
                applied_sha256
            ),
        }
    }

    pub fn parse_line(val: &str) -> Result<Self, TunerError> {
        let parts: Vec<&str> = val.split('|').collect();
        let Some(&kind) = parts.first() else {
            return Err(TunerError::Parse("Empty backup entry".to_string()));
        };
        match kind {
            "sysctl" if parts.len() == 6 => {
                let key = SysctlKey::parse_str(parts[1])?;
                let dropin_existed_before = parts[2] == "1";
                let dropin_prev_value = if parts[3] == "none" {
                    None
                } else {
                    Some(
                        parts[3]
                            .parse::<u32>()
                            .map_err(|_| TunerError::Parse("Bad sysctl dropin_prev".to_string()))?,
                    )
                };
                let runtime_prev_value = parts[4]
                    .parse::<u32>()
                    .map_err(|_| TunerError::Parse("Bad sysctl runtime_prev".to_string()))?;
                let applied_value = parts[5]
                    .parse::<u32>()
                    .map_err(|_| TunerError::Parse("Bad sysctl applied".to_string()))?;
                Ok(Self::Sysctl {
                    key,
                    dropin_existed_before,
                    dropin_prev_value,
                    runtime_prev_value,
                    applied_value,
                })
            }
            "governor" if parts.len() == 3 => Ok(Self::CpuGovernor {
                previous_governor: parts[1].to_string(),
                applied_governor: parts[2].to_string(),
            }),
            "epp" if parts.len() == 3 => Ok(Self::CpuEpp {
                previous_epp: parts[1].to_string(),
                applied_epp: parts[2].to_string(),
            }),
            "power" if parts.len() == 3 => Ok(Self::PowerProfile {
                previous_profile: parts[1].to_string(),
                applied_profile: parts[2].to_string(),
            }),
            "autostart" if parts.len() == 6 => Ok(Self::UserAutostart {
                desktop_id: parts[1].to_string(),
                user_file_existed_before: parts[2] == "1",
                prev_bytes_hex: parts[3].to_string(),
                prev_sha256: parts[4].to_string(),
                applied_sha256: parts[5].to_string(),
            }),
            _ => Err(TunerError::Parse(format!("Malformed backup line '{val}'"))),
        }
    }
}

pub fn capture_pre_apply_backup(
    paths: &TunerPaths,
    target: &TuningTarget,
) -> Result<EntryBackup, TunerError> {
    match target {
        TuningTarget::SysctlVmSwappiness { value } => {
            let key = SysctlKey::VmSwappiness;
            let (existed, dropin_prev) = read_sysctl_dropin_key(paths, key)?;
            let runtime_prev = fs::read_to_string(paths.proc_dir.join(key.proc_rel_path()))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(60);
            Ok(EntryBackup::Sysctl {
                key,
                dropin_existed_before: existed,
                dropin_prev_value: dropin_prev,
                runtime_prev_value: runtime_prev,
                applied_value: *value,
            })
        }
        TuningTarget::SysctlVfsCachePressure { value } => {
            let key = SysctlKey::VmVfsCachePressure;
            let (existed, dropin_prev) = read_sysctl_dropin_key(paths, key)?;
            let runtime_prev = fs::read_to_string(paths.proc_dir.join(key.proc_rel_path()))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(100);
            Ok(EntryBackup::Sysctl {
                key,
                dropin_existed_before: existed,
                dropin_prev_value: dropin_prev,
                runtime_prev_value: runtime_prev,
                applied_value: *value,
            })
        }
        TuningTarget::CpuScalingGovernor { governor } => {
            let prev = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/scaling_governor"),
            )
            .map_err(|e| TunerError::Io(format!("Cannot read current governor: {e}")))?;
            Ok(EntryBackup::CpuGovernor {
                previous_governor: prev.trim().to_string(),
                applied_governor: governor.clone(),
            })
        }
        TuningTarget::CpuEnergyPerformancePreference { preference } => {
            let prev = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/energy_performance_preference"),
            )
            .map_err(|e| TunerError::Io(format!("Cannot read current EPP: {e}")))?;
            Ok(EntryBackup::CpuEpp {
                previous_epp: prev.trim().to_string(),
                applied_epp: preference.clone(),
            })
        }
        TuningTarget::PowerProfileDaemon { profile } => {
            let prev = fs::read_to_string(paths.sys_dir.join("firmware/acpi/platform_profile"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "balanced".to_string());
            Ok(EntryBackup::PowerProfile {
                previous_profile: prev,
                applied_profile: profile.clone(),
            })
        }
        TuningTarget::UserAutostartDisable { desktop_id } => {
            let user_dir = paths.user_autostart_dir();
            match read_regular_file_nofollow(&user_dir, desktop_id, 262_144)? {
                Some((bytes, _)) => Ok(EntryBackup::UserAutostart {
                    desktop_id: desktop_id.clone(),
                    user_file_existed_before: true,
                    prev_bytes_hex: hex_encode(&bytes),
                    prev_sha256: sha256_hex(&bytes),
                    applied_sha256: String::new(),
                }),
                None => Ok(EntryBackup::UserAutostart {
                    desktop_id: desktop_id.clone(),
                    user_file_existed_before: false,
                    prev_bytes_hex: String::new(),
                    prev_sha256: String::new(),
                    applied_sha256: String::new(),
                }),
            }
        }
    }
}

pub fn save_backup_bundle(
    paths: &TunerPaths,
    tx_id: &str,
    entries: &[EntryBackup],
) -> Result<(), TunerError> {
    let mut out = format!("schema = {BACKUP_SCHEMA_V1}\ntx_id = {tx_id}\n");
    for e in entries {
        out.push_str(&e.serialize_line());
        out.push('\n');
    }
    write_regular_file_atomic(
        &paths.backups_dir(),
        &format!("{tx_id}.backup"),
        out.as_bytes(),
        0o600,
        0o700,
    )
}

pub fn load_backup_bundle(paths: &TunerPaths, tx_id: &str) -> Result<Vec<EntryBackup>, TunerError> {
    let fname = format!("{tx_id}.backup");
    let Some((bytes, _)) = read_regular_file_nofollow(&paths.backups_dir(), &fname, 524_288)?
    else {
        return Err(TunerError::NotFound(format!(
            "Backup bundle for transaction '{tx_id}' not found"
        )));
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut entries = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("entry = ") {
            entries.push(EntryBackup::parse_line(rest)?);
        }
    }
    Ok(entries)
}

pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, TunerError> {
    if hex.len() % 2 != 0 {
        return Err(TunerError::Parse("Odd-length hex string".to_string()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TunerError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TunerError::Parse("Invalid hex character".to_string())),
    }
}
