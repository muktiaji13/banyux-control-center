// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::fs_safe::{sanitize_text, validate_single_filename};
use crate::inspector::SystemProfile;
use crate::paths::TunerPaths;

pub const MIN_SAFE_SWAPPINESS: u32 = 10;
pub const MAX_SAFE_SWAPPINESS: u32 = 100;
pub const MIN_SAFE_VFS_CACHE_PRESSURE: u32 = 50;
pub const MAX_SAFE_VFS_CACHE_PRESSURE: u32 = 150;

pub const ALLOWED_GOVERNORS: [&str; 5] = [
    "schedutil",
    "powersave",
    "ondemand",
    "performance",
    "conservative",
];

pub const ALLOWED_EPP_VALUES: [&str; 5] = [
    "default",
    "balance_performance",
    "balance_power",
    "power",
    "performance",
];

pub const ALLOWED_POWER_PROFILES: [&str; 3] = ["power-saver", "balanced", "performance"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuningTarget {
    SysctlVmSwappiness { value: u32 },
    SysctlVfsCachePressure { value: u32 },
    CpuScalingGovernor { governor: String },
    CpuEnergyPerformancePreference { preference: String },
    PowerProfileDaemon { profile: String },
    UserAutostartDisable { desktop_id: String },
}

impl TuningTarget {
    pub fn label(&self) -> String {
        match self {
            Self::SysctlVmSwappiness { .. } => "Kernel VM Swappiness (vm.swappiness)".to_string(),
            Self::SysctlVfsCachePressure { .. } => {
                "Kernel VFS Cache Pressure (vm.vfs_cache_pressure)".to_string()
            }
            Self::CpuScalingGovernor { .. } => "CPU Scaling Governor (cpufreq)".to_string(),
            Self::CpuEnergyPerformancePreference { .. } => {
                "CPU Energy Performance Preference (EPP)".to_string()
            }
            Self::PowerProfileDaemon { .. } => {
                "System Power Profile (power-profiles-daemon)".to_string()
            }
            Self::UserAutostartDisable { desktop_id } => {
                format!("User XDG Autostart Override ({desktop_id})")
            }
        }
    }

    pub fn proposed_value_str(&self) -> String {
        match self {
            Self::SysctlVmSwappiness { value } => value.to_string(),
            Self::SysctlVfsCachePressure { value } => value.to_string(),
            Self::CpuScalingGovernor { governor } => governor.clone(),
            Self::CpuEnergyPerformancePreference { preference } => preference.clone(),
            Self::PowerProfileDaemon { profile } => profile.clone(),
            Self::UserAutostartDisable { .. } => "Hidden=true".to_string(),
        }
    }

    pub fn requires_system_helper(&self) -> bool {
        !matches!(self, Self::UserAutostartDisable { .. })
    }

    pub fn to_spec_string(&self) -> String {
        match self {
            Self::SysctlVmSwappiness { value } => format!("sysctl.vm.swappiness:{value}"),
            Self::SysctlVfsCachePressure { value } => {
                format!("sysctl.vm.vfs_cache_pressure:{value}")
            }
            Self::CpuScalingGovernor { governor } => format!("cpufreq.governor:{governor}"),
            Self::CpuEnergyPerformancePreference { preference } => {
                format!("cpufreq.epp:{preference}")
            }
            Self::PowerProfileDaemon { profile } => format!("power.profile:{profile}"),
            Self::UserAutostartDisable { desktop_id } => {
                format!("xdg.autostart.disable:{desktop_id}")
            }
        }
    }

    pub fn from_spec_string(spec: &str) -> Option<Self> {
        let (kind, val) = spec.trim().split_once(':')?;
        match kind {
            "sysctl.vm.swappiness" => Some(Self::SysctlVmSwappiness {
                value: val.parse().ok()?,
            }),
            "sysctl.vm.vfs_cache_pressure" => Some(Self::SysctlVfsCachePressure {
                value: val.parse().ok()?,
            }),
            "cpufreq.governor" => Some(Self::CpuScalingGovernor {
                governor: val.to_string(),
            }),
            "cpufreq.epp" => Some(Self::CpuEnergyPerformancePreference {
                preference: val.to_string(),
            }),
            "power.profile" => Some(Self::PowerProfileDaemon {
                profile: val.to_string(),
            }),
            "xdg.autostart.disable" => Some(Self::UserAutostartDisable {
                desktop_id: val.to_string(),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityStatus {
    Supported { reason: String },
    Unsupported { reason: String },
}

impl CompatibilityStatus {
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::Supported { .. })
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::Supported { reason } | Self::Unsupported { reason } => reason,
        }
    }
}

pub fn is_valid_desktop_id(desktop_id: &str) -> bool {
    if validate_single_filename(desktop_id).is_err() || !desktop_id.ends_with(".desktop") {
        return false;
    }
    let stem = desktop_id.trim_end_matches(".desktop");
    !stem.is_empty()
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
}

pub fn evaluate_target_compatibility(
    paths: &TunerPaths,
    profile: &SystemProfile,
    target: &TuningTarget,
) -> CompatibilityStatus {
    match target {
        TuningTarget::SysctlVmSwappiness { value } => {
            if !(*value >= MIN_SAFE_SWAPPINESS && *value <= MAX_SAFE_SWAPPINESS) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "vm.swappiness={value} is outside safe policy bounds ({MIN_SAFE_SWAPPINESS}..={MAX_SAFE_SWAPPINESS})"
                    ),
                };
            }
            if profile.memory.swappiness.is_none()
                && !paths.proc_dir.join("sys/vm/swappiness").is_file()
            {
                return CompatibilityStatus::Unsupported {
                    reason: "/proc/sys/vm/swappiness is unavailable in this kernel environment"
                        .to_string(),
                };
            }
            CompatibilityStatus::Supported {
                reason: "Kernel exposes /proc/sys/vm/swappiness and value is within safe bounds"
                    .to_string(),
            }
        }
        TuningTarget::SysctlVfsCachePressure { value } => {
            if !(*value >= MIN_SAFE_VFS_CACHE_PRESSURE && *value <= MAX_SAFE_VFS_CACHE_PRESSURE) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "vm.vfs_cache_pressure={value} is outside safe policy bounds ({MIN_SAFE_VFS_CACHE_PRESSURE}..={MAX_SAFE_VFS_CACHE_PRESSURE})"
                    ),
                };
            }
            if profile.memory.vfs_cache_pressure.is_none()
                && !paths.proc_dir.join("sys/vm/vfs_cache_pressure").is_file()
            {
                return CompatibilityStatus::Unsupported {
                    reason:
                        "/proc/sys/vm/vfs_cache_pressure is unavailable in this kernel environment"
                            .to_string(),
                };
            }
            CompatibilityStatus::Supported {
                reason:
                    "Kernel exposes /proc/sys/vm/vfs_cache_pressure and value is within safe bounds"
                        .to_string(),
            }
        }
        TuningTarget::CpuScalingGovernor { governor } => {
            if !ALLOWED_GOVERNORS.contains(&governor.as_str()) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Governor '{}' is not in the safe allowlist",
                        sanitize_text(governor)
                    ),
                };
            }
            if profile.cpu.available_governors.is_empty() {
                return CompatibilityStatus::Unsupported {
                    reason: "CPU frequency scaling governors are not exposed on this hardware/VM"
                        .to_string(),
                };
            }
            if !profile
                .cpu
                .available_governors
                .iter()
                .any(|g| g == governor)
            {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Governor '{}' is not supported by active driver '{}' (available: {})",
                        sanitize_text(governor),
                        profile.cpu.scaling_driver.as_deref().unwrap_or("cpufreq"),
                        profile.cpu.available_governors.join(", ")
                    ),
                };
            }
            CompatibilityStatus::Supported {
                reason: format!(
                    "Supported by CPU scaling driver '{}'",
                    profile.cpu.scaling_driver.as_deref().unwrap_or("cpufreq")
                ),
            }
        }
        TuningTarget::CpuEnergyPerformancePreference { preference } => {
            if !ALLOWED_EPP_VALUES.contains(&preference.as_str()) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "EPP '{}' is not in the safe allowlist",
                        sanitize_text(preference)
                    ),
                };
            }
            if profile.cpu.energy_performance_preference.is_none()
                || profile.cpu.available_epp.is_empty()
            {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Hardware/driver '{}' does not expose energy_performance_preference sysfs",
                        profile.cpu.scaling_driver.as_deref().unwrap_or("cpufreq")
                    ),
                };
            }
            if !profile.cpu.available_epp.iter().any(|p| p == preference) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "EPP '{}' is not supported on this CPU (available: {})",
                        sanitize_text(preference),
                        profile.cpu.available_epp.join(", ")
                    ),
                };
            }
            CompatibilityStatus::Supported {
                reason: "CPU exposes hardware Energy Performance Preference".to_string(),
            }
        }
        TuningTarget::PowerProfileDaemon { profile: p_name } => {
            if !ALLOWED_POWER_PROFILES.contains(&p_name.as_str()) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Power profile '{}' is not a valid power-profiles-daemon mode",
                        sanitize_text(p_name)
                    ),
                };
            }
            if !profile.power.has_powerprofilesctl {
                return CompatibilityStatus::Unsupported {
                    reason:
                        "powerprofilesctl (power-profiles-daemon) is not installed on this system"
                            .to_string(),
                };
            }
            if !profile.power.available_profiles.is_empty()
                && !profile.power.available_profiles.iter().any(|p| p == p_name)
            {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Power profile '{}' is not supported on this hardware",
                        sanitize_text(p_name)
                    ),
                };
            }
            CompatibilityStatus::Supported {
                reason: "Supported via installed power-profiles-daemon".to_string(),
            }
        }
        TuningTarget::UserAutostartDisable { desktop_id } => {
            if !is_valid_desktop_id(desktop_id) {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Invalid XDG desktop entry identifier '{}'",
                        sanitize_text(desktop_id)
                    ),
                };
            }
            let found_enabled = profile
                .startup
                .apps
                .iter()
                .any(|a| a.desktop_id == *desktop_id && a.enabled);
            if !found_enabled {
                return CompatibilityStatus::Unsupported {
                    reason: format!(
                        "Autostart entry '{}' is not present or already disabled",
                        sanitize_text(desktop_id)
                    ),
                };
            }
            CompatibilityStatus::Supported {
                reason: "Reversible user-level ~/.config/autostart override".to_string(),
            }
        }
    }
}
