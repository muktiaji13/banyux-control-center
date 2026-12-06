// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::compatibility::{evaluate_target_compatibility, CompatibilityStatus, TuningTarget};
use crate::fs_safe::json_escape;
use crate::inspector::{PowerSourceState, StorageKind, SystemProfile};
use crate::paths::TunerPaths;
use crate::planner::{current_value_for_target, persistence_note_for_target, SkippedChange};
use crate::recommender::ProposedChange;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileId {
    Balanced,
    LowMemory,
    PowerSaving,
    Performance,
}

impl ProfileId {
    pub const ALL: [ProfileId; 4] = [
        ProfileId::Balanced,
        ProfileId::LowMemory,
        ProfileId::PowerSaving,
        ProfileId::Performance,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::LowMemory => "low-memory",
            Self::PowerSaving => "power-saving",
            Self::Performance => "performance",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Balanced => "Balanced",
            Self::LowMemory => "Low Memory",
            Self::PowerSaving => "Power Saving",
            Self::Performance => "Performance",
        }
    }

    pub fn purpose(self) -> &'static str {
        match self {
            Self::Balanced => {
                "Conservative default profile preserving responsive daily desktop behavior and stable kernel defaults."
            }
            Self::LowMemory => {
                "Optimizes page reclaim balance and reduces non-essential login autostart overhead on <= 8 GiB RAM systems."
            }
            Self::PowerSaving => {
                "Reduces unnecessary CPU and platform power draw where supported by hardware and power-profiles-daemon."
            }
            Self::Performance => {
                "Prioritizes scheduler clock ramp-up and platform performance policy when supported by hardware and cooling."
            }
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "balanced" => Some(Self::Balanced),
            "low-memory" | "low_memory" | "lowmemory" => Some(Self::LowMemory),
            "power-saving" | "power_saving" | "powersaving" => Some(Self::PowerSaving),
            "performance" => Some(Self::Performance),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEvaluation {
    pub id: ProfileId,
    pub title: String,
    pub purpose: String,
    pub supported_hardware_note: String,
    pub supported_os_note: String,
    pub applicable_changes: Vec<ProposedChange>,
    pub skipped_changes: Vec<SkippedChange>,
    pub excluded_unsafe_policies: Vec<String>,
    pub advisories: Vec<String>,
    pub compatible: bool,
}

pub fn evaluate_all_profiles(
    paths: &TunerPaths,
    profile: &SystemProfile,
) -> Vec<ProfileEvaluation> {
    ProfileId::ALL
        .into_iter()
        .map(|id| evaluate_profile(paths, profile, id))
        .collect()
}

pub fn evaluate_profile(
    paths: &TunerPaths,
    profile: &SystemProfile,
    id: ProfileId,
) -> ProfileEvaluation {
    let has_zram = !profile.swap.zram_devices.is_empty();
    let has_hdd = profile
        .storage
        .block_devices
        .iter()
        .any(|b| b.kind == StorageKind::RotationalHdd);
    let driver = profile.cpu.scaling_driver.as_deref().unwrap_or("");
    let is_active_pstate = driver == "intel_pstate" || driver == "amd-pstate-epp";

    let mut candidates: Vec<TuningTarget> = Vec::new();
    let mut advisories: Vec<String> = Vec::new();
    let mut skipped_changes: Vec<SkippedChange> = Vec::new();
    let excluded_unsafe_policies: Vec<String>;
    let supported_hardware_note: String;

    match id {
        ProfileId::Balanced => {
            supported_hardware_note =
                "All x86_64/ARM64 desktops and laptops with Linux cpufreq and VM sysctl support."
                    .to_string();
            excluded_unsafe_policies = vec![
                "Never overrides driver frequency ceilings or voltage curves".to_string(),
                "Never clears Linux page cache or alters security mitigations".to_string(),
            ];
            let bal_swp = if has_zram { 80 } else { 60 };
            candidates.push(TuningTarget::SysctlVmSwappiness { value: bal_swp });
            candidates.push(TuningTarget::SysctlVfsCachePressure { value: 100 });
            let gov = if is_active_pstate {
                "powersave"
            } else {
                "schedutil"
            };
            candidates.push(TuningTarget::CpuScalingGovernor {
                governor: gov.to_string(),
            });
            candidates.push(TuningTarget::CpuEnergyPerformancePreference {
                preference: "balance_performance".to_string(),
            });
            candidates.push(TuningTarget::PowerProfileDaemon {
                profile: "balanced".to_string(),
            });
        }
        ProfileId::LowMemory => {
            supported_hardware_note =
                "Systems with <= 8 GiB physical RAM (e.g., Intel Celeron N4020 4–8 GiB laptops)."
                    .to_string();
            excluded_unsafe_policies = vec![
                "Never automatically terminates or kills running user applications".to_string(),
                "Never writes to /proc/sys/vm/drop_caches (avoids destructive cache thrashing)"
                    .to_string(),
                "Never claims software tuning can increase physical RAM capacity".to_string(),
            ];
            let target_swp = if has_zram {
                90
            } else if has_hdd || profile.swap.swap_total_bytes > 0 {
                20
            } else {
                60
            };
            candidates.push(TuningTarget::SysctlVmSwappiness { value: target_swp });
            candidates.push(TuningTarget::SysctlVfsCachePressure { value: 100 });

            for app in profile
                .startup
                .apps
                .iter()
                .filter(|a| {
                    a.enabled
                        && a.is_user_override
                        && !a.desktop_id.contains("nm-applet")
                        && !a.desktop_id.contains("polkit")
                        && !a.desktop_id.contains("xdg-user-dirs")
                })
                .take(3)
            {
                candidates.push(TuningTarget::UserAutostartDisable {
                    desktop_id: app.desktop_id.clone(),
                });
            }

            if !has_zram {
                advisories.push(
                    "ZRAM is not currently active; installing 'zram-tools' on BANYUX/Ubuntu is recommended for <= 8 GiB systems."
                        .to_string(),
                );
            }
            advisories.push(
                "Review memory-intensive applications manually in BANYUX Control Center -> Task Manager."
                    .to_string(),
            );
        }
        ProfileId::PowerSaving => {
            supported_hardware_note =
                "Battery-equipped laptops and desktops supporting ACPI platform profiles or cpufreq scaling."
                    .to_string();
            excluded_unsafe_policies = vec![
                "Never forces minimum clock lock on AC desktop systems without explicit support"
                    .to_string(),
                "Never overrides firmware thermal or battery charge controller protections"
                    .to_string(),
            ];
            if !profile.power.has_battery
                && profile.power.source == PowerSourceState::DesktopOrUnknown
            {
                advisories.push(
                    "No battery power supply detected (desktop/AC host); battery discharge optimizations are not applicable."
                        .to_string(),
                );
            }
            let gov = if is_active_pstate
                || profile.power.source == PowerSourceState::BatteryDischarging
            {
                "powersave"
            } else {
                "schedutil"
            };
            candidates.push(TuningTarget::CpuScalingGovernor {
                governor: gov.to_string(),
            });
            candidates.push(TuningTarget::CpuEnergyPerformancePreference {
                preference: "balance_power".to_string(),
            });
            candidates.push(TuningTarget::PowerProfileDaemon {
                profile: "power-saver".to_string(),
            });
        }
        ProfileId::Performance => {
            supported_hardware_note =
                "AC-powered laptops and desktops with adequate thermal headroom and cpufreq/platform-profile support."
                    .to_string();
            excluded_unsafe_policies = vec![
                "Never disables CPU thermal throttling, PROCHOT, or Intel/AMD thermal trip points"
                    .to_string(),
                "Never locks cpuinfo_min_freq to maximum frequency or overvolts hardware"
                    .to_string(),
                "Never disables kernel Spectre/Meltdown/security mitigations or AppArmor"
                    .to_string(),
            ];
            if profile.power.source == PowerSourceState::BatteryDischarging {
                advisories.push(
                    "System is currently discharging on battery; Performance profile will increase battery drain."
                        .to_string(),
                );
            }
            candidates.push(TuningTarget::CpuScalingGovernor {
                governor: "performance".to_string(),
            });
            candidates.push(TuningTarget::CpuEnergyPerformancePreference {
                preference: "performance".to_string(),
            });
            candidates.push(TuningTarget::PowerProfileDaemon {
                profile: "performance".to_string(),
            });
        }
    }

    let mut applicable_changes = Vec::new();
    for target in candidates {
        match evaluate_target_compatibility(paths, profile, &target) {
            CompatibilityStatus::Supported { .. } => {
                let current_value = current_value_for_target(profile, &target);
                let proposed_value = target.proposed_value_str();
                applicable_changes.push(ProposedChange {
                    target_label: target.label(),
                    current_value,
                    proposed_value,
                    persistence_note: persistence_note_for_target(&target).to_string(),
                    target,
                });
            }
            CompatibilityStatus::Unsupported { reason } => {
                skipped_changes.push(SkippedChange {
                    target_spec: target.to_spec_string(),
                    target_label: target.label(),
                    reason,
                });
            }
        }
    }

    let compatible = !applicable_changes.is_empty();
    ProfileEvaluation {
        id,
        title: id.title().to_string(),
        purpose: id.purpose().to_string(),
        supported_hardware_note,
        supported_os_note: "BANYUX OS / Ubuntu 22.04+ / modern Linux kernels (>= 5.15)".to_string(),
        applicable_changes,
        skipped_changes,
        excluded_unsafe_policies,
        advisories,
        compatible,
    }
}

pub fn format_profiles_report(evals: &[ProfileEvaluation]) -> String {
    let mut out = String::with_capacity(1536);
    out.push_str("=== BANYUX System Tuner — Optimization Profiles ===\n");
    for ev in evals {
        out.push_str(&format!(
            "\n[{}] {} (compatible={})\n",
            ev.id.slug(),
            ev.title,
            ev.compatible
        ));
        out.push_str(&format!("  Purpose   : {}\n", ev.purpose));
        out.push_str(&format!(
            "  Applicable: {} setting(s) | Skipped (unsupported): {} setting(s)\n",
            ev.applicable_changes.len(),
            ev.skipped_changes.len()
        ));
        for ch in &ev.applicable_changes {
            out.push_str(&format!(
                "    + {} : {} -> {}\n",
                ch.target_label, ch.current_value, ch.proposed_value
            ));
        }
        for sk in &ev.skipped_changes {
            out.push_str(&format!(
                "    - [Skipped] {} : {}\n",
                sk.target_label, sk.reason
            ));
        }
    }
    out
}

pub fn profiles_to_json(evals: &[ProfileEvaluation]) -> String {
    let items: Vec<String> = evals
        .iter()
        .map(|ev| {
            let app: Vec<String> = ev
                .applicable_changes
                .iter()
                .map(|c| {
                    format!(
                        "{{\"target\":\"{}\",\"label\":\"{}\",\"current\":\"{}\",\"proposed\":\"{}\"}}",
                        json_escape(&c.target.to_spec_string()),
                        json_escape(&c.target_label),
                        json_escape(&c.current_value),
                        json_escape(&c.proposed_value)
                    )
                })
                .collect();
            let sk: Vec<String> = ev
                .skipped_changes
                .iter()
                .map(|s| {
                    format!(
                        "{{\"target\":\"{}\",\"reason\":\"{}\"}}",
                        json_escape(&s.target_spec),
                        json_escape(&s.reason)
                    )
                })
                .collect();
            format!(
                "{{\"id\":\"{}\",\"title\":\"{}\",\"purpose\":\"{}\",\"compatible\":{},\"applicable_changes\":[{}],\"skipped_changes\":[{}]}}",
                ev.id.slug(),
                json_escape(&ev.title),
                json_escape(&ev.purpose),
                ev.compatible,
                app.join(","),
                sk.join(",")
            )
        })
        .collect();
    format!("{{\"profiles\":[{}]}}", items.join(","))
}
