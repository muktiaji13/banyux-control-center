// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::analyzer::AnalysisReport;
use crate::compatibility::{evaluate_target_compatibility, CompatibilityStatus, TuningTarget};
use crate::fs_safe::json_escape;
use crate::inspector::{StorageKind, SystemProfile};
use crate::paths::TunerPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Moderate,
    Experimental,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::Experimental => "experimental",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredPrivilege {
    UnprivilegedUser,
    SystemHelper,
    AdvisoryOnly,
}

impl RequiredPrivilege {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnprivilegedUser => "unprivileged_user",
            Self::SystemHelper => "system_helper",
            Self::AdvisoryOnly => "advisory_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reversibility {
    FullyReversible,
    TemporaryUntilReboot,
    ManualAction,
}

impl Reversibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullyReversible => "fully_reversible",
            Self::TemporaryUntilReboot => "temporary_until_reboot",
            Self::ManualAction => "manual_action",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedChange {
    pub target: TuningTarget,
    pub target_label: String,
    pub current_value: String,
    pub proposed_value: String,
    pub persistence_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    pub id: String,
    pub title: String,
    pub explanation: String,
    pub supporting_rule_id: String,
    pub expected_benefit: String,
    pub uncertainty_note: Option<String>,
    pub risk_level: RiskLevel,
    pub compatibility: CompatibilityStatus,
    pub required_privilege: RequiredPrivilege,
    pub reversibility: Reversibility,
    pub reboot_required: bool,
    pub proposed_changes: Vec<ProposedChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecommendationReport {
    pub recommendations: Vec<Recommendation>,
}

pub fn generate_recommendations(
    paths: &TunerPaths,
    profile: &SystemProfile,
    analysis: &AnalysisReport,
) -> RecommendationReport {
    let mut recs = Vec::new();

    for finding in &analysis.findings {
        match finding.rule_id.as_str() {
            "CPU-002" => {
                let desired_gov = if profile
                    .cpu
                    .available_governors
                    .iter()
                    .any(|g| g == "schedutil")
                {
                    "schedutil"
                } else {
                    "powersave"
                };
                let target = TuningTarget::CpuScalingGovernor {
                    governor: desired_gov.to_string(),
                };
                let compat = evaluate_target_compatibility(paths, profile, &target);
                let current_val = profile
                    .cpu
                    .scaling_governor
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                recs.push(Recommendation {
                    id: "REC-CPU-GOV-SCHEDUTIL".to_string(),
                    title: format!("Switch CPU Scaling Governor to '{desired_gov}'"),
                    explanation: finding.explanation.clone(),
                    supporting_rule_id: finding.rule_id.clone(),
                    expected_benefit: "Allows kernel scheduler utilization to scale CPU frequency dynamically on demand while idling efficiently.".to_string(),
                    uncertainty_note: Some("Does not increase peak hardware clock limits; benefit depends on interactive burst workloads.".to_string()),
                    risk_level: RiskLevel::Low,
                    compatibility: compat,
                    required_privilege: RequiredPrivilege::SystemHelper,
                    reversibility: Reversibility::TemporaryUntilReboot,
                    reboot_required: false,
                    proposed_changes: vec![ProposedChange {
                        target_label: target.label(),
                        current_value: current_val,
                        proposed_value: desired_gov.to_string(),
                        persistence_note: "Runtime sysfs change (resets on reboot or via Rollback)".to_string(),
                        target,
                    }],
                });
            }
            "MEM-003" => {
                let has_zram = !profile.swap.zram_devices.is_empty();
                let target_swp = if has_zram { 90u32 } else { 20u32 };
                let target = TuningTarget::SysctlVmSwappiness { value: target_swp };
                let compat = evaluate_target_compatibility(paths, profile, &target);
                let cur = profile
                    .memory
                    .swappiness
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "60".to_string());
                recs.push(Recommendation {
                    id: if has_zram {
                        "REC-VM-SWAPPINESS-ZRAM".to_string()
                    } else {
                        "REC-VM-SWAPPINESS-DISK".to_string()
                    },
                    title: format!("Align vm.swappiness to {target_swp} for Active Swap Tier"),
                    explanation: finding.explanation.clone(),
                    supporting_rule_id: finding.rule_id.clone(),
                    expected_benefit: if has_zram {
                        "Prioritizes fast in-RAM ZRAM compression of cold anonymous pages while retaining active filesystem cache.".to_string()
                    } else {
                        "Reduces premature anonymous page-outs to slower disk-backed swap during multitasking.".to_string()
                    },
                    uncertainty_note: Some("Workload-dependent: workloads that never exceed physical RAM will observe minimal change.".to_string()),
                    risk_level: RiskLevel::Low,
                    compatibility: compat,
                    required_privilege: RequiredPrivilege::SystemHelper,
                    reversibility: Reversibility::FullyReversible,
                    reboot_required: false,
                    proposed_changes: vec![ProposedChange {
                        target_label: target.label(),
                        current_value: cur,
                        proposed_value: target_swp.to_string(),
                        persistence_note: "Persistent in /etc/sysctl.d/90-banyux-tuner.conf + immediate /proc/sys/vm/swappiness".to_string(),
                        target,
                    }],
                });
            }
            "MEM-001" => {
                let has_zram = !profile.swap.zram_devices.is_empty();
                let has_hdd = profile
                    .storage
                    .block_devices
                    .iter()
                    .any(|b| b.kind == StorageKind::RotationalHdd);
                let desired_swp = if has_zram {
                    90u32
                } else if has_hdd || profile.swap.swap_total_bytes > 0 {
                    20u32
                } else {
                    60u32
                };
                let cur_swp = profile.memory.swappiness.unwrap_or(60);
                if cur_swp != desired_swp {
                    let target = TuningTarget::SysctlVmSwappiness { value: desired_swp };
                    let compat = evaluate_target_compatibility(paths, profile, &target);
                    recs.push(Recommendation {
                        id: "REC-MEM-PRESSURE-SWAPPINESS".to_string(),
                        title: format!("Tune vm.swappiness to {desired_swp} Under Sustained Memory Pressure"),
                        explanation: finding.explanation.clone(),
                        supporting_rule_id: finding.rule_id.clone(),
                        expected_benefit: "Adjusts page reclaim balance for current swap backing without forcibly dropping page cache or killing applications.".to_string(),
                        uncertainty_note: Some("Cannot increase physical RAM; close memory-heavy tabs/apps in Task Manager if working set exceeds RAM + swap.".to_string()),
                        risk_level: RiskLevel::Moderate,
                        compatibility: compat,
                        required_privilege: RequiredPrivilege::SystemHelper,
                        reversibility: Reversibility::FullyReversible,
                        reboot_required: false,
                        proposed_changes: vec![ProposedChange {
                            target_label: target.label(),
                            current_value: cur_swp.to_string(),
                            proposed_value: desired_swp.to_string(),
                            persistence_note: "Persistent in /etc/sysctl.d/90-banyux-tuner.conf + immediate runtime update".to_string(),
                            target,
                        }],
                    });
                } else {
                    recs.push(Recommendation {
                        id: "REC-MEM-PRESSURE-ADVISORY".to_string(),
                        title: "Inspect High-Memory Applications in Task Manager".to_string(),
                        explanation: finding.explanation.clone(),
                        supporting_rule_id: finding.rule_id.clone(),
                        expected_benefit: "Reclaiming memory cleanly by closing unused heavy applications stops swap thrashing safely.".to_string(),
                        uncertainty_note: None,
                        risk_level: RiskLevel::Low,
                        compatibility: CompatibilityStatus::Supported {
                            reason: "Available via BANYUX Control Center Task Manager".to_string(),
                        },
                        required_privilege: RequiredPrivilege::AdvisoryOnly,
                        reversibility: Reversibility::ManualAction,
                        reboot_required: false,
                        proposed_changes: Vec::new(),
                    });
                }
            }
            "BOOT-001" => {
                // Pick safe user-owned enabled autostart entries (avoiding core system applets like nm-applet/polkit)
                let candidates: Vec<&crate::inspector::AutostartAppSummary> = profile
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
                    .take(2)
                    .collect();

                if let Some(first_app) = candidates.first() {
                    let target = TuningTarget::UserAutostartDisable {
                        desktop_id: first_app.desktop_id.clone(),
                    };
                    let compat = evaluate_target_compatibility(paths, profile, &target);
                    recs.push(Recommendation {
                        id: format!(
                            "REC-AUTOSTART-{}",
                            first_app
                                .desktop_id
                                .trim_end_matches(".desktop")
                                .to_ascii_uppercase()
                        ),
                        title: format!(
                            "Disable Non-Essential User Autostart Entry '{}'",
                            first_app.name
                        ),
                        explanation: finding.explanation.clone(),
                        supporting_rule_id: finding.rule_id.clone(),
                        expected_benefit: "Reduces post-login CPU/RAM contention without uninstalling the application.".to_string(),
                        uncertainty_note: Some("Takes effect on next desktop login; application remains launchable manually.".to_string()),
                        risk_level: RiskLevel::Low,
                        compatibility: compat,
                        required_privilege: RequiredPrivilege::UnprivilegedUser,
                        reversibility: Reversibility::FullyReversible,
                        reboot_required: false,
                        proposed_changes: vec![ProposedChange {
                            target_label: target.label(),
                            current_value: "Enabled".to_string(),
                            proposed_value: "Hidden=true".to_string(),
                            persistence_note: "Persistent user override in ~/.config/autostart".to_string(),
                            target,
                        }],
                    });
                } else {
                    recs.push(Recommendation {
                        id: "REC-AUTOSTART-REVIEW".to_string(),
                        title: "Review Enabled Startup Applications in Startup Manager".to_string(),
                        explanation: finding.explanation.clone(),
                        supporting_rule_id: finding.rule_id.clone(),
                        expected_benefit:
                            "Disabling unneeded login launchers lowers idle memory usage."
                                .to_string(),
                        uncertainty_note: None,
                        risk_level: RiskLevel::Low,
                        compatibility: CompatibilityStatus::Supported {
                            reason: "Available in BANYUX Control Center Startup Manager"
                                .to_string(),
                        },
                        required_privilege: RequiredPrivilege::AdvisoryOnly,
                        reversibility: Reversibility::ManualAction,
                        reboot_required: false,
                        proposed_changes: Vec::new(),
                    });
                }
            }
            "MEM-002" => {
                recs.push(Recommendation {
                    id: "REC-ZRAM-ADVISORY".to_string(),
                    title: "Enable Compressed ZRAM Swap Package (zram-tools / systemd-zram-generator)".to_string(),
                    explanation: finding.explanation.clone(),
                    supporting_rule_id: finding.rule_id.clone(),
                    expected_benefit: "Provides fast compressed in-RAM swap (~2:1 to 3:1 compression) on <= 8 GiB systems before OOM or disk swap.".to_string(),
                    uncertainty_note: Some("Requires installing 'zram-tools' on Ubuntu/BANYUX OS ('sudo apt install zram-tools') if not preinstalled.".to_string()),
                    risk_level: RiskLevel::Low,
                    compatibility: if profile.os.is_ubuntu_family() {
                        CompatibilityStatus::Supported {
                            reason: "Standard Ubuntu/BANYUX OS zram-tools package available".to_string(),
                        }
                    } else {
                        CompatibilityStatus::Supported {
                            reason: "Supported via systemd-zram-generator on modern Linux distributions".to_string(),
                        }
                    },
                    required_privilege: RequiredPrivilege::AdvisoryOnly,
                    reversibility: Reversibility::ManualAction,
                    reboot_required: false,
                    proposed_changes: Vec::new(),
                });
            }
            "CPU-001" | "IO-001" | "DISK-001" => {
                recs.push(Recommendation {
                    id: format!("REC-{}-ADVISORY", finding.rule_id),
                    title: finding.title.clone(),
                    explanation: finding.explanation.clone(),
                    supporting_rule_id: finding.rule_id.clone(),
                    expected_benefit: finding.potential_impact.clone(),
                    uncertainty_note: Some("Configuration tweaks alone cannot bypass physical CPU core, storage bandwidth, or disk capacity limits.".to_string()),
                    risk_level: RiskLevel::Low,
                    compatibility: CompatibilityStatus::Supported {
                        reason: finding.compatibility_note.clone(),
                    },
                    required_privilege: RequiredPrivilege::AdvisoryOnly,
                    reversibility: Reversibility::ManualAction,
                    reboot_required: false,
                    proposed_changes: Vec::new(),
                });
            }
            _ => {}
        }
    }

    RecommendationReport {
        recommendations: recs,
    }
}

pub fn format_recommendation_report(r: &RecommendationReport) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("=== BANYUX System Tuner — Recommendations ===\n");
    if r.recommendations.is_empty() {
        out.push_str(
            "No configuration changes recommended — current system settings look healthy.\n",
        );
        return out;
    }

    for rec in &r.recommendations {
        out.push_str(&format!(
            "- [{}] {} (from {})\n",
            rec.id, rec.title, rec.supporting_rule_id
        ));
        out.push_str(&format!(
            "  Risk: {} | Privilege: {} | Reversibility: {} | Reboot Required: {}\n",
            rec.risk_level.as_str(),
            rec.required_privilege.as_str(),
            rec.reversibility.as_str(),
            rec.reboot_required
        ));
        out.push_str(&format!(
            "  Compatibility   : {} ({})\n",
            if rec.compatibility.is_supported() {
                "Supported"
            } else {
                "Unsupported"
            },
            rec.compatibility.reason()
        ));
        out.push_str(&format!("  Expected Benefit: {}\n", rec.expected_benefit));
        if let Some(note) = &rec.uncertainty_note {
            out.push_str(&format!("  Note            : {note}\n"));
        }
        for ch in &rec.proposed_changes {
            out.push_str(&format!(
                "  Proposed Change : {} [{} -> {}] ({})\n",
                ch.target_label, ch.current_value, ch.proposed_value, ch.persistence_note
            ));
        }
    }
    out
}

pub fn recommendation_report_to_json(r: &RecommendationReport) -> String {
    let items: Vec<String> = r
        .recommendations
        .iter()
        .map(|rec| {
            let changes: Vec<String> = rec
                .proposed_changes
                .iter()
                .map(|c| {
                    format!(
                        "{{\"target\":\"{}\",\"current\":\"{}\",\"proposed\":\"{}\",\"persistence\":\"{}\"}}",
                        json_escape(&c.target.to_spec_string()),
                        json_escape(&c.current_value),
                        json_escape(&c.proposed_value),
                        json_escape(&c.persistence_note)
                    )
                })
                .collect();
            let unc = match &rec.uncertainty_note {
                Some(u) => format!("\"{}\"", json_escape(u)),
                None => "null".to_string(),
            };
            format!(
                "{{\"id\":\"{}\",\"title\":\"{}\",\"supporting_rule_id\":\"{}\",\"expected_benefit\":\"{}\",\"uncertainty_note\":{},\"risk_level\":\"{}\",\"supported\":{},\"compatibility_reason\":\"{}\",\"required_privilege\":\"{}\",\"reversibility\":\"{}\",\"reboot_required\":{},\"proposed_changes\":[{}]}}",
                json_escape(&rec.id),
                json_escape(&rec.title),
                json_escape(&rec.supporting_rule_id),
                json_escape(&rec.expected_benefit),
                unc,
                rec.risk_level.as_str(),
                rec.compatibility.is_supported(),
                json_escape(rec.compatibility.reason()),
                rec.required_privilege.as_str(),
                rec.reversibility.as_str(),
                rec.reboot_required,
                changes.join(",")
            )
        })
        .collect();

    format!("{{\"recommendations\":[{}]}}", items.join(","))
}
