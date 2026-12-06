// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::analyzer::analyze_system;
use crate::compatibility::{evaluate_target_compatibility, CompatibilityStatus, TuningTarget};
use crate::error::TunerError;
use crate::fs_safe::{
    json_escape, read_regular_file_nofollow, sanitize_text, write_regular_file_atomic,
};
use crate::inspector::{inspect_system, SystemProfile};
use crate::metrics::collect_metrics_window;
use crate::paths::TunerPaths;
use crate::recommender::generate_recommendations;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const PLAN_SCHEMA_V1: &str = "BANYUX-TUNER-PLAN-V1";
static PLAN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedChange {
    pub target: TuningTarget,
    pub target_label: String,
    pub current_value: String,
    pub proposed_value: String,
    pub requires_root: bool,
    pub persistence_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedChange {
    pub target_spec: String,
    pub target_label: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningPlan {
    pub plan_id: String,
    pub created_unix_secs: u64,
    pub source_label: String,
    pub planned_changes: Vec<PlannedChange>,
    pub skipped_changes: Vec<SkippedChange>,
    pub requires_root: bool,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_plan_id(ts: u64) -> String {
    let seq = PLAN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("plan-{ts}-{}-{seq:04}", std::process::id())
}

pub fn current_value_for_target(profile: &SystemProfile, target: &TuningTarget) -> String {
    match target {
        TuningTarget::SysctlVmSwappiness { .. } => profile
            .memory
            .swappiness
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        TuningTarget::SysctlVfsCachePressure { .. } => profile
            .memory
            .vfs_cache_pressure
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        TuningTarget::CpuScalingGovernor { .. } => profile
            .cpu
            .scaling_governor
            .clone()
            .unwrap_or_else(|| "unavailable".to_string()),
        TuningTarget::CpuEnergyPerformancePreference { .. } => profile
            .cpu
            .energy_performance_preference
            .clone()
            .unwrap_or_else(|| "unsupported".to_string()),
        TuningTarget::PowerProfileDaemon { .. } => profile
            .power
            .active_profile
            .clone()
            .unwrap_or_else(|| "unavailable".to_string()),
        TuningTarget::UserAutostartDisable { desktop_id } => profile
            .startup
            .apps
            .iter()
            .find(|a| a.desktop_id == *desktop_id)
            .map(|a| {
                if a.enabled {
                    "Enabled".to_string()
                } else {
                    "Hidden=true".to_string()
                }
            })
            .unwrap_or_else(|| "Not present".to_string()),
    }
}

pub fn persistence_note_for_target(target: &TuningTarget) -> &'static str {
    match target {
        TuningTarget::SysctlVmSwappiness { .. } | TuningTarget::SysctlVfsCachePressure { .. } => {
            "Persistent (/etc/sysctl.d/90-banyux-tuner.conf) + immediate runtime"
        }
        TuningTarget::CpuScalingGovernor { .. }
        | TuningTarget::CpuEnergyPerformancePreference { .. } => {
            "Temporary sysfs runtime setting (resets on reboot)"
        }
        TuningTarget::PowerProfileDaemon { .. } => "Managed via power-profiles-daemon",
        TuningTarget::UserAutostartDisable { .. } => {
            "Persistent user XDG override (~/.config/autostart)"
        }
    }
}

pub fn create_plan_from_targets(
    paths: &TunerPaths,
    source_label: &str,
    targets: Vec<TuningTarget>,
) -> Result<TuningPlan, TunerError> {
    let profile = inspect_system(paths)?;
    let mut planned_changes = Vec::new();
    let mut skipped_changes = Vec::new();

    for target in targets {
        match evaluate_target_compatibility(paths, &profile, &target) {
            CompatibilityStatus::Supported { .. } => {
                let current_value = current_value_for_target(&profile, &target);
                let proposed_value = target.proposed_value_str();
                if current_value == proposed_value {
                    skipped_changes.push(SkippedChange {
                        target_spec: target.to_spec_string(),
                        target_label: target.label(),
                        reason: format!("Already set to '{proposed_value}' (no-op skipped)"),
                    });
                } else {
                    planned_changes.push(PlannedChange {
                        target_label: target.label(),
                        current_value,
                        proposed_value,
                        requires_root: target.requires_system_helper(),
                        persistence_note: persistence_note_for_target(&target).to_string(),
                        target,
                    });
                }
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

    let ts = now_unix_secs();
    let plan_id = next_plan_id(ts);
    let requires_root = planned_changes.iter().any(|c| c.requires_root);
    let plan = TuningPlan {
        plan_id,
        created_unix_secs: ts,
        source_label: sanitize_text(source_label),
        planned_changes,
        skipped_changes,
        requires_root,
    };
    save_plan(paths, &plan)?;
    Ok(plan)
}

pub fn create_plan_from_selector(
    paths: &TunerPaths,
    selector: &str,
) -> Result<TuningPlan, TunerError> {
    let trimmed = selector.trim();
    if let Some(prof_id) = crate::profiles::ProfileId::parse_str(trimmed) {
        let profile = inspect_system(paths)?;
        let eval = crate::profiles::evaluate_profile(paths, &profile, prof_id);
        let targets: Vec<TuningTarget> = eval
            .applicable_changes
            .into_iter()
            .map(|c| c.target)
            .collect();
        let mut plan = create_plan_from_targets(paths, prof_id.slug(), targets)?;
        for sk in eval.skipped_changes {
            if !plan
                .skipped_changes
                .iter()
                .any(|e| e.target_spec == sk.target_spec)
            {
                plan.skipped_changes.push(sk);
            }
        }
        save_plan(paths, &plan)?;
        return Ok(plan);
    }

    if let Some(target) = TuningTarget::from_spec_string(trimmed) {
        return create_plan_from_targets(paths, trimmed, vec![target]);
    }

    // Check matching recommendation ID
    let profile = inspect_system(paths)?;
    let window = if paths.proc_dir.join("stat").is_file() {
        collect_metrics_window(paths, 2, 80)?
    } else {
        crate::metrics::MetricsWindow::from_samples(Vec::new())
    };
    let analysis = analyze_system(&profile, &window);
    let recs = generate_recommendations(paths, &profile, &analysis);
    if let Some(rec) = recs
        .recommendations
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(trimmed))
    {
        let targets: Vec<TuningTarget> = rec
            .proposed_changes
            .iter()
            .map(|c| c.target.clone())
            .collect();
        return create_plan_from_targets(paths, &rec.id, targets);
    }

    Err(TunerError::NotFound(format!(
        "Selector '{}' did not match any target spec, recommendation ID, or profile",
        sanitize_text(trimmed)
    )))
}

pub fn save_plan(paths: &TunerPaths, plan: &TuningPlan) -> Result<(), TunerError> {
    let mut out = format!(
        "schema = {PLAN_SCHEMA_V1}\nplan_id = {}\ncreated_unix_secs = {}\nsource_label = {}\n",
        plan.plan_id, plan.created_unix_secs, plan.source_label
    );
    for c in &plan.planned_changes {
        out.push_str(&format!(
            "change = {}|{}|{}\n",
            c.target.to_spec_string(),
            sanitize_text(&c.current_value).replace('|', "/"),
            sanitize_text(&c.proposed_value).replace('|', "/")
        ));
    }
    for s in &plan.skipped_changes {
        out.push_str(&format!(
            "skipped = {}|{}\n",
            s.target_spec.replace('|', "/"),
            sanitize_text(&s.reason).replace('|', "/")
        ));
    }
    write_regular_file_atomic(
        &paths.plans_dir(),
        &format!("{}.plan", plan.plan_id),
        out.as_bytes(),
        0o600,
        0o700,
    )
}

pub fn load_plan(paths: &TunerPaths, plan_id: &str) -> Result<TuningPlan, TunerError> {
    if plan_id.contains('/') || plan_id.contains("..") {
        return Err(TunerError::SafetyViolation(
            "Invalid plan identifier".to_string(),
        ));
    }
    let fname = format!("{plan_id}.plan");
    let Some((bytes, _)) = read_regular_file_nofollow(&paths.plans_dir(), &fname, 262_144)? else {
        return Err(TunerError::NotFound(format!("Plan '{plan_id}' not found")));
    };
    let raw = String::from_utf8_lossy(&bytes);
    let mut created_unix_secs = 0u64;
    let mut source_label = String::new();
    let mut planned_changes = Vec::new();
    let mut skipped_changes = Vec::new();

    for line in raw.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("created_unix_secs = ") {
            created_unix_secs = v.parse().unwrap_or(0);
        } else if let Some(v) = t.strip_prefix("source_label = ") {
            source_label = v.to_string();
        } else if let Some(v) = t.strip_prefix("change = ") {
            let parts: Vec<&str> = v.splitn(3, '|').collect();
            if parts.len() == 3 {
                if let Some(target) = TuningTarget::from_spec_string(parts[0]) {
                    planned_changes.push(PlannedChange {
                        target_label: target.label(),
                        current_value: parts[1].to_string(),
                        proposed_value: parts[2].to_string(),
                        requires_root: target.requires_system_helper(),
                        persistence_note: persistence_note_for_target(&target).to_string(),
                        target,
                    });
                }
            }
        } else if let Some(v) = t.strip_prefix("skipped = ") {
            if let Some((spec, reason)) = v.split_once('|') {
                let label = TuningTarget::from_spec_string(spec)
                    .map(|t| t.label())
                    .unwrap_or_else(|| spec.to_string());
                skipped_changes.push(SkippedChange {
                    target_spec: spec.to_string(),
                    target_label: label,
                    reason: reason.to_string(),
                });
            }
        }
    }

    let requires_root = planned_changes.iter().any(|c| c.requires_root);
    Ok(TuningPlan {
        plan_id: plan_id.to_string(),
        created_unix_secs,
        source_label,
        planned_changes,
        skipped_changes,
        requires_root,
    })
}

pub fn format_plan(plan: &TuningPlan) -> String {
    let mut out = String::with_capacity(768);
    out.push_str("=== BANYUX System Tuner — Tuning Plan Preview (Dry-Run) ===\n");
    out.push_str(&format!("Plan ID        : {}\n", plan.plan_id));
    out.push_str(&format!("Source         : {}\n", plan.source_label));
    out.push_str(&format!("Requires Root  : {}\n", plan.requires_root));

    if plan.planned_changes.is_empty() {
        out.push_str("Planned Changes: None\n");
    } else {
        out.push_str(&format!(
            "Planned Changes ({}):\n",
            plan.planned_changes.len()
        ));
        for c in &plan.planned_changes {
            out.push_str(&format!(
                "  + {} : {} -> {} [{}]\n",
                c.target_label, c.current_value, c.proposed_value, c.persistence_note
            ));
        }
    }

    if !plan.skipped_changes.is_empty() {
        out.push_str(&format!(
            "Skipped / Unsupported ({}):\n",
            plan.skipped_changes.len()
        ));
        for s in &plan.skipped_changes {
            out.push_str(&format!("  - {} : {}\n", s.target_label, s.reason));
        }
    }
    if !plan.planned_changes.is_empty() {
        out.push_str(&format!(
            "\nTo apply after reviewing: banyux-tuner apply {} --yes\n",
            plan.plan_id
        ));
    }
    out
}

pub fn plan_to_json(plan: &TuningPlan) -> String {
    let planned: Vec<String> = plan
        .planned_changes
        .iter()
        .map(|c| {
            format!(
                "{{\"target\":\"{}\",\"label\":\"{}\",\"current\":\"{}\",\"proposed\":\"{}\",\"requires_root\":{},\"persistence\":\"{}\"}}",
                json_escape(&c.target.to_spec_string()),
                json_escape(&c.target_label),
                json_escape(&c.current_value),
                json_escape(&c.proposed_value),
                c.requires_root,
                json_escape(&c.persistence_note)
            )
        })
        .collect();
    let skipped: Vec<String> = plan
        .skipped_changes
        .iter()
        .map(|s| {
            format!(
                "{{\"target\":\"{}\",\"label\":\"{}\",\"reason\":\"{}\"}}",
                json_escape(&s.target_spec),
                json_escape(&s.target_label),
                json_escape(&s.reason)
            )
        })
        .collect();
    format!(
        "{{\"plan_id\":\"{}\",\"source_label\":\"{}\",\"requires_root\":{},\"planned_changes\":[{}],\"skipped_changes\":[{}]}}",
        json_escape(&plan.plan_id),
        json_escape(&plan.source_label),
        plan.requires_root,
        planned.join(","),
        skipped.join(",")
    )
}
