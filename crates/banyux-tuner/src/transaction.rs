// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::backup::{capture_pre_apply_backup, hex_decode, save_backup_bundle, EntryBackup};
use crate::compatibility::{
    evaluate_target_compatibility, is_valid_desktop_id, CompatibilityStatus, TuningTarget,
};
use crate::error::TunerError;
use crate::fs_safe::{
    json_escape, read_regular_file_nofollow, sanitize_text, unlink_regular_file_nofollow,
    write_regular_file_atomic,
};
use crate::hash::sha256_hex;
use crate::helper_proto::{dispatch_privileged_op, read_sysctl_dropin_key, HelperOp, SysctlKey};
use crate::paths::TunerPaths;
use crate::planner::{load_plan, now_unix_secs};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

const TX_SCHEMA_V1: &str = "BANYUX-TUNER-TX-V1";
static TX_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionState {
    AppliedVerified,
    RolledBack,
    PartiallyRolledBack,
    RolledBackAfterVerificationFailure,
    Failed,
}

impl TransactionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppliedVerified => "applied_verified",
            Self::RolledBack => "rolled_back",
            Self::PartiallyRolledBack => "partially_rolled_back",
            Self::RolledBackAfterVerificationFailure => "rolled_back_after_verification_failure",
            Self::Failed => "failed",
        }
    }

    pub fn parse_str(raw: &str) -> Self {
        match raw.trim() {
            "applied_verified" => Self::AppliedVerified,
            "rolled_back" => Self::RolledBack,
            "partially_rolled_back" => Self::PartiallyRolledBack,
            "rolled_back_after_verification_failure" => Self::RolledBackAfterVerificationFailure,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionEntryRecord {
    pub target_spec: String,
    pub previous_value: String,
    pub applied_value: String,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionRecord {
    pub tx_id: String,
    pub plan_id: String,
    pub timestamp_unix_secs: u64,
    pub source_label: String,
    pub state: TransactionState,
    pub entries: Vec<TransactionEntryRecord>,
    pub error_note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOptions {
    pub confirmed: bool,
}

fn next_tx_id(ts: u64) -> String {
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("tx-{ts}-{}-{seq:04}", std::process::id())
}

pub fn apply_plan(
    paths: &TunerPaths,
    plan_id: &str,
    options: ApplyOptions,
) -> Result<TransactionRecord, TunerError> {
    apply_plan_with_hook(paths, plan_id, options, |_, _| Ok(()))
}

pub fn apply_plan_with_hook<F>(
    paths: &TunerPaths,
    plan_id: &str,
    options: ApplyOptions,
    mut pre_verify_hook: F,
) -> Result<TransactionRecord, TunerError>
where
    F: FnMut(usize, &TunerPaths) -> Result<(), TunerError>,
{
    if !options.confirmed {
        return Err(TunerError::ConfirmationRequired(
            "Applying system tuning requires explicit confirmation ('--yes' or UI confirmation dialog)."
                .to_string(),
        ));
    }

    let plan = load_plan(paths, plan_id)?;
    if plan.planned_changes.is_empty() {
        return Err(TunerError::Validation(
            "Selected plan contains zero applicable configuration changes.".to_string(),
        ));
    }

    let profile = crate::inspector::inspect_system(paths)?;
    let ts = now_unix_secs();
    let tx_id = next_tx_id(ts);

    let mut applied_backups: Vec<EntryBackup> = Vec::with_capacity(plan.planned_changes.len());
    let mut entry_records: Vec<TransactionEntryRecord> =
        Vec::with_capacity(plan.planned_changes.len());

    for (idx, change) in plan.planned_changes.iter().enumerate() {
        if let CompatibilityStatus::Unsupported { reason } =
            evaluate_target_compatibility(paths, &profile, &change.target)
        {
            let err = TunerError::Unsupported(reason);
            let _ = emergency_restore_all(paths, &applied_backups);
            let rec = TransactionRecord {
                tx_id: tx_id.clone(),
                plan_id: plan.plan_id.clone(),
                timestamp_unix_secs: ts,
                source_label: plan.source_label.clone(),
                state: TransactionState::Failed,
                entries: entry_records,
                error_note: Some(err.to_string()),
            };
            let _ = save_transaction_record(paths, &rec);
            return Err(err);
        }

        let mut backup = match capture_pre_apply_backup(paths, &change.target) {
            Ok(b) => b,
            Err(err) => {
                let _ = emergency_restore_all(paths, &applied_backups);
                let rec = TransactionRecord {
                    tx_id: tx_id.clone(),
                    plan_id: plan.plan_id.clone(),
                    timestamp_unix_secs: ts,
                    source_label: plan.source_label.clone(),
                    state: TransactionState::Failed,
                    entries: entry_records,
                    error_note: Some(err.to_string()),
                };
                let _ = save_transaction_record(paths, &rec);
                return Err(err);
            }
        };

        if let Err(apply_err) = apply_single_target(paths, &change.target, &mut backup) {
            let _ = emergency_restore_all(paths, &applied_backups);
            let rec = TransactionRecord {
                tx_id: tx_id.clone(),
                plan_id: plan.plan_id.clone(),
                timestamp_unix_secs: ts,
                source_label: plan.source_label.clone(),
                state: TransactionState::Failed,
                entries: entry_records,
                error_note: Some(apply_err.to_string()),
            };
            let _ = save_transaction_record(paths, &rec);
            return Err(apply_err);
        }

        // Target was mutated, so track its backup immediately before verification
        applied_backups.push(backup);

        let verify_res =
            pre_verify_hook(idx, paths).and_then(|()| verify_single_target(paths, &change.target));

        if let Err(v_err) = verify_res {
            let rb_res = emergency_restore_all(paths, &applied_backups);
            let _ = save_backup_bundle(paths, &tx_id, &applied_backups);
            let (final_state, final_note) = match rb_res {
                Ok(()) => (
                    TransactionState::RolledBackAfterVerificationFailure,
                    v_err.to_string(),
                ),
                Err(rb_err) => (
                    TransactionState::Failed,
                    format!("{v_err}; emergency rollback failed: {rb_err}"),
                ),
            };
            let rec = TransactionRecord {
                tx_id: tx_id.clone(),
                plan_id: plan.plan_id.clone(),
                timestamp_unix_secs: ts,
                source_label: plan.source_label.clone(),
                state: final_state,
                entries: entry_records,
                error_note: Some(final_note),
            };
            let _ = save_transaction_record(paths, &rec);
            return Err(v_err);
        }

        entry_records.push(TransactionEntryRecord {
            target_spec: change.target.to_spec_string(),
            previous_value: change.current_value.clone(),
            applied_value: change.proposed_value.clone(),
            verified: true,
        });
    }

    save_backup_bundle(paths, &tx_id, &applied_backups)?;
    let record = TransactionRecord {
        tx_id,
        plan_id: plan.plan_id,
        timestamp_unix_secs: ts,
        source_label: plan.source_label,
        state: TransactionState::AppliedVerified,
        entries: entry_records,
        error_note: None,
    };
    save_transaction_record(paths, &record)?;
    Ok(record)
}

fn apply_single_target(
    paths: &TunerPaths,
    target: &TuningTarget,
    backup: &mut EntryBackup,
) -> Result<(), TunerError> {
    match target {
        TuningTarget::SysctlVmSwappiness { value } => dispatch_privileged_op(
            paths,
            &HelperOp::SetSysctl {
                key: SysctlKey::VmSwappiness,
                value: *value,
            },
        ),
        TuningTarget::SysctlVfsCachePressure { value } => dispatch_privileged_op(
            paths,
            &HelperOp::SetSysctl {
                key: SysctlKey::VmVfsCachePressure,
                value: *value,
            },
        ),
        TuningTarget::CpuScalingGovernor { governor } => dispatch_privileged_op(
            paths,
            &HelperOp::SetGovernor {
                governor: governor.clone(),
            },
        ),
        TuningTarget::CpuEnergyPerformancePreference { preference } => dispatch_privileged_op(
            paths,
            &HelperOp::SetEpp {
                preference: preference.clone(),
            },
        ),
        TuningTarget::PowerProfileDaemon { profile } => dispatch_privileged_op(
            paths,
            &HelperOp::SetPowerProfile {
                profile: profile.clone(),
            },
        ),
        TuningTarget::UserAutostartDisable { desktop_id } => {
            if !is_valid_desktop_id(desktop_id) {
                return Err(TunerError::SafetyViolation(format!(
                    "Invalid desktop_id '{}'",
                    sanitize_text(desktop_id)
                )));
            }
            let user_dir = paths.user_autostart_dir();
            let base_bytes = match read_regular_file_nofollow(&user_dir, desktop_id, 262_144)? {
                Some((b, _)) => b,
                None => match read_regular_file_nofollow(
                    &paths.system_autostart_dir(),
                    desktop_id,
                    262_144,
                )? {
                    Some((b, _)) => b,
                    None => format!(
                        "[Desktop Entry]\nType=Application\nName={}\nHidden=true\n",
                        desktop_id.trim_end_matches(".desktop")
                    )
                    .into_bytes(),
                },
            };
            let rendered = set_desktop_hidden_true(&String::from_utf8_lossy(&base_bytes));
            write_regular_file_atomic(&user_dir, desktop_id, rendered.as_bytes(), 0o644, 0o700)?;
            let new_sha = sha256_hex(rendered.as_bytes());
            if let EntryBackup::UserAutostart { applied_sha256, .. } = backup {
                *applied_sha256 = new_sha;
            }
            Ok(())
        }
    }
}

fn set_desktop_hidden_true(raw: &str) -> String {
    let mut lines = Vec::new();
    let mut in_entry = false;
    let mut saw_entry = false;
    let mut set_hidden = false;

    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if in_entry && !set_hidden {
                lines.push("Hidden=true".to_string());
                set_hidden = true;
            }
            in_entry = t == "[Desktop Entry]";
            if in_entry {
                saw_entry = true;
            }
            lines.push(line.to_string());
            continue;
        }
        if in_entry {
            if let Some((k, _)) = t.split_once('=') {
                if k.trim() == "Hidden" {
                    if !set_hidden {
                        lines.push("Hidden=true".to_string());
                        set_hidden = true;
                    }
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }

    if !saw_entry {
        lines.insert(0, "[Desktop Entry]".to_string());
        lines.push("Hidden=true".to_string());
    } else if !set_hidden {
        lines.push("Hidden=true".to_string());
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

pub fn verify_single_target(paths: &TunerPaths, target: &TuningTarget) -> Result<(), TunerError> {
    match target {
        TuningTarget::SysctlVmSwappiness { value } => {
            let key = SysctlKey::VmSwappiness;
            let (_, dropin_val) = read_sysctl_dropin_key(paths, key)?;
            let rt_val = fs::read_to_string(paths.proc_dir.join(key.proc_rel_path()))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            if dropin_val != Some(*value) || rt_val != Some(*value) {
                return Err(TunerError::VerificationFailed(format!(
                    "Verification mismatch for vm.swappiness: expected {value}, got dropin={dropin_val:?}, runtime={rt_val:?}"
                )));
            }
            Ok(())
        }
        TuningTarget::SysctlVfsCachePressure { value } => {
            let key = SysctlKey::VmVfsCachePressure;
            let (_, dropin_val) = read_sysctl_dropin_key(paths, key)?;
            let rt_val = fs::read_to_string(paths.proc_dir.join(key.proc_rel_path()))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            if dropin_val != Some(*value) || rt_val != Some(*value) {
                return Err(TunerError::VerificationFailed(format!(
                    "Verification mismatch for vm.vfs_cache_pressure: expected {value}, got dropin={dropin_val:?}, runtime={rt_val:?}"
                )));
            }
            Ok(())
        }
        TuningTarget::CpuScalingGovernor { governor } => {
            let actual = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/scaling_governor"),
            )
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
            if actual != *governor {
                return Err(TunerError::VerificationFailed(format!(
                    "Verification mismatch for scaling_governor: expected '{governor}', got '{actual}'"
                )));
            }
            Ok(())
        }
        TuningTarget::CpuEnergyPerformancePreference { preference } => {
            let actual = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/energy_performance_preference"),
            )
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
            if actual != *preference {
                return Err(TunerError::VerificationFailed(format!(
                    "Verification mismatch for EPP: expected '{preference}', got '{actual}'"
                )));
            }
            Ok(())
        }
        TuningTarget::PowerProfileDaemon { profile } => {
            if let Some(actual) = crate::inspector::read_active_power_profile(paths) {
                if actual != *profile {
                    return Err(TunerError::VerificationFailed(format!(
                        "Verification mismatch for power profile: expected '{profile}', got '{actual}'"
                    )));
                }
            }
            Ok(())
        }
        TuningTarget::UserAutostartDisable { desktop_id } => {
            let Some((bytes, _)) =
                read_regular_file_nofollow(&paths.user_autostart_dir(), desktop_id, 262_144)?
            else {
                return Err(TunerError::VerificationFailed(format!(
                    "Expected user override '{desktop_id}' was missing after apply"
                )));
            };
            let txt = String::from_utf8_lossy(&bytes);
            if !txt.lines().any(|l| l.trim() == "Hidden=true") {
                return Err(TunerError::VerificationFailed(format!(
                    "User override '{desktop_id}' did not contain Hidden=true"
                )));
            }
            Ok(())
        }
    }
}

pub(crate) fn restore_single_backup_unconditional(
    paths: &TunerPaths,
    entry: &EntryBackup,
) -> Result<(), TunerError> {
    match entry {
        EntryBackup::Sysctl {
            key,
            dropin_existed_before,
            dropin_prev_value,
            runtime_prev_value,
            ..
        } => dispatch_privileged_op(
            paths,
            &HelperOp::RestoreSysctl {
                key: *key,
                dropin_prev: *dropin_prev_value,
                dropin_existed_before: *dropin_existed_before,
                runtime_prev: *runtime_prev_value,
            },
        ),
        EntryBackup::CpuGovernor {
            previous_governor, ..
        } => dispatch_privileged_op(
            paths,
            &HelperOp::SetGovernor {
                governor: previous_governor.clone(),
            },
        ),
        EntryBackup::CpuEpp { previous_epp, .. } => dispatch_privileged_op(
            paths,
            &HelperOp::SetEpp {
                preference: previous_epp.clone(),
            },
        ),
        EntryBackup::PowerProfile {
            previous_profile, ..
        } => dispatch_privileged_op(
            paths,
            &HelperOp::SetPowerProfile {
                profile: previous_profile.clone(),
            },
        ),
        EntryBackup::UserAutostart {
            desktop_id,
            user_file_existed_before,
            prev_bytes_hex,
            ..
        } => {
            let dir = paths.user_autostart_dir();
            if *user_file_existed_before {
                let raw = hex_decode(prev_bytes_hex)?;
                write_regular_file_atomic(&dir, desktop_id, &raw, 0o644, 0o700)?;
            } else {
                let _ = unlink_regular_file_nofollow(&dir, desktop_id)?;
            }
            Ok(())
        }
    }
}

fn emergency_restore_all(paths: &TunerPaths, backups: &[EntryBackup]) -> Result<(), TunerError> {
    let mut first_err = None;
    for b in backups.iter().rev() {
        if let Err(e) = restore_single_backup_unconditional(paths, b) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn save_transaction_record(
    paths: &TunerPaths,
    rec: &TransactionRecord,
) -> Result<(), TunerError> {
    let mut out = format!(
        "schema = {TX_SCHEMA_V1}\ntx_id = {}\nplan_id = {}\ntimestamp_unix_secs = {}\nsource_label = {}\nstate = {}\n",
        rec.tx_id,
        rec.plan_id,
        rec.timestamp_unix_secs,
        rec.source_label,
        rec.state.as_str()
    );
    if let Some(note) = &rec.error_note {
        out.push_str(&format!("error_note = {}\n", sanitize_text(note)));
    }
    for e in &rec.entries {
        out.push_str(&format!(
            "entry = {}|{}|{}|{}\n",
            e.target_spec.replace('|', "/"),
            sanitize_text(&e.previous_value).replace('|', "/"),
            sanitize_text(&e.applied_value).replace('|', "/"),
            if e.verified { 1 } else { 0 }
        ));
    }
    write_regular_file_atomic(
        &paths.transactions_dir(),
        &format!("{}.tx", rec.tx_id),
        out.as_bytes(),
        0o600,
        0o700,
    )
}

pub fn load_transaction(paths: &TunerPaths, tx_id: &str) -> Result<TransactionRecord, TunerError> {
    if tx_id.contains('/') || tx_id.contains("..") {
        return Err(TunerError::SafetyViolation(
            "Invalid transaction ID".to_string(),
        ));
    }
    let fname = format!("{tx_id}.tx");
    let Some((bytes, _)) = read_regular_file_nofollow(&paths.transactions_dir(), &fname, 262_144)?
    else {
        return Err(TunerError::NotFound(format!(
            "Transaction '{tx_id}' not found"
        )));
    };
    parse_transaction_bytes(tx_id, &bytes)
}

fn parse_transaction_bytes(tx_id: &str, bytes: &[u8]) -> Result<TransactionRecord, TunerError> {
    let raw = String::from_utf8_lossy(bytes);
    let mut plan_id = String::new();
    let mut timestamp_unix_secs = 0u64;
    let mut source_label = String::new();
    let mut state = TransactionState::Failed;
    let mut error_note = None;
    let mut entries = Vec::new();

    for line in raw.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("plan_id = ") {
            plan_id = v.to_string();
        } else if let Some(v) = t.strip_prefix("timestamp_unix_secs = ") {
            timestamp_unix_secs = v.parse().unwrap_or(0);
        } else if let Some(v) = t.strip_prefix("source_label = ") {
            source_label = v.to_string();
        } else if let Some(v) = t.strip_prefix("state = ") {
            state = TransactionState::parse_str(v);
        } else if let Some(v) = t.strip_prefix("error_note = ") {
            error_note = Some(v.to_string());
        } else if let Some(v) = t.strip_prefix("entry = ") {
            let parts: Vec<&str> = v.splitn(4, '|').collect();
            if parts.len() == 4 {
                entries.push(TransactionEntryRecord {
                    target_spec: parts[0].to_string(),
                    previous_value: parts[1].to_string(),
                    applied_value: parts[2].to_string(),
                    verified: parts[3] == "1",
                });
            }
        }
    }

    Ok(TransactionRecord {
        tx_id: tx_id.to_string(),
        plan_id,
        timestamp_unix_secs,
        source_label,
        state,
        entries,
        error_note,
    })
}

pub fn list_transactions(paths: &TunerPaths) -> Result<Vec<TransactionRecord>, TunerError> {
    let dir = paths.transactions_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(&dir)
        .map_err(|e| TunerError::Io(format!("Cannot read transactions directory: {e}")))?;
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        let Some(tx_id) = fname.strip_suffix(".tx") else {
            continue;
        };
        if let Ok(rec) = load_transaction(paths, tx_id) {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| {
        b.timestamp_unix_secs
            .cmp(&a.timestamp_unix_secs)
            .then_with(|| b.tx_id.cmp(&a.tx_id))
    });
    Ok(out)
}

pub fn transaction_to_json(rec: &TransactionRecord) -> String {
    let entries: Vec<String> = rec
        .entries
        .iter()
        .map(|e| {
            format!(
                "{{\"target\":\"{}\",\"previous\":\"{}\",\"applied\":\"{}\",\"verified\":{}}}",
                json_escape(&e.target_spec),
                json_escape(&e.previous_value),
                json_escape(&e.applied_value),
                e.verified
            )
        })
        .collect();
    let err_json = match &rec.error_note {
        Some(n) => format!("\"{}\"", json_escape(n)),
        None => "null".to_string(),
    };
    format!(
        "{{\"tx_id\":\"{}\",\"plan_id\":\"{}\",\"timestamp_unix_secs\":{},\"source_label\":\"{}\",\"state\":\"{}\",\"error_note\":{},\"entries\":[{}]}}",
        json_escape(&rec.tx_id),
        json_escape(&rec.plan_id),
        rec.timestamp_unix_secs,
        json_escape(&rec.source_label),
        rec.state.as_str(),
        err_json,
        entries.join(",")
    )
}
