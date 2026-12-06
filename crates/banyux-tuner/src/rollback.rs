// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::backup::{load_backup_bundle, EntryBackup};
use crate::error::TunerError;
use crate::fs_safe::{json_escape, read_regular_file_nofollow};
use crate::hash::sha256_hex;
use crate::helper_proto::read_sysctl_dropin_key;
use crate::paths::TunerPaths;
use crate::transaction::{
    load_transaction, restore_single_backup_unconditional, save_transaction_record,
    TransactionState,
};
use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackStatus {
    CompletedClean,
    PartialConflictBlocked,
    AllConflictBlocked,
}

impl RollbackStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompletedClean => "completed_clean",
            Self::PartialConflictBlocked => "partial_conflict_blocked",
            Self::AllConflictBlocked => "all_conflict_blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackEntryOutcome {
    pub target: String,
    pub restored: bool,
    pub conflict_detected: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    pub tx_id: String,
    pub status: RollbackStatus,
    pub outcomes: Vec<RollbackEntryOutcome>,
}

pub fn rollback_transaction(
    paths: &TunerPaths,
    tx_id: &str,
    confirmed: bool,
) -> Result<RollbackReport, TunerError> {
    if !confirmed {
        return Err(TunerError::ConfirmationRequired(
            "Rollback requires explicit confirmation ('--yes' or UI confirmation dialog)."
                .to_string(),
        ));
    }

    let mut tx = load_transaction(paths, tx_id)?;
    if !matches!(
        tx.state,
        TransactionState::AppliedVerified | TransactionState::PartiallyRolledBack
    ) {
        return Err(TunerError::Validation(format!(
            "Transaction '{tx_id}' cannot be rolled back from state '{}'",
            tx.state.as_str()
        )));
    }
    let backups = load_backup_bundle(paths, tx_id)?;
    if backups.is_empty() {
        return Err(TunerError::Validation(format!(
            "Transaction '{tx_id}' has no restorable backup entries."
        )));
    }

    let mut outcomes = Vec::with_capacity(backups.len());
    let mut restored_count = 0usize;
    let mut conflict_count = 0usize;

    for entry in backups.iter().rev() {
        if let Some(conflict_reason) = detect_external_conflict(paths, entry)? {
            conflict_count += 1;
            outcomes.push(RollbackEntryOutcome {
                target: entry.target_summary(),
                restored: false,
                conflict_detected: true,
                detail: conflict_reason,
            });
            continue;
        }

        restore_single_backup_unconditional(paths, entry)?;
        restored_count += 1;
        outcomes.push(RollbackEntryOutcome {
            target: entry.target_summary(),
            restored: true,
            conflict_detected: false,
            detail: "Restored to pre-transaction configuration".to_string(),
        });
    }

    let status = if conflict_count == 0 {
        tx.state = TransactionState::RolledBack;
        RollbackStatus::CompletedClean
    } else if restored_count > 0 {
        tx.state = TransactionState::PartiallyRolledBack;
        RollbackStatus::PartialConflictBlocked
    } else {
        RollbackStatus::AllConflictBlocked
    };
    save_transaction_record(paths, &tx)?;

    Ok(RollbackReport {
        tx_id: tx_id.to_string(),
        status,
        outcomes,
    })
}

fn detect_external_conflict(
    paths: &TunerPaths,
    entry: &EntryBackup,
) -> Result<Option<String>, TunerError> {
    match entry {
        EntryBackup::Sysctl {
            key, applied_value, ..
        } => {
            let (exists, dropin_cur) = read_sysctl_dropin_key(paths, *key)?;
            if !exists || dropin_cur != Some(*applied_value) {
                return Ok(Some(format!(
                    "{} in 90-banyux-tuner.conf was modified externally (expected {}, found {:?}); preserving external value",
                    key.as_str(),
                    applied_value,
                    dropin_cur
                )));
            }
            let rt_cur = fs::read_to_string(paths.proc_dir.join(key.proc_rel_path()))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            if let Some(cur_v) = rt_cur {
                if cur_v != *applied_value {
                    return Ok(Some(format!(
                        "Runtime {} changed externally to {} (expected {}); preserving external state",
                        key.as_str(),
                        cur_v,
                        applied_value
                    )));
                }
            }
            Ok(None)
        }
        EntryBackup::CpuGovernor {
            previous_governor,
            applied_governor,
        } => {
            let cur = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/scaling_governor"),
            )
            .ok()
            .map(|s| s.trim().to_string());
            if let Some(c) = cur {
                if c != *applied_governor && c != *previous_governor {
                    return Ok(Some(format!(
                        "CPU scaling_governor changed externally to '{c}' (expected '{applied_governor}')"
                    )));
                }
            }
            Ok(None)
        }
        EntryBackup::CpuEpp {
            previous_epp,
            applied_epp,
        } => {
            let cur = fs::read_to_string(
                paths
                    .sys_dir
                    .join("devices/system/cpu/cpufreq/policy0/energy_performance_preference"),
            )
            .ok()
            .map(|s| s.trim().to_string());
            if let Some(c) = cur {
                if c != *applied_epp && c != *previous_epp {
                    return Ok(Some(format!(
                        "CPU EPP changed externally to '{c}' (expected '{applied_epp}')"
                    )));
                }
            }
            Ok(None)
        }
        EntryBackup::PowerProfile {
            previous_profile,
            applied_profile,
        } => {
            if let Some(c) = crate::inspector::read_active_power_profile(paths) {
                if c != *applied_profile && c != *previous_profile {
                    return Ok(Some(format!(
                        "Power profile changed externally to '{c}' (expected '{applied_profile}')"
                    )));
                }
            }
            Ok(None)
        }
        EntryBackup::UserAutostart {
            desktop_id,
            applied_sha256,
            ..
        } => {
            let Some((bytes, _)) =
                read_regular_file_nofollow(&paths.user_autostart_dir(), desktop_id, 262_144)?
            else {
                return Ok(Some(format!(
                    "User override '{desktop_id}' was already deleted externally"
                )));
            };
            let cur_sha = sha256_hex(&bytes);
            if !applied_sha256.is_empty() && cur_sha != *applied_sha256 {
                return Ok(Some(format!(
                    "User override '{desktop_id}' was edited externally after apply (digest mismatch)"
                )));
            }
            Ok(None)
        }
    }
}

pub fn rollback_report_to_json(r: &RollbackReport) -> String {
    let items: Vec<String> = r
        .outcomes
        .iter()
        .map(|o| {
            format!(
                "{{\"target\":\"{}\",\"restored\":{},\"conflict_detected\":{},\"detail\":\"{}\"}}",
                json_escape(&o.target),
                o.restored,
                o.conflict_detected,
                json_escape(&o.detail)
            )
        })
        .collect();
    format!(
        "{{\"tx_id\":\"{}\",\"status\":\"{}\",\"outcomes\":[{}]}}",
        json_escape(&r.tx_id),
        r.status.as_str(),
        items.join(",")
    )
}
