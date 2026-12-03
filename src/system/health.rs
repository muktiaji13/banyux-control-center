// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::HealthThresholds;
use crate::system::cpu::{CpuSnapshot, CpuUsage};
use crate::system::memory::MemorySnapshot;
use crate::system::storage::RootStorageSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    AttentionNeeded,
    Critical,
    Unavailable,
}

impl HealthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::AttentionNeeded => "Attention Needed",
            Self::Critical => "Critical",
            Self::Unavailable => "Unavailable",
        }
    }

    fn severity_rank(self) -> Option<u8> {
        match self {
            Self::Unavailable => None,
            Self::Healthy => Some(0),
            Self::AttentionNeeded => Some(1),
            Self::Critical => Some(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartHealthState {
    Unavailable,
}

impl SmartHealthState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "Unavailable (Requires Privilege)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHealthReport {
    pub overall_status: HealthStatus,
    pub headline: &'static str,
    pub badge_text: &'static str,
    pub summary: String,
    pub cpu_status: HealthStatus,
    pub cpu_load_status: HealthStatus,
    pub thermal_sensor_status: HealthStatus,
    pub memory_status: HealthStatus,
    pub ram_status: HealthStatus,
    pub swap_status: HealthStatus,
    pub storage_status: HealthStatus,
    pub smart_state: SmartHealthState,
}

pub fn evaluate_device_health(
    cpu: &CpuSnapshot,
    memory: &MemorySnapshot,
    root_storage: Option<&RootStorageSnapshot>,
    thresholds: &HealthThresholds,
) -> DeviceHealthReport {
    let thermal_sensor_status = match cpu.temperature_celsius {
        None => HealthStatus::Unavailable,
        Some(t) => classify_metric(
            t,
            thresholds.cpu_temp_warning_c,
            thresholds.cpu_temp_critical_c,
        ),
    };

    let cpu_load_status = match cpu.usage {
        CpuUsage::Calibrating => HealthStatus::Unavailable,
        CpuUsage::Ready(pct) => classify_metric(
            pct,
            thresholds.cpu_usage_warning_pct,
            thresholds.cpu_usage_critical_pct,
        ),
    };

    let cpu_status = combine_available(&[cpu_load_status, thermal_sensor_status]);

    let (ram_status, swap_status, memory_status) = if memory.total_bytes == 0 {
        (
            HealthStatus::Unavailable,
            HealthStatus::Unavailable,
            HealthStatus::Unavailable,
        )
    } else {
        let ram_st = classify_metric(
            memory.usage_percent,
            thresholds.ram_warning_pct,
            thresholds.ram_critical_pct,
        );
        let swap_st = match memory.swap_usage_percent {
            None => HealthStatus::Unavailable,
            Some(pct) => classify_metric(
                pct,
                thresholds.swap_warning_pct,
                thresholds.swap_critical_pct,
            ),
        };
        (ram_st, swap_st, combine_available(&[ram_st, swap_st]))
    };

    let storage_status = match root_storage {
        Some(root) if root.total_bytes > 0 => classify_metric(
            root.usage_percent,
            thresholds.storage_warning_pct,
            thresholds.storage_critical_pct,
        ),
        _ => HealthStatus::Unavailable,
    };

    let overall_status = combine_available(&[cpu_status, memory_status, storage_status]);

    let (headline, badge_text) = match overall_status {
        HealthStatus::Healthy => ("Device Status: Healthy", "Healthy"),
        HealthStatus::AttentionNeeded => ("Device Status: Attention Needed", "Attention Needed"),
        HealthStatus::Critical => ("Device Status: Critical", "Critical"),
        HealthStatus::Unavailable => ("Device Status: Unavailable", "Unavailable"),
    };

    let summary = build_summary_copy(
        overall_status,
        thermal_sensor_status,
        memory.swap_total_bytes > 0,
    );

    DeviceHealthReport {
        overall_status,
        headline,
        badge_text,
        summary,
        cpu_status,
        cpu_load_status,
        thermal_sensor_status,
        memory_status,
        ram_status,
        swap_status,
        storage_status,
        smart_state: SmartHealthState::Unavailable,
    }
}

fn classify_metric(value: f32, warning: f32, critical: f32) -> HealthStatus {
    if value >= critical {
        HealthStatus::Critical
    } else if value >= warning {
        HealthStatus::AttentionNeeded
    } else {
        HealthStatus::Healthy
    }
}

fn combine_available(statuses: &[HealthStatus]) -> HealthStatus {
    let mut best_rank: Option<u8> = None;
    for s in statuses {
        if let Some(r) = s.severity_rank() {
            if best_rank.map_or(true, |cur| r > cur) {
                best_rank = Some(r);
            }
        }
    }
    match best_rank {
        None => HealthStatus::Unavailable,
        Some(0) => HealthStatus::Healthy,
        Some(1) => HealthStatus::AttentionNeeded,
        _ => HealthStatus::Critical,
    }
}

fn build_summary_copy(
    overall: HealthStatus,
    thermal_status: HealthStatus,
    has_swap: bool,
) -> String {
    let mut unavailable_notes = Vec::with_capacity(3);
    if thermal_status == HealthStatus::Unavailable {
        unavailable_notes.push("CPU thermal sensor");
    }
    if !has_swap {
        unavailable_notes.push("swap space");
    }
    unavailable_notes.push("unprivileged SMART telemetry");

    let optional_note = format!(
        "Unavailable/unconfigured: {}.",
        unavailable_notes.join(", ")
    );

    match overall {
        HealthStatus::Healthy => format!(
            "All readable CPU, memory, and root filesystem (/) metrics are within normal thresholds. {optional_note}"
        ),
        HealthStatus::AttentionNeeded => format!(
            "One or more readable subsystems exceed warning thresholds and warrant inspection. {optional_note}"
        ),
        HealthStatus::Critical => format!(
            "Critical resource or thermal threshold exceeded on a monitored subsystem. {optional_note}"
        ),
        HealthStatus::Unavailable => {
            "Insufficient hardware telemetry is currently readable to determine overall device health."
                .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cpu(usage: CpuUsage, temp: Option<f32>) -> CpuSnapshot {
        CpuSnapshot {
            model_name: Some("Intel(R) Celeron(R) N4020 CPU @ 1.10GHz".to_string()),
            usage,
            logical_cores: 2,
            temperature_celsius: temp,
        }
    }

    fn sample_mem(ram_pct: u64, swap_total: u64, swap_used: u64) -> MemorySnapshot {
        let total = 100 * 1024 * 1024;
        let used = ram_pct * 1024 * 1024;
        MemorySnapshot::from_raw(total, used, total - used, swap_total, swap_used)
    }

    fn sample_root(pct: f32) -> RootStorageSnapshot {
        let total = 100 * 1024 * 1024 * 1024;
        let used = ((pct / 100.0) * total as f32) as u64;
        RootStorageSnapshot {
            mount_point: "/",
            device: "/dev/nvme0n1p2".to_string(),
            fs_type: "ext4".to_string(),
            used_bytes: used,
            avail_bytes: total - used,
            total_bytes: total,
            usage_percent: pct,
        }
    }

    #[test]
    fn missing_thermal_and_unconfigured_swap_remain_healthy_overall() {
        let thresholds = HealthThresholds::default();
        let report = evaluate_device_health(
            &sample_cpu(CpuUsage::Ready(22.0), None),
            &sample_mem(40, 0, 0),
            Some(&sample_root(35.0)),
            &thresholds,
        );
        assert_eq!(report.overall_status, HealthStatus::Healthy);
        assert_eq!(report.cpu_status, HealthStatus::Healthy);
        assert_eq!(report.thermal_sensor_status, HealthStatus::Unavailable);
        assert_eq!(report.memory_status, HealthStatus::Healthy);
        assert_eq!(report.storage_status, HealthStatus::Healthy);
        assert_eq!(report.smart_state, SmartHealthState::Unavailable);
    }

    #[test]
    fn configurable_thresholds_drive_attention_and_critical_transitions() {
        let mut thresholds = HealthThresholds::default();
        let cpu_65c = sample_cpu(CpuUsage::Ready(30.0), Some(65.0));
        let mem_ok = sample_mem(45, 4096, 512);
        let root_ok = sample_root(50.0);

        let default_eval = evaluate_device_health(&cpu_65c, &mem_ok, Some(&root_ok), &thresholds);
        assert_eq!(default_eval.overall_status, HealthStatus::Healthy);
        assert_eq!(default_eval.thermal_sensor_status, HealthStatus::Healthy);

        thresholds.cpu_temp_warning_c = 60.0;
        let custom_warn = evaluate_device_health(&cpu_65c, &mem_ok, Some(&root_ok), &thresholds);
        assert_eq!(
            custom_warn.thermal_sensor_status,
            HealthStatus::AttentionNeeded
        );
        assert_eq!(custom_warn.cpu_status, HealthStatus::AttentionNeeded);
        assert_eq!(custom_warn.overall_status, HealthStatus::AttentionNeeded);

        let crit_storage = sample_root(96.5);
        let crit_eval = evaluate_device_health(&cpu_65c, &mem_ok, Some(&crit_storage), &thresholds);
        assert_eq!(crit_eval.storage_status, HealthStatus::Critical);
        assert_eq!(crit_eval.overall_status, HealthStatus::Critical);
    }

    #[test]
    fn all_subsystems_unavailable_yields_unavailable_overall() {
        let thresholds = HealthThresholds::default();
        let empty_mem = MemorySnapshot::from_raw(0, 0, 0, 0, 0);
        let report = evaluate_device_health(
            &sample_cpu(CpuUsage::Calibrating, None),
            &empty_mem,
            None,
            &thresholds,
        );
        assert_eq!(report.cpu_status, HealthStatus::Unavailable);
        assert_eq!(report.memory_status, HealthStatus::Unavailable);
        assert_eq!(report.storage_status, HealthStatus::Unavailable);
        assert_eq!(report.overall_status, HealthStatus::Unavailable);
    }
}
