// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

pub mod advisories;
pub mod backup_recovery;
pub mod cpu;
pub mod health;
pub mod host;
pub mod memory;
pub mod network;
pub mod network_monitor;
pub mod process;
pub mod startup;
pub mod storage;
pub mod storage_scan;
pub mod system_care;
pub mod tuner_worker;

use crate::config::HealthThresholds;
use advisories::{
    evaluate_advisories_with_thresholds, AdvisoryPaths, OverallStatus, SystemAdvisory,
};
use cpu::{CpuCollector, CpuSnapshot};
use health::{evaluate_device_health, DeviceHealthReport};
use host::{collect_host_summary, HostSummary};
use memory::{collect_memory, MemorySnapshot};
use network::{NetworkCollector, NetworkState};
use process::read_kernel_task_count;
pub use process::TaskManagerSnapshot;
use storage::{collect_root_storage, RootStorageSnapshot};
use sysinfo::System;

#[derive(Debug, Clone, PartialEq)]
pub struct DashboardSnapshot {
    pub sampled_time_hms: String,
    pub host: HostSummary,
    pub cpu: CpuSnapshot,
    pub memory: MemorySnapshot,
    pub root_storage: Option<RootStorageSnapshot>,
    pub network: NetworkState,
    pub kernel_tasks: Option<u32>,
    pub advisories: Vec<SystemAdvisory>,
    pub overall: OverallStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceHealthSnapshot {
    pub sampled_time_hms: String,
    pub host: HostSummary,
    pub cpu: CpuSnapshot,
    pub memory: MemorySnapshot,
    pub root_storage: Option<RootStorageSnapshot>,
    pub report: DeviceHealthReport,
}

pub struct DashboardCollector {
    sys: System,
    cpu: CpuCollector,
    network: NetworkCollector,
    advisory_paths: AdvisoryPaths,
}

impl Default for DashboardCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl DashboardCollector {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            cpu: CpuCollector::new(),
            network: NetworkCollector::new(),
            advisory_paths: AdvisoryPaths::default(),
        }
    }

    pub fn collect(&mut self) -> DashboardSnapshot {
        self.collect_with_thresholds(&HealthThresholds::default())
    }

    pub fn collect_with_thresholds(&mut self, thresholds: &HealthThresholds) -> DashboardSnapshot {
        let host = collect_host_summary();
        let cpu = self.cpu.sample(&mut self.sys);
        let memory = collect_memory(&mut self.sys);
        let root_storage = collect_root_storage();
        let network = self.network.sample();
        let kernel_tasks = read_kernel_task_count();

        let eval = evaluate_advisories_with_thresholds(
            &cpu,
            &memory,
            root_storage.as_ref(),
            &self.advisory_paths,
            thresholds,
        );

        DashboardSnapshot {
            sampled_time_hms: current_time_hms(),
            host,
            cpu,
            memory,
            root_storage,
            network,
            kernel_tasks,
            advisories: eval.advisories,
            overall: eval.overall,
        }
    }

    pub fn collect_device_health(&mut self, thresholds: &HealthThresholds) -> DeviceHealthSnapshot {
        let host = collect_host_summary();
        let cpu = self.cpu.sample(&mut self.sys);
        let memory = collect_memory(&mut self.sys);
        let root_storage = collect_root_storage();
        let report = evaluate_device_health(&cpu, &memory, root_storage.as_ref(), thresholds);

        DeviceHealthSnapshot {
            sampled_time_hms: current_time_hms(),
            host,
            cpu,
            memory,
            root_storage,
            report,
        }
    }

    pub fn debug_tracked_process_count(&self) -> usize {
        self.sys.processes().len()
    }

    pub fn reset_baselines(&mut self) {
        self.cpu.reset_baseline();
        self.network.reset_baseline();
    }
}

pub(crate) fn current_time_hms() -> String {
    let mut now: libc::time_t = 0;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: `time` and `localtime_r` write to valid stack variables and are thread-safe.
    unsafe {
        libc::time(&mut now);
        if !libc::localtime_r(&now, tm.as_mut_ptr()).is_null() {
            let tm = tm.assume_init();
            return format!(
                "{:02}:{:02}:{:02}",
                tm.tm_hour.clamp(0, 23),
                tm.tm_min.clamp(0, 59),
                tm.tm_sec.clamp(0, 60)
            );
        }
    }
    "--:--:--".to_string()
}
