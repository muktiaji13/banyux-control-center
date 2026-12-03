// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_control_center::system::advisories::{
    evaluate_advisories, AdvisoryPaths, AdvisorySeverity, AdvisoryTarget, OverallHealth,
};
use banyux_control_center::system::cpu::{CpuSnapshot, CpuUsage};
use banyux_control_center::system::memory::MemorySnapshot;
use banyux_control_center::system::storage::RootStorageSnapshot;
use banyux_control_center::system::DashboardCollector;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempFixture(PathBuf);

impl TempFixture {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "banyux_adv_test_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn healthy_cpu_none_temp() -> CpuSnapshot {
    CpuSnapshot {
        model_name: Some("Intel(R) Celeron(R) N4020 CPU @ 1.10GHz".to_string()),
        usage: CpuUsage::Ready(14.2),
        logical_cores: 2,
        temperature_celsius: None,
    }
}

fn healthy_mem() -> MemorySnapshot {
    MemorySnapshot::from_raw(
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
        6 * 1024 * 1024 * 1024,
        0,
        0,
    )
}

fn healthy_root() -> RootStorageSnapshot {
    RootStorageSnapshot {
        mount_point: "/",
        device: "/dev/nvme0n1p2".to_string(),
        fs_type: "ext4".to_string(),
        used_bytes: 100 * 1024 * 1024 * 1024,
        avail_bytes: 400 * 1024 * 1024 * 1024,
        total_bytes: 500 * 1024 * 1024 * 1024,
        usage_percent: 20.0,
    }
}

#[test]
fn ubuntu_zero_updates_stamp_is_ignored_while_nonzero_apt_cache_and_reboot_trigger() {
    let dir = TempFixture::new("ubuntu_advisories");
    let updates_file = dir.path().join("updates-available");
    fs::write(
        &updates_file,
        "0 updates can be applied immediately.\n0 of these updates are standard security updates.\n",
    )
    .unwrap();

    let paths = AdvisoryPaths {
        apt_archives_dir: dir.path().join("missing-apt"),
        updates_available_file: updates_file.clone(),
        reboot_required_file: dir.path().join("missing-reboot"),
    };

    // Missing CPU thermal sensor + 0 Ubuntu updates -> Healthy, 0 advisories
    let calm = evaluate_advisories(
        &healthy_cpu_none_temp(),
        &healthy_mem(),
        Some(&healthy_root()),
        &paths,
    );
    assert!(calm.advisories.is_empty());
    assert_eq!(calm.overall.health, OverallHealth::Healthy);
    assert!(calm.overall.summary.contains("root filesystem (/)"));

    // Non-zero Ubuntu security updates + sparse .deb cache >= 512 MiB + reboot-required
    let apt_dir = dir.path().join("apt-archives");
    fs::create_dir_all(&apt_dir).unwrap();
    let sparse_deb = File::create(apt_dir.join("linux-image-generic_amd64.deb")).unwrap();
    sparse_deb.set_len(600 * 1024 * 1024).unwrap();

    fs::write(
        &updates_file,
        "5 updates can be applied immediately.\n3 of these updates are standard security updates.\n",
    )
    .unwrap();
    let reboot_file = dir.path().join("reboot-required");
    fs::write(&reboot_file, "*** System restart required ***\n").unwrap();

    let paths_active = AdvisoryPaths {
        apt_archives_dir: apt_dir,
        updates_available_file: updates_file,
        reboot_required_file: reboot_file,
    };

    let active = evaluate_advisories(
        &healthy_cpu_none_temp(),
        &healthy_mem(),
        Some(&healthy_root()),
        &paths_active,
    );
    assert_eq!(active.advisories.len(), 3);
    assert!(active
        .advisories
        .iter()
        .any(|a| a.severity == AdvisorySeverity::InfoUpdate
            && a.target == AdvisoryTarget::SystemCare));
    assert!(active
        .advisories
        .iter()
        .any(|a| a.target == AdvisoryTarget::StorageAnalyzer
            && a.title.contains("APT package cache")));
}

#[test]
fn ubuntu_singular_update_and_esm_upsell_lines_are_parsed_accurately() {
    let dir = TempFixture::new("ubuntu_esm_and_singular");
    let updates_file = dir.path().join("updates-available");

    // Patched Ubuntu 24.04 with Ubuntu Pro ESM Apps upsell footer -> must emit 0 alerts
    fs::write(
        &updates_file,
        "0 updates can be applied immediately.\n\n3 additional security updates can be applied with ESM Apps.\nLearn more about enabling ESM Apps service at https://ubuntu.com/esm\n",
    )
    .unwrap();

    let paths = AdvisoryPaths {
        apt_archives_dir: dir.path().join("missing-apt"),
        updates_available_file: updates_file.clone(),
        reboot_required_file: dir.path().join("missing-reboot"),
    };

    let esm_only = evaluate_advisories(
        &healthy_cpu_none_temp(),
        &healthy_mem(),
        Some(&healthy_root()),
        &paths,
    );
    assert!(
        esm_only.advisories.is_empty(),
        "Ubuntu Pro ESM upsell when 0 standard updates exist must not emit false alert: {:?}",
        esm_only.advisories
    );

    // Singular 1 security update -> must emit 1 InfoUpdate alert
    fs::write(
        &updates_file,
        "1 update can be applied immediately.\n1 of these updates is a standard security update.\n",
    )
    .unwrap();
    let singular = evaluate_advisories(
        &healthy_cpu_none_temp(),
        &healthy_mem(),
        Some(&healthy_root()),
        &paths,
    );
    assert_eq!(singular.advisories.len(), 1);
    assert_eq!(singular.advisories[0].title, "1 security update available");
}

#[test]
fn live_dashboard_collector_never_enumerates_processes_and_resets_baselines() {
    let mut collector = DashboardCollector::new();
    let _first = collector.collect();
    std::thread::sleep(std::time::Duration::from_millis(220));
    let settled = collector.collect();
    assert!(matches!(settled.cpu.usage, CpuUsage::Ready(_)));

    collector.reset_baselines();
    let after_reentry = collector.collect();
    assert_eq!(after_reentry.cpu.usage, CpuUsage::Calibrating);
    assert_eq!(collector.debug_tracked_process_count(), 0);

    collector.reset_baselines();
    let dh = collector
        .collect_device_health(&banyux_control_center::config::HealthThresholds::default());
    assert!(!dh.host.hostname.is_empty());
    assert!(!dh.host.cpu_arch.is_empty());
    assert!(dh.memory.total_bytes > 0);
    assert_eq!(dh.sampled_time_hms.len(), 8);
    assert_eq!(collector.debug_tracked_process_count(), 0);
}

#[test]
fn live_process_collector_enumerates_real_processes_and_keeps_dashboard_isolated() {
    use banyux_control_center::system::process::{
        current_effective_uid, query_processes, ProcessCollector, TaskManagerQuery,
    };

    let dash = DashboardCollector::new();
    let mut proc_collector = ProcessCollector::new();

    let first = proc_collector.collect();
    assert!(!first.cpu_calibrated);
    assert!(first.total_processes >= 2);
    let self_pid = std::process::id();
    assert!(first.processes.iter().any(|p| p.pid == self_pid));

    std::thread::sleep(std::time::Duration::from_millis(220));
    let second = proc_collector.collect();
    assert!(second.cpu_calibrated);
    assert!(second
        .processes
        .iter()
        .all(|p| (0.0..=100.0).contains(&p.cpu_percent)));

    let sorted = query_processes(
        &second.processes,
        &TaskManagerQuery::default(),
        current_effective_uid(),
    );
    assert_eq!(sorted.len(), second.total_processes);
    assert_eq!(dash.debug_tracked_process_count(), 0);
}
