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
        usage: CpuUsage::Ready(14.2),
        logical_cores: 8,
        temperature_celsius: None,
    }
}

fn healthy_mem() -> MemorySnapshot {
    MemorySnapshot {
        used_bytes: 4 * 1024 * 1024 * 1024,
        total_bytes: 16 * 1024 * 1024 * 1024,
        usage_percent: 25.0,
    }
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
fn live_dashboard_collector_never_enumerates_processes() {
    let mut collector = DashboardCollector::new();
    let snap = collector.collect();
    assert!(!snap.host.hostname.is_empty());
    assert!(snap.memory.total_bytes > 0);
    assert_eq!(snap.sampled_time_hms.len(), 8);
    assert_eq!(collector.debug_tracked_process_count(), 0);
}
