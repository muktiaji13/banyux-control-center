// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::compatibility::TuningTarget;
use banyux_tuner::error::TunerError;
use banyux_tuner::fs_safe::{
    open_dir_nofollow, read_regular_file_nofollow, write_regular_file_atomic,
};
use banyux_tuner::helper_proto::{parse_helper_request, HelperOp, SysctlKey};
use banyux_tuner::inspector::inspect_system;
use banyux_tuner::paths::TunerPaths;
use banyux_tuner::planner::create_plan_from_targets;
use banyux_tuner::profiles::{evaluate_profile, ProfileId};
use banyux_tuner::rollback::{rollback_transaction, RollbackStatus};
use banyux_tuner::transaction::{apply_plan, ApplyOptions, TransactionState};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "banyux_tuner_rev_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_rel(base: &Path, rel: &str, content: &str) {
    let p = base.join(rel);
    if let Some(par) = p.parent() {
        fs::create_dir_all(par).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn important_2_and_3_dot_segments_intermediate_symlinks_and_missing_dirs_handled_safely() {
    let tmp = TempDir::new("symlink_dot_and_enoent");
    let base = tmp.path();

    let real_target = base.join("real_dir");
    fs::create_dir_all(real_target.join("sub")).unwrap();
    fs::write(real_target.join("sub/file.txt"), "secret").unwrap();

    let sym_dir = base.join("sym_dir");
    symlink(&real_target, &sym_dir).unwrap();

    // 1. "/tmp/.../sym_dir/." must NOT bypass O_NOFOLLOW!
    let dot_bypass = PathBuf::from(format!("{}/.", sym_dir.display()));
    let res_dot = open_dir_nofollow(&dot_bypass);
    assert!(
        matches!(res_dot, Err(TunerError::SafetyViolation(_))),
        "dot segment '/.' on symlink must be rejected with SafetyViolation, got {:?}",
        res_dot.err()
    );

    // 2. Intermediate symlink directory ("/tmp/.../sym_dir/sub") must be rejected by read_regular_file_nofollow!
    let inter_res = read_regular_file_nofollow(&sym_dir.join("sub"), "file.txt", 4096);
    assert!(
        matches!(inter_res, Err(TunerError::SafetyViolation(_))),
        "intermediate symlink component must be rejected with SafetyViolation, got {inter_res:?}"
    );

    // 3. Missing directory returns Ok(None) via structured NotFound rather than English strerror matching
    let missing_dir = base.join("nonexistent_parent_dir");
    assert_eq!(
        read_regular_file_nofollow(&missing_dir, "cfg.conf", 4096).unwrap(),
        None
    );
}

#[test]
fn important_4_restrictive_umask_077_still_produces_exact_0644_mode_for_sysctl_dropin() {
    let tmp = TempDir::new("umask_077");
    let dir = tmp.path().join("etc/sysctl.d");

    // Temporarily set restrictive umask 0077 and verify write_regular_file_atomic enforces 0644 via fchmod
    let prev_umask = unsafe { libc::umask(0o077) };
    let write_res = write_regular_file_atomic(
        &dir,
        "90-banyux-tuner.conf",
        b"vm.swappiness = 80\n",
        0o644,
        0o755,
    );
    unsafe {
        libc::umask(prev_umask);
    }
    write_res.expect("write under umask 077");

    let mode = fs::metadata(dir.join("90-banyux-tuner.conf"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o644,
        "90-banyux-tuner.conf must have exact 0644 mode even under umask 0077 so unprivileged verification succeeds"
    );
}

#[test]
fn important_1_and_7_power_profile_normalization_kernel_restore_bounds_and_double_rollback_guard() {
    let tmp = TempDir::new("power_and_bounds");
    let base = tmp.path();

    write_rel(
        base,
        "etc/os-release",
        "ID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_rel(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel Core i5\n",
    );
    write_rel(base, "proc/stat", "cpu  500 0 100 4400 10 0 0 0 0 0\n");
    write_rel(
        base,
        "proc/meminfo",
        "MemTotal: 8000000 kB\nMemAvailable: 5000000 kB\n",
    );
    // Pre-existing swappiness is 1 (valid Linux kernel value < MIN_SAFE_SWAPPINESS=10!)
    write_rel(base, "proc/sys/vm/swappiness", "1\n");
    // Active intel_pstate with EPP support!
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_pstate\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "performance powersave\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference",
        "default\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/energy_performance_available_preferences",
        "default performance balance_performance balance_power power\n",
    );
    // ACPI platform_profile initially reports "low-power" while powerprofilesctl binary exists
    write_rel(base, "sys/firmware/acpi/platform_profile", "low-power\n");
    write_rel(
        base,
        "sys/firmware/acpi/platform_profile_choices",
        "low-power balanced performance\n",
    );
    write_rel(base, "usr/bin/powerprofilesctl", "#!/bin/sh\nexit 0\n");

    let paths = TunerPaths::from_sysroot(base);
    let prof = inspect_system(&paths).unwrap();
    // Verify active intel_pstate EPP is supported in Balanced profile
    let bal = evaluate_profile(&paths, &prof, ProfileId::Balanced);
    assert!(bal.applicable_changes.iter().any(|c| matches!(
        c.target,
        TuningTarget::CpuEnergyPerformancePreference { .. }
    )));

    // Verify RestoreSysctl helper request permits kernel-valid runtime_prev=1 (0..=200)
    let restore_req = HelperOp::RestoreSysctl {
        key: SysctlKey::VmSwappiness,
        dropin_prev: None,
        dropin_existed_before: false,
        runtime_prev: 1,
    }
    .serialize_request();
    assert!(
        parse_helper_request(&restore_req).is_ok(),
        "RestoreSysctl must accept valid pre-existing kernel swappiness=1"
    );

    // Plan & apply swappiness=60 + EPP=balance_performance + PowerProfile=balanced
    let plan = create_plan_from_targets(
        &paths,
        "bounds-and-power",
        vec![
            TuningTarget::SysctlVmSwappiness { value: 60 },
            TuningTarget::CpuEnergyPerformancePreference {
                preference: "balance_performance".to_string(),
            },
            TuningTarget::PowerProfileDaemon {
                profile: "balanced".to_string(),
            },
        ],
    )
    .unwrap();

    let tx = apply_plan(&paths, &plan.plan_id, ApplyOptions { confirmed: true }).unwrap();
    assert_eq!(tx.state, TransactionState::AppliedVerified);

    // First rollback succeeds cleanly (restoring swappiness=1 and normalizing low-power -> power-saver!)
    let rb1 = rollback_transaction(&paths, &tx.tx_id, true).unwrap();
    assert_eq!(rb1.status, RollbackStatus::CompletedClean);
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "1"
    );

    // Second rollback on an already RolledBack transaction MUST be rejected cleanly!
    let rb2 = rollback_transaction(&paths, &tx.tx_id, true);
    assert!(
        matches!(rb2, Err(TunerError::Validation(_))),
        "Double-rollback on already RolledBack transaction must be rejected, got {rb2:?}"
    );
}

#[test]
fn important_6_three_sample_collection_produces_multi_interval_window_for_recommendation_planning()
{
    let tmp = TempDir::new("three_sample_plan");
    let base = tmp.path();

    write_rel(
        base,
        "etc/os-release",
        "ID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_rel(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel Celeron N4020\n",
    );
    write_rel(base, "proc/stat", "cpu  500 0 100 4400 10 0 0 0 0 0\n");
    write_rel(
        base,
        "proc/meminfo",
        "MemTotal: 4000000 kB\nMemFree: 200000 kB\nMemAvailable: 2500000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
    );
    write_rel(base, "proc/sys/vm/swappiness", "60\n");
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_cpufreq\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    write_rel(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "performance schedutil powersave\n",
    );
    write_rel(base, "sys/class/power_supply/AC0/type", "Mains\n");
    write_rel(base, "sys/class/power_supply/AC0/online", "1\n");

    let paths = TunerPaths::from_sysroot(base);
    let win = banyux_tuner::metrics::collect_metrics_window(&paths, 3, 20).unwrap();
    assert_eq!(win.summary.sample_count, 3);
    assert_eq!(
        win.summary.interval_cpu_busy_pct.len(),
        2,
        "3 samples must yield 2 intervals so TransientSpike vs SustainedPressure is evaluated"
    );

    // CPU-002 produces REC-CPU-GOV-SCHEDUTIL; verify create_plan_from_selector resolves it!
    let plan = banyux_tuner::planner::create_plan_from_selector(&paths, "REC-CPU-GOV-SCHEDUTIL")
        .expect("resolve recommendation ID via 3-sample planner");
    assert_eq!(plan.planned_changes.len(), 1);
}
