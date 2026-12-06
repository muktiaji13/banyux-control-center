// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::analyzer::analyze_system;
use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::compatibility::{
    evaluate_target_compatibility, CompatibilityStatus, TuningTarget,
};
use banyux_tuner::inspector::inspect_system;
use banyux_tuner::metrics::{CpuTickSample, MetricSample, MetricsWindow};
use banyux_tuner::paths::TunerPaths;
use banyux_tuner::recommender::{
    format_recommendation_report, generate_recommendations, RequiredPrivilege, Reversibility,
    RiskLevel,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempSysroot(PathBuf);

impl TempSysroot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "banyux_tuner_rec_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(base: &Path, rel: &str, content: &str) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn compatibility_checker_gates_epp_powerprofilesctl_sysctl_ranges_and_governors() {
    let root = TempSysroot::new("compat_n4020");
    let base = root.path();

    write_file(
        base,
        "etc/os-release",
        "ID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_cpufreq\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "schedutil\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "powersave performance schedutil\n",
    );
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 8000000 kB\nMemAvailable: 5000000 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "60\n");

    let paths = TunerPaths::from_sysroot(base);
    let profile = inspect_system(&paths).unwrap();

    // Supported governor on N4020
    assert!(matches!(
        evaluate_target_compatibility(
            &paths,
            &profile,
            &TuningTarget::CpuScalingGovernor {
                governor: "schedutil".to_string()
            }
        ),
        CompatibilityStatus::Supported { .. }
    ));

    // Unsupported governor not in scaling_available_governors
    assert!(matches!(
        evaluate_target_compatibility(
            &paths,
            &profile,
            &TuningTarget::CpuScalingGovernor {
                governor: "ondemand".to_string()
            }
        ),
        CompatibilityStatus::Unsupported { .. }
    ));

    // EPP must be Unsupported on passive intel_cpufreq (N4020)
    let epp_compat = evaluate_target_compatibility(
        &paths,
        &profile,
        &TuningTarget::CpuEnergyPerformancePreference {
            preference: "balance_performance".to_string(),
        },
    );
    assert!(matches!(
        epp_compat,
        CompatibilityStatus::Unsupported { .. }
    ));

    // powerprofilesctl absent -> Unsupported
    let pp_compat = evaluate_target_compatibility(
        &paths,
        &profile,
        &TuningTarget::PowerProfileDaemon {
            profile: "balanced".to_string(),
        },
    );
    assert!(matches!(pp_compat, CompatibilityStatus::Unsupported { .. }));

    // Out-of-bounds swappiness (e.g. 200 or 0) -> Unsupported / rejected
    assert!(matches!(
        evaluate_target_compatibility(
            &paths,
            &profile,
            &TuningTarget::SysctlVmSwappiness { value: 200 }
        ),
        CompatibilityStatus::Unsupported { .. }
    ));
    assert!(matches!(
        evaluate_target_compatibility(
            &paths,
            &profile,
            &TuningTarget::SysctlVmSwappiness { value: 80 }
        ),
        CompatibilityStatus::Supported { .. }
    ));
}

#[test]
fn generates_evidence_backed_recommendations_with_honest_risk_privilege_and_reversibility() {
    let root = TempSysroot::new("rec_gen");
    let base = root.path();

    write_file(
        base,
        "etc/os-release",
        "PRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel(R) Celeron(R) N4020\n\nprocessor\t: 1\nmodel name\t: Intel(R) Celeron(R) N4020\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_cpufreq\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "powersave performance schedutil\n",
    );
    write_file(base, "sys/class/power_supply/AC0/type", "Mains\n");
    write_file(base, "sys/class/power_supply/AC0/online", "1\n");
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 1200000 kB\nSwapTotal: 2097152 kB\nSwapFree: 1900000 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "30\n");
    write_file(base, "sys/block/zram0/disksize", "2147483648\n");
    write_file(base, "sys/block/zram0/comp_algorithm", "[zstd]\n");

    for i in 1..=5 {
        write_file(
            base,
            &format!("home/.config/autostart/chat{i}.desktop"),
            &format!("[Desktop Entry]\nType=Application\nName=ChatClient{i}\nExec=chat{i}\n"),
        );
    }

    let paths = TunerPaths::from_sysroot(base);
    let profile = inspect_system(&paths).unwrap();
    let s0 = MetricSample {
        timestamp_ms: 0,
        cpu_ticks: CpuTickSample {
            user: 100,
            idle: 900,
            ..Default::default()
        },
        mem_total_bytes: 4 * 1024 * 1024 * 1024,
        mem_available_bytes: 1200 * 1024 * 1024,
        ..MetricSample::default_empty()
    };
    let mut s1 = s0.clone();
    s1.timestamp_ms = 250;
    s1.cpu_ticks.user = 120;
    s1.cpu_ticks.idle = 980;

    let win = MetricsWindow::from_samples(vec![s0, s1]);
    let analysis = analyze_system(&profile, &win);
    let rec_report = generate_recommendations(&paths, &profile, &analysis);

    assert!(!rec_report.recommendations.is_empty());

    // 1. CPU-002 -> schedutil governor recommendation (SystemHelper, TemporaryUntilReboot, reboot_required=false)
    let gov_rec = rec_report
        .recommendations
        .iter()
        .find(|r| r.supporting_rule_id == "CPU-002")
        .expect("CPU-002 recommendation");
    assert_eq!(gov_rec.required_privilege, RequiredPrivilege::SystemHelper);
    assert_eq!(gov_rec.reversibility, Reversibility::TemporaryUntilReboot);
    assert!(!gov_rec.reboot_required);
    assert!(!gov_rec.proposed_changes.is_empty());

    // 2. MEM-003 -> swappiness=90 for active ZRAM (SystemHelper, FullyReversible)
    let swp_rec = rec_report
        .recommendations
        .iter()
        .find(|r| r.supporting_rule_id == "MEM-003")
        .expect("MEM-003 recommendation");
    assert_eq!(swp_rec.required_privilege, RequiredPrivilege::SystemHelper);
    assert_eq!(swp_rec.reversibility, Reversibility::FullyReversible);
    assert_eq!(swp_rec.risk_level, RiskLevel::Low);

    // 3. BOOT-001 -> user XDG autostart recommendation (UnprivilegedUser, FullyReversible)
    let boot_rec = rec_report
        .recommendations
        .iter()
        .find(|r| r.supporting_rule_id == "BOOT-001")
        .expect("BOOT-001 recommendation");
    assert_eq!(
        boot_rec.required_privilege,
        RequiredPrivilege::UnprivilegedUser
    );
    assert_eq!(boot_rec.reversibility, Reversibility::FullyReversible);

    let text = format_recommendation_report(&rec_report);
    assert!(text.contains("CPU-002"));
    assert!(text.contains("MEM-003"));
}

#[test]
fn cli_recommend_executes_without_root_and_outputs_valid_json() {
    let paths = TunerPaths::real_system();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = vec![
        "banyux-tuner".to_string(),
        "recommend".to_string(),
        "--json".to_string(),
    ];
    let code = run_cli_with_paths(&args, &paths, &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let json = String::from_utf8(out).unwrap();
    assert!(json.contains("\"recommendations\":"));
}
