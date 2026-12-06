// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::benchmark::{
    compare_benchmarks, format_benchmark_comparison, run_benchmark, MetricScope,
};
use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::inspector::inspect_system;
use banyux_tuner::paths::TunerPaths;
use banyux_tuner::planner::create_plan_from_selector;
use banyux_tuner::profiles::{evaluate_all_profiles, evaluate_profile, ProfileId};
use banyux_tuner::rollback::{rollback_transaction, RollbackStatus};
use banyux_tuner::transaction::{apply_plan, ApplyOptions, TransactionState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct TempSysroot(PathBuf);

impl TempSysroot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "banyux_tuner_prof_{}_{}_{}",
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

fn seed_n4020_laptop(base: &Path) {
    write_file(
        base,
        "etc/os-release",
        "PRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel Celeron N4020\n\nprocessor\t: 1\nmodel name\t: Intel Celeron N4020\n",
    );
    write_file(base, "proc/stat", "cpu  1200 0 300 9500 20 0 0 0 0 0\n");
    write_file(base, "proc/loadavg", "0.25 0.20 0.15 1/180 999\n");
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 8000000 kB\nMemFree: 1000000 kB\nMemAvailable: 4200000 kB\nSwapTotal: 2097152 kB\nSwapFree: 2000000 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "60\n");
    write_file(base, "proc/sys/vm/vfs_cache_pressure", "100\n");
    write_file(base, "sys/block/zram0/disksize", "2147483648\n");
    write_file(base, "sys/block/zram0/comp_algorithm", "[zstd]\n");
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
    write_file(base, "sys/class/power_supply/AC0/type", "Mains\n");
    write_file(base, "sys/class/power_supply/AC0/online", "1\n");
    write_file(base, "sys/class/power_supply/BAT0/type", "Battery\n");
    write_file(base, "sys/class/power_supply/BAT0/capacity", "90\n");
    write_file(
        base,
        "home/.config/autostart/music-helper.desktop",
        "[Desktop Entry]\nType=Application\nName=MusicHelper\nExec=/usr/bin/music-helper\n",
    );
}

#[test]
fn all_four_profiles_skip_unsupported_settings_and_execute_reversible_plan_apply_rollback() {
    let root = TempSysroot::new("four_profiles");
    let base = root.path();
    seed_n4020_laptop(base);

    let paths = TunerPaths::from_sysroot(base);
    let sys_prof = inspect_system(&paths).unwrap();
    let evals = evaluate_all_profiles(&paths, &sys_prof);
    assert_eq!(evals.len(), 4);

    // Low Memory profile: tunes swappiness=90 (since ZRAM active) + user autostart override,
    // and explicitly excludes killing apps or dropping caches!
    let low_mem = evaluate_profile(&paths, &sys_prof, ProfileId::LowMemory);
    assert!(!low_mem.applicable_changes.is_empty());
    assert!(low_mem
        .excluded_unsafe_policies
        .iter()
        .any(|s| s.to_lowercase().contains("drop_caches") || s.to_lowercase().contains("cache")));
    assert!(low_mem
        .excluded_unsafe_policies
        .iter()
        .any(|s| s.to_lowercase().contains("kill")));

    // Performance profile on N4020 (intel_cpufreq, no EPP, no powerprofilesctl):
    // must skip EPP and powerprofilesctl with clear reasons while applying supported governor!
    let perf = evaluate_profile(&paths, &sys_prof, ProfileId::Performance);
    assert!(!perf.applicable_changes.is_empty());
    assert!(perf.skipped_changes.len() >= 2);
    assert!(perf
        .excluded_unsafe_policies
        .iter()
        .any(|s| s.to_lowercase().contains("thermal")));

    // End-to-end `plan low-memory` -> `apply` -> `rollback`
    let plan = create_plan_from_selector(&paths, "low-memory").expect("plan low-memory");
    assert!(!plan.planned_changes.is_empty());

    let tx = apply_plan(&paths, &plan.plan_id, ApplyOptions { confirmed: true })
        .expect("apply low-memory");
    assert_eq!(tx.state, TransactionState::AppliedVerified);
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "90"
    );

    let rb = rollback_transaction(&paths, &tx.tx_id, true).expect("rollback low-memory");
    assert_eq!(rb.status, RollbackStatus::CompletedClean);
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "60"
    );
}

#[test]
fn benchmark_engine_records_conditions_warns_on_mismatch_and_avoids_fake_scores() {
    let root = TempSysroot::new("bench");
    let base = root.path();
    seed_n4020_laptop(base);
    let paths = TunerPaths::from_sysroot(base);

    let baseline = run_benchmark(&paths, 2, 60, true).expect("baseline benchmark");
    assert!(baseline.workload_checksum_guard != 0);
    assert!(baseline.micro_workload_us.is_some());

    // Change power source to BatteryDischarging & swappiness to 90 to verify condition-drift warning!
    write_file(base, "sys/class/power_supply/AC0/online", "0\n");
    write_file(base, "proc/sys/vm/swappiness", "90\n");

    let candidate = run_benchmark(&paths, 2, 60, true).expect("candidate benchmark");
    let cmp = compare_benchmarks(&baseline, &candidate);

    assert!(!cmp.deltas.is_empty());
    assert!(cmp
        .deltas
        .iter()
        .any(|d| d.scope == MetricScope::SystemWide));
    assert!(cmp
        .deltas
        .iter()
        .any(|d| d.scope == MetricScope::WorkloadSpecific));
    assert!(
        cmp.condition_warnings
            .iter()
            .any(|w| w.to_lowercase().contains("power source")),
        "expected power-source mismatch warning in {:?}",
        cmp.condition_warnings
    );

    let rendered = format_benchmark_comparison(&cmp);
    assert!(rendered.contains("Baseline"));
    assert!(!rendered.to_lowercase().contains("speedup score"));

    // CLI profiles & benchmark save + compare
    let bfile = base.join("baseline.bench");
    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &[
                "banyux-tuner".to_string(),
                "profiles".to_string(),
                "--json".to_string()
            ],
            &paths,
            &mut out1,
            &mut err1
        ),
        0
    );
    assert!(String::from_utf8(out1).unwrap().contains("\"low-memory\""));

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &[
                "banyux-tuner".to_string(),
                "benchmark".to_string(),
                "--save".to_string(),
                bfile.to_string_lossy().to_string(),
                "--interval-ms".to_string(),
                "50".to_string(),
            ],
            &paths,
            &mut out2,
            &mut err2
        ),
        0,
        "stderr: {}",
        String::from_utf8_lossy(&err2)
    );
    assert!(bfile.is_file());

    let mut out3 = Vec::new();
    let mut err3 = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &[
                "banyux-tuner".to_string(),
                "benchmark".to_string(),
                "--compare".to_string(),
                bfile.to_string_lossy().to_string(),
                "--interval-ms".to_string(),
                "50".to_string(),
                "--json".to_string(),
            ],
            &paths,
            &mut out3,
            &mut err3
        ),
        0,
        "stderr: {}",
        String::from_utf8_lossy(&err3)
    );
    assert!(String::from_utf8(out3).unwrap().contains("\"deltas\":"));
}

#[test]
fn tuner_crate_enforces_zero_unwrap_zero_expect_and_celeron_n4020_overhead_budgets() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut stack = vec![manifest_dir.join("src")];
    let mut files_checked = 0usize;

    while let Some(dir) = stack.pop() {
        for ent in fs::read_dir(&dir).unwrap() {
            let p = ent.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                files_checked += 1;
                let src = fs::read_to_string(&p).unwrap();
                let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
                assert!(
                    !prod.contains(".unwrap(") && !prod.contains(".expect("),
                    "Production code in {} must contain zero .unwrap() or .expect()",
                    p.display()
                );
                assert!(
                    !prod.contains("/home/"),
                    "Production code in {} must never hardcode /home/ paths",
                    p.display()
                );
            }
        }
    }
    assert!(files_checked >= 12);

    // Measure live host System Inspector + Profile evaluation overhead on real Celeron N4020
    let real_paths = TunerPaths::real_system();
    let t0 = Instant::now();
    let prof = inspect_system(&real_paths).unwrap();
    let inspect_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let _evals = evaluate_all_profiles(&real_paths, &prof);
    let eval_ms = t1.elapsed().as_secs_f64() * 1000.0;

    assert!(
        inspect_ms < 150.0,
        "System inspection took {inspect_ms:.2} ms (budget < 150 ms)"
    );
    assert!(
        eval_ms < 25.0,
        "Profile evaluation took {eval_ms:.2} ms (budget < 25 ms)"
    );
}
