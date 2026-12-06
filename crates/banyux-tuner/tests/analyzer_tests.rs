// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::analyzer::{
    analyze_system, format_analysis_report, BottleneckClass, DiagnosticSeverity,
};
use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::inspector::{inspect_system, PowerSourceState};
use banyux_tuner::metrics::{collect_metrics_window, CpuTickSample, MetricSample, MetricsWindow};
use banyux_tuner::paths::TunerPaths;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempSysroot(PathBuf);

impl TempSysroot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "banyux_tuner_ana_{}_{}_{}",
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

fn seed_base_n4020_sysroot(base: &Path) {
    write_file(
        base,
        "etc/os-release",
        "PRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\ncpu cores\t: 2\n\n\
         processor\t: 1\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\ncpu cores\t: 2\n",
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
        "MemTotal: 8388608 kB\nMemFree: 300000 kB\nMemAvailable: 4400000 kB\nBuffers: 150000 kB\nCached: 3950000 kB\nSwapTotal: 2097152 kB\nSwapFree: 2097152 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "100\n");
    write_file(base, "sys/block/zram0/disksize", "2147483648\n");
    write_file(base, "sys/block/zram0/comp_algorithm", "[zstd]\n");
    write_file(base, "sys/block/nvme0n1/queue/rotational", "0\n");
    write_file(base, "sys/class/power_supply/AC0/type", "Mains\n");
    write_file(base, "sys/class/power_supply/AC0/online", "1\n");
}

#[test]
fn high_page_cache_with_healthy_available_ram_and_zero_swap_io_is_normal_utilization() {
    let root = TempSysroot::new("page_cache_healthy");
    seed_base_n4020_sysroot(root.path());
    let paths = TunerPaths::from_sysroot(root.path());
    let profile = inspect_system(&paths).unwrap();

    // MemFree is tiny (~300 MiB), so raw "used" looks > 95% if computed naively,
    // BUT MemAvailable is 4.2 GiB of 8 GiB, PSI is 0, and swap-in/out deltas are 0!
    let mk_sample = |ts_ms: u64, user: u64, idle: u64| MetricSample {
        timestamp_ms: ts_ms,
        cpu_ticks: CpuTickSample {
            user,
            nice: 0,
            system: 10,
            idle,
            iowait: 2,
            irq: 0,
            softirq: 0,
            steal: 0,
        },
        loadavg_1m: 0.35,
        loadavg_5m: 0.30,
        loadavg_15m: 0.25,
        mem_total_bytes: 8 * 1024 * 1024 * 1024,
        mem_available_bytes: 4_400_000 * 1024,
        swap_total_bytes: 2 * 1024 * 1024 * 1024,
        swap_used_bytes: 0,
        pswpin_pages: 0,
        pswpout_pages: 0,
        pgmajfault: 100,
        pgscan_direct: 0,
        mem_psi_some_avg10: Some(0.0),
        mem_psi_full_avg10: Some(0.0),
        cpu_psi_some_avg10: Some(1.2),
        io_psi_some_avg10: Some(0.0),
        disk_sectors_read: 1000,
        disk_sectors_written: 500,
        disk_io_ticks_ms: 20,
    };

    let window = MetricsWindow::from_samples(vec![
        mk_sample(0, 100, 900),
        mk_sample(250, 105, 995),
        mk_sample(500, 110, 1090),
    ]);

    let report = analyze_system(&profile, &window);
    assert_eq!(report.primary_class, BottleneckClass::NormalUtilization);
    assert!(
        !report.findings.iter().any(|f| f.rule_id == "MEM-001"),
        "MEM-001 must NOT fire when high RAM usage is reclaimable page cache: {:?}",
        report.findings
    );
}

#[test]
fn transient_single_sample_cpu_spike_is_distinguished_from_sustained_saturation() {
    let root = TempSysroot::new("transient_vs_sustained");
    seed_base_n4020_sysroot(root.path());
    let paths = TunerPaths::from_sysroot(root.path());
    let profile = inspect_system(&paths).unwrap();

    // Interval 1: 95% busy; Interval 2: 10% busy -> TransientSpike, NOT CPU-001 sustained saturation!
    let s0 = MetricSample {
        timestamp_ms: 0,
        cpu_ticks: CpuTickSample {
            user: 100,
            nice: 0,
            system: 0,
            idle: 100,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        },
        loadavg_1m: 0.9,
        loadavg_5m: 0.4,
        loadavg_15m: 0.3,
        mem_total_bytes: 8 * 1024 * 1024 * 1024,
        mem_available_bytes: 5 * 1024 * 1024 * 1024,
        swap_total_bytes: 2 * 1024 * 1024 * 1024,
        swap_used_bytes: 0,
        pswpin_pages: 0,
        pswpout_pages: 0,
        pgmajfault: 0,
        pgscan_direct: 0,
        mem_psi_some_avg10: Some(0.0),
        mem_psi_full_avg10: Some(0.0),
        cpu_psi_some_avg10: Some(2.0),
        io_psi_some_avg10: Some(0.0),
        disk_sectors_read: 0,
        disk_sectors_written: 0,
        disk_io_ticks_ms: 0,
    };
    let mut s1 = s0.clone();
    s1.timestamp_ms = 250;
    s1.cpu_ticks.user = 195;
    s1.cpu_ticks.idle = 105; // 95% busy

    let mut s2 = s1.clone();
    s2.timestamp_ms = 500;
    s2.cpu_ticks.user = 205;
    s2.cpu_ticks.idle = 195; // 10% busy

    let transient_win = MetricsWindow::from_samples(vec![s0.clone(), s1.clone(), s2]);
    let transient_rep = analyze_system(&profile, &transient_win);
    assert_eq!(transient_rep.primary_class, BottleneckClass::TransientSpike);
    assert!(!transient_rep
        .findings
        .iter()
        .any(|f| f.rule_id == "CPU-001"));

    // Now sustained across both intervals (>= 92% busy + loadavg_1m = 3.4 on 2-thread CPU)
    let mut s2_hot = s1.clone();
    s2_hot.timestamp_ms = 500;
    s2_hot.cpu_ticks.user = 290;
    s2_hot.cpu_ticks.idle = 110; // 95% busy again
    s2_hot.loadavg_1m = 3.4;

    let mut s0_hot = s0;
    s0_hot.loadavg_1m = 3.2;
    let mut s1_hot = s1;
    s1_hot.loadavg_1m = 3.3;

    let sustained_win = MetricsWindow::from_samples(vec![s0_hot, s1_hot, s2_hot]);
    let sustained_rep = analyze_system(&profile, &sustained_win);
    assert!(matches!(
        sustained_rep.primary_class,
        BottleneckClass::SustainedPressure | BottleneckClass::HardwareLimitation
    ));
    let cpu_finding = sustained_rep
        .findings
        .iter()
        .find(|f| f.rule_id == "CPU-001")
        .expect("CPU-001 must fire on sustained CPU saturation");
    assert!(cpu_finding.evidence.iter().any(|e| e.contains("loadavg")));
}

#[test]
fn detects_sustained_memory_thrashing_missing_zram_governor_mismatch_and_io_pressure() {
    let root = TempSysroot::new("multi_bottleneck");
    let base = root.path();
    seed_base_n4020_sysroot(base);

    // Override: remove zram0, set SwapTotal=0, set governor=powersave on AC, add 6 enabled autostart apps
    let _ = fs::remove_dir_all(base.join("sys/block/zram0"));
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 4194304 kB\nMemFree: 90000 kB\nMemAvailable: 240000 kB\nCached: 150000 kB\nSwapTotal: 1048576 kB\nSwapFree: 200000 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "80\n");
    write_file(base, "sys/block/sda/queue/rotational", "1\n");
    write_file(
        base,
        "proc/swaps",
        "Filename Type Size Used Priority\n/dev/sda2 partition 1048576 848576 -2\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    for i in 1..=6 {
        write_file(
            base,
            &format!("home/.config/autostart/app{i}.desktop"),
            &format!("[Desktop Entry]\nType=Application\nName=HeavyApp{i}\nExec=/usr/bin/app{i}\n"),
        );
    }

    let paths = TunerPaths::from_sysroot(base);
    let profile = inspect_system(&paths).unwrap();
    assert_eq!(profile.power.source, PowerSourceState::AcOnline);

    let mk =
        |ts: u64, swpin: u64, swpout: u64, iowait: u64, idle: u64, io_ticks: u64| MetricSample {
            timestamp_ms: ts,
            cpu_ticks: CpuTickSample {
                user: ts / 10,
                nice: 0,
                system: ts / 20,
                idle,
                iowait,
                irq: 0,
                softirq: 0,
                steal: 0,
            },
            loadavg_1m: 2.1,
            loadavg_5m: 1.9,
            loadavg_15m: 1.5,
            mem_total_bytes: 4 * 1024 * 1024 * 1024,
            mem_available_bytes: 240 * 1024 * 1024, // < 6% available!
            swap_total_bytes: 1024 * 1024 * 1024,
            swap_used_bytes: 830 * 1024 * 1024,
            pswpin_pages: swpin,
            pswpout_pages: swpout,
            pgmajfault: ts,
            pgscan_direct: ts * 4,
            mem_psi_some_avg10: Some(18.5),
            mem_psi_full_avg10: Some(6.2),
            cpu_psi_some_avg10: Some(5.0),
            io_psi_some_avg10: Some(22.4),
            disk_sectors_read: ts * 20,
            disk_sectors_written: ts * 30,
            disk_io_ticks_ms: io_ticks,
        };

    let win = MetricsWindow::from_samples(vec![
        mk(0, 100, 200, 10, 100, 100),
        mk(250, 280, 520, 45, 160, 320),
        mk(500, 490, 890, 85, 215, 550),
    ]);

    let rep = analyze_system(&profile, &win);
    assert_eq!(rep.primary_class, BottleneckClass::SustainedPressure);

    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"MEM-001"), "expected MEM-001 in {ids:?}");
    assert!(ids.contains(&"MEM-002"), "expected MEM-002 in {ids:?}");
    assert!(ids.contains(&"MEM-003"), "expected MEM-003 in {ids:?}");
    assert!(ids.contains(&"CPU-002"), "expected CPU-002 in {ids:?}");
    assert!(ids.contains(&"IO-001"), "expected IO-001 in {ids:?}");
    assert!(ids.contains(&"BOOT-001"), "expected BOOT-001 in {ids:?}");

    let mem1 = rep
        .findings
        .iter()
        .find(|f| f.rule_id == "MEM-001")
        .unwrap();
    assert_eq!(mem1.severity, DiagnosticSeverity::Critical);
    assert!(!mem1.evidence.is_empty());

    let formatted = format_analysis_report(&rep);
    assert!(formatted.contains("MEM-001"));
    assert!(formatted.contains("Sustained"));
}

#[test]
fn single_sample_window_marks_insufficient_evidence_for_rate_diagnostics() {
    let root = TempSysroot::new("single_sample");
    seed_base_n4020_sysroot(root.path());
    let paths = TunerPaths::from_sysroot(root.path());
    let profile = inspect_system(&paths).unwrap();

    let single = MetricsWindow::from_samples(vec![MetricSample::default_empty()]);
    let rep = analyze_system(&profile, &single);
    assert_eq!(rep.primary_class, BottleneckClass::InsufficientEvidence);
}

#[test]
fn live_host_metrics_collection_and_cli_analyze_succeed_without_root() {
    let paths = TunerPaths::real_system();
    let win = collect_metrics_window(&paths, 2, 120).expect("live 2-sample metrics window");
    assert_eq!(win.samples.len(), 2);
    assert!(win.summary.sample_count == 2);
    assert!((0.0..=100.0).contains(&win.summary.avg_cpu_busy_pct));

    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = vec![
        "banyux-tuner".to_string(),
        "analyze".to_string(),
        "--samples".to_string(),
        "2".to_string(),
        "--interval-ms".to_string(),
        "100".to_string(),
        "--json".to_string(),
    ];
    let code = run_cli_with_paths(&args, &paths, &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let json = String::from_utf8(out).unwrap();
    assert!(json.contains("\"primary_class\":"));
    assert!(json.contains("\"findings\":"));
}
