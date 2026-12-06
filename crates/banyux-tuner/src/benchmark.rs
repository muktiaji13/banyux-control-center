// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use crate::fs_safe::{
    json_escape, read_regular_file_nofollow, sanitize_text, write_regular_file_atomic,
};
use crate::inspector::inspect_system;
use crate::metrics::collect_metrics_window;
use crate::paths::TunerPaths;
use crate::planner::now_unix_secs;
use std::path::Path;
use std::time::Instant;

const BENCH_SCHEMA_V1: &str = "BANYUX-TUNER-BENCH-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricScope {
    SystemWide,
    WorkloadSpecific,
}

impl MetricScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemWide => "system_wide",
            Self::WorkloadSpecific => "workload_specific",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BenchmarkSnapshot {
    pub captured_unix_secs: u64,
    pub duration_ms: u64,
    pub power_source: String,
    pub scaling_governor: String,
    pub swappiness: Option<u32>,
    pub active_power_profile: String,
    pub logical_threads: usize,
    pub total_ram_bytes: u64,
    pub cpu_busy_pct: f64,
    pub cpu_loadavg_1m: f64,
    pub mem_available_bytes: u64,
    pub mem_psi_some_avg10: Option<f64>,
    pub io_psi_some_avg10: Option<f64>,
    pub swap_activity_pages: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub micro_workload_us: Option<u64>,
    pub workload_checksum_guard: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricDelta {
    pub metric: String,
    pub scope: MetricScope,
    pub baseline_value: String,
    pub new_value: String,
    pub difference: String,
    pub reliability_note: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BenchmarkComparison {
    pub baseline_duration_ms: u64,
    pub candidate_duration_ms: u64,
    pub baseline_config_summary: String,
    pub candidate_config_summary: String,
    pub condition_warnings: Vec<String>,
    pub deltas: Vec<MetricDelta>,
    pub methodology_note: String,
}

pub fn run_benchmark(
    paths: &TunerPaths,
    samples: usize,
    interval_ms: u64,
    include_micro_workload: bool,
) -> Result<BenchmarkSnapshot, TunerError> {
    let t_start = Instant::now();
    let profile = inspect_system(paths)?;
    let win = collect_metrics_window(paths, samples.max(2), interval_ms)?;

    let (micro_workload_us, workload_checksum_guard) = if include_micro_workload {
        let (us, guard) = run_bounded_cpu_mem_micro_workload();
        (Some(us), guard)
    } else {
        (None, 1)
    };

    let total_elapsed_ms =
        u64::try_from(t_start.elapsed().as_millis()).unwrap_or(win.summary.duration_ms);
    let last_sample = win.samples.last();

    Ok(BenchmarkSnapshot {
        captured_unix_secs: now_unix_secs(),
        duration_ms: total_elapsed_ms.max(win.summary.duration_ms),
        power_source: profile.power.source.as_str().to_string(),
        scaling_governor: profile
            .cpu
            .scaling_governor
            .unwrap_or_else(|| "unavailable".to_string()),
        swappiness: profile.memory.swappiness,
        active_power_profile: profile
            .power
            .active_profile
            .unwrap_or_else(|| "unavailable".to_string()),
        logical_threads: profile.cpu.logical_threads,
        total_ram_bytes: profile.memory.total_bytes,
        cpu_busy_pct: win.summary.avg_cpu_busy_pct,
        cpu_loadavg_1m: win.summary.latest_loadavg_1m,
        mem_available_bytes: last_sample
            .map(|s| s.mem_available_bytes)
            .unwrap_or(profile.memory.available_bytes),
        mem_psi_some_avg10: last_sample.and_then(|s| s.mem_psi_some_avg10),
        io_psi_some_avg10: last_sample.and_then(|s| s.io_psi_some_avg10),
        swap_activity_pages: win
            .summary
            .swap_in_pages_delta
            .saturating_add(win.summary.swap_out_pages_delta),
        disk_read_bps: win.summary.disk_read_bytes_per_sec,
        disk_write_bps: win.summary.disk_write_bytes_per_sec,
        micro_workload_us,
        workload_checksum_guard,
    })
}

/// Deterministic, cache-resident 64 Ki-word integer mixing & comb-pass workload (< 512 KiB RAM)
/// measuring single-thread CPU clock ramp responsiveness without touching disk or network.
fn run_bounded_cpu_mem_micro_workload() -> (u64, u64) {
    const LEN: usize = 32_768;
    let mut buf = vec![0u64; LEN];
    let t0 = Instant::now();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for (idx, slot) in buf.iter_mut().enumerate() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *slot = state.wrapping_add(idx as u64);
    }
    let mut acc: u64 = 0;
    for round in 1..=4u64 {
        for i in 0..LEN {
            let j = (i.wrapping_mul(7).wrapping_add(round as usize)) & (LEN - 1);
            buf[i] = buf[i].rotate_left(5) ^ buf[j];
            acc = acc.wrapping_add(buf[i]);
        }
    }
    let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(1).max(1);
    (us, acc | 1)
}

pub fn compare_benchmarks(
    base: &BenchmarkSnapshot,
    cand: &BenchmarkSnapshot,
) -> BenchmarkComparison {
    let mut warnings = Vec::new();
    if base.power_source != cand.power_source {
        warnings.push(format!(
            "Power source changed between measurements ('{}' -> '{}'); clock policy and latency comparisons may reflect AC/battery transition rather than tuning.",
            base.power_source, cand.power_source
        ));
    }
    if (cand.cpu_loadavg_1m - base.cpu_loadavg_1m).abs() >= 1.0 {
        warnings.push(format!(
            "Background 1-minute load average shifted significantly ({:.2} -> {:.2}); compare workload timings with caution.",
            base.cpu_loadavg_1m, cand.cpu_loadavg_1m
        ));
    }
    if base.total_ram_bytes != cand.total_ram_bytes {
        warnings
            .push("Snapshots appear to come from different total RAM configurations.".to_string());
    }

    let mut deltas = Vec::new();

    deltas.push(MetricDelta {
        metric: "CPU Utilization (%)".to_string(),
        scope: MetricScope::SystemWide,
        baseline_value: format!("{:.1}%", base.cpu_busy_pct),
        new_value: format!("{:.1}%", cand.cpu_busy_pct),
        difference: format!(
            "{:+.1} percentage points",
            cand.cpu_busy_pct - base.cpu_busy_pct
        ),
        reliability_note: "System-wide background CPU demand during sampling window".to_string(),
    });

    deltas.push(MetricDelta {
        metric: "CPU 1m Load Average".to_string(),
        scope: MetricScope::SystemWide,
        baseline_value: format!("{:.2}", base.cpu_loadavg_1m),
        new_value: format!("{:.2}", cand.cpu_loadavg_1m),
        difference: format!("{:+.2}", cand.cpu_loadavg_1m - base.cpu_loadavg_1m),
        reliability_note: "Kernel 1-minute exponentially damped runnable + uninterruptible queue"
            .to_string(),
    });

    let base_avail_mib = base.mem_available_bytes as f64 / (1024.0 * 1024.0);
    let cand_avail_mib = cand.mem_available_bytes as f64 / (1024.0 * 1024.0);
    deltas.push(MetricDelta {
        metric: "Available Memory (MemAvailable)".to_string(),
        scope: MetricScope::SystemWide,
        baseline_value: format!("{base_avail_mib:.0} MiB"),
        new_value: format!("{cand_avail_mib:.0} MiB"),
        difference: format!("{:+.0} MiB", cand_avail_mib - base_avail_mib),
        reliability_note: "Higher MemAvailable alone does not imply faster execution unless memory pressure existed".to_string(),
    });

    if let (Some(b_psi), Some(c_psi)) = (base.mem_psi_some_avg10, cand.mem_psi_some_avg10) {
        deltas.push(MetricDelta {
            metric: "Memory Pressure Stall (PSI some avg10)".to_string(),
            scope: MetricScope::SystemWide,
            baseline_value: format!("{b_psi:.2}%"),
            new_value: format!("{c_psi:.2}%"),
            difference: format!("{:+.2} percentage points", c_psi - b_psi),
            reliability_note:
                "Direct kernel measurement of tasks stalled waiting on memory reclaim".to_string(),
        });
    }

    let swp_diff = cand.swap_activity_pages as i128 - base.swap_activity_pages as i128;
    deltas.push(MetricDelta {
        metric: "Swap In/Out Activity (pages)".to_string(),
        scope: MetricScope::SystemWide,
        baseline_value: format!("{} pages", base.swap_activity_pages),
        new_value: format!("{} pages", cand.swap_activity_pages),
        difference: format!("{swp_diff:+} pages"),
        reliability_note: "Delta pswpin + pswpout over sampling window".to_string(),
    });

    if let (Some(b_us), Some(c_us)) = (base.micro_workload_us, cand.micro_workload_us) {
        let diff_us = c_us as i128 - b_us as i128;
        deltas.push(MetricDelta {
            metric: "Deterministic CPU/Cache Micro-Workload Time".to_string(),
            scope: MetricScope::WorkloadSpecific,
            baseline_value: format!("{b_us} us"),
            new_value: format!("{c_us} us"),
            difference: format!("{diff_us:+} us"),
            reliability_note: "In-process deterministic integer buffer pass; sensitive to CPU governor ramp speed and background CPU load".to_string(),
        });
    }

    let cfg_fmt = |s: &BenchmarkSnapshot| {
        format!(
            "governor={}, swappiness={}, power_source={}, profile={}",
            s.scaling_governor,
            s.swappiness
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            s.power_source,
            s.active_power_profile
        )
    };

    BenchmarkComparison {
        baseline_duration_ms: base.duration_ms,
        candidate_duration_ms: cand.duration_ms,
        baseline_config_summary: cfg_fmt(base),
        candidate_config_summary: cfg_fmt(cand),
        condition_warnings: warnings,
        deltas,
        methodology_note: "Values reflect raw kernel counters and bounded micro-workload timing without synthetic composite scores. Configuration changes do not guarantee speedup unless matching an active bottleneck.".to_string(),
    }
}

pub fn save_benchmark_snapshot(path: &Path, s: &BenchmarkSnapshot) -> Result<(), TunerError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let abs_parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| TunerError::Io(e.to_string()))?
            .join(parent)
    };
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| TunerError::Validation("Invalid benchmark file path".to_string()))?;

    let content = format!(
        "schema = {BENCH_SCHEMA_V1}\n\
         captured_unix_secs = {}\n\
         duration_ms = {}\n\
         power_source = {}\n\
         scaling_governor = {}\n\
         swappiness = {}\n\
         active_power_profile = {}\n\
         logical_threads = {}\n\
         total_ram_bytes = {}\n\
         cpu_busy_pct = {:.4}\n\
         cpu_loadavg_1m = {:.4}\n\
         mem_available_bytes = {}\n\
         mem_psi_some_avg10 = {}\n\
         io_psi_some_avg10 = {}\n\
         swap_activity_pages = {}\n\
         disk_read_bps = {}\n\
         disk_write_bps = {}\n\
         micro_workload_us = {}\n\
         workload_checksum_guard = {}\n",
        s.captured_unix_secs,
        s.duration_ms,
        sanitize_text(&s.power_source),
        sanitize_text(&s.scaling_governor),
        s.swappiness
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string()),
        sanitize_text(&s.active_power_profile),
        s.logical_threads,
        s.total_ram_bytes,
        s.cpu_busy_pct,
        s.cpu_loadavg_1m,
        s.mem_available_bytes,
        s.mem_psi_some_avg10
            .map(|v| format!("{v:.4}"))
            .unwrap_or_else(|| "none".to_string()),
        s.io_psi_some_avg10
            .map(|v| format!("{v:.4}"))
            .unwrap_or_else(|| "none".to_string()),
        s.swap_activity_pages,
        s.disk_read_bps,
        s.disk_write_bps,
        s.micro_workload_us
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string()),
        s.workload_checksum_guard
    );

    write_regular_file_atomic(&abs_parent, fname, content.as_bytes(), 0o600, 0o755)
}

pub fn load_benchmark_snapshot(path: &Path) -> Result<BenchmarkSnapshot, TunerError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let abs_parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| TunerError::Io(e.to_string()))?
            .join(parent)
    };
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| TunerError::Validation("Invalid benchmark file path".to_string()))?;

    let Some((bytes, _)) = read_regular_file_nofollow(&abs_parent, fname, 131_072)? else {
        return Err(TunerError::NotFound(format!(
            "Benchmark file '{}' not found",
            sanitize_text(&path.display().to_string())
        )));
    };
    let raw = String::from_utf8_lossy(&bytes);
    let mut snap = BenchmarkSnapshot {
        captured_unix_secs: 0,
        duration_ms: 0,
        power_source: "unknown".to_string(),
        scaling_governor: "unavailable".to_string(),
        swappiness: None,
        active_power_profile: "unavailable".to_string(),
        logical_threads: 1,
        total_ram_bytes: 0,
        cpu_busy_pct: 0.0,
        cpu_loadavg_1m: 0.0,
        mem_available_bytes: 0,
        mem_psi_some_avg10: None,
        io_psi_some_avg10: None,
        swap_activity_pages: 0,
        disk_read_bps: 0,
        disk_write_bps: 0,
        micro_workload_us: None,
        workload_checksum_guard: 1,
    };

    for line in raw.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "captured_unix_secs" => snap.captured_unix_secs = val.parse().unwrap_or(0),
            "duration_ms" => snap.duration_ms = val.parse().unwrap_or(0),
            "power_source" => snap.power_source = val.to_string(),
            "scaling_governor" => snap.scaling_governor = val.to_string(),
            "swappiness" => snap.swappiness = (val != "none").then(|| val.parse().ok()).flatten(),
            "active_power_profile" => snap.active_power_profile = val.to_string(),
            "logical_threads" => snap.logical_threads = val.parse().unwrap_or(1),
            "total_ram_bytes" => snap.total_ram_bytes = val.parse().unwrap_or(0),
            "cpu_busy_pct" => snap.cpu_busy_pct = val.parse().unwrap_or(0.0),
            "cpu_loadavg_1m" => snap.cpu_loadavg_1m = val.parse().unwrap_or(0.0),
            "mem_available_bytes" => snap.mem_available_bytes = val.parse().unwrap_or(0),
            "mem_psi_some_avg10" => {
                snap.mem_psi_some_avg10 = (val != "none").then(|| val.parse().ok()).flatten()
            }
            "io_psi_some_avg10" => {
                snap.io_psi_some_avg10 = (val != "none").then(|| val.parse().ok()).flatten()
            }
            "swap_activity_pages" => snap.swap_activity_pages = val.parse().unwrap_or(0),
            "disk_read_bps" => snap.disk_read_bps = val.parse().unwrap_or(0),
            "disk_write_bps" => snap.disk_write_bps = val.parse().unwrap_or(0),
            "micro_workload_us" => {
                snap.micro_workload_us = (val != "none").then(|| val.parse().ok()).flatten()
            }
            "workload_checksum_guard" => snap.workload_checksum_guard = val.parse().unwrap_or(1),
            _ => {}
        }
    }
    Ok(snap)
}

pub fn format_benchmark_snapshot(s: &BenchmarkSnapshot) -> String {
    format!(
        "=== BANYUX System Tuner — Benchmark Snapshot ===\n\
         Duration        : {} ms\n\
         Conditions      : governor={}, swappiness={}, power_source={}, profile={}\n\
         CPU Busy / Load : {:.1}% | loadavg_1m={:.2}\n\
         Available RAM   : {:.1} MiB\n\
         Swap Activity   : {} pages\n\
         Disk I/O        : read {} B/s | write {} B/s\n\
         Micro-Workload  : {}\n",
        s.duration_ms,
        s.scaling_governor,
        s.swappiness
            .map(|v| v.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        s.power_source,
        s.active_power_profile,
        s.cpu_busy_pct,
        s.cpu_loadavg_1m,
        s.mem_available_bytes as f64 / (1024.0 * 1024.0),
        s.swap_activity_pages,
        s.disk_read_bps,
        s.disk_write_bps,
        s.micro_workload_us
            .map(|u| format!("{u} us"))
            .unwrap_or_else(|| "skipped".to_string())
    )
}

pub fn snapshot_to_json(s: &BenchmarkSnapshot) -> String {
    format!(
        "{{\"duration_ms\":{},\"power_source\":\"{}\",\"scaling_governor\":\"{}\",\"cpu_busy_pct\":{:.2},\"cpu_loadavg_1m\":{:.2},\"mem_available_bytes\":{},\"swap_activity_pages\":{},\"micro_workload_us\":{}}}",
        s.duration_ms,
        json_escape(&s.power_source),
        json_escape(&s.scaling_governor),
        s.cpu_busy_pct,
        s.cpu_loadavg_1m,
        s.mem_available_bytes,
        s.swap_activity_pages,
        s.micro_workload_us
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_string())
    )
}

pub fn format_benchmark_comparison(c: &BenchmarkComparison) -> String {
    let mut out = String::with_capacity(1280);
    out.push_str("=== BANYUX System Tuner — Before/After Benchmark Comparison ===\n");
    out.push_str(&format!(
        "Baseline Config  ({} ms): {}\n",
        c.baseline_duration_ms, c.baseline_config_summary
    ));
    out.push_str(&format!(
        "Candidate Config ({} ms): {}\n",
        c.candidate_duration_ms, c.candidate_config_summary
    ));
    for w in &c.condition_warnings {
        out.push_str(&format!("WARNING: {w}\n"));
    }
    out.push_str("\nMetrics:\n");
    for d in &c.deltas {
        out.push_str(&format!(
            "  - {} [{}]: Baseline={} -> Current={} (Diff: {})\n    Note: {}\n",
            d.metric,
            d.scope.as_str(),
            d.baseline_value,
            d.new_value,
            d.difference,
            d.reliability_note
        ));
    }
    out.push_str(&format!("\nMethodology: {}\n", c.methodology_note));
    out
}

pub fn comparison_to_json(c: &BenchmarkComparison) -> String {
    let warns: Vec<String> = c
        .condition_warnings
        .iter()
        .map(|w| format!("\"{}\"", json_escape(w)))
        .collect();
    let deltas: Vec<String> = c
        .deltas
        .iter()
        .map(|d| {
            format!(
                "{{\"metric\":\"{}\",\"scope\":\"{}\",\"baseline\":\"{}\",\"new_value\":\"{}\",\"difference\":\"{}\",\"reliability_note\":\"{}\"}}",
                json_escape(&d.metric),
                d.scope.as_str(),
                json_escape(&d.baseline_value),
                json_escape(&d.new_value),
                json_escape(&d.difference),
                json_escape(&d.reliability_note)
            )
        })
        .collect();
    format!(
        "{{\"baseline_duration_ms\":{},\"candidate_duration_ms\":{},\"baseline_config\":\"{}\",\"candidate_config\":\"{}\",\"condition_warnings\":[{}],\"deltas\":[{}],\"methodology_note\":\"{}\"}}",
        c.baseline_duration_ms,
        c.candidate_duration_ms,
        json_escape(&c.baseline_config_summary),
        json_escape(&c.candidate_config_summary),
        warns.join(","),
        deltas.join(","),
        json_escape(&c.methodology_note)
    )
}
