// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use crate::inspector::parse_psi_file;
use crate::paths::TunerPaths;
use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuTickSample {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTickSample {
    pub fn total(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    pub fn idle_all(self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    pub fn busy(self) -> u64 {
        self.total().saturating_sub(self.idle_all())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricSample {
    pub timestamp_ms: u64,
    pub cpu_ticks: CpuTickSample,
    pub loadavg_1m: f64,
    pub loadavg_5m: f64,
    pub loadavg_15m: f64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub pswpin_pages: u64,
    pub pswpout_pages: u64,
    pub pgmajfault: u64,
    pub pgscan_direct: u64,
    pub mem_psi_some_avg10: Option<f64>,
    pub mem_psi_full_avg10: Option<f64>,
    pub cpu_psi_some_avg10: Option<f64>,
    pub io_psi_some_avg10: Option<f64>,
    pub disk_sectors_read: u64,
    pub disk_sectors_written: u64,
    pub disk_io_ticks_ms: u64,
}

impl MetricSample {
    pub fn default_empty() -> Self {
        Self {
            timestamp_ms: 0,
            cpu_ticks: CpuTickSample::default(),
            loadavg_1m: 0.0,
            loadavg_5m: 0.0,
            loadavg_15m: 0.0,
            mem_total_bytes: 0,
            mem_available_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            pswpin_pages: 0,
            pswpout_pages: 0,
            pgmajfault: 0,
            pgscan_direct: 0,
            mem_psi_some_avg10: None,
            mem_psi_full_avg10: None,
            cpu_psi_some_avg10: None,
            io_psi_some_avg10: None,
            disk_sectors_read: 0,
            disk_sectors_written: 0,
            disk_io_ticks_ms: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MetricsSummary {
    pub sample_count: usize,
    pub duration_ms: u64,
    pub interval_cpu_busy_pct: Vec<f64>,
    pub interval_iowait_pct: Vec<f64>,
    pub interval_swap_pages: Vec<u64>,
    pub avg_cpu_busy_pct: f64,
    pub min_cpu_busy_pct: f64,
    pub max_cpu_busy_pct: f64,
    pub avg_iowait_pct: f64,
    pub latest_loadavg_1m: f64,
    pub latest_mem_available_pct: f64,
    pub min_mem_available_pct: f64,
    pub swap_in_pages_delta: u64,
    pub swap_out_pages_delta: u64,
    pub direct_reclaim_pages_delta: u64,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    pub disk_busy_pct: f64,
    pub max_mem_psi_some_avg10: f64,
    pub max_mem_psi_full_avg10: f64,
    pub max_io_psi_some_avg10: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricsWindow {
    pub samples: Vec<MetricSample>,
    pub summary: MetricsSummary,
}

impl MetricsWindow {
    pub fn from_samples(samples: Vec<MetricSample>) -> Self {
        let summary = summarize_samples(&samples);
        Self { samples, summary }
    }
}

fn summarize_samples(samples: &[MetricSample]) -> MetricsSummary {
    if samples.is_empty() {
        return MetricsSummary::default();
    }
    let first = &samples[0];
    let last = &samples[samples.len() - 1];
    let duration_ms = last.timestamp_ms.saturating_sub(first.timestamp_ms);

    let mut interval_cpu_busy_pct = Vec::new();
    let mut interval_iowait_pct = Vec::new();
    let mut interval_swap_pages = Vec::new();

    for pair in samples.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        let dt_ticks = b.cpu_ticks.total().saturating_sub(a.cpu_ticks.total());
        if dt_ticks > 0 {
            let db = b.cpu_ticks.busy().saturating_sub(a.cpu_ticks.busy());
            let dio = b.cpu_ticks.iowait.saturating_sub(a.cpu_ticks.iowait);
            interval_cpu_busy_pct.push(((db as f64 / dt_ticks as f64) * 100.0).clamp(0.0, 100.0));
            interval_iowait_pct.push(((dio as f64 / dt_ticks as f64) * 100.0).clamp(0.0, 100.0));
        } else {
            interval_cpu_busy_pct.push(0.0);
            interval_iowait_pct.push(0.0);
        }
        let d_swp = b
            .pswpin_pages
            .saturating_sub(a.pswpin_pages)
            .saturating_add(b.pswpout_pages.saturating_sub(a.pswpout_pages));
        interval_swap_pages.push(d_swp);
    }

    let avg_cpu_busy_pct = if interval_cpu_busy_pct.is_empty() {
        0.0
    } else {
        interval_cpu_busy_pct.iter().sum::<f64>() / interval_cpu_busy_pct.len() as f64
    };
    let min_cpu_busy_pct = interval_cpu_busy_pct
        .iter()
        .copied()
        .reduce(f64::min)
        .unwrap_or(0.0);
    let max_cpu_busy_pct = interval_cpu_busy_pct
        .iter()
        .copied()
        .reduce(f64::max)
        .unwrap_or(0.0);
    let avg_iowait_pct = if interval_iowait_pct.is_empty() {
        0.0
    } else {
        interval_iowait_pct.iter().sum::<f64>() / interval_iowait_pct.len() as f64
    };

    let mem_pct = |s: &MetricSample| -> f64 {
        if s.mem_total_bytes > 0 {
            ((s.mem_available_bytes as f64 / s.mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        }
    };
    let latest_mem_available_pct = mem_pct(last);
    let min_mem_available_pct = samples
        .iter()
        .map(mem_pct)
        .reduce(f64::min)
        .unwrap_or(100.0);

    let swap_in_pages_delta = last.pswpin_pages.saturating_sub(first.pswpin_pages);
    let swap_out_pages_delta = last.pswpout_pages.saturating_sub(first.pswpout_pages);
    let direct_reclaim_pages_delta = last.pgscan_direct.saturating_sub(first.pgscan_direct);

    let (disk_read_bytes_per_sec, disk_write_bytes_per_sec, disk_busy_pct) = if duration_ms > 0 {
        let d_read_bytes = last
            .disk_sectors_read
            .saturating_sub(first.disk_sectors_read)
            .saturating_mul(512);
        let d_write_bytes = last
            .disk_sectors_written
            .saturating_sub(first.disk_sectors_written)
            .saturating_mul(512);
        let d_io_ms = last.disk_io_ticks_ms.saturating_sub(first.disk_io_ticks_ms);
        let r_bps = d_read_bytes
            .saturating_mul(1000)
            .checked_div(duration_ms)
            .unwrap_or(0);
        let w_bps = d_write_bytes
            .saturating_mul(1000)
            .checked_div(duration_ms)
            .unwrap_or(0);
        let busy = ((d_io_ms as f64 / duration_ms as f64) * 100.0).clamp(0.0, 100.0);
        (r_bps, w_bps, busy)
    } else {
        (0, 0, 0.0)
    };

    let max_mem_psi_some_avg10 = samples
        .iter()
        .filter_map(|s| s.mem_psi_some_avg10)
        .reduce(f64::max)
        .unwrap_or(0.0);
    let max_mem_psi_full_avg10 = samples
        .iter()
        .filter_map(|s| s.mem_psi_full_avg10)
        .reduce(f64::max)
        .unwrap_or(0.0);
    let max_io_psi_some_avg10 = samples
        .iter()
        .filter_map(|s| s.io_psi_some_avg10)
        .reduce(f64::max)
        .unwrap_or(0.0);

    MetricsSummary {
        sample_count: samples.len(),
        duration_ms,
        interval_cpu_busy_pct,
        interval_iowait_pct,
        interval_swap_pages,
        avg_cpu_busy_pct,
        min_cpu_busy_pct,
        max_cpu_busy_pct,
        avg_iowait_pct,
        latest_loadavg_1m: last.loadavg_1m,
        latest_mem_available_pct,
        min_mem_available_pct,
        swap_in_pages_delta,
        swap_out_pages_delta,
        direct_reclaim_pages_delta,
        disk_read_bytes_per_sec,
        disk_write_bytes_per_sec,
        disk_busy_pct,
        max_mem_psi_some_avg10,
        max_mem_psi_full_avg10,
        max_io_psi_some_avg10,
    }
}

pub fn collect_metrics_window(
    paths: &TunerPaths,
    sample_count: usize,
    interval_ms: u64,
) -> Result<MetricsWindow, TunerError> {
    let count = sample_count.clamp(1, 20);
    let gap_ms = interval_ms.clamp(50, 5_000);
    let start = Instant::now();
    let mut samples = Vec::with_capacity(count);

    for idx in 0..count {
        if idx > 0 {
            thread::sleep(Duration::from_millis(gap_ms));
        }
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        samples.push(read_single_sample(paths, elapsed_ms)?);
    }

    Ok(MetricsWindow::from_samples(samples))
}

pub fn read_single_sample(
    paths: &TunerPaths,
    timestamp_ms: u64,
) -> Result<MetricSample, TunerError> {
    let stat_raw = fs::read_to_string(paths.proc_dir.join("stat"))
        .map_err(|e| TunerError::Io(format!("Cannot read /proc/stat: {e}")))?;
    let cpu_ticks = parse_proc_stat_cpu(&stat_raw)?;

    let (loadavg_1m, loadavg_5m, loadavg_15m) = fs::read_to_string(paths.proc_dir.join("loadavg"))
        .ok()
        .map(|s| parse_loadavg(&s))
        .unwrap_or((0.0, 0.0, 0.0));

    let mem_raw = fs::read_to_string(paths.proc_dir.join("meminfo"))
        .map_err(|e| TunerError::Io(format!("Cannot read /proc/meminfo: {e}")))?;
    let mut mem_kv: BTreeMap<&str, u64> = BTreeMap::new();
    for line in mem_raw.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(num) = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
            {
                mem_kv.insert(k.trim(), num.saturating_mul(1024));
            }
        }
    }
    let mem_total_bytes = mem_kv.get("MemTotal").copied().unwrap_or(0);
    let mem_free = mem_kv.get("MemFree").copied().unwrap_or(0);
    let mem_cached = mem_kv
        .get("Cached")
        .copied()
        .unwrap_or(0)
        .saturating_add(mem_kv.get("Buffers").copied().unwrap_or(0));
    let mem_available_bytes = mem_kv
        .get("MemAvailable")
        .copied()
        .unwrap_or_else(|| mem_free.saturating_add(mem_cached))
        .min(mem_total_bytes);
    let swap_total_bytes = mem_kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = mem_kv
        .get("SwapFree")
        .copied()
        .unwrap_or(0)
        .min(swap_total_bytes);
    let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free);

    let (pswpin_pages, pswpout_pages, pgmajfault, pgscan_direct) =
        fs::read_to_string(paths.proc_dir.join("vmstat"))
            .ok()
            .map(|s| parse_vmstat(&s))
            .unwrap_or((0, 0, 0, 0));

    let mem_psi = parse_psi_file(&paths.proc_dir.join("pressure/memory"));
    let cpu_psi = parse_psi_file(&paths.proc_dir.join("pressure/cpu"));
    let io_psi = parse_psi_file(&paths.proc_dir.join("pressure/io"));

    let (disk_sectors_read, disk_sectors_written, disk_io_ticks_ms) =
        fs::read_to_string(paths.proc_dir.join("diskstats"))
            .ok()
            .map(|s| parse_diskstats_whole_disks(&s, &paths.sys_dir))
            .unwrap_or((0, 0, 0));

    Ok(MetricSample {
        timestamp_ms,
        cpu_ticks,
        loadavg_1m,
        loadavg_5m,
        loadavg_15m,
        mem_total_bytes,
        mem_available_bytes,
        swap_total_bytes,
        swap_used_bytes,
        pswpin_pages,
        pswpout_pages,
        pgmajfault,
        pgscan_direct,
        mem_psi_some_avg10: mem_psi.as_ref().map(|p| p.some_avg10),
        mem_psi_full_avg10: mem_psi.as_ref().map(|p| p.full_avg10),
        cpu_psi_some_avg10: cpu_psi.as_ref().map(|p| p.some_avg10),
        io_psi_some_avg10: io_psi.as_ref().map(|p| p.some_avg10),
        disk_sectors_read,
        disk_sectors_written,
        disk_io_ticks_ms,
    })
}

fn parse_proc_stat_cpu(raw: &str) -> Result<CpuTickSample, TunerError> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let mut nums = rest
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok());
            return Ok(CpuTickSample {
                user: nums.next().unwrap_or(0),
                nice: nums.next().unwrap_or(0),
                system: nums.next().unwrap_or(0),
                idle: nums.next().unwrap_or(0),
                iowait: nums.next().unwrap_or(0),
                irq: nums.next().unwrap_or(0),
                softirq: nums.next().unwrap_or(0),
                steal: nums.next().unwrap_or(0),
            });
        }
    }
    Err(TunerError::Parse(
        "Missing aggregate 'cpu ' line in /proc/stat".to_string(),
    ))
}

fn parse_loadavg(raw: &str) -> (f64, f64, f64) {
    let mut parts = raw.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l5 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l15 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    (l1, l5, l15)
}

fn parse_vmstat(raw: &str) -> (u64, u64, u64, u64) {
    let mut swpin = 0u64;
    let mut swpout = 0u64;
    let mut majflt = 0u64;
    let mut direct = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(num) = v.parse::<u64>() else {
            continue;
        };
        match k {
            "pswpin" => swpin = num,
            "pswpout" => swpout = num,
            "pgmajfault" => majflt = num,
            "pgscan_direct" => direct = direct.saturating_add(num),
            _ => {}
        }
    }
    (swpin, swpout, majflt, direct)
}

fn parse_diskstats_whole_disks(raw: &str, sys_dir: &std::path::Path) -> (u64, u64, u64) {
    let mut sectors_read = 0u64;
    let mut sectors_written = 0u64;
    let mut io_ticks = 0u64;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 14 {
            continue;
        }
        let dev = cols[2];
        if dev.starts_with("loop") || dev.starts_with("ram") || dev.starts_with("zram") {
            continue;
        }
        // Only count top-level block devices present in /sys/block/<dev> to avoid double-counting partitions
        if !sys_dir.join("block").join(dev).exists() {
            continue;
        }
        sectors_read = sectors_read.saturating_add(cols[5].parse::<u64>().unwrap_or(0));
        sectors_written = sectors_written.saturating_add(cols[9].parse::<u64>().unwrap_or(0));
        io_ticks = io_ticks.saturating_add(cols[12].parse::<u64>().unwrap_or(0));
    }

    (sectors_read, sectors_written, io_ticks)
}
