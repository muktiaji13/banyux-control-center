// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::inspector::{PowerSourceState, StorageKind, SystemProfile};
use crate::metrics::MetricsWindow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Critical,
}

impl DiagnosticSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceConfidence {
    High,
    Moderate,
    Low,
}

impl EvidenceConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Moderate => "moderate",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticRiskClass {
    SafeAdvisory,
    LowRiskConfiguration,
    ModerateSystemTuning,
}

impl DiagnosticRiskClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeAdvisory => "safe_advisory",
            Self::LowRiskConfiguration => "low_risk_config",
            Self::ModerateSystemTuning => "moderate_system_tuning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticFinding {
    pub rule_id: String,
    pub rule_version: &'static str,
    pub title: String,
    pub severity: DiagnosticSeverity,
    pub confidence: EvidenceConfidence,
    pub explanation: String,
    pub evidence: Vec<String>,
    pub recommendation_summary: String,
    pub compatibility_note: String,
    pub potential_impact: String,
    pub risk_class: DiagnosticRiskClass,
}

pub fn evaluate_all_rules(
    profile: &SystemProfile,
    window: &MetricsWindow,
) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    let has_multi_samples = window.samples.len() >= 2;

    if has_multi_samples {
        if let Some(f) = check_mem_001_sustained_memory_pressure(profile, window) {
            out.push(f);
        }
        if let Some(f) = check_cpu_001_sustained_saturation(profile, window) {
            out.push(f);
        }
        if let Some(f) = check_io_001_storage_pressure(profile, window) {
            out.push(f);
        }
    }

    if let Some(f) = check_mem_002_constrained_ram_without_zram(profile) {
        out.push(f);
    }
    if let Some(f) = check_mem_003_swappiness_mismatch(profile) {
        out.push(f);
    }
    if let Some(f) = check_cpu_002_governor_mismatch(profile) {
        out.push(f);
    }
    if let Some(f) = check_disk_001_low_root_space(profile) {
        out.push(f);
    }
    if let Some(f) = check_boot_001_autostart_footprint(profile) {
        out.push(f);
    }

    out
}

fn check_mem_001_sustained_memory_pressure(
    _profile: &SystemProfile,
    window: &MetricsWindow,
) -> Option<DiagnosticFinding> {
    let s = &window.summary;
    // High RAM usage from reclaimable page cache is normal!
    // Require genuinely low MemAvailable (< 15%) AND active reclaim/swap/PSI evidence across intervals.
    let low_avail = s.latest_mem_available_pct < 15.0 && s.min_mem_available_pct < 15.0;
    if !low_avail {
        return None;
    }

    let sustained_swap_intervals = s.interval_swap_pages.iter().filter(|&&p| p > 0).count();
    let active_swap_thrash =
        sustained_swap_intervals >= 2 || (s.swap_in_pages_delta + s.swap_out_pages_delta) >= 64;
    let psi_elevated = s.max_mem_psi_some_avg10 >= 5.0 || s.max_mem_psi_full_avg10 >= 1.5;

    if !active_swap_thrash && !psi_elevated {
        return None;
    }

    let severity = if s.latest_mem_available_pct < 8.0
        || s.max_mem_psi_full_avg10 >= 5.0
        || sustained_swap_intervals >= 2
    {
        DiagnosticSeverity::Critical
    } else {
        DiagnosticSeverity::Warning
    };

    let mut evidence = vec![format!(
        "Available RAM dropped to {:.1}% of total physical memory",
        s.latest_mem_available_pct
    )];
    if s.swap_in_pages_delta + s.swap_out_pages_delta > 0 {
        evidence.push(format!(
            "Swap I/O delta across sampling window: {} pages in, {} pages out ({} active intervals)",
            s.swap_in_pages_delta, s.swap_out_pages_delta, sustained_swap_intervals
        ));
    }
    if s.max_mem_psi_some_avg10 > 0.0 {
        evidence.push(format!(
            "Linux Memory PSI avg10: some={:.2}%, full={:.2}%",
            s.max_mem_psi_some_avg10, s.max_mem_psi_full_avg10
        ));
    }

    Some(DiagnosticFinding {
        rule_id: "MEM-001".to_string(),
        rule_version: "1.0",
        title: "Sustained Memory Pressure & Swap Thrashing".to_string(),
        severity,
        confidence: EvidenceConfidence::High,
        explanation: "Available memory after accounting for reclaimable page cache is critically low while kernel swap or memory stall counters are actively advancing.".to_string(),
        evidence,
        recommendation_summary: "Configure ZRAM/swappiness for low-memory workloads, trim non-essential autostart apps, and review memory-heavy applications in Task Manager.".to_string(),
        compatibility_note: "Applies to all Linux kernels with /proc/meminfo and /proc/vmstat.".to_string(),
        potential_impact: "Reduces UI freezes and disk-backed page thrashing under multitasking.".to_string(),
        risk_class: DiagnosticRiskClass::ModerateSystemTuning,
    })
}

fn check_mem_002_constrained_ram_without_zram(
    profile: &SystemProfile,
) -> Option<DiagnosticFinding> {
    let eight_gib_plus_margin = 8_600_000_000u64;
    if profile.memory.total_bytes == 0 || profile.memory.total_bytes > eight_gib_plus_margin {
        return None;
    }
    if !profile.swap.zram_devices.is_empty() {
        return None;
    }

    let has_hdd = profile
        .storage
        .block_devices
        .iter()
        .any(|d| d.kind == StorageKind::RotationalHdd);
    let swap_desc = if profile.swap.swap_total_bytes == 0 {
        "0 B swap configured (risk of abrupt OOM kills under peak load)".to_string()
    } else if has_hdd {
        "disk swap active without compressed RAM swap (ZRAM) while rotational storage is present"
            .to_string()
    } else {
        "disk-only swap configured without faster in-RAM ZRAM compression".to_string()
    };

    Some(DiagnosticFinding {
        rule_id: "MEM-002".to_string(),
        rule_version: "1.0",
        title: "Constrained RAM Without ZRAM Compressed Swap".to_string(),
        severity: if profile.swap.swap_total_bytes == 0 {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Info
        },
        confidence: EvidenceConfidence::High,
        explanation: "Systems with 8 GiB RAM or less benefit substantially from compressed in-RAM ZRAM swap before spilling anonymous pages to disk or triggering the Linux OOM killer.".to_string(),
        evidence: vec![
            format!(
                "Total RAM is {:.2} GiB (<= 8 GiB threshold)",
                profile.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            ),
            "Active ZRAM devices: 0".to_string(),
            format!("Swap state: {swap_desc}"),
        ],
        recommendation_summary: "Enable Ubuntu/BANYUX zram-tools or systemd-zram-generator with lz4/zstd compression.".to_string(),
        compatibility_note: "Requires kernel CONFIG_ZRAM (standard on Ubuntu/BANYUX OS kernels).".to_string(),
        potential_impact: "Prevents premature OOM terminations and avoids slow disk swap stalls.".to_string(),
        risk_class: DiagnosticRiskClass::SafeAdvisory,
    })
}

fn check_mem_003_swappiness_mismatch(profile: &SystemProfile) -> Option<DiagnosticFinding> {
    let swappiness = profile.memory.swappiness?;
    let has_zram = !profile.swap.zram_devices.is_empty();
    let has_rotational_swap = !has_zram
        && profile.swap.swap_total_bytes > 0
        && profile
            .storage
            .block_devices
            .iter()
            .any(|b| b.kind == StorageKind::RotationalHdd);

    if has_zram && swappiness < 60 {
        return Some(DiagnosticFinding {
            rule_id: "MEM-003".to_string(),
            rule_version: "1.0",
            title: "Low vm.swappiness Underutilizes Active ZRAM".to_string(),
            severity: DiagnosticSeverity::Info,
            confidence: EvidenceConfidence::Moderate,
            explanation: "When fast compressed ZRAM is active, a very low vm.swappiness forces the kernel to evict useful filesystem page cache before compressing cold anonymous pages.".to_string(),
            evidence: vec![
                format!("vm.swappiness is currently {swappiness}"),
                format!("Active ZRAM devices: {}", profile.swap.zram_devices.len()),
            ],
            recommendation_summary: "Set vm.swappiness to 80–100 when ZRAM is the primary swap tier.".to_string(),
            compatibility_note: "Supported via /etc/sysctl.d/90-banyux-tuner.conf.".to_string(),
            potential_impact: "Preserves warm file cache while compressing idle anonymous memory.".to_string(),
            risk_class: DiagnosticRiskClass::ModerateSystemTuning,
        });
    }

    if has_rotational_swap && swappiness > 30 {
        return Some(DiagnosticFinding {
            rule_id: "MEM-003".to_string(),
            rule_version: "1.0",
            title: "High vm.swappiness With Disk-Backed Swap".to_string(),
            severity: DiagnosticSeverity::Warning,
            confidence: EvidenceConfidence::High,
            explanation: "With disk-backed swap on a system containing rotational storage and no ZRAM, high vm.swappiness causes premature page-outs and interactive latency spikes.".to_string(),
            evidence: vec![
                format!("vm.swappiness is currently {swappiness} (> 30)"),
                "ZRAM is inactive while disk swap and rotational HDD storage are present".to_string(),
            ],
            recommendation_summary: "Lower vm.swappiness to 20 via safe sysctl drop-in.".to_string(),
            compatibility_note: "Supported via /etc/sysctl.d/90-banyux-tuner.conf.".to_string(),
            potential_impact: "Reduces disk swap thrashing during desktop multitasking.".to_string(),
            risk_class: DiagnosticRiskClass::ModerateSystemTuning,
        });
    }

    None
}

fn check_cpu_001_sustained_saturation(
    profile: &SystemProfile,
    window: &MetricsWindow,
) -> Option<DiagnosticFinding> {
    let s = &window.summary;
    if s.interval_cpu_busy_pct.is_empty() {
        return None;
    }
    let all_intervals_hot = s.interval_cpu_busy_pct.iter().all(|&b| b >= 88.0);
    let threads = profile.cpu.logical_threads.max(1) as f64;
    let load_saturated = s.latest_loadavg_1m >= threads * 1.15;

    if !all_intervals_hot || !load_saturated {
        return None;
    }

    Some(DiagnosticFinding {
        rule_id: "CPU-001".to_string(),
        rule_version: "1.0",
        title: "Sustained CPU Saturation & Run-Queue Contention".to_string(),
        severity: if s.latest_loadavg_1m >= threads * 1.5 {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        },
        confidence: EvidenceConfidence::High,
        explanation: format!(
            "All sampled intervals exceeded 88% CPU utilization while the 1-minute load average ({:.2}) exceeded the {}-thread hardware capacity.",
            s.latest_loadavg_1m, profile.cpu.logical_threads
        ),
        evidence: vec![
            format!(
                "Average CPU busy {:.1}% (min {:.1}%, max {:.1}% across {} intervals)",
                s.avg_cpu_busy_pct,
                s.min_cpu_busy_pct,
                s.max_cpu_busy_pct,
                s.interval_cpu_busy_pct.len()
            ),
            format!(
                "loadavg_1m={:.2} on {} logical CPU thread(s)",
                s.latest_loadavg_1m, profile.cpu.logical_threads
            ),
        ],
        recommendation_summary: "Ensure CPU scaling governor is not stuck on restrictive powersave on AC power, and inspect CPU-bound processes in Task Manager.".to_string(),
        compatibility_note: "Hardware ceiling applies on dual-core entry CPUs (e.g., Celeron N4020).".to_string(),
        potential_impact: "Improves scheduler responsiveness if governor was throttled; otherwise identifies physical CPU ceiling.".to_string(),
        risk_class: DiagnosticRiskClass::LowRiskConfiguration,
    })
}

fn check_cpu_002_governor_mismatch(profile: &SystemProfile) -> Option<DiagnosticFinding> {
    let gov = profile.cpu.scaling_governor.as_deref()?;
    let driver = profile.cpu.scaling_driver.as_deref().unwrap_or("");
    let is_passive_cpufreq = driver != "intel_pstate" && driver != "amd-pstate-epp";

    // On intel_cpufreq / acpi-cpufreq, 'powersave' locks CPU to cpuinfo_min_freq (e.g., 800 MHz on N4020)!
    if is_passive_cpufreq
        && gov == "powersave"
        && profile.power.source == PowerSourceState::AcOnline
        && profile
            .cpu
            .available_governors
            .iter()
            .any(|g| g == "schedutil")
    {
        return Some(DiagnosticFinding {
            rule_id: "CPU-002".to_string(),
            rule_version: "1.0",
            title: "Restrictive 'powersave' Governor Active on AC Power".to_string(),
            severity: DiagnosticSeverity::Warning,
            confidence: EvidenceConfidence::High,
            explanation: format!(
                "Under scaling driver '{}', the 'powersave' governor clamps CPU clocks near minimum frequency even while connected to AC mains, severely hurting desktop responsiveness.",
                if driver.is_empty() { "cpufreq" } else { driver }
            ),
            evidence: vec![
                format!("scaling_driver={}", if driver.is_empty() { "unknown" } else { driver }),
                "scaling_governor=powersave while power_source=ac".to_string(),
                "Available governor 'schedutil' supports dynamic load-guided scaling".to_string(),
            ],
            recommendation_summary: "Switch CPU scaling governor to 'schedutil' for responsive frequency scaling without wasting idle power.".to_string(),
            compatibility_note: "Supported via cpufreq sysfs on systems advertising 'schedutil'.".to_string(),
            potential_impact: "Restores full turbo/burst clock headroom (up to max_freq_khz) on demand.".to_string(),
            risk_class: DiagnosticRiskClass::ModerateSystemTuning,
        });
    }

    if gov == "performance"
        && profile.power.source == PowerSourceState::BatteryDischarging
        && profile
            .cpu
            .available_governors
            .iter()
            .any(|g| g == "schedutil" || g == "powersave")
    {
        return Some(DiagnosticFinding {
            rule_id: "CPU-002".to_string(),
            rule_version: "1.0",
            title: "High-Drain 'performance' Governor Active on Battery".to_string(),
            severity: DiagnosticSeverity::Info,
            confidence: EvidenceConfidence::High,
            explanation: "Running the 'performance' governor while discharging on battery keeps clocks elevated during light desktop idle periods.".to_string(),
            evidence: vec![
                "scaling_governor=performance while power_source=battery".to_string(),
            ],
            recommendation_summary: "Switch to 'schedutil' or Power Saving profile while on battery.".to_string(),
            compatibility_note: "Applies to battery-backed laptops with cpufreq support.".to_string(),
            potential_impact: "Reduces idle package power draw and heat on battery.".to_string(),
            risk_class: DiagnosticRiskClass::ModerateSystemTuning,
        });
    }

    None
}

fn check_io_001_storage_pressure(
    profile: &SystemProfile,
    window: &MetricsWindow,
) -> Option<DiagnosticFinding> {
    let s = &window.summary;
    let iowait_sustained =
        !s.interval_iowait_pct.is_empty() && s.interval_iowait_pct.iter().all(|&w| w >= 12.0);
    let psi_io_high = s.max_io_psi_some_avg10 >= 10.0;
    let disk_busy_high = s.disk_busy_pct >= 70.0;

    if !(iowait_sustained || (psi_io_high && disk_busy_high)) {
        return None;
    }

    let has_hdd = profile
        .storage
        .block_devices
        .iter()
        .any(|b| b.kind == StorageKind::RotationalHdd);

    Some(DiagnosticFinding {
        rule_id: "IO-001".to_string(),
        rule_version: "1.0",
        title: "Sustained Storage I/O Bottleneck".to_string(),
        severity: if s.max_io_psi_some_avg10 >= 20.0 || s.avg_iowait_pct >= 20.0 {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Info
        },
        confidence: EvidenceConfidence::High,
        explanation: "Tasks are spending substantial time waiting on block I/O completion across consecutive samples.".to_string(),
        evidence: vec![
            format!("Average CPU iowait: {:.1}%", s.avg_iowait_pct),
            format!(
                "Disk busy: {:.1}%, IO PSI some_avg10: {:.2}%",
                s.disk_busy_pct, s.max_io_psi_some_avg10
            ),
            format!("Rotational HDD present: {has_hdd}"),
        ],
        recommendation_summary: "Avoid disk-backed swap thrashing (use Low Memory / ZRAM tuning) and check large background writes.".to_string(),
        compatibility_note: "Measured via /proc/stat iowait, /proc/diskstats, and /proc/pressure/io.".to_string(),
        potential_impact: "Reduces application launch and UI stall latency during disk contention.".to_string(),
        risk_class: DiagnosticRiskClass::SafeAdvisory,
    })
}

fn check_disk_001_low_root_space(profile: &SystemProfile) -> Option<DiagnosticFinding> {
    let root = profile
        .storage
        .volumes
        .iter()
        .find(|v| v.mount_point == "/")?;
    if root.total_bytes == 0 || root.usage_percent < 90.0 {
        return None;
    }

    Some(DiagnosticFinding {
        rule_id: "DISK-001".to_string(),
        rule_version: "1.0",
        title: "Root Filesystem Free Space Below 10%".to_string(),
        severity: if root.usage_percent >= 95.0 {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        },
        confidence: EvidenceConfidence::High,
        explanation: "Near-full ext4/btrfs root filesystems increase block allocation overhead and risk package update or temporary file failures.".to_string(),
        evidence: vec![format!(
            "Root (/) is {:.1}% full ({:.2} GiB available)",
            root.usage_percent,
            root.avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        )],
        recommendation_summary: "Use Storage Analyzer and System Care in BANYUX Control Center to reclaim safe user cache or large unused archives.".to_string(),
        compatibility_note: "Read-only statvfs check on /.".to_string(),
        potential_impact: "Restores healthy filesystem allocation headroom.".to_string(),
        risk_class: DiagnosticRiskClass::SafeAdvisory,
    })
}

fn check_boot_001_autostart_footprint(profile: &SystemProfile) -> Option<DiagnosticFinding> {
    let constrained_hw = profile.cpu.logical_threads <= 4
        || (profile.memory.total_bytes > 0 && profile.memory.total_bytes <= 8_600_000_000);
    if !constrained_hw || profile.startup.enabled_autostart_count < 5 {
        return None;
    }

    Some(DiagnosticFinding {
        rule_id: "BOOT-001".to_string(),
        rule_version: "1.0",
        title: "Elevated Desktop Autostart Footprint on Entry-Level Hardware".to_string(),
        severity: DiagnosticSeverity::Info,
        confidence: EvidenceConfidence::Moderate,
        explanation: "Launching 5 or more desktop autostart applications simultaneously at login competes for CPU burst budget and RAM on dual/quad-core <= 8 GiB systems.".to_string(),
        evidence: vec![
            format!(
                "Enabled XDG autostart entries: {}",
                profile.startup.enabled_autostart_count
            ),
            format!(
                "Hardware tier: {} logical threads, {:.1} GiB RAM",
                profile.cpu.logical_threads,
                profile.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            ),
        ],
        recommendation_summary: "Selectively disable non-essential user XDG autostart entries via reversible ~/.config/autostart overrides.".to_string(),
        compatibility_note: "Unprivileged user-level XDG autostart standard.".to_string(),
        potential_impact: "Faster desktop login settle time and lower baseline RAM footprint.".to_string(),
        risk_class: DiagnosticRiskClass::LowRiskConfiguration,
    })
}
