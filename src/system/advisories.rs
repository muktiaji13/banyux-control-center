// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::HealthThresholds;
use crate::system::cpu::CpuSnapshot;
use crate::system::memory::MemorySnapshot;
use crate::system::storage::RootStorageSnapshot;
use crate::utils::format::{format_bytes_short, format_percent, format_temp_celsius};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const APT_CACHE_ADVISORY_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorySeverity {
    InfoUpdate,
    Advisory,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryTarget {
    DeviceHealth,
    TaskManager,
    StorageAnalyzer,
    SystemCare,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemAdvisory {
    pub severity: AdvisorySeverity,
    pub title: String,
    pub description: String,
    pub action_label: &'static str,
    pub target: AdvisoryTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverallHealth {
    Healthy,
    Attention,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverallStatus {
    pub health: OverallHealth,
    pub headline: &'static str,
    pub badge_text: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct AdvisoryPaths {
    pub apt_archives_dir: PathBuf,
    pub updates_available_file: PathBuf,
    pub reboot_required_file: PathBuf,
}

impl Default for AdvisoryPaths {
    fn default() -> Self {
        Self {
            apt_archives_dir: PathBuf::from("/var/cache/apt/archives"),
            updates_available_file: PathBuf::from("/var/lib/update-notifier/updates-available"),
            reboot_required_file: PathBuf::from("/var/run/reboot-required"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryEvaluation {
    pub advisories: Vec<SystemAdvisory>,
    pub overall: OverallStatus,
}

pub fn evaluate_advisories(
    cpu: &CpuSnapshot,
    memory: &MemorySnapshot,
    root_storage: Option<&RootStorageSnapshot>,
    paths: &AdvisoryPaths,
) -> AdvisoryEvaluation {
    evaluate_advisories_with_thresholds(
        cpu,
        memory,
        root_storage,
        paths,
        &HealthThresholds::default(),
    )
}

pub fn evaluate_advisories_with_thresholds(
    cpu: &CpuSnapshot,
    memory: &MemorySnapshot,
    root_storage: Option<&RootStorageSnapshot>,
    paths: &AdvisoryPaths,
    thresholds: &HealthThresholds,
) -> AdvisoryEvaluation {
    let mut advisories = Vec::new();

    if let Some(root) = root_storage {
        if root.usage_percent >= thresholds.storage_critical_pct {
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::Critical,
                title: format!(
                    "Root filesystem (/) is critically full ({})",
                    format_percent(root.usage_percent)
                ),
                description: format!(
                    "Only {} available on / ({}). Free space to prevent write failures.",
                    format_bytes_short(root.avail_bytes),
                    root.fs_type
                ),
                action_label: "Inspect",
                target: AdvisoryTarget::StorageAnalyzer,
            });
        } else if root.usage_percent >= thresholds.storage_warning_pct {
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::Warning,
                title: format!(
                    "Root filesystem (/) usage is high ({})",
                    format_percent(root.usage_percent)
                ),
                description: format!(
                    "{} available on / ({}). Consider reviewing caches and large files.",
                    format_bytes_short(root.avail_bytes),
                    root.fs_type
                ),
                action_label: "Inspect",
                target: AdvisoryTarget::StorageAnalyzer,
            });
        }
    }

    if memory.usage_percent >= thresholds.ram_critical_pct {
        advisories.push(SystemAdvisory {
            severity: AdvisorySeverity::Critical,
            title: format!(
                "Memory usage is critical ({})",
                format_percent(memory.usage_percent)
            ),
            description:
                "Available RAM is nearly exhausted; background processes may face OOM termination."
                    .to_string(),
            action_label: "Inspect",
            target: AdvisoryTarget::TaskManager,
        });
    } else if memory.usage_percent >= thresholds.ram_warning_pct {
        advisories.push(SystemAdvisory {
            severity: AdvisorySeverity::Warning,
            title: format!(
                "Memory usage is elevated ({})",
                format_percent(memory.usage_percent)
            ),
            description: "Inspect memory-heavy processes in Task Manager if responsiveness drops."
                .to_string(),
            action_label: "Inspect",
            target: AdvisoryTarget::TaskManager,
        });
    }

    if let Some(temp) = cpu.temperature_celsius {
        if temp >= thresholds.cpu_temp_critical_c {
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::Critical,
                title: format!("CPU temperature is critical ({})", format_temp_celsius(temp)),
                description:
                    "Processor thermal limit is approaching; verify cooling airflow and heavy workloads."
                        .to_string(),
                action_label: "Inspect",
                target: AdvisoryTarget::DeviceHealth,
            });
        } else if temp >= thresholds.cpu_temp_warning_c {
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::Warning,
                title: format!(
                    "CPU temperature is elevated ({})",
                    format_temp_celsius(temp)
                ),
                description: format!(
                    "Processor temperature is above {:.0}°C under current load.",
                    thresholds.cpu_temp_warning_c
                ),
                action_label: "Inspect",
                target: AdvisoryTarget::DeviceHealth,
            });
        }
    }

    if let Some(apt_bytes) = sum_apt_deb_cache(&paths.apt_archives_dir) {
        if apt_bytes >= APT_CACHE_ADVISORY_BYTES {
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::Advisory,
                title: format!(
                    "APT package cache is using {}",
                    format_bytes_short(apt_bytes)
                ),
                description:
                    "Old installer archives in /var/cache/apt/archives can be reviewed safely."
                        .to_string(),
                action_label: "Inspect",
                target: AdvisoryTarget::StorageAnalyzer,
            });
        }
    }

    if let Some((total_updates, security_updates)) =
        read_ubuntu_updates_stamp(&paths.updates_available_file)
    {
        if total_updates > 0 {
            let (title, description) = if security_updates > 0 {
                let sec_noun = if security_updates == 1 {
                    "security update"
                } else {
                    "security updates"
                };
                (
                    format!("{security_updates} {sec_noun} available"),
                    format!(
                        "{total_updates} total package update(s) are pending review in System Care."
                    ),
                )
            } else {
                let pkg_noun = if total_updates == 1 {
                    "package update"
                } else {
                    "package updates"
                };
                (
                    format!("{total_updates} {pkg_noun} available"),
                    "Pending Ubuntu/BANYUX package updates are ready for review.".to_string(),
                )
            };
            advisories.push(SystemAdvisory {
                severity: AdvisorySeverity::InfoUpdate,
                title,
                description,
                action_label: "View",
                target: AdvisoryTarget::SystemCare,
            });
        }
    }

    if paths.reboot_required_file.is_file() {
        advisories.push(SystemAdvisory {
            severity: AdvisorySeverity::Advisory,
            title: "System restart required to finish updates".to_string(),
            description:
                "Updated kernel or core system libraries will take effect after restarting."
                    .to_string(),
            action_label: "View",
            target: AdvisoryTarget::SystemCare,
        });
    }

    let overall = summarize_overall_status(cpu, &advisories);
    AdvisoryEvaluation {
        advisories,
        overall,
    }
}

fn summarize_overall_status(cpu: &CpuSnapshot, advisories: &[SystemAdvisory]) -> OverallStatus {
    let critical_count = advisories
        .iter()
        .filter(|a| a.severity == AdvisorySeverity::Critical)
        .count();
    let warning_count = advisories
        .iter()
        .filter(|a| a.severity == AdvisorySeverity::Warning)
        .count();

    if critical_count > 0 {
        return OverallStatus {
            health: OverallHealth::Critical,
            headline: "Critical Resource Pressure",
            badge_text: "Immediate Review Recommended".to_string(),
            summary: format!(
                "{critical_count} critical condition(s) detected across monitored thermals, memory, or root filesystem (/)."
            ),
        };
    }

    if warning_count > 0 {
        return OverallStatus {
            health: OverallHealth::Attention,
            headline: "Attention Needed",
            badge_text: format!("{warning_count} Active Warning(s)"),
            summary: format!(
                "Elevated load detected across monitored memory, thermals, or root filesystem (/). {} item(s) to review.",
                advisories.len()
            ),
        };
    }

    let base_scope = if cpu.temperature_celsius.is_some() {
        "Hardware thermals, memory, and root filesystem (/) are operating within normal limits."
    } else {
        "Memory and root filesystem (/) are operating within normal limits (CPU thermal sensor unavailable)."
    };

    let summary = if advisories.is_empty() {
        base_scope.to_string()
    } else {
        format!(
            "{base_scope} {} advisory item(s) available for review.",
            advisories.len()
        )
    };

    OverallStatus {
        health: OverallHealth::Healthy,
        headline: "System Healthy",
        badge_text: "All Core Checks Passed".to_string(),
        summary,
    }
}

fn sum_apt_deb_cache(dir: &Path) -> Option<u64> {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    static LIVE_APT_CACHE: Mutex<Option<(Instant, Option<u64>)>> = Mutex::new(None);
    let is_live_apt = dir == Path::new("/var/cache/apt/archives");
    if is_live_apt {
        if let Ok(guard) = LIVE_APT_CACHE.lock() {
            if let Some((ts, cached)) = *guard {
                if ts.elapsed() < Duration::from_secs(60) {
                    return cached;
                }
            }
        }
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            if is_live_apt {
                if let Ok(mut guard) = LIVE_APT_CACHE.lock() {
                    *guard = Some((Instant::now(), None));
                }
            }
            return None;
        }
    };
    let mut total = 0u64;
    for entry in entries.flatten().take(512) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("deb") {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    if is_live_apt {
        if let Ok(mut guard) = LIVE_APT_CACHE.lock() {
            *guard = Some((Instant::now(), Some(total)));
        }
    }
    Some(total)
}

pub(crate) fn read_ubuntu_updates_stamp(path: &Path) -> Option<(u32, u32)> {
    let file = File::open(path).ok()?;
    let mut buf = String::new();
    file.take(4096).read_to_string(&mut buf).ok()?;
    parse_ubuntu_updates_stamp(&buf)
}

pub fn parse_ubuntu_updates_stamp(content: &str) -> Option<(u32, u32)> {
    let mut total_updates = None;
    let mut security_updates = 0u32;

    for line in content.lines() {
        let trimmed = line.trim();
        let Some(first_tok) = trimmed.split_whitespace().next() else {
            continue;
        };
        let Ok(count) = first_tok.parse::<u32>() else {
            continue;
        };
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("esm") {
            continue;
        }
        if lower.contains("standard security update") {
            security_updates = count;
        } else if lower.contains("can be applied immediately") || lower.contains("can be updated") {
            total_updates = Some(count);
        }
    }

    total_updates.map(|tot| (tot, security_updates))
}
