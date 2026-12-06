// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use crate::fs_safe::{json_escape, sanitize_text};
use crate::paths::TunerPaths;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs;
use std::mem::MaybeUninit;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub struct PsiResource {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub some_avg300: f64,
    pub some_total_us: u64,
    pub full_avg10: f64,
    pub full_avg60: f64,
    pub full_avg300: f64,
    pub full_total_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsKernelInfo {
    pub pretty_name: String,
    pub distro_id: String,
    pub id_like: String,
    pub version_id: String,
    pub hostname: String,
    pub kernel_release: String,
    pub architecture: String,
    pub desktop_environment: Option<String>,
    pub session_type: Option<String>,
    pub uptime_secs: u64,
}

impl OsKernelInfo {
    pub fn is_ubuntu_family(&self) -> bool {
        let id = self.distro_id.to_ascii_lowercase();
        let like = self.id_like.to_ascii_lowercase();
        id == "ubuntu"
            || id == "banyux"
            || like
                .split_whitespace()
                .any(|tok| tok == "ubuntu" || tok == "debian")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CpuInfo {
    pub model_name: Option<String>,
    pub vendor: Option<String>,
    pub physical_cores: usize,
    pub logical_threads: usize,
    pub smt_active: Option<bool>,
    pub scaling_driver: Option<String>,
    pub scaling_governor: Option<String>,
    pub available_governors: Vec<String>,
    pub energy_performance_preference: Option<String>,
    pub available_epp: Vec<String>,
    pub min_freq_khz: Option<u64>,
    pub cur_freq_khz: Option<u64>,
    pub max_freq_khz: Option<u64>,
    pub temperature_celsius: Option<f32>,
    pub psi: Option<PsiResource>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub cached_bytes: u64,
    pub anon_bytes: u64,
    pub swappiness: Option<u32>,
    pub vfs_cache_pressure: Option<u32>,
    pub psi: Option<PsiResource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapDevice {
    pub filename: String,
    pub kind: String,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZramDevice {
    pub name: String,
    pub disksize_bytes: u64,
    pub comp_algorithm: Option<String>,
    pub orig_data_bytes: Option<u64>,
    pub compr_data_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapAndZramInfo {
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_devices: Vec<SwapDevice>,
    pub zram_devices: Vec<ZramDevice>,
    pub zswap_enabled: Option<bool>,
    pub has_zramswap_config: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    Nvme,
    Ssd,
    RotationalHdd,
    VirtualOrUnknown,
}

impl StorageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::Ssd => "ssd",
            Self::RotationalHdd => "hdd",
            Self::VirtualOrUnknown => "virtual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeviceInfo {
    pub name: String,
    pub kind: StorageKind,
    pub rotational: Option<bool>,
    pub active_scheduler: Option<String>,
    pub available_schedulers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MountedVolumeInfo {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub usage_percent: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StorageInfo {
    pub block_devices: Vec<BlockDeviceInfo>,
    pub volumes: Vec<MountedVolumeInfo>,
    pub psi: Option<PsiResource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuInfo {
    pub card_name: String,
    pub vendor_id: Option<String>,
    pub vendor_name: String,
    pub device_id: Option<String>,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSourceState {
    AcOnline,
    BatteryDischarging,
    DesktopOrUnknown,
}

impl PowerSourceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcOnline => "ac",
            Self::BatteryDischarging => "battery",
            Self::DesktopOrUnknown => "desktop_or_unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerInfo {
    pub source: PowerSourceState,
    pub has_battery: bool,
    pub battery_percent: Option<u8>,
    pub battery_status: Option<String>,
    pub active_profile: Option<String>,
    pub available_profiles: Vec<String>,
    pub has_powerprofilesctl: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartAppSummary {
    pub desktop_id: String,
    pub name: String,
    pub is_user_override: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSummary {
    pub enabled_autostart_count: usize,
    pub disabled_override_count: usize,
    pub apps: Vec<AutostartAppSummary>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SystemProfile {
    pub os: OsKernelInfo,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub swap: SwapAndZramInfo,
    pub storage: StorageInfo,
    pub gpus: Vec<GpuInfo>,
    pub power: PowerInfo,
    pub startup: StartupSummary,
}

pub fn inspect_system(paths: &TunerPaths) -> Result<SystemProfile, TunerError> {
    let os = inspect_os_and_kernel(paths);
    let cpu = inspect_cpu(paths);
    let (memory, swap) = inspect_memory_and_swap(paths);
    let storage = inspect_storage(paths);
    let gpus = inspect_gpus(paths);
    let power = inspect_power(paths);
    let startup = inspect_startup(paths);

    Ok(SystemProfile {
        os,
        cpu,
        memory,
        swap,
        storage,
        gpus,
        power,
        startup,
    })
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| sanitize_text(s.trim()))
        .filter(|s| !s.is_empty())
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn read_u32_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

pub fn parse_psi_file(path: &Path) -> Option<PsiResource> {
    let raw = fs::read_to_string(path).ok()?;
    parse_psi_str(&raw)
}

pub fn parse_psi_str(raw: &str) -> Option<PsiResource> {
    let mut res = PsiResource {
        some_avg10: 0.0,
        some_avg60: 0.0,
        some_avg300: 0.0,
        some_total_us: 0,
        full_avg10: 0.0,
        full_avg60: 0.0,
        full_avg300: 0.0,
        full_total_us: 0,
    };
    let mut matched = false;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let is_some = match kind {
            "some" => true,
            "full" => false,
            _ => continue,
        };
        matched = true;
        for kv in parts {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match (is_some, k) {
                (true, "avg10") => res.some_avg10 = v.parse().unwrap_or(0.0),
                (true, "avg60") => res.some_avg60 = v.parse().unwrap_or(0.0),
                (true, "avg300") => res.some_avg300 = v.parse().unwrap_or(0.0),
                (true, "total") => res.some_total_us = v.parse().unwrap_or(0),
                (false, "avg10") => res.full_avg10 = v.parse().unwrap_or(0.0),
                (false, "avg60") => res.full_avg60 = v.parse().unwrap_or(0.0),
                (false, "avg300") => res.full_avg300 = v.parse().unwrap_or(0.0),
                (false, "total") => res.full_total_us = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    matched.then_some(res)
}

fn inspect_os_and_kernel(paths: &TunerPaths) -> OsKernelInfo {
    let os_rel = fs::read_to_string(paths.etc_dir.join("os-release"))
        .or_else(|_| fs::read_to_string(paths.root.join("usr/lib/os-release")))
        .unwrap_or_default();

    let mut pretty_name = None;
    let mut name = None;
    let mut distro_id = String::from("linux");
    let mut id_like = String::new();
    let mut version_id = String::new();

    for line in os_rel.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let val = sanitize_text(v.trim().trim_matches('"').trim_matches('\'').trim());
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "PRETTY_NAME" => pretty_name = Some(val),
            "NAME" => name = Some(val),
            "ID" => distro_id = val.to_ascii_lowercase(),
            "ID_LIKE" => id_like = val.to_ascii_lowercase(),
            "VERSION_ID" => version_id = val,
            _ => {}
        }
    }

    let hostname = read_trimmed(&paths.proc_dir.join("sys/kernel/hostname"))
        .unwrap_or_else(|| "localhost".to_string());

    let kernel_release = read_trimmed(&paths.proc_dir.join("sys/kernel/osrelease"))
        .or_else(uname_release)
        .unwrap_or_else(|| "unknown".to_string());

    let architecture = uname_machine().unwrap_or_else(|| std::env::consts::ARCH.to_string());

    let uptime_secs = fs::read_to_string(paths.proc_dir.join("uptime"))
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()?
                .split('.')
                .next()?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);

    let desktop_environment = if paths.is_synthetic_sysroot {
        None
    } else {
        std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .map(|s| sanitize_text(s.trim()))
            .filter(|s| !s.is_empty())
    };

    let session_type = if paths.is_synthetic_sysroot {
        None
    } else {
        std::env::var("XDG_SESSION_TYPE")
            .ok()
            .map(|s| sanitize_text(s.trim()))
            .filter(|s| !s.is_empty())
    };

    OsKernelInfo {
        pretty_name: pretty_name.or(name).unwrap_or_else(|| "Linux".to_string()),
        distro_id,
        id_like,
        version_id,
        hostname,
        kernel_release,
        architecture,
        desktop_environment,
        session_type,
        uptime_secs,
    }
}

fn uname_release() -> Option<String> {
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: `uts` is valid stack memory.
    if unsafe { libc::uname(uts.as_mut_ptr()) } == 0 {
        let uts = unsafe { uts.assume_init() };
        let rel = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        if !rel.is_empty() {
            return Some(rel);
        }
    }
    None
}

fn uname_machine() -> Option<String> {
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: `uts` is valid stack memory.
    if unsafe { libc::uname(uts.as_mut_ptr()) } == 0 {
        let uts = unsafe { uts.assume_init() };
        let m = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        if !m.is_empty() {
            return Some(m);
        }
    }
    None
}

fn inspect_cpu(paths: &TunerPaths) -> CpuInfo {
    let cpuinfo = fs::read_to_string(paths.proc_dir.join("cpuinfo")).unwrap_or_default();
    let mut model_name = None;
    let mut vendor = None;
    let mut logical_count = 0usize;
    let mut declared_cpu_cores: Option<usize> = None;
    let mut unique_phys_core_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut cur_phys_id: Option<usize> = None;

    for line in cpuinfo.lines() {
        if line.trim().is_empty() {
            cur_phys_id = None;
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let k = k_raw.trim();
        let v = sanitize_text(v_raw.trim());
        if v.is_empty() {
            continue;
        }
        if k == "processor" {
            logical_count += 1;
        } else if model_name.is_none()
            && (k.eq_ignore_ascii_case("model name") || k == "Model" || k == "Processor")
            && v.chars().any(|c| !c.is_ascii_digit())
        {
            model_name = Some(v);
        } else if vendor.is_none() && k.eq_ignore_ascii_case("vendor_id") {
            vendor = Some(v);
        } else if k == "physical id" {
            cur_phys_id = v.parse::<usize>().ok();
        } else if k == "core id" {
            if let Ok(cid) = v.parse::<usize>() {
                unique_phys_core_pairs.insert((cur_phys_id.unwrap_or(0), cid));
            }
        } else if declared_cpu_cores.is_none() && k == "cpu cores" {
            declared_cpu_cores = v.parse::<usize>().ok();
        }
    }

    let logical_threads = if logical_count > 0 {
        logical_count
    } else if !paths.is_synthetic_sysroot {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        1
    };

    let physical_cores = if !unique_phys_core_pairs.is_empty() {
        unique_phys_core_pairs.len()
    } else {
        declared_cpu_cores.unwrap_or(logical_threads).max(1)
    };

    let smt_active =
        read_trimmed(&paths.sys_dir.join("devices/system/cpu/smt/active")).and_then(|v| {
            match v.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            }
        });

    let policy0 = {
        let direct = paths.sys_dir.join("devices/system/cpu/cpufreq/policy0");
        if direct.is_dir() {
            direct
        } else {
            paths.sys_dir.join("devices/system/cpu/cpu0/cpufreq")
        }
    };

    let scaling_driver = read_trimmed(&policy0.join("scaling_driver"));
    let scaling_governor = read_trimmed(&policy0.join("scaling_governor"));
    let available_governors = read_trimmed(&policy0.join("scaling_available_governors"))
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default();
    let energy_performance_preference =
        read_trimmed(&policy0.join("energy_performance_preference"));
    let available_epp = read_trimmed(&policy0.join("energy_performance_available_preferences"))
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default();

    let min_freq_khz = read_u64_file(&policy0.join("cpuinfo_min_freq"))
        .or_else(|| read_u64_file(&policy0.join("scaling_min_freq")));
    let max_freq_khz = read_u64_file(&policy0.join("cpuinfo_max_freq"))
        .or_else(|| read_u64_file(&policy0.join("scaling_max_freq")));
    let cur_freq_khz = read_u64_file(&policy0.join("scaling_cur_freq"))
        .or_else(|| read_u64_file(&policy0.join("cpuinfo_cur_freq")));

    let temperature_celsius = read_cpu_temperature(&paths.sys_dir);
    let psi = parse_psi_file(&paths.proc_dir.join("pressure/cpu"));

    CpuInfo {
        model_name,
        vendor,
        physical_cores,
        logical_threads,
        smt_active,
        scaling_driver,
        scaling_governor,
        available_governors,
        energy_performance_preference,
        available_epp,
        min_freq_khz,
        cur_freq_khz,
        max_freq_khz,
        temperature_celsius,
        psi,
    }
}

fn read_cpu_temperature(sys_dir: &Path) -> Option<f32> {
    let hwmon_root = sys_dir.join("class/hwmon");
    if let Ok(entries) = fs::read_dir(&hwmon_root) {
        let mut best: Option<(u8, u8, f32)> = None;
        for entry in entries.flatten() {
            let dir = entry.path();
            let Some(drv_name) = read_trimmed(&dir.join("name")) else {
                continue;
            };
            let drv_prio = match drv_name.as_str() {
                "coretemp" | "k10temp" | "zenpower" | "zenpower3" | "x86_pkg_temp" => 0,
                "cpu_thermal" | "cpu-thermal" | "soc_thermal" => 1,
                "thinkpad" | "acpitz" => 2,
                _ => continue,
            };
            let Ok(files) = fs::read_dir(&dir) else {
                continue;
            };
            for f in files.flatten() {
                let fname = f.file_name();
                let Some(fname_s) = fname.to_str() else {
                    continue;
                };
                if !fname_s.starts_with("temp") || !fname_s.ends_with("_input") {
                    continue;
                }
                let Some(raw_milli) = read_trimmed(&f.path()).and_then(|v| v.parse::<i64>().ok())
                else {
                    continue;
                };
                if !(1..150_000).contains(&raw_milli) {
                    continue;
                }
                let celsius = raw_milli as f32 / 1000.0;
                let prefix = &fname_s[..fname_s.len() - "_input".len()];
                let label = read_trimmed(&dir.join(format!("{prefix}_label")))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let lbl_prio = if label.contains("package")
                    || label.contains("tctl")
                    || label.contains("tdie")
                {
                    0
                } else if prefix == "temp1" {
                    1
                } else {
                    2
                };
                if best
                    .as_ref()
                    .map_or(true, |cur| (drv_prio, lbl_prio) < (cur.0, cur.1))
                {
                    best = Some((drv_prio, lbl_prio, celsius));
                }
            }
        }
        if let Some((_, _, temp)) = best {
            return Some(temp);
        }
    }
    None
}

fn inspect_memory_and_swap(paths: &TunerPaths) -> (MemoryInfo, SwapAndZramInfo) {
    let meminfo_raw = fs::read_to_string(paths.proc_dir.join("meminfo")).unwrap_or_default();
    let mut kv: BTreeMap<String, u64> = BTreeMap::new();
    for line in meminfo_raw.lines() {
        let Some((k, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(num_tok) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(kb) = num_tok.parse::<u64>() {
            kv.insert(k.trim().to_string(), kb.saturating_mul(1024));
        }
    }

    let total_bytes = kv.get("MemTotal").copied().unwrap_or(0);
    let free_bytes = kv.get("MemFree").copied().unwrap_or(0);
    let cached_bytes = kv
        .get("Cached")
        .copied()
        .unwrap_or(0)
        .saturating_add(kv.get("Buffers").copied().unwrap_or(0));
    let available_bytes = kv
        .get("MemAvailable")
        .copied()
        .unwrap_or_else(|| free_bytes.saturating_add(cached_bytes))
        .min(total_bytes);
    let anon_bytes = kv.get("AnonPages").copied().unwrap_or(0);

    let swappiness = read_u32_file(&paths.proc_dir.join("sys/vm/swappiness"));
    let vfs_cache_pressure = read_u32_file(&paths.proc_dir.join("sys/vm/vfs_cache_pressure"));
    let mem_psi = parse_psi_file(&paths.proc_dir.join("pressure/memory"));

    let swap_total_bytes = kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_free_bytes = kv
        .get("SwapFree")
        .copied()
        .unwrap_or(0)
        .min(swap_total_bytes);
    let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free_bytes);

    let mut swap_devices = Vec::new();
    if let Ok(swaps_raw) = fs::read_to_string(paths.proc_dir.join("swaps")) {
        for (idx, line) in swaps_raw.lines().enumerate() {
            if idx == 0 && line.starts_with("Filename") {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 {
                let size_kb = parts[2].parse::<u64>().unwrap_or(0);
                let used_kb = parts[3].parse::<u64>().unwrap_or(0);
                let priority = parts[4].parse::<i32>().unwrap_or(0);
                swap_devices.push(SwapDevice {
                    filename: sanitize_text(parts[0]),
                    kind: sanitize_text(parts[1]),
                    size_bytes: size_kb.saturating_mul(1024),
                    used_bytes: used_kb.saturating_mul(1024),
                    priority,
                });
            }
        }
    }

    let mut zram_devices = Vec::new();
    if let Ok(entries) = fs::read_dir(paths.sys_dir.join("block")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("zram") {
                continue;
            }
            let dir = entry.path();
            let disksize_bytes = read_u64_file(&dir.join("disksize")).unwrap_or(0);
            if disksize_bytes == 0 {
                continue;
            }
            let comp_algorithm = read_trimmed(&dir.join("comp_algorithm"))
                .and_then(|s| parse_bracketed_active(&s).or(Some(s)));
            let (orig_data_bytes, compr_data_bytes) = read_trimmed(&dir.join("mm_stat"))
                .map(|s| {
                    let mut nums = s.split_whitespace().filter_map(|t| t.parse::<u64>().ok());
                    (nums.next(), nums.next())
                })
                .unwrap_or((None, None));
            zram_devices.push(ZramDevice {
                name,
                disksize_bytes,
                comp_algorithm,
                orig_data_bytes,
                compr_data_bytes,
            });
        }
    }
    zram_devices.sort_by(|a, b| a.name.cmp(&b.name));

    let zswap_enabled = read_trimmed(&paths.sys_dir.join("module/zswap/parameters/enabled"))
        .and_then(|v| match v.to_ascii_uppercase().as_str() {
            "Y" | "1" => Some(true),
            "N" | "0" => Some(false),
            _ => None,
        });

    let has_zramswap_config = paths.etc_dir.join("default/zramswap").is_file();

    (
        MemoryInfo {
            total_bytes,
            available_bytes,
            free_bytes,
            cached_bytes,
            anon_bytes,
            swappiness,
            vfs_cache_pressure,
            psi: mem_psi,
        },
        SwapAndZramInfo {
            swap_total_bytes,
            swap_free_bytes,
            swap_used_bytes,
            swap_devices,
            zram_devices,
            zswap_enabled,
            has_zramswap_config,
        },
    )
}

pub fn parse_bracketed_active(raw: &str) -> Option<String> {
    for tok in raw.split_whitespace() {
        if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    None
}

fn parse_bracketed_list(raw: &str) -> (Option<String>, Vec<String>) {
    let mut active = None;
    let mut all = Vec::new();
    for tok in raw.split_whitespace() {
        if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                active = Some(inner.to_string());
                all.push(inner.to_string());
            }
        } else if !tok.is_empty() {
            all.push(tok.to_string());
        }
    }
    (active, all)
}

fn inspect_storage(paths: &TunerPaths) -> StorageInfo {
    let mut block_devices = Vec::new();
    if let Ok(entries) = fs::read_dir(paths.sys_dir.join("block")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("loop")
                || name.starts_with("ram")
                || name.starts_with("zram")
                || name.starts_with("sr")
            {
                continue;
            }
            let qdir = entry.path().join("queue");
            let rotational =
                read_trimmed(&qdir.join("rotational")).and_then(|v| match v.as_str() {
                    "0" => Some(false),
                    "1" => Some(true),
                    _ => None,
                });
            let kind = if name.starts_with("nvme") {
                StorageKind::Nvme
            } else if rotational == Some(false) {
                StorageKind::Ssd
            } else if rotational == Some(true) {
                StorageKind::RotationalHdd
            } else {
                StorageKind::VirtualOrUnknown
            };
            let (active_scheduler, available_schedulers) = read_trimmed(&qdir.join("scheduler"))
                .map(|s| parse_bracketed_list(&s))
                .unwrap_or((None, Vec::new()));

            block_devices.push(BlockDeviceInfo {
                name,
                kind,
                rotational,
                active_scheduler,
                available_schedulers,
            });
        }
    }
    block_devices.sort_by(|a, b| a.name.cmp(&b.name));

    let mut volumes = Vec::new();
    if let Ok(mounts_raw) = fs::read_to_string(paths.proc_dir.join("mounts")) {
        let mut seen_mounts: BTreeMap<String, (String, String)> = BTreeMap::new();
        for line in mounts_raw.lines() {
            let mut parts = line.split_whitespace();
            let (Some(dev), Some(mnt), Some(fs_type)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let clean_mnt = mnt.replace("\\040", " ");
            if !is_local_eligible_mount(&clean_mnt, fs_type) {
                continue;
            }
            seen_mounts.insert(clean_mnt, (dev.replace("\\040", " "), fs_type.to_string()));
        }

        for (mnt, (dev, fs_type)) in seen_mounts {
            if paths.is_synthetic_sysroot {
                volumes.push(MountedVolumeInfo {
                    mount_point: mnt,
                    device: dev,
                    fs_type,
                    total_bytes: 0,
                    used_bytes: 0,
                    avail_bytes: 0,
                    usage_percent: 0.0,
                });
            } else if let Some((total_bytes, used_bytes, avail_bytes)) = statvfs_mount(&mnt) {
                let usage_percent = if total_bytes > 0 {
                    (((used_bytes as f64 / total_bytes as f64) * 100.0) as f32).clamp(0.0, 100.0)
                } else {
                    0.0
                };
                volumes.push(MountedVolumeInfo {
                    mount_point: mnt,
                    device: dev,
                    fs_type,
                    total_bytes,
                    used_bytes,
                    avail_bytes,
                    usage_percent,
                });
            }
        }
    }

    let psi = parse_psi_file(&paths.proc_dir.join("pressure/io"));
    StorageInfo {
        block_devices,
        volumes,
        psi,
    }
}

fn is_local_eligible_mount(mnt: &str, fs_type: &str) -> bool {
    if !mnt.starts_with('/') {
        return false;
    }
    for prefix in ["/proc", "/sys", "/dev", "/snap"] {
        if mnt == prefix || mnt.strip_prefix(prefix).is_some_and(|r| r.starts_with('/')) {
            return false;
        }
    }
    if mnt.starts_with("/run") && !mnt.starts_with("/run/media/") {
        return false;
    }
    if fs_type.starts_with("fuse.")
        && !matches!(
            fs_type,
            "fuse.ntfs" | "fuse.ntfs-3g" | "fuse.exfat" | "fuse.btrfs" | "fuse.zfs"
        )
    {
        return false;
    }
    !matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "tmpfs"
            | "ramfs"
            | "cgroup"
            | "cgroup2"
            | "overlay"
            | "squashfs"
            | "autofs"
            | "efivarfs"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "sshfs"
            | "9p"
    )
}

fn statvfs_mount(mount_point: &str) -> Option<(u64, u64, u64)> {
    let c_mnt = CString::new(mount_point.as_bytes()).ok()?;
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_mnt` is NUL-terminated and `st` is valid stack storage.
    if unsafe { libc::statvfs(c_mnt.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    if st.f_blocks == 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let free = (st.f_bfree as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    (total > 0).then_some((total, total.saturating_sub(free), avail))
}

fn inspect_gpus(paths: &TunerPaths) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    let Ok(entries) = fs::read_dir(paths.sys_dir.join("class/drm")) else {
        return gpus;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(num_part) = name.strip_prefix("card") else {
            continue;
        };
        if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
            // Skip connector nodes such as card1-eDP-1 or card1-HDMI-A-1
            continue;
        }
        let dev_dir = entry.path().join("device");
        let vendor_id = read_trimmed(&dev_dir.join("vendor")).map(|s| s.to_ascii_lowercase());
        let device_id = read_trimmed(&dev_dir.join("device")).map(|s| s.to_ascii_lowercase());
        let mut driver = None;
        if let Ok(uevent) = fs::read_to_string(dev_dir.join("uevent")) {
            for line in uevent.lines() {
                if let Some(drv) = line.strip_prefix("DRIVER=") {
                    driver = Some(sanitize_text(drv.trim()));
                    break;
                }
            }
        }
        let vendor_name = match vendor_id.as_deref() {
            Some("0x8086") => "Intel",
            Some("0x1002") | Some("0x1022") => "AMD",
            Some("0x10de") => "NVIDIA",
            Some("0x1af4") => "VirtIO",
            _ => "Unknown",
        }
        .to_string();

        gpus.push(GpuInfo {
            card_name: name,
            vendor_id,
            vendor_name,
            device_id,
            driver,
        });
    }
    gpus.sort_by(|a, b| a.card_name.cmp(&b.card_name));
    gpus
}

fn inspect_power(paths: &TunerPaths) -> PowerInfo {
    let mut any_mains_online = false;
    let mut has_battery = false;
    let mut battery_percent = None;
    let mut battery_status = None;

    if let Ok(entries) = fs::read_dir(paths.sys_dir.join("class/power_supply")) {
        for entry in entries.flatten() {
            let dir = entry.path();
            let Some(kind) = read_trimmed(&dir.join("type")) else {
                continue;
            };
            if kind.eq_ignore_ascii_case("Mains") || kind.eq_ignore_ascii_case("USB") {
                if read_trimmed(&dir.join("online")).as_deref() == Some("1") {
                    any_mains_online = true;
                }
            } else if kind.eq_ignore_ascii_case("Battery") {
                has_battery = true;
                if battery_percent.is_none() {
                    battery_percent = read_trimmed(&dir.join("capacity"))
                        .and_then(|c| c.parse::<u8>().ok())
                        .map(|c| c.min(100));
                }
                if battery_status.is_none() {
                    battery_status = read_trimmed(&dir.join("status"));
                }
            }
        }
    }

    let source = if any_mains_online {
        PowerSourceState::AcOnline
    } else if has_battery {
        PowerSourceState::BatteryDischarging
    } else {
        PowerSourceState::DesktopOrUnknown
    };

    let ppctl_bin = paths.usr_bin_dir.join("powerprofilesctl");
    let has_powerprofilesctl = ppctl_bin.is_file();

    let active_profile = read_active_power_profile_raw(paths, has_powerprofilesctl);
    let mut available_profiles: Vec<String> =
        read_trimmed(&paths.sys_dir.join("firmware/acpi/platform_profile_choices"))
            .map(|s| {
                s.split_whitespace()
                    .map(|tok| {
                        if has_powerprofilesctl && tok == "low-power" {
                            "power-saver".to_string()
                        } else {
                            tok.to_string()
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

    if has_powerprofilesctl && available_profiles.is_empty() {
        available_profiles = vec![
            "power-saver".to_string(),
            "balanced".to_string(),
            "performance".to_string(),
        ];
    }

    PowerInfo {
        source,
        has_battery,
        battery_percent,
        battery_status,
        active_profile,
        available_profiles,
        has_powerprofilesctl,
    }
}

pub fn normalize_power_profile_for_daemon(raw: &str) -> Option<String> {
    match raw.trim() {
        "low-power" | "power-saver" => Some("power-saver".to_string()),
        "balanced" => Some("balanced".to_string()),
        "performance" => Some("performance".to_string()),
        _ => None,
    }
}

pub fn read_active_power_profile(paths: &TunerPaths) -> Option<String> {
    let ppctl_bin = paths.usr_bin_dir.join("powerprofilesctl");
    let raw = read_active_power_profile_raw(paths, ppctl_bin.is_file())?;
    normalize_power_profile_for_daemon(&raw)
}

fn read_active_power_profile_raw(paths: &TunerPaths, has_powerprofilesctl: bool) -> Option<String> {
    if has_powerprofilesctl && !paths.is_synthetic_sysroot {
        let ppctl_bin = paths.usr_bin_dir.join("powerprofilesctl");
        if let Ok(out) = Command::new(&ppctl_bin).arg("get").output() {
            if out.status.success() {
                let got = sanitize_text(String::from_utf8_lossy(&out.stdout).trim());
                if !got.is_empty() {
                    return Some(got);
                }
            }
        }
    }
    read_trimmed(&paths.sys_dir.join("firmware/acpi/platform_profile"))
}

fn inspect_startup(paths: &TunerPaths) -> StartupSummary {
    let mut merged: BTreeMap<String, AutostartAppSummary> = BTreeMap::new();

    for (dir, is_user) in [
        (paths.system_autostart_dir(), false),
        (paths.user_autostart_dir(), true),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.ends_with(".desktop") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let (parsed_name, hidden) = parse_desktop_name_and_hidden(&raw);
            let prev_name = merged.get(fname).map(|a| a.name.clone());
            let name = parsed_name
                .or(prev_name)
                .unwrap_or_else(|| fname.trim_end_matches(".desktop").to_string());
            merged.insert(
                fname.to_string(),
                AutostartAppSummary {
                    desktop_id: fname.to_string(),
                    name,
                    is_user_override: is_user,
                    enabled: !hidden,
                },
            );
        }
    }

    let apps: Vec<AutostartAppSummary> = merged.into_values().collect();
    let enabled_autostart_count = apps.iter().filter(|a| a.enabled).count();
    let disabled_override_count = apps
        .iter()
        .filter(|a| a.is_user_override && !a.enabled)
        .count();

    StartupSummary {
        enabled_autostart_count,
        disabled_override_count,
        apps,
    }
}

fn parse_desktop_name_and_hidden(raw: &str) -> (Option<String>, bool) {
    let mut in_entry = false;
    let mut name = None;
    let mut hidden = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_entry = t == "[Desktop Entry]";
            continue;
        }
        if !in_entry || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = sanitize_text(v.trim());
        if key == "Name" && name.is_none() && !val.is_empty() {
            name = Some(val);
        } else if key == "Hidden" || key == "X-GNOME-Autostart-enabled" {
            if key == "Hidden" && val.eq_ignore_ascii_case("true") {
                hidden = true;
            }
            if key == "X-GNOME-Autostart-enabled" && val.eq_ignore_ascii_case("false") {
                hidden = true;
            }
        }
    }
    (name, hidden)
}

pub fn format_system_profile(p: &SystemProfile) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("=== BANYUX System Tuner — System Inspection Report ===\n");
    out.push_str(&format!(
        "OS / Kernel   : {} (Linux {}, {})\n",
        p.os.pretty_name, p.os.kernel_release, p.os.architecture
    ));
    out.push_str(&format!(
        "CPU           : {} ({}C / {}T)\n",
        p.cpu.model_name.as_deref().unwrap_or("Unknown CPU"),
        p.cpu.physical_cores,
        p.cpu.logical_threads
    ));
    out.push_str(&format!(
        "CPU Scaling   : driver={}, governor={}, epp={}\n",
        p.cpu.scaling_driver.as_deref().unwrap_or("unavailable"),
        p.cpu.scaling_governor.as_deref().unwrap_or("unavailable"),
        p.cpu
            .energy_performance_preference
            .as_deref()
            .unwrap_or("unsupported")
    ));
    if let Some(temp) = p.cpu.temperature_celsius {
        out.push_str(&format!("CPU Temp      : {temp:.1} °C\n"));
    }
    out.push_str(&format!(
        "Memory        : {:.2} GiB available / {:.2} GiB total (swappiness={})\n",
        p.memory.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        p.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        p.memory
            .swappiness
            .map(|v| v.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    ));
    out.push_str(&format!(
        "Swap / ZRAM   : {:.2} GiB total swap, {} ZRAM device(s)",
        p.swap.swap_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        p.swap.zram_devices.len()
    ));
    if !p.swap.zram_devices.is_empty() {
        let names: Vec<String> = p
            .swap
            .zram_devices
            .iter()
            .map(|z| {
                format!(
                    "{} ({})",
                    z.name,
                    z.comp_algorithm.as_deref().unwrap_or("default")
                )
            })
            .collect();
        out.push_str(&format!(" [{}]", names.join(", ")));
    }
    out.push('\n');

    for b in &p.storage.block_devices {
        out.push_str(&format!(
            "Block Device  : {} [{}] scheduler={}\n",
            b.name,
            b.kind.as_str(),
            b.active_scheduler.as_deref().unwrap_or("n/a")
        ));
    }
    for g in &p.gpus {
        out.push_str(&format!(
            "GPU           : {} {} (driver={})\n",
            g.vendor_name,
            g.card_name,
            g.driver.as_deref().unwrap_or("unknown")
        ));
    }
    out.push_str(&format!(
        "Power         : source={}, battery={}, profile={}\n",
        p.power.source.as_str(),
        p.power
            .battery_percent
            .map(|b| format!("{b}%"))
            .unwrap_or_else(|| "none".to_string()),
        p.power.active_profile.as_deref().unwrap_or("unavailable")
    ));
    out.push_str(&format!(
        "Autostart     : {} enabled, {} disabled user override(s)\n",
        p.startup.enabled_autostart_count, p.startup.disabled_override_count
    ));
    out
}

pub fn system_profile_to_json(p: &SystemProfile) -> String {
    let opt_str = |s: &Option<String>| match s {
        Some(v) => format!("\"{}\"", json_escape(v)),
        None => "null".to_string(),
    };
    let opt_u64 = |v: Option<u64>| {
        v.map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string())
    };
    let opt_u32 = |v: Option<u32>| {
        v.map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string())
    };
    let opt_bool = |v: Option<bool>| match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };

    let govs: Vec<String> = p
        .cpu
        .available_governors
        .iter()
        .map(|g| format!("\"{}\"", json_escape(g)))
        .collect();
    let zrams: Vec<String> = p
        .swap
        .zram_devices
        .iter()
        .map(|z| {
            format!(
                "{{\"name\":\"{}\",\"disksize_bytes\":{},\"comp_algorithm\":{}}}",
                json_escape(&z.name),
                z.disksize_bytes,
                opt_str(&z.comp_algorithm)
            )
        })
        .collect();
    let blocks: Vec<String> = p
        .storage
        .block_devices
        .iter()
        .map(|b| {
            format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"active_scheduler\":{}}}",
                json_escape(&b.name),
                b.kind.as_str(),
                opt_str(&b.active_scheduler)
            )
        })
        .collect();
    let gpus: Vec<String> = p
        .gpus
        .iter()
        .map(|g| {
            format!(
                "{{\"card\":\"{}\",\"vendor\":\"{}\",\"driver\":{}}}",
                json_escape(&g.card_name),
                json_escape(&g.vendor_name),
                opt_str(&g.driver)
            )
        })
        .collect();

    format!(
        "{{\"os\":{{\"pretty_name\":\"{}\",\"distro_id\":\"{}\",\"kernel_release\":\"{}\",\"architecture\":\"{}\",\"uptime_secs\":{}}},\
         \"cpu\":{{\"model_name\":{},\"physical_cores\":{},\"logical_threads\":{},\"smt_active\":{},\"scaling_driver\":{},\"scaling_governor\":{},\"available_governors\":[{}],\"energy_performance_preference\":{},\"min_freq_khz\":{},\"cur_freq_khz\":{},\"max_freq_khz\":{}}},\
         \"memory\":{{\"total_bytes\":{},\"available_bytes\":{},\"free_bytes\":{},\"cached_bytes\":{},\"swappiness\":{},\"vfs_cache_pressure\":{}}},\
         \"swap\":{{\"swap_total_bytes\":{},\"swap_used_bytes\":{},\"zswap_enabled\":{},\"zram_devices\":[{}]}},\
         \"storage\":{{\"block_devices\":[{}]}},\
         \"gpus\":[{}],\
         \"power\":{{\"source\":\"{}\",\"has_battery\":{},\"active_profile\":{}}},\
         \"startup\":{{\"enabled_autostart_count\":{},\"disabled_override_count\":{}}}}}",
        json_escape(&p.os.pretty_name),
        json_escape(&p.os.distro_id),
        json_escape(&p.os.kernel_release),
        json_escape(&p.os.architecture),
        p.os.uptime_secs,
        opt_str(&p.cpu.model_name),
        p.cpu.physical_cores,
        p.cpu.logical_threads,
        opt_bool(p.cpu.smt_active),
        opt_str(&p.cpu.scaling_driver),
        opt_str(&p.cpu.scaling_governor),
        govs.join(","),
        opt_str(&p.cpu.energy_performance_preference),
        opt_u64(p.cpu.min_freq_khz),
        opt_u64(p.cpu.cur_freq_khz),
        opt_u64(p.cpu.max_freq_khz),
        p.memory.total_bytes,
        p.memory.available_bytes,
        p.memory.free_bytes,
        p.memory.cached_bytes,
        opt_u32(p.memory.swappiness),
        opt_u32(p.memory.vfs_cache_pressure),
        p.swap.swap_total_bytes,
        p.swap.swap_used_bytes,
        opt_bool(p.swap.zswap_enabled),
        zrams.join(","),
        blocks.join(","),
        gpus.join(","),
        p.power.source.as_str(),
        p.power.has_battery,
        opt_str(&p.power.active_profile),
        p.startup.enabled_autostart_count,
        p.startup.disabled_override_count
    )
}
