// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::MIN_CPU_SAMPLE_GAP_MS;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use sysinfo::{CpuRefreshKind, System};

static CPU_MODEL_NAME: OnceLock<Option<String>> = OnceLock::new();
static CPU_SENSOR_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CpuUsage {
    Calibrating,
    Ready(f32),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CpuSnapshot {
    pub model_name: Option<String>,
    pub usage: CpuUsage,
    pub logical_cores: usize,
    pub temperature_celsius: Option<f32>,
}

#[derive(Debug, Default)]
pub struct CpuCollector {
    last_sample_at: Option<Instant>,
    last_ready_pct: Option<f32>,
}

impl CpuCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_baseline(&mut self) {
        self.last_sample_at = None;
        self.last_ready_pct = None;
    }

    pub fn sample(&mut self, sys: &mut System) -> CpuSnapshot {
        let now = Instant::now();
        let kind = CpuRefreshKind::new().with_cpu_usage();

        let usage = match self.last_sample_at {
            None => {
                sys.refresh_cpu_specifics(kind);
                self.last_sample_at = Some(Instant::now());
                CpuUsage::Calibrating
            }
            Some(prev)
                if now.duration_since(prev)
                    < Duration::from_millis(MIN_CPU_SAMPLE_GAP_MS.saturating_add(5)) =>
            {
                self.last_ready_pct
                    .map_or(CpuUsage::Calibrating, CpuUsage::Ready)
            }
            Some(_) => {
                sys.refresh_cpu_specifics(kind);
                let pct = sys.global_cpu_usage().clamp(0.0, 100.0);
                self.last_sample_at = Some(Instant::now());
                self.last_ready_pct = Some(pct);
                CpuUsage::Ready(pct)
            }
        };

        let logical_cores = match sys.cpus().len() {
            0 => std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            n => n,
        };

        let temperature_celsius = read_cached_system_cpu_temperature();

        let model_name = CPU_MODEL_NAME
            .get_or_init(|| {
                fs::read_to_string("/proc/cpuinfo")
                    .ok()
                    .and_then(|raw| parse_cpu_model_from_str(&raw))
            })
            .clone();

        CpuSnapshot {
            model_name,
            usage,
            logical_cores,
            temperature_celsius,
        }
    }
}

pub fn parse_cpu_model_from_str(content: &str) -> Option<String> {
    let mut primary = None;
    let mut arm_model = None;
    let mut fallback = None;

    for line in content.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("model name") {
            primary = Some(val.to_string());
            break;
        }
        let has_non_digit = val.chars().any(|c| !c.is_ascii_digit());
        if arm_model.is_none() && key == "Model" && has_non_digit {
            arm_model = Some(val.to_string());
        } else if fallback.is_none()
            && has_non_digit
            && (key.eq_ignore_ascii_case("hardware") || key == "Processor")
        {
            fallback = Some(val.to_string());
        }
    }

    primary.or(arm_model).or(fallback)
}

fn read_cached_system_cpu_temperature() -> Option<f32> {
    let hwmon = Path::new("/sys/class/hwmon");
    let thermal = Path::new("/sys/class/thermal");
    let sensor_path = CPU_SENSOR_PATH.get_or_init(|| discover_cpu_sensor_path(hwmon, thermal));
    if let Some(path) = sensor_path {
        if let Some(temp) = read_millidegrees_file(path) {
            return Some(temp);
        }
    }
    read_cpu_temperature_from_roots(hwmon, thermal)
}

fn read_millidegrees_file(path: &Path) -> Option<f32> {
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 32];
    let n = file.read(&mut buf).ok()?;
    let raw = std::str::from_utf8(&buf[..n]).ok()?;
    parse_valid_millidegrees(raw)
}

fn discover_cpu_sensor_path(hwmon_root: &Path, thermal_root: &Path) -> Option<PathBuf> {
    if let Some((path, _)) = scan_hwmon_cpu_temp_with_path(hwmon_root) {
        return Some(path);
    }
    scan_thermal_zone_cpu_temp_with_path(thermal_root).map(|(path, _)| path)
}

pub fn read_cpu_temperature_from_roots(hwmon_root: &Path, thermal_root: &Path) -> Option<f32> {
    if let Some((_, temp)) = scan_hwmon_cpu_temp_with_path(hwmon_root) {
        return Some(temp);
    }
    scan_thermal_zone_cpu_temp_with_path(thermal_root).map(|(_, temp)| temp)
}

fn driver_priority(name: &str) -> Option<u8> {
    match name {
        "k10temp" | "zenpower" | "zenpower3" | "coretemp" | "x86_pkg_temp" => Some(0),
        "cpu_thermal" | "cpu-thermal" | "soc_thermal" => Some(1),
        "thinkpad" | "acpitz" => Some(2),
        _ => None,
    }
}

fn parse_valid_millidegrees(raw: &str) -> Option<f32> {
    let millis: i64 = raw.trim().parse().ok()?;
    if (1..150_000).contains(&millis) {
        Some(millis as f32 / 1000.0)
    } else {
        None
    }
}

fn scan_hwmon_cpu_temp_with_path(hwmon_root: &Path) -> Option<(PathBuf, f32)> {
    let entries = fs::read_dir(hwmon_root).ok()?;
    let mut best: Option<(u8, u8, PathBuf, f32)> = None;

    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw_name) = fs::read_to_string(dir.join("name")) else {
            continue;
        };
        let Some(drv_prio) = driver_priority(raw_name.trim()) else {
            continue;
        };

        let Ok(files) = fs::read_dir(&dir) else {
            continue;
        };
        for file in files.flatten() {
            let fname = file.file_name();
            let Some(fname_str) = fname.to_str() else {
                continue;
            };
            if !fname_str.starts_with("temp") || !fname_str.ends_with("_input") {
                continue;
            };
            let fpath = file.path();
            let Some(celsius) = read_millidegrees_file(&fpath) else {
                continue;
            };

            let prefix = &fname_str[..fname_str.len() - "_input".len()];
            let label = fs::read_to_string(dir.join(format!("{prefix}_label")))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let label_prio =
                if label.contains("package") || label.contains("tctl") || label.contains("tdie") {
                    0
                } else if prefix == "temp1" {
                    1
                } else {
                    2
                };

            if best
                .as_ref()
                .map_or(true, |cur| (drv_prio, label_prio) < (cur.0, cur.1))
            {
                best = Some((drv_prio, label_prio, fpath, celsius));
            }
        }
    }

    best.map(|(_, _, p, c)| (p, c))
}

fn scan_thermal_zone_cpu_temp_with_path(thermal_root: &Path) -> Option<(PathBuf, f32)> {
    let entries = fs::read_dir(thermal_root).ok()?;
    let mut best: Option<(u8, PathBuf, f32)> = None;

    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("thermal_zone") {
            continue;
        }
        let Ok(zone_type) = fs::read_to_string(dir.join("type")) else {
            continue;
        };
        let prio = match zone_type.trim() {
            "x86_pkg_temp" | "TCPU" => 0,
            "cpu-thermal" | "cpu_thermal" | "soc_thermal" => 1,
            "acpitz" => 2,
            _ => continue,
        };
        let tpath = dir.join("temp");
        let Some(celsius) = read_millidegrees_file(&tpath) else {
            continue;
        };
        if best.as_ref().map_or(true, |cur| prio < cur.0) {
            best = Some((prio, tpath, celsius));
        }
    }

    best.map(|(_, p, c)| (p, c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "banyux_cpu_test_{}_{}_{}",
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

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn first_cpu_sample_calibrates_then_settles_after_interval() {
        let mut sys = System::new();
        let mut cpu = CpuCollector::new();
        let first = cpu.sample(&mut sys);
        assert_eq!(first.usage, CpuUsage::Calibrating);
        assert!(first.logical_cores >= 1);

        let rapid = cpu.sample(&mut sys);
        assert_eq!(rapid.usage, CpuUsage::Calibrating);

        std::thread::sleep(Duration::from_millis(220));
        let settled = cpu.sample(&mut sys);
        match settled.usage {
            CpuUsage::Ready(pct) => assert!((0.0..=100.0).contains(&pct)),
            CpuUsage::Calibrating => panic!("expected Ready CPU usage after >= 200ms baseline"),
        }
    }

    #[test]
    fn thermal_reader_handles_missing_non_cpu_and_bogus_firmware_values() {
        let tmp = TestDir::new("thermal_bogus");
        let hwmon0 = tmp.path().join("hwmon/hwmon0");
        fs::create_dir_all(&hwmon0).unwrap();
        fs::write(hwmon0.join("name"), "acpitz\n").unwrap();
        fs::write(hwmon0.join("temp1_input"), "-273150\n").unwrap();
        fs::write(hwmon0.join("temp2_input"), "2147483647\n").unwrap();

        // Non-CPU NVMe sensor must be ignored so SSD temp is never shown as CPU temp
        let hwmon_nvme = tmp.path().join("hwmon/hwmon_nvme");
        fs::create_dir_all(&hwmon_nvme).unwrap();
        fs::write(hwmon_nvme.join("name"), "nvme\n").unwrap();
        fs::write(hwmon_nvme.join("temp1_input"), "39000\n").unwrap();

        assert_eq!(
            read_cpu_temperature_from_roots(&tmp.path().join("hwmon"), &tmp.path().join("thermal")),
            None
        );

        let hwmon1 = tmp.path().join("hwmon/hwmon1");
        fs::create_dir_all(&hwmon1).unwrap();
        fs::write(hwmon1.join("name"), "k10temp\n").unwrap();
        fs::write(hwmon1.join("temp1_label"), "Tctl\n").unwrap();
        fs::write(hwmon1.join("temp1_input"), "46500\n").unwrap();
        let temp =
            read_cpu_temperature_from_roots(&tmp.path().join("hwmon"), &tmp.path().join("thermal"));
        assert_eq!(temp, Some(46.5));
    }

    #[test]
    fn cpu_model_parser_handles_x86_arm_and_missing_fields() {
        let x86 = "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 122\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\n";
        assert_eq!(
            parse_cpu_model_from_str(x86),
            Some("Intel(R) Celeron(R) N4020 CPU @ 1.10GHz".to_string())
        );

        let arm =
            "Processor\t: AArch64 Processor rev 4 (aarch64)\nModel\t\t: Raspberry Pi 4 Model B\n";
        assert_eq!(
            parse_cpu_model_from_str(arm),
            Some("Raspberry Pi 4 Model B".to_string())
        );

        assert_eq!(parse_cpu_model_from_str(""), None);
        assert_eq!(
            parse_cpu_model_from_str("processor\t: 0\nvendor_id\t: KVM\nmodel\t\t: 122\n"),
            None
        );
    }
}
