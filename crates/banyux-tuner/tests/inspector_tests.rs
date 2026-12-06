// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::inspector::{
    format_system_profile, inspect_system, system_profile_to_json, PowerSourceState, StorageKind,
};
use banyux_tuner::paths::TunerPaths;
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
            "banyux_tuner_insp_{}_{}_{}",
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
fn inspects_synthetic_celeron_n4020_sysroot_accurately() {
    let root = TempSysroot::new("n4020");
    let base = root.path();

    write_file(
        base,
        "etc/os-release",
        "NAME=\"BANYUX OS\"\nPRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nID=banyux\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\n",
    );
    write_file(base, "proc/sys/kernel/hostname", "banyux-laptop\n");
    write_file(base, "proc/sys/kernel/osrelease", "6.8.0-49-generic\n");
    write_file(base, "proc/uptime", "7324.50 14000.12\n");

    // Celeron N4020 /proc/cpuinfo (2 physical cores, 2 logical threads)
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\nphysical id\t: 0\ncore id\t\t: 0\ncpu cores\t: 2\n\n\
         processor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Celeron(R) N4020 CPU @ 1.10GHz\nphysical id\t: 0\ncore id\t\t: 1\ncpu cores\t: 2\n",
    );
    write_file(base, "sys/devices/system/cpu/smt/active", "0\n");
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
        "conservative ondemand userspace powersave performance schedutil \n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq",
        "800000\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq",
        "2800000\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq",
        "2288290\n",
    );
    // Note: energy_performance_preference intentionally absent on passive intel_cpufreq!

    // Thermal: NVMe must be ignored, coretemp selected
    write_file(base, "sys/class/hwmon/hwmon0/name", "nvme\n");
    write_file(base, "sys/class/hwmon/hwmon0/temp1_input", "38000\n");
    write_file(base, "sys/class/hwmon/hwmon1/name", "coretemp\n");
    write_file(base, "sys/class/hwmon/hwmon1/temp1_label", "Package id 0\n");
    write_file(base, "sys/class/hwmon/hwmon1/temp1_input", "47500\n");

    // Memory, PSI, vm sysctl, swaps, zram, zswap
    write_file(
        base,
        "proc/meminfo",
        "MemTotal:        8000000 kB\nMemFree:          500000 kB\nMemAvailable:    4200000 kB\nBuffers:          150000 kB\nCached:          3400000 kB\nAnonPages:       3100000 kB\nSwapTotal:       2097152 kB\nSwapFree:        1897152 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "60\n");
    write_file(base, "proc/sys/vm/vfs_cache_pressure", "100\n");
    write_file(
        base,
        "proc/pressure/cpu",
        "some avg10=12.40 avg60=8.10 avg300=4.20 total=100000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    write_file(
        base,
        "proc/pressure/memory",
        "some avg10=1.25 avg60=0.50 avg300=0.10 total=25000\nfull avg10=0.10 avg60=0.05 avg300=0.00 total=3000\n",
    );
    write_file(
        base,
        "proc/pressure/io",
        "some avg10=2.50 avg60=1.10 avg300=0.40 total=80000\nfull avg10=0.50 avg60=0.20 avg300=0.05 total=15000\n",
    );
    write_file(
        base,
        "proc/swaps",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/zram0                              partition\t2097152\t\t200000\t\t100\n",
    );
    write_file(base, "sys/block/zram0/disksize", "2147483648\n");
    write_file(
        base,
        "sys/block/zram0/comp_algorithm",
        "lzo lzo-rle [zstd] lz4\n",
    );
    write_file(
        base,
        "sys/block/zram0/mm_stat",
        "204800000 68000000 72000000 0 72000000 120 0 0 0\n",
    );
    write_file(base, "sys/module/zswap/parameters/enabled", "N\n");

    // Storage block queues & mounts
    write_file(base, "sys/block/nvme0n1/queue/rotational", "0\n");
    write_file(
        base,
        "sys/block/nvme0n1/queue/scheduler",
        "[none] mq-deadline kyber bfq\n",
    );
    write_file(base, "sys/block/sda/queue/rotational", "1\n");
    write_file(
        base,
        "sys/block/sda/queue/scheduler",
        "none [mq-deadline] kyber bfq\n",
    );
    write_file(
        base,
        "proc/mounts",
        "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
         /dev/sda1 /mnt/archive ext4 rw,relatime 0 0\n\
         server:/export /mnt/nfs nfs4 rw 0 0\n",
    );

    // GPU DRM (connector card1-eDP-1 must be ignored)
    write_file(base, "sys/class/drm/card1/device/vendor", "0x8086\n");
    write_file(base, "sys/class/drm/card1/device/device", "0x3185\n");
    write_file(
        base,
        "sys/class/drm/card1/device/uevent",
        "DRIVER=i915\nPCI_ID=8086:3185\n",
    );
    write_file(
        base,
        "sys/class/drm/card1-eDP-1/device/uevent",
        "DEVTYPE=drm_minor\n",
    );

    // Power supply & ACPI platform_profile
    write_file(base, "sys/class/power_supply/AC0/type", "Mains\n");
    write_file(base, "sys/class/power_supply/AC0/online", "1\n");
    write_file(base, "sys/class/power_supply/BAT0/type", "Battery\n");
    write_file(base, "sys/class/power_supply/BAT0/capacity", "84\n");
    write_file(base, "sys/class/power_supply/BAT0/status", "Charging\n");
    write_file(base, "sys/firmware/acpi/platform_profile", "balanced\n");
    write_file(
        base,
        "sys/firmware/acpi/platform_profile_choices",
        "low-power balanced performance\n",
    );

    // XDG Autostart entries
    write_file(
        base,
        "etc/xdg/autostart/nm-applet.desktop",
        "[Desktop Entry]\nType=Application\nName=NetworkManager Applet\nExec=nm-applet\n",
    );
    write_file(
        base,
        "home/.config/autostart/discord.desktop",
        "[Desktop Entry]\nType=Application\nName=Discord\nExec=discord\n",
    );
    write_file(
        base,
        "home/.config/autostart/steam.desktop",
        "[Desktop Entry]\nType=Application\nName=Steam\nExec=steam\nHidden=true\n",
    );

    let paths = TunerPaths::from_sysroot(base);
    let profile = inspect_system(&paths).expect("inspect synthetic N4020 sysroot");

    assert_eq!(profile.os.pretty_name, "BANYUX OS 24.04 LTS");
    assert_eq!(profile.os.distro_id, "banyux");
    assert!(profile.os.is_ubuntu_family());
    assert_eq!(profile.os.kernel_release, "6.8.0-49-generic");

    assert_eq!(
        profile.cpu.model_name.as_deref(),
        Some("Intel(R) Celeron(R) N4020 CPU @ 1.10GHz")
    );
    assert_eq!(profile.cpu.physical_cores, 2);
    assert_eq!(profile.cpu.logical_threads, 2);
    assert_eq!(profile.cpu.smt_active, Some(false));
    assert_eq!(profile.cpu.scaling_driver.as_deref(), Some("intel_cpufreq"));
    assert_eq!(profile.cpu.scaling_governor.as_deref(), Some("schedutil"));
    assert!(profile
        .cpu
        .available_governors
        .iter()
        .any(|g| g == "powersave"));
    assert_eq!(profile.cpu.energy_performance_preference, None);
    assert!(profile.cpu.available_epp.is_empty());
    assert_eq!(profile.cpu.min_freq_khz, Some(800_000));
    assert_eq!(profile.cpu.max_freq_khz, Some(2_800_000));
    assert_eq!(profile.cpu.cur_freq_khz, Some(2_288_290));
    assert_eq!(profile.cpu.temperature_celsius, Some(47.5));

    assert_eq!(profile.memory.total_bytes, 8_000_000 * 1024);
    assert_eq!(profile.memory.available_bytes, 4_200_000 * 1024);
    assert_eq!(profile.memory.swappiness, Some(60));
    assert_eq!(profile.memory.vfs_cache_pressure, Some(100));
    let mem_psi = profile.memory.psi.as_ref().expect("memory PSI");
    assert!((mem_psi.some_avg10 - 1.25).abs() < 0.01);

    assert_eq!(profile.swap.zram_devices.len(), 1);
    assert_eq!(profile.swap.zram_devices[0].name, "zram0");
    assert_eq!(
        profile.swap.zram_devices[0].comp_algorithm.as_deref(),
        Some("zstd")
    );
    assert_eq!(profile.swap.zswap_enabled, Some(false));

    assert_eq!(profile.storage.block_devices.len(), 2);
    let nvme = profile
        .storage
        .block_devices
        .iter()
        .find(|d| d.name == "nvme0n1")
        .unwrap();
    assert_eq!(nvme.kind, StorageKind::Nvme);
    assert_eq!(nvme.active_scheduler.as_deref(), Some("none"));
    let sda = profile
        .storage
        .block_devices
        .iter()
        .find(|d| d.name == "sda")
        .unwrap();
    assert_eq!(sda.kind, StorageKind::RotationalHdd);
    assert_eq!(sda.active_scheduler.as_deref(), Some("mq-deadline"));

    assert_eq!(profile.gpus.len(), 1);
    assert_eq!(profile.gpus[0].driver.as_deref(), Some("i915"));
    assert_eq!(profile.gpus[0].vendor_name, "Intel");

    assert_eq!(profile.power.source, PowerSourceState::AcOnline);
    assert!(profile.power.has_battery);
    assert_eq!(profile.power.battery_percent, Some(84));
    assert_eq!(profile.power.active_profile.as_deref(), Some("balanced"));

    // nm-applet + discord enabled; steam is Hidden=true disabled override
    assert_eq!(profile.startup.enabled_autostart_count, 2);
    assert_eq!(profile.startup.disabled_override_count, 1);

    let text = format_system_profile(&profile);
    assert!(text.contains("Intel(R) Celeron(R) N4020"));
    assert!(text.contains("zram0"));

    let json = system_profile_to_json(&profile);
    assert!(json.contains("\"distro_id\":\"banyux\""));
    assert!(json.contains("\"scaling_governor\":\"schedutil\""));
}

#[test]
fn handles_minimal_container_or_vm_with_missing_interfaces_gracefully() {
    let root = TempSysroot::new("minimal_vm");
    let base = root.path();
    write_file(base, "etc/os-release", "NAME=Ubuntu\nID=ubuntu\n");
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: QEMU Virtual CPU\n",
    );

    let paths = TunerPaths::from_sysroot(base);
    let profile = inspect_system(&paths).expect("minimal VM inspect must succeed");
    assert_eq!(profile.cpu.scaling_governor, None);
    assert_eq!(profile.memory.psi, None);
    assert!(profile.swap.zram_devices.is_empty());
    assert!(!profile.power.has_battery);
    assert_eq!(profile.power.active_profile, None);
    assert!(profile.gpus.is_empty());
}

#[test]
fn live_host_inspection_and_cli_inspect_work_without_root() {
    let paths = TunerPaths::real_system();
    let t0 = Instant::now();
    let profile = inspect_system(&paths).expect("live host inspect must succeed without root");
    let elapsed = t0.elapsed();

    assert!(profile.cpu.logical_threads >= 1);
    assert!(profile.memory.total_bytes > 0);
    assert!(!profile.os.kernel_release.is_empty());
    assert!(
        elapsed.as_millis() < 250,
        "live host inspect took {} ms (expected lightweight fast read)",
        elapsed.as_millis()
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = vec![
        "banyux-tuner".to_string(),
        "inspect".to_string(),
        "--json".to_string(),
    ];
    let code = run_cli_with_paths(&args, &paths, &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8(out).unwrap();
    assert!(stdout.contains("\"kernel_release\":"));
    assert!(stdout.contains("\"total_bytes\":"));
}
