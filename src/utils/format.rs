// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

pub fn format_gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB)
}

pub fn format_bytes_short(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate_bytes_per_sec(bytes_per_sec: u64) -> String {
    let b = bytes_per_sec as f64;
    if b >= GIB {
        format!("{:.2} GB/s", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MB/s", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB/s", b / KIB)
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

pub fn format_percent(pct: f32) -> String {
    format!("{:.1}%", pct.clamp(0.0, 100.0))
}

pub fn format_uptime(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    format!("{days}d {hours}h {minutes}m")
}

pub fn format_temp_celsius(celsius: f32) -> String {
    format!("{:.0}°C", celsius)
}

pub fn format_process_memory(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_cpu_time_hms(total_secs: u64) -> String {
    let hours = total_secs / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    let seconds = total_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_binary_storage_rates_and_uptime() {
        assert_eq!(format_gib(34_359_738_368), "32.0 GiB");
        assert_eq!(format_bytes_short(536_870_912), "512 MiB");
        assert_eq!(format_bytes_short(3_650_722_201), "3.4 GiB");
        assert_eq!(format_rate_bytes_per_sec(0), "0 B/s");
        assert_eq!(format_rate_bytes_per_sec(245_760), "240 KB/s");
        assert_eq!(format_rate_bytes_per_sec(1_488_978), "1.42 MB/s");
        assert_eq!(format_uptime(386_520), "4d 11h 22m");
        assert_eq!(format_uptime(245), "0d 0h 4m");
        assert_eq!(format_percent(18.44), "18.4%");
        assert_eq!(format_temp_celsius(46.2), "46°C");
    }

    #[test]
    fn formats_process_memory_and_cpu_time_hms() {
        assert_eq!(format_process_memory(0), "0 B");
        assert_eq!(format_process_memory(655_360), "640 KiB");
        assert_eq!(format_process_memory(432_013_312), "412.0 MiB");
        assert_eq!(format_process_memory(1_331_439_862), "1.24 GiB");
        assert_eq!(format_cpu_time_hms(0), "00:00:00");
        assert_eq!(format_cpu_time_hms(2_538), "00:42:18");
        assert_eq!(format_cpu_time_hms(366_105), "101:41:45");
    }
}
