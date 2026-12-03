// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

pub const APP_NAME: &str = "BANYUX Control Center";
pub const APP_ID: &str = "org.banyux.ControlCenter";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEVELOPER: &str = "Mukutist";
pub const DEVELOPER_DOMAIN: &str = "mukutist.my.id";
pub const SUPPORT_CONTACT: &str = "support@mukutist.my.id";
pub const SECURITY_CONTACT: &str = "security@mukutist.my.id";

pub const CPU_WARMUP_MS: u64 = 250;
pub const MIN_CPU_SAMPLE_GAP_MS: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshIntervals {
    pub dashboard_secs: u32,
    pub device_health_secs: u32,
    pub task_manager_secs: u32,
    pub storage_analyzer_secs: u32,
    pub network_monitor_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealthThresholds {
    pub cpu_temp_warning_c: f32,
    pub cpu_temp_critical_c: f32,
    pub cpu_usage_warning_pct: f32,
    pub cpu_usage_critical_pct: f32,
    pub ram_warning_pct: f32,
    pub ram_critical_pct: f32,
    pub swap_warning_pct: f32,
    pub swap_critical_pct: f32,
    pub storage_warning_pct: f32,
    pub storage_critical_pct: f32,
}

impl Default for HealthThresholds {
    fn default() -> Self {
        Self {
            cpu_temp_warning_c: 80.0,
            cpu_temp_critical_c: 90.0,
            cpu_usage_warning_pct: 85.0,
            cpu_usage_critical_pct: 95.0,
            ram_warning_pct: 85.0,
            ram_critical_pct: 92.0,
            swap_warning_pct: 80.0,
            swap_critical_pct: 95.0,
            storage_warning_pct: 85.0,
            storage_critical_pct: 95.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppConfig {
    pub refresh: RefreshIntervals,
    pub thresholds: HealthThresholds,
}

impl Default for RefreshIntervals {
    fn default() -> Self {
        Self {
            dashboard_secs: 4,
            device_health_secs: 4,
            task_manager_secs: 5,
            storage_analyzer_secs: 10,
            network_monitor_secs: 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_refresh_intervals_match_spec() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.refresh.dashboard_secs, 4);
        assert_eq!(cfg.refresh.device_health_secs, 4);
        assert_eq!(cfg.refresh.task_manager_secs, 5);
        assert_eq!(cfg.refresh.storage_analyzer_secs, 10);
        assert_eq!(cfg.refresh.network_monitor_secs, 2);
        assert_eq!(CPU_WARMUP_MS, 250);
        assert_eq!(MIN_CPU_SAMPLE_GAP_MS, 200);
    }

    #[test]
    fn default_health_thresholds_are_valid_and_ordered() {
        let t = HealthThresholds::default();
        assert_eq!(t.cpu_temp_warning_c, 80.0);
        assert_eq!(t.cpu_temp_critical_c, 90.0);
        assert!(t.cpu_usage_warning_pct < t.cpu_usage_critical_pct);
        assert_eq!(t.ram_warning_pct, 85.0);
        assert_eq!(t.ram_critical_pct, 92.0);
        assert_eq!(t.swap_warning_pct, 80.0);
        assert_eq!(t.swap_critical_pct, 95.0);
        assert_eq!(t.storage_warning_pct, 85.0);
        assert_eq!(t.storage_critical_pct, 95.0);
    }
}
