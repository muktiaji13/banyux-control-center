// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::utils::format::sanitize_display_text;
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const APP_NAME: &str = "BANYUX Control Center";
pub const APP_ID: &str = "org.banyux.ControlCenter";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEVELOPER: &str = "Mukutist";
pub const DEVELOPER_DOMAIN: &str = "mukutist.my.id";
pub const SUPPORT_CONTACT: &str = "support@mukutist.my.id";
pub const SECURITY_CONTACT: &str = "security@mukutist.my.id";

pub const CPU_WARMUP_MS: u64 = 250;
pub const MIN_CPU_SAMPLE_GAP_MS: u64 = 200;

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const CONFIG_DIR_NAME: &str = "banyux-control-center";
pub const CONFIG_FILE_NAME: &str = "settings.conf";
pub const CONFIG_BACKUP_FILE_NAME: &str = "settings.conf.bak";
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

pub const MIN_POLL_INTERVAL_SECS: u32 = 2;
pub const MAX_POLL_INTERVAL_SECS: u32 = 30;
pub const DEFAULT_DASHBOARD_SECS: u32 = 4;
pub const DEFAULT_DEVICE_HEALTH_SECS: u32 = 4;
pub const DEFAULT_TASK_MANAGER_SECS: u32 = 5;
pub const DEFAULT_NETWORK_MONITOR_SECS: u32 = 2;
pub const NETWORK_MONITOR_ALLOWED_SECS: [u32; 3] = [1, 2, 5];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ThemePreference {
    System,
    #[default]
    Dark,
    Light,
}

impl ThemePreference {
    pub const ALL: [ThemePreference; 3] = [
        ThemePreference::System,
        ThemePreference::Dark,
        ThemePreference::Light,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let unquoted = trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(trimmed)
            .trim();
        match unquoted.to_ascii_lowercase().as_str() {
            "system" | "default" | "auto" => Some(Self::System),
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "System Default",
            Self::Dark => "Dark (BANYUX Slate)",
            Self::Light => "Light",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::System => {
                "Follows desktop dark/light preference (defaults to Dark if unavailable)"
            }
            Self::Dark => "Signature BANYUX dark-slate surface palette",
            Self::Light => "High-contrast slate-light surface palette",
        }
    }
}

pub fn normalize_general_interval_secs(secs: u32) -> u32 {
    secs.clamp(MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS)
}

pub fn normalize_network_interval_secs(secs: u32) -> u32 {
    if NETWORK_MONITOR_ALLOWED_SECS.contains(&secs) {
        secs
    } else {
        DEFAULT_NETWORK_MONITOR_SECS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshIntervals {
    pub dashboard_secs: u32,
    pub device_health_secs: u32,
    pub task_manager_secs: u32,
    pub network_monitor_secs: u32,
}

impl Default for RefreshIntervals {
    fn default() -> Self {
        Self {
            dashboard_secs: DEFAULT_DASHBOARD_SECS,
            device_health_secs: DEFAULT_DEVICE_HEALTH_SECS,
            task_manager_secs: DEFAULT_TASK_MANAGER_SECS,
            network_monitor_secs: DEFAULT_NETWORK_MONITOR_SECS,
        }
    }
}

impl RefreshIntervals {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&self.dashboard_secs) {
            errs.push(format!(
                "dashboard_secs ({}) must be between {MIN_POLL_INTERVAL_SECS}s and {MAX_POLL_INTERVAL_SECS}s",
                self.dashboard_secs
            ));
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&self.device_health_secs) {
            errs.push(format!(
                "device_health_secs ({}) must be between {MIN_POLL_INTERVAL_SECS}s and {MAX_POLL_INTERVAL_SECS}s",
                self.device_health_secs
            ));
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&self.task_manager_secs) {
            errs.push(format!(
                "task_manager_secs ({}) must be between {MIN_POLL_INTERVAL_SECS}s and {MAX_POLL_INTERVAL_SECS}s",
                self.task_manager_secs
            ));
        }
        if !NETWORK_MONITOR_ALLOWED_SECS.contains(&self.network_monitor_secs) {
            errs.push(format!(
                "network_monitor_secs ({}) must be 1s, 2s, or 5s",
                self.network_monitor_secs
            ));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    pub fn sanitized(&self) -> (Self, Vec<String>) {
        let mut out = *self;
        let mut notes = Vec::new();
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&out.dashboard_secs) {
            notes.push(format!(
                "Dashboard interval {}s is outside {MIN_POLL_INTERVAL_SECS}s–{MAX_POLL_INTERVAL_SECS}s; using default {DEFAULT_DASHBOARD_SECS}s.",
                out.dashboard_secs
            ));
            out.dashboard_secs = DEFAULT_DASHBOARD_SECS;
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&out.device_health_secs) {
            notes.push(format!(
                "Device Health interval {}s is outside {MIN_POLL_INTERVAL_SECS}s–{MAX_POLL_INTERVAL_SECS}s; using default {DEFAULT_DEVICE_HEALTH_SECS}s.",
                out.device_health_secs
            ));
            out.device_health_secs = DEFAULT_DEVICE_HEALTH_SECS;
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&out.task_manager_secs) {
            notes.push(format!(
                "Task Manager interval {}s is outside {MIN_POLL_INTERVAL_SECS}s–{MAX_POLL_INTERVAL_SECS}s; using default {DEFAULT_TASK_MANAGER_SECS}s.",
                out.task_manager_secs
            ));
            out.task_manager_secs = DEFAULT_TASK_MANAGER_SECS;
        }
        if !NETWORK_MONITOR_ALLOWED_SECS.contains(&out.network_monitor_secs) {
            notes.push(format!(
                "Network Monitor interval {}s is unsupported (allowed: 1s, 2s, 5s); using default {DEFAULT_NETWORK_MONITOR_SECS}s.",
                out.network_monitor_secs
            ));
            out.network_monitor_secs = DEFAULT_NETWORK_MONITOR_SECS;
        }
        (out, notes)
    }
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

fn valid_threshold_pair(warn: f32, crit: f32, max_bound: f32) -> bool {
    warn.is_finite() && crit.is_finite() && warn > 0.0 && crit <= max_bound && warn < crit
}

impl HealthThresholds {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !valid_threshold_pair(self.cpu_temp_warning_c, self.cpu_temp_critical_c, 150.0) {
            errs.push(
                "CPU temperature thresholds must satisfy 0 < warning < critical <= 150°C"
                    .to_string(),
            );
        }
        if !valid_threshold_pair(
            self.cpu_usage_warning_pct,
            self.cpu_usage_critical_pct,
            100.0,
        ) {
            errs.push(
                "CPU usage thresholds must satisfy 0 < warning < critical <= 100%".to_string(),
            );
        }
        if !valid_threshold_pair(self.ram_warning_pct, self.ram_critical_pct, 100.0) {
            errs.push("RAM thresholds must satisfy 0 < warning < critical <= 100%".to_string());
        }
        if !valid_threshold_pair(self.swap_warning_pct, self.swap_critical_pct, 100.0) {
            errs.push("Swap thresholds must satisfy 0 < warning < critical <= 100%".to_string());
        }
        if !valid_threshold_pair(self.storage_warning_pct, self.storage_critical_pct, 100.0) {
            errs.push("Storage thresholds must satisfy 0 < warning < critical <= 100%".to_string());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    pub fn sanitized(&self) -> (Self, Vec<String>) {
        let def = Self::default();
        let mut out = *self;
        let mut notes = Vec::new();
        if !valid_threshold_pair(out.cpu_temp_warning_c, out.cpu_temp_critical_c, 150.0) {
            out.cpu_temp_warning_c = def.cpu_temp_warning_c;
            out.cpu_temp_critical_c = def.cpu_temp_critical_c;
            notes.push(
                "Invalid CPU temperature thresholds reset to defaults (80°C / 90°C).".to_string(),
            );
        }
        if !valid_threshold_pair(out.cpu_usage_warning_pct, out.cpu_usage_critical_pct, 100.0) {
            out.cpu_usage_warning_pct = def.cpu_usage_warning_pct;
            out.cpu_usage_critical_pct = def.cpu_usage_critical_pct;
            notes.push("Invalid CPU usage thresholds reset to defaults (85% / 95%).".to_string());
        }
        if !valid_threshold_pair(out.ram_warning_pct, out.ram_critical_pct, 100.0) {
            out.ram_warning_pct = def.ram_warning_pct;
            out.ram_critical_pct = def.ram_critical_pct;
            notes.push("Invalid RAM thresholds reset to defaults (85% / 92%).".to_string());
        }
        if !valid_threshold_pair(out.swap_warning_pct, out.swap_critical_pct, 100.0) {
            out.swap_warning_pct = def.swap_warning_pct;
            out.swap_critical_pct = def.swap_critical_pct;
            notes.push("Invalid swap thresholds reset to defaults (80% / 95%).".to_string());
        }
        if !valid_threshold_pair(out.storage_warning_pct, out.storage_critical_pct, 100.0) {
            out.storage_warning_pct = def.storage_warning_pct;
            out.storage_critical_pct = def.storage_critical_pct;
            notes.push("Invalid storage thresholds reset to defaults (85% / 95%).".to_string());
        }
        (out, notes)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppConfig {
    pub theme: ThemePreference,
    pub refresh: RefreshIntervals,
    pub thresholds: HealthThresholds,
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if let Err(mut r_errs) = self.refresh.validate() {
            errs.append(&mut r_errs);
        }
        if let Err(mut t_errs) = self.thresholds.validate() {
            errs.append(&mut t_errs);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    pub fn sanitized(&self) -> (Self, Vec<String>) {
        let (refresh, mut notes) = self.refresh.sanitized();
        let (thresholds, mut t_notes) = self.thresholds.sanitized();
        notes.append(&mut t_notes);
        (
            Self {
                theme: self.theme,
                refresh,
                thresholds,
            },
            notes,
        )
    }

    pub fn serialize_conf(&self) -> String {
        format!(
            "# BANYUX Control Center Application Configuration\n\
             schema_version = {}\n\
             theme = {}\n\
             dashboard_secs = {}\n\
             device_health_secs = {}\n\
             task_manager_secs = {}\n\
             network_monitor_secs = {}\n",
            CONFIG_SCHEMA_VERSION,
            self.theme.as_str(),
            self.refresh.dashboard_secs,
            self.refresh.device_health_secs,
            self.refresh.task_manager_secs,
            self.refresh.network_monitor_secs,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLoadStatus {
    DefaultMissingFile,
    LoadedClean,
    LoadedWithWarnings,
    RecoveredDefaults,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConfigLoadReport {
    pub config: AppConfig,
    pub status: ConfigLoadStatus,
    pub warnings: Vec<String>,
    pub preserve_existing_on_next_save: bool,
}

impl Default for ConfigLoadReport {
    fn default() -> Self {
        Self {
            config: AppConfig::default(),
            status: ConfigLoadStatus::DefaultMissingFile,
            warnings: Vec::new(),
            preserve_existing_on_next_save: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSaveError {
    InvalidConfig(String),
    UnsafeTarget(String),
    Io(String),
}

impl fmt::Display for ConfigSaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "Invalid configuration: {msg}"),
            Self::UnsafeTarget(msg) => write!(f, "Unsafe configuration path: {msg}"),
            Self::Io(msg) => write!(f, "Could not save configuration: {msg}"),
        }
    }
}

fn parse_clean_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if unquoted.is_empty() || !unquoted.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    unquoted.parse::<u32>().ok()
}

fn is_valid_conf_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn parse_conf(raw: &str) -> ConfigLoadReport {
    if raw.as_bytes().contains(&0) {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![
                "Configuration file contains binary NUL bytes; recovered safe defaults."
                    .to_string(),
            ],
            preserve_existing_on_next_save: true,
        };
    }

    let mut pairs: Vec<(usize, &str, &str)> = Vec::new();

    // Pass 1: Syntax validation & schema_version check across the entire file
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once('=') else {
            return ConfigLoadReport {
                config: AppConfig::default(),
                status: ConfigLoadStatus::RecoveredDefaults,
                warnings: vec![format!(
                    "Malformed configuration syntax at line {line_no} (missing '='); recovered safe defaults."
                )],
                preserve_existing_on_next_save: true,
            };
        };
        let key = k_raw.trim();
        if !is_valid_conf_key(key) {
            return ConfigLoadReport {
                config: AppConfig::default(),
                status: ConfigLoadStatus::RecoveredDefaults,
                warnings: vec![format!(
                    "Malformed configuration key '{}' at line {line_no}; recovered safe defaults.",
                    sanitize_display_text(key)
                )],
                preserve_existing_on_next_save: true,
            };
        }
        let val = v_raw.trim();
        if key == "schema_version" {
            match parse_clean_u32(val) {
                Some(v) if v == CONFIG_SCHEMA_VERSION => {}
                Some(v) => {
                    return ConfigLoadReport {
                        config: AppConfig::default(),
                        status: ConfigLoadStatus::RecoveredDefaults,
                        warnings: vec![format!(
                            "Unsupported configuration schema_version={v} (expected {CONFIG_SCHEMA_VERSION}); recovered safe defaults."
                        )],
                        preserve_existing_on_next_save: true,
                    };
                }
                None => {
                    return ConfigLoadReport {
                        config: AppConfig::default(),
                        status: ConfigLoadStatus::RecoveredDefaults,
                        warnings: vec![format!(
                            "Invalid schema_version '{}' at line {line_no}; recovered safe defaults.",
                            sanitize_display_text(val)
                        )],
                        preserve_existing_on_next_save: true,
                    };
                }
            }
        } else {
            pairs.push((line_no, key, val));
        }
    }

    // Pass 2: Field parsing with partial-validity preservation
    let mut cfg = AppConfig::default();
    let mut warnings = Vec::new();

    for (line_no, key, val) in pairs {
        match key {
            "theme" => match ThemePreference::parse_str(val) {
                Some(t) => cfg.theme = t,
                None => warnings.push(format!(
                    "Line {line_no}: unrecognized theme '{}' (expected system, dark, or light).",
                    sanitize_display_text(val)
                )),
            },
            "dashboard_secs" => match parse_clean_u32(val) {
                Some(s) if (MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&s) => {
                    cfg.refresh.dashboard_secs = s;
                }
                _ => warnings.push(format!(
                    "Line {line_no}: dashboard_secs '{}' must be {MIN_POLL_INTERVAL_SECS}–{MAX_POLL_INTERVAL_SECS}s.",
                    sanitize_display_text(val)
                )),
            },
            "device_health_secs" => match parse_clean_u32(val) {
                Some(s) if (MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&s) => {
                    cfg.refresh.device_health_secs = s;
                }
                _ => warnings.push(format!(
                    "Line {line_no}: device_health_secs '{}' must be {MIN_POLL_INTERVAL_SECS}–{MAX_POLL_INTERVAL_SECS}s.",
                    sanitize_display_text(val)
                )),
            },
            "task_manager_secs" => match parse_clean_u32(val) {
                Some(s) if (MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&s) => {
                    cfg.refresh.task_manager_secs = s;
                }
                _ => warnings.push(format!(
                    "Line {line_no}: task_manager_secs '{}' must be {MIN_POLL_INTERVAL_SECS}–{MAX_POLL_INTERVAL_SECS}s.",
                    sanitize_display_text(val)
                )),
            },
            "network_monitor_secs" => match parse_clean_u32(val) {
                Some(s) if NETWORK_MONITOR_ALLOWED_SECS.contains(&s) => {
                    cfg.refresh.network_monitor_secs = s;
                }
                _ => warnings.push(format!(
                    "Line {line_no}: network_monitor_secs '{}' must be 1, 2, or 5.",
                    sanitize_display_text(val)
                )),
            },
            "storage_analyzer_secs" => {
                // Deprecated Stage 0 placeholder key; Storage Analyzer is strictly on-demand.
            }
            other => {
                warnings.push(format!(
                    "Line {line_no}: ignored unknown setting '{other}'."
                ));
            }
        }
    }

    if warnings.is_empty() {
        ConfigLoadReport {
            config: cfg,
            status: ConfigLoadStatus::LoadedClean,
            warnings,
            preserve_existing_on_next_save: false,
        }
    } else {
        ConfigLoadReport {
            config: cfg,
            status: ConfigLoadStatus::LoadedWithWarnings,
            warnings,
            preserve_existing_on_next_save: true,
        }
    }
}

fn clean_safe_abs_dir(raw: Option<&OsStr>) -> Option<PathBuf> {
    let os = raw?;
    let mut bytes = os.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    let p = PathBuf::from(OsStr::from_bytes(bytes));
    if !p.is_absolute() || p == Path::new("/") {
        return None;
    }
    for comp in p.components() {
        if matches!(comp, Component::CurDir | Component::ParentDir) {
            return None;
        }
    }
    Some(p)
}

fn lookup_passwd_home_dir() -> Option<PathBuf> {
    // SAFETY: `geteuid` and `getpwuid_r` are thread-safe POSIX routines writing into caller-owned buffers.
    unsafe {
        let uid = libc::geteuid();
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        let rc = libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() {
            return None;
        }
        let pwd = pwd.assume_init();
        if pwd.pw_dir.is_null() {
            return None;
        }
        let c_dir = CStr::from_ptr(pwd.pw_dir);
        clean_safe_abs_dir(Some(OsStr::from_bytes(c_dir.to_bytes())))
    }
}

pub fn resolve_config_dir_with_env(
    override_dir: Option<&OsStr>,
    xdg_config_home: Option<&OsStr>,
    home_dir: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(ov) = clean_safe_abs_dir(override_dir) {
        return Some(ov);
    }
    if let Some(xdg) = clean_safe_abs_dir(xdg_config_home) {
        return Some(xdg.join(CONFIG_DIR_NAME));
    }
    if let Some(home) = clean_safe_abs_dir(home_dir) {
        return Some(home.join(".config").join(CONFIG_DIR_NAME));
    }
    lookup_passwd_home_dir().map(|h| h.join(".config").join(CONFIG_DIR_NAME))
}

pub fn resolve_config_dir() -> Option<PathBuf> {
    let ov = std::env::var_os("BANYUX_CONFIG_DIR");
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    let home = std::env::var_os("HOME");
    resolve_config_dir_with_env(ov.as_deref(), xdg.as_deref(), home.as_deref())
}

pub fn config_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join(CONFIG_FILE_NAME)
}

struct OwnedFdGuard(libc::c_int);

impl Drop for OwnedFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

fn os_to_cstr(os: &OsStr) -> Result<CString, String> {
    CString::new(os.as_bytes()).map_err(|_| "Path contains interior NUL byte.".to_string())
}

fn fstat_raw(fd: libc::c_int) -> Result<libc::stat, std::io::Error> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc == 0 {
        Ok(unsafe { st.assume_init() })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn fstatat_nofollow_raw(dir_fd: libc::c_int, name: &CStr) -> Result<libc::stat, std::io::Error> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(unsafe { st.assume_init() })
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn load_config_from_dir(config_dir: &Path) -> ConfigLoadReport {
    let Some(safe_dir) = clean_safe_abs_dir(Some(config_dir.as_os_str())) else {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec!["Invalid configuration directory path; using safe defaults.".to_string()],
            preserve_existing_on_next_save: false,
        };
    };
    let Ok(dir_c) = os_to_cstr(safe_dir.as_os_str()) else {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![
                "Configuration directory path contains NUL; using safe defaults.".to_string(),
            ],
            preserve_existing_on_next_save: false,
        };
    };

    let raw_dir_fd = unsafe {
        libc::open(
            dir_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_dir_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return ConfigLoadReport::default();
        }
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![format!(
                "Cannot open configuration directory '{}': {}; using safe defaults.",
                sanitize_display_text(&safe_dir.display().to_string()),
                sanitize_display_text(&err.to_string())
            )],
            preserve_existing_on_next_save: false,
        };
    }
    let dir_fd = OwnedFdGuard(raw_dir_fd);

    let file_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"settings.conf\0") };
    let raw_file_fd = unsafe {
        libc::openat(
            dir_fd.0,
            file_c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return ConfigLoadReport::default();
        }
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![format!(
                "Cannot open settings.conf ({}); using safe defaults.",
                sanitize_display_text(&err.to_string())
            )],
            preserve_existing_on_next_save: false,
        };
    }

    // Transfer FD ownership to `std::fs::File` immediately so it closes on drop
    let file = unsafe { File::from_raw_fd(raw_file_fd) };
    let st = match fstat_raw(raw_file_fd) {
        Ok(s) => s,
        Err(e) => {
            return ConfigLoadReport {
                config: AppConfig::default(),
                status: ConfigLoadStatus::RecoveredDefaults,
                warnings: vec![format!(
                    "Cannot stat settings.conf ({}); using safe defaults.",
                    sanitize_display_text(&e.to_string())
                )],
                preserve_existing_on_next_save: false,
            };
        }
    };

    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec!["settings.conf is not a regular file; using safe defaults.".to_string()],
            preserve_existing_on_next_save: false,
        };
    }

    let size_u64 = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size_u64 > MAX_CONFIG_FILE_BYTES {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec!["settings.conf exceeds 64 KiB limit; using safe defaults.".to_string()],
            preserve_existing_on_next_save: false,
        };
    }

    let mut raw_bytes = Vec::with_capacity((size_u64 as usize).min(4096));
    if let Err(e) = file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
    {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![format!(
                "Failed reading settings.conf ({}); using safe defaults.",
                sanitize_display_text(&e.to_string())
            )],
            preserve_existing_on_next_save: false,
        };
    }

    if raw_bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![
                "settings.conf grew past 64 KiB while reading; using safe defaults.".to_string(),
            ],
            preserve_existing_on_next_save: false,
        };
    }

    let Ok(text) = std::str::from_utf8(&raw_bytes) else {
        return ConfigLoadReport {
            config: AppConfig::default(),
            status: ConfigLoadStatus::RecoveredDefaults,
            warnings: vec![
                "settings.conf contains invalid UTF-8 bytes; recovered safe defaults.".to_string(),
            ],
            preserve_existing_on_next_save: true,
        };
    };

    parse_conf(text)
}

pub fn load_config() -> ConfigLoadReport {
    match resolve_config_dir() {
        Some(dir) => load_config_from_dir(&dir),
        None => ConfigLoadReport::default(),
    }
}

fn write_atomic_in_dir(
    dir_fd: libc::c_int,
    tmp_prefix: &str,
    final_c: &CStr,
    payload: &[u8],
) -> Result<(), ConfigSaveError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();

    let mut created: Option<(CString, File)> = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{tmp_prefix}-{pid}-{seq}");
        let Ok(tmp_c) = CString::new(tmp_name.as_bytes()) else {
            break;
        };
        let fd = unsafe {
            libc::openat(
                dir_fd,
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            let f = unsafe { File::from_raw_fd(fd) };
            created = Some((tmp_c, f));
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
        }
    }

    let Some((tmp_c, mut tmp_file)) = created else {
        return Err(ConfigSaveError::Io(
            "Could not allocate unique temporary configuration file.".to_string(),
        ));
    };

    if let Err(e) = tmp_file
        .write_all(payload)
        .and_then(|()| tmp_file.sync_data())
    {
        drop(tmp_file);
        unsafe {
            let _ = libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
        }
        return Err(ConfigSaveError::Io(sanitize_display_text(&e.to_string())));
    }
    drop(tmp_file);

    let ren_rc = unsafe { libc::renameat(dir_fd, tmp_c.as_ptr(), dir_fd, final_c.as_ptr()) };
    if ren_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
        }
        return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
    }

    Ok(())
}

pub fn save_config_to_dir(
    config: &AppConfig,
    config_dir: &Path,
    preserve_existing_backup: bool,
) -> Result<PathBuf, ConfigSaveError> {
    if let Err(errs) = config.validate() {
        return Err(ConfigSaveError::InvalidConfig(errs.join("; ")));
    }

    let Some(safe_dir) = clean_safe_abs_dir(Some(config_dir.as_os_str())) else {
        return Err(ConfigSaveError::UnsafeTarget(
            "Configuration directory must be a clean absolute path.".to_string(),
        ));
    };
    let Some(parent_dir) = safe_dir.parent() else {
        return Err(ConfigSaveError::UnsafeTarget(
            "Configuration directory lacks a parent folder.".to_string(),
        ));
    };
    let Some(leaf_os) = safe_dir.file_name() else {
        return Err(ConfigSaveError::UnsafeTarget(
            "Configuration directory lacks a leaf name.".to_string(),
        ));
    };

    fs::create_dir_all(parent_dir)
        .map_err(|e| ConfigSaveError::Io(sanitize_display_text(&e.to_string())))?;

    let parent_c = os_to_cstr(parent_dir.as_os_str()).map_err(ConfigSaveError::UnsafeTarget)?;
    let leaf_c = os_to_cstr(leaf_os).map_err(ConfigSaveError::UnsafeTarget)?;

    let raw_parent_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_parent_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
    }
    let parent_fd = OwnedFdGuard(raw_parent_fd);

    let mkdir_rc = unsafe { libc::mkdirat(parent_fd.0, leaf_c.as_ptr(), 0o700) };
    let created_new_dir = if mkdir_rc == 0 {
        true
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            false
        } else {
            return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
        }
    };

    let raw_leaf_fd = unsafe {
        libc::openat(
            parent_fd.0,
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_leaf_fd < 0 {
        let err = std::io::Error::last_os_error();
        let raw_code = err.raw_os_error();
        if matches!(raw_code, Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(ConfigSaveError::UnsafeTarget(format!(
                "'{}' is a symbolic link or non-directory.",
                sanitize_display_text(&safe_dir.display().to_string())
            )));
        }
        return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
    }
    let leaf_fd = OwnedFdGuard(raw_leaf_fd);

    if created_new_dir {
        unsafe {
            let _ = libc::fchmod(leaf_fd.0, 0o700);
            let _ = libc::fsync(parent_fd.0);
        }
    }
    drop(parent_fd);

    let conf_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"settings.conf\0") };
    let existing_conf_st = match fstatat_nofollow_raw(leaf_fd.0, conf_c) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(ConfigSaveError::UnsafeTarget(
                    "settings.conf is a symbolic link or non-regular file.".to_string(),
                ));
            }
            Some(st)
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
        Err(e) => return Err(ConfigSaveError::Io(sanitize_display_text(&e.to_string()))),
    };

    if preserve_existing_backup {
        if let Some(st) = existing_conf_st {
            let bak_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"settings.conf.bak\0") };
            match fstatat_nofollow_raw(leaf_fd.0, bak_c) {
                Ok(bak_st) if (bak_st.st_mode & libc::S_IFMT) != libc::S_IFREG => {
                    return Err(ConfigSaveError::UnsafeTarget(
                        "settings.conf.bak is a symbolic link or non-regular file.".to_string(),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => return Err(ConfigSaveError::Io(sanitize_display_text(&e.to_string()))),
            }

            let cur_size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            if cur_size > MAX_CONFIG_FILE_BYTES {
                return Err(ConfigSaveError::Io(
                    "Existing settings.conf exceeds 64 KiB; refusing to overwrite without backup."
                        .to_string(),
                ));
            }
            let old_fd = unsafe {
                libc::openat(
                    leaf_fd.0,
                    conf_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if old_fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(ConfigSaveError::Io(sanitize_display_text(&err.to_string())));
                }
            } else {
                let old_file = unsafe { File::from_raw_fd(old_fd) };
                let old_st = fstat_raw(old_fd)
                    .map_err(|e| ConfigSaveError::Io(sanitize_display_text(&e.to_string())))?;
                if (old_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(ConfigSaveError::UnsafeTarget(
                        "settings.conf changed to a non-regular file during backup.".to_string(),
                    ));
                }
                let old_size = u64::try_from(old_st.st_size).unwrap_or(u64::MAX);
                if old_size > MAX_CONFIG_FILE_BYTES {
                    return Err(ConfigSaveError::Io(
                        "Existing settings.conf grew past 64 KiB before backup could be preserved."
                            .to_string(),
                    ));
                }
                let mut prev_bytes = Vec::with_capacity((old_size as usize).min(4096));
                old_file
                    .take(MAX_CONFIG_FILE_BYTES + 1)
                    .read_to_end(&mut prev_bytes)
                    .map_err(|e| ConfigSaveError::Io(sanitize_display_text(&e.to_string())))?;
                if (prev_bytes.len() as u64) > MAX_CONFIG_FILE_BYTES {
                    return Err(ConfigSaveError::Io(
                        "Existing settings.conf grew past 64 KiB while reading backup.".to_string(),
                    ));
                }
                write_atomic_in_dir(leaf_fd.0, ".settings.conf.bak.tmp", bak_c, &prev_bytes)?;
            }
        }
    }

    let serialized = config.serialize_conf();
    write_atomic_in_dir(
        leaf_fd.0,
        ".settings.conf.tmp",
        conf_c,
        serialized.as_bytes(),
    )?;

    unsafe {
        let _ = libc::fsync(leaf_fd.0);
    }

    Ok(safe_dir.join(CONFIG_FILE_NAME))
}

pub fn save_config(
    config: &AppConfig,
    preserve_existing_backup: bool,
) -> Result<PathBuf, ConfigSaveError> {
    let Some(dir) = resolve_config_dir() else {
        return Err(ConfigSaveError::UnsafeTarget(
            "Unable to resolve user XDG configuration directory.".to_string(),
        ));
    };
    save_config_to_dir(config, &dir, preserve_existing_backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_refresh_intervals_match_spec() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.theme, ThemePreference::Dark);
        assert_eq!(cfg.refresh.dashboard_secs, 4);
        assert_eq!(cfg.refresh.device_health_secs, 4);
        assert_eq!(cfg.refresh.task_manager_secs, 5);
        assert_eq!(cfg.refresh.network_monitor_secs, 2);
        assert_eq!(CPU_WARMUP_MS, 250);
        assert_eq!(MIN_CPU_SAMPLE_GAP_MS, 200);
    }

    #[test]
    fn default_health_thresholds_are_valid_and_ordered() {
        let t = HealthThresholds::default();
        assert!(t.validate().is_ok());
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

    #[test]
    fn validation_and_sanitization_reject_underflow_overflow_and_bad_thresholds() {
        let bad = AppConfig {
            theme: ThemePreference::Light,
            refresh: RefreshIntervals {
                dashboard_secs: 0,
                device_health_secs: 999,
                task_manager_secs: 1,
                network_monitor_secs: 3,
            },
            thresholds: HealthThresholds {
                cpu_temp_warning_c: 95.0,
                cpu_temp_critical_c: 90.0,
                ram_warning_pct: 85.0,
                ram_critical_pct: 120.0,
                ..HealthThresholds::default()
            },
        };
        assert!(bad.validate().is_err());

        let (san, notes) = bad.sanitized();
        assert!(san.validate().is_ok());
        assert!(!notes.is_empty());
        assert_eq!(san.theme, ThemePreference::Light);
        assert_eq!(san.refresh.dashboard_secs, DEFAULT_DASHBOARD_SECS);
        assert_eq!(san.refresh.device_health_secs, DEFAULT_DEVICE_HEALTH_SECS);
        assert_eq!(san.refresh.task_manager_secs, DEFAULT_TASK_MANAGER_SECS);
        assert_eq!(
            san.refresh.network_monitor_secs,
            DEFAULT_NETWORK_MONITOR_SECS
        );
        assert_eq!(san.thresholds.cpu_temp_warning_c, 80.0);
        assert_eq!(san.thresholds.ram_critical_pct, 92.0);
        assert_eq!(normalize_network_interval_secs(1), 1);
        assert_eq!(normalize_network_interval_secs(5), 5);
        assert_eq!(normalize_network_interval_secs(0), 2);
        assert_eq!(normalize_general_interval_secs(0), 2);
        assert_eq!(normalize_general_interval_secs(45), 30);
    }

    #[test]
    fn parse_and_serialize_handle_migration_partial_invalidity_duplicates_and_bidi() {
        let custom = AppConfig {
            theme: ThemePreference::System,
            refresh: RefreshIntervals {
                dashboard_secs: 10,
                device_health_secs: 8,
                task_manager_secs: 15,
                network_monitor_secs: 5,
            },
            thresholds: HealthThresholds::default(),
        };
        let encoded = custom.serialize_conf();
        let rep = parse_conf(&encoded);
        assert_eq!(rep.status, ConfigLoadStatus::LoadedClean);
        assert_eq!(rep.config, custom);
        assert!(rep.warnings.is_empty());

        // Empty/comment-only file loads clean defaults
        assert_eq!(
            parse_conf("# comment only\n\n").status,
            ConfigLoadStatus::LoadedClean
        );

        // Legacy `storage_analyzer_secs` is accepted silently as a deprecated no-op
        let legacy = "theme = light\ndashboard_secs = 6\nstorage_analyzer_secs = 10\n";
        let leg_rep = parse_conf(legacy);
        assert_eq!(leg_rep.status, ConfigLoadStatus::LoadedClean);
        assert_eq!(leg_rep.config.theme, ThemePreference::Light);
        assert_eq!(leg_rep.config.refresh.dashboard_secs, 6);

        // Partial invalidity + duplicate keys + unknown key + Bidi injection
        let partial = "\
schema_version = 1
theme = light
dashboard_secs = 0
device_health_secs = -4
task_manager_secs = 12
task_manager_secs = 999999999999999999999
network_monitor_secs = 7
future_flag = true\u{202E}evil
";
        let part_rep = parse_conf(partial);
        assert_eq!(part_rep.status, ConfigLoadStatus::LoadedWithWarnings);
        assert!(part_rep.preserve_existing_on_next_save);
        assert_eq!(part_rep.config.theme, ThemePreference::Light);
        assert_eq!(part_rep.config.refresh.dashboard_secs, 4);
        assert_eq!(part_rep.config.refresh.device_health_secs, 4);
        assert_eq!(
            part_rep.config.refresh.task_manager_secs, 12,
            "earlier valid duplicate key must survive a later invalid duplicate"
        );
        assert_eq!(part_rep.config.refresh.network_monitor_secs, 2);
        assert!(part_rep
            .warnings
            .iter()
            .all(|w| !w.contains('\u{202E}') && !w.contains('\n')));

        // Two-pass schema_version guard: future version at bottom aborts entire parse cleanly
        let future_bottom = "theme = light\ndashboard_secs = 12\nschema_version = 2\n";
        let fut_rep = parse_conf(future_bottom);
        assert_eq!(fut_rep.status, ConfigLoadStatus::RecoveredDefaults);
        assert_eq!(fut_rep.config, AppConfig::default());
        assert!(fut_rep.preserve_existing_on_next_save);
    }

    #[test]
    fn xdg_resolution_and_atomic_persistence_guard_symlinks_corruption_and_backups() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // Relative XDG_CONFIG_HOME, `/`, or `..` must be ignored per XDG spec
        let p_rel = resolve_config_dir_with_env(
            None,
            Some(OsStr::new("relative/xdg")),
            Some(OsStr::new("/home/tester")),
        );
        assert_eq!(
            p_rel,
            Some(PathBuf::from("/home/tester/.config/banyux-control-center"))
        );
        let p_dotdot = resolve_config_dir_with_env(
            None,
            Some(OsStr::new("/home/tester/../etc")),
            Some(OsStr::new("/home/tester")),
        );
        assert_eq!(
            p_dotdot,
            Some(PathBuf::from("/home/tester/.config/banyux-control-center"))
        );
        let p_root = resolve_config_dir_with_env(
            None,
            Some(OsStr::new("/")),
            Some(OsStr::new("/home/tester")),
        );
        assert_eq!(
            p_root,
            Some(PathBuf::from("/home/tester/.config/banyux-control-center"))
        );
        let p_xdg = resolve_config_dir_with_env(
            None,
            Some(OsStr::new("/tmp/custom_xdg")),
            Some(OsStr::new("/home/tester")),
        );
        assert_eq!(
            p_xdg,
            Some(PathBuf::from("/tmp/custom_xdg/banyux-control-center"))
        );

        let sb = std::env::temp_dir().join(format!("banyux_cfg_t1_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sb);
        let cfg_dir = sb.join("xdg/banyux-control-center");

        // 1. Missing directory -> DefaultMissingFile, read-only startup (dir not created)
        let r0 = load_config_from_dir(&cfg_dir);
        assert_eq!(r0.status, ConfigLoadStatus::DefaultMissingFile);
        assert!(!cfg_dir.exists());

        // 2. Clean atomic save -> creates 0o700 dir + 0o600 settings.conf, zero .tmp leftovers
        let c1 = AppConfig {
            theme: ThemePreference::Light,
            refresh: RefreshIntervals {
                dashboard_secs: 6,
                device_health_secs: 10,
                task_manager_secs: 3,
                network_monitor_secs: 1,
            },
            thresholds: HealthThresholds::default(),
        };
        let saved_path = save_config_to_dir(&c1, &cfg_dir, false).unwrap();
        assert_eq!(saved_path, cfg_dir.join(CONFIG_FILE_NAME));
        let d_mode = std::fs::symlink_metadata(&cfg_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let f_mode = std::fs::symlink_metadata(&saved_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(d_mode, 0o700);
        assert_eq!(f_mode, 0o600);
        let r1 = load_config_from_dir(&cfg_dir);
        assert_eq!(r1.status, ConfigLoadStatus::LoadedClean);
        assert_eq!(r1.config, c1);

        // 3. Corrupted file is NOT overwritten on load; subsequent save preserves `.bak`!
        let corrupt_bytes = b"corrupted line without equals\n";
        std::fs::write(&saved_path, corrupt_bytes).unwrap();
        let r_corrupt = load_config_from_dir(&cfg_dir);
        assert_eq!(r_corrupt.status, ConfigLoadStatus::RecoveredDefaults);
        assert!(r_corrupt.preserve_existing_on_next_save);
        assert_eq!(std::fs::read(&saved_path).unwrap(), corrupt_bytes);

        save_config_to_dir(&c1, &cfg_dir, true).unwrap();
        assert_eq!(
            std::fs::read(cfg_dir.join(CONFIG_BACKUP_FILE_NAME)).unwrap(),
            corrupt_bytes,
            "corrupted settings.conf must be preserved at settings.conf.bak before atomic overwrite"
        );
        assert_eq!(load_config_from_dir(&cfg_dir).config, c1);

        // 4. Symlinked `settings.conf.bak` with preserve_existing_backup=true MUST abort with UnsafeTarget!
        let victim = sb.join("victim.txt");
        std::fs::write(&victim, b"DO-NOT-TOUCH").unwrap();
        let bak_path = cfg_dir.join(CONFIG_BACKUP_FILE_NAME);
        std::fs::remove_file(&bak_path).unwrap();
        symlink(&victim, &bak_path).unwrap();
        assert!(matches!(
            save_config_to_dir(&c1, &cfg_dir, true),
            Err(ConfigSaveError::UnsafeTarget(_))
        ));
        std::fs::remove_file(&bak_path).unwrap();

        // 5. Oversized >64 KiB file falls back safely without preserving a huge .bak
        std::fs::write(
            &saved_path,
            vec![b'#'; (MAX_CONFIG_FILE_BYTES as usize) + 16],
        )
        .unwrap();
        let r_huge = load_config_from_dir(&cfg_dir);
        assert_eq!(r_huge.status, ConfigLoadStatus::RecoveredDefaults);
        assert!(!r_huge.preserve_existing_on_next_save);

        // 6. Symlinked `settings.conf` or symlinked `banyux-control-center` dir MUST fail closed!
        std::fs::remove_file(&saved_path).unwrap();
        symlink(&victim, &saved_path).unwrap();
        assert_eq!(
            load_config_from_dir(&cfg_dir).status,
            ConfigLoadStatus::RecoveredDefaults
        );
        assert!(matches!(
            save_config_to_dir(&c1, &cfg_dir, false),
            Err(ConfigSaveError::UnsafeTarget(_))
        ));
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO-NOT-TOUCH");

        let link_dir = sb.join("linked_cfg_dir");
        let real_target_dir = sb.join("real_dir");
        std::fs::create_dir_all(&real_target_dir).unwrap();
        std::fs::write(
            real_target_dir.join(CONFIG_FILE_NAME),
            "schema_version = 1\ntheme = light\n",
        )
        .unwrap();
        symlink(&real_target_dir, &link_dir).unwrap();
        assert!(matches!(
            save_config_to_dir(&c1, &link_dir, false),
            Err(ConfigSaveError::UnsafeTarget(_))
        ));
        // BUG-04: Trailing slash on symlinked config dir must NOT follow symlink on load!
        let link_dir_slash = PathBuf::from(format!("{}/", link_dir.display()));
        assert_eq!(
            load_config_from_dir(&link_dir_slash).status,
            ConfigLoadStatus::RecoveredDefaults,
            "BUG-04: trailing slash on symlinked config dir must be rejected on load"
        );

        // 7. Read-only directory save failure cleans up cleanly without crashing
        std::fs::remove_file(&saved_path).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            assert!(matches!(
                save_config_to_dir(&c1, &cfg_dir, false),
                Err(ConfigSaveError::Io(_))
            ));
            std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(std::fs::read_dir(&cfg_dir).unwrap().count(), 0);

            // M1: Unreadable `settings.conf` with `preserve_existing_backup == true` MUST fail instead of overwriting without .bak!
            let unreadable_conf = cfg_dir.join(CONFIG_FILE_NAME);
            std::fs::write(
                &unreadable_conf,
                b"corrupt_data_must_not_lose_without_bak\n",
            )
            .unwrap();
            std::fs::set_permissions(&unreadable_conf, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            assert!(
                matches!(
                    save_config_to_dir(&c1, &cfg_dir, true),
                    Err(ConfigSaveError::Io(_))
                ),
                "M1: failed .bak read must abort overwrite instead of silently losing old settings.conf"
            );
            assert!(!cfg_dir.join(CONFIG_BACKUP_FILE_NAME).exists());
            std::fs::set_permissions(&unreadable_conf, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            assert_eq!(
                std::fs::read(&unreadable_conf).unwrap(),
                b"corrupt_data_must_not_lose_without_bak\n"
            );
        }

        let _ = std::fs::remove_dir_all(&sb);
    }
}
