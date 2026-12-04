// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::current_time_hms;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;
const MAX_SOURCE_PREVIEW_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupMechanism {
    XdgAutostart,
    SystemdService,
    CronReboot,
    SessionScript,
}

impl StartupMechanism {
    pub fn label(self) -> &'static str {
        match self {
            Self::XdgAutostart => "XDG Autostart",
            Self::SystemdService => "systemd Service",
            Self::CronReboot => "Cron @reboot",
            Self::SessionScript => "Session Script",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::XdgAutostart => "Autostart",
            Self::SystemdService => "systemd",
            Self::CronReboot => "Cron",
            Self::SessionScript => "Script",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupScope {
    User,
    System,
}

impl StartupScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupConfigState {
    Enabled,
    Disabled,
    Static,
    Masked,
    Generated,
    Transient,
    Informational,
    Invalid,
}

impl StartupConfigState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Static => "Static",
            Self::Masked => "Masked",
            Self::Generated => "Generated",
            Self::Transient => "Transient",
            Self::Informational => "Info Only",
            Self::Invalid => "Invalid",
        }
    }

    fn sort_rank(self) -> u8 {
        match self {
            Self::Enabled => 0,
            Self::Generated => 1,
            Self::Transient => 2,
            Self::Disabled => 3,
            Self::Static => 4,
            Self::Masked => 5,
            Self::Informational => 6,
            Self::Invalid => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupRuntimeState {
    Running { pid: Option<u32> },
    ActiveExited,
    Failed,
    Inactive,
    Unavailable,
    NotTracked,
}

impl StartupRuntimeState {
    pub fn label(&self) -> String {
        match self {
            Self::Running { pid: Some(p) } => format!("Running (PID {p})"),
            Self::Running { pid: None } => "Running".to_string(),
            Self::ActiveExited => "Active (Exited)".to_string(),
            Self::Failed => "Failed".to_string(),
            Self::Inactive => "Inactive".to_string(),
            Self::Unavailable => "Unavailable".to_string(),
            Self::NotTracked => "Not Tracked".to_string(),
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Running { .. } => "Running",
            Self::ActiveExited => "Exited",
            Self::Failed => "Failed",
            Self::Inactive => "Inactive",
            Self::Unavailable => "Unavailable",
            Self::NotTracked => "Not Tracked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionEligibility {
    XdgToggle {
        desktop_id: String,
        target_enable: bool,
        user_override_path: PathBuf,
    },
    SystemdUserToggle {
        unit_name: String,
        target_enable: bool,
    },
    ReadOnly {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupEntry {
    pub id: String,
    pub desktop_or_unit_id: String,
    pub name: String,
    pub description: Option<String>,
    pub mechanism: StartupMechanism,
    pub scope: StartupScope,
    pub config_state: StartupConfigState,
    pub runtime_state: StartupRuntimeState,
    pub command_display: Option<String>,
    pub raw_exec: Option<String>,
    pub source_path: PathBuf,
    pub source_readable: bool,
    pub overridden_system_path: Option<PathBuf>,
    pub state_reason: String,
    pub eligibility: ActionEligibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StartupSummaryCounts {
    pub total: usize,
    pub enabled: usize,
    pub disabled: usize,
    pub static_or_masked: usize,
    pub user_count: usize,
    pub system_count: usize,
    pub running_now: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSnapshot {
    pub sampled_time_hms: String,
    pub systemd_booted: bool,
    pub counts: StartupSummaryCounts,
    pub entries: Vec<StartupEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFilter {
    All,
    User,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MechanismFilter {
    All,
    XdgAutostart,
    SystemdService,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFilter {
    All,
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupSortKey {
    Name,
    State,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupQuery {
    pub search: String,
    pub scope: ScopeFilter,
    pub mechanism: MechanismFilter,
    pub state: StateFilter,
    pub sort_by: StartupSortKey,
    pub ascending: bool,
}

impl Default for StartupQuery {
    fn default() -> Self {
        Self {
            search: String::new(),
            scope: ScopeFilter::All,
            mechanism: MechanismFilter::All,
            state: StateFilter::All,
            sort_by: StartupSortKey::State,
            ascending: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StartupDiscoveryPaths {
    pub user_autostart_dir: Option<PathBuf>,
    pub system_autostart_dirs: Vec<PathBuf>,
    pub user_systemd_dirs: Vec<PathBuf>,
    pub system_systemd_dirs: Vec<PathBuf>,
    pub cron_files: Vec<(StartupScope, PathBuf)>,
    pub session_script_candidates: Vec<(StartupScope, PathBuf)>,
    pub path_dirs: Vec<PathBuf>,
    pub current_desktops: Vec<String>,
    pub proc_root: PathBuf,
    pub current_uid: u32,
    pub sd_booted_override: Option<bool>,
    pub user_systemd_active_override: Option<bool>,
    pub mock_system_units_output: Option<String>,
    pub mock_user_units_output: Option<String>,
}

impl StartupDiscoveryPaths {
    pub fn live_default() -> Self {
        let home = std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home.as_ref().map(|h| h.join(".config")));

        let user_autostart_dir = xdg_config_home.as_ref().map(|c| c.join("autostart"));

        let xdg_config_dirs_raw =
            std::env::var("XDG_CONFIG_DIRS").unwrap_or_else(|_| "/etc/xdg".to_string());
        let mut system_autostart_dirs = Vec::new();
        for part in xdg_config_dirs_raw.split(':') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                let base = PathBuf::from(trimmed);
                if !base.is_absolute() {
                    continue;
                }
                let candidate = base.join("autostart");
                if !system_autostart_dirs.iter().any(|p| p == &candidate) {
                    system_autostart_dirs.push(candidate);
                }
            }
        }
        if system_autostart_dirs.is_empty() {
            system_autostart_dirs.push(PathBuf::from("/etc/xdg/autostart"));
        }

        let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());

        let mut user_systemd_dirs = Vec::new();
        if let Some(cfg) = &xdg_config_home {
            user_systemd_dirs.push(cfg.join("systemd/user"));
        }
        user_systemd_dirs.push(PathBuf::from("/etc/systemd/user"));
        if let Some(rt) = &xdg_runtime {
            user_systemd_dirs.push(rt.join("systemd/user"));
            user_systemd_dirs.push(rt.join("systemd/transient"));
            user_systemd_dirs.push(rt.join("systemd/generator"));
            user_systemd_dirs.push(rt.join("systemd/generator.early"));
            user_systemd_dirs.push(rt.join("systemd/generator.late"));
        }
        user_systemd_dirs.push(PathBuf::from("/usr/local/lib/systemd/user"));
        user_systemd_dirs.push(PathBuf::from("/usr/lib/systemd/user"));

        let system_systemd_dirs = vec![
            PathBuf::from("/etc/systemd/system"),
            PathBuf::from("/run/systemd/system"),
            PathBuf::from("/run/systemd/transient"),
            PathBuf::from("/run/systemd/generator"),
            PathBuf::from("/run/systemd/generator.early"),
            PathBuf::from("/run/systemd/generator.late"),
            PathBuf::from("/usr/local/lib/systemd/system"),
            PathBuf::from("/usr/lib/systemd/system"),
            PathBuf::from("/lib/systemd/system"),
        ];

        let mut cron_files = vec![(StartupScope::System, PathBuf::from("/etc/crontab"))];
        if let Ok(rd) = fs::read_dir("/etc/cron.d") {
            let mut d_files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| is_valid_cron_d_file(p))
                .collect();
            d_files.sort();
            for p in d_files {
                cron_files.push((StartupScope::System, p));
            }
        }
        if let Ok(user_name) = std::env::var("USER") {
            let safe_user = !user_name.is_empty()
                && !user_name.contains('/')
                && !user_name.contains('\\')
                && !user_name.contains('\0')
                && !user_name.contains("..");
            if safe_user {
                for base in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
                    let up = Path::new(base).join(&user_name);
                    if up.is_file() {
                        cron_files.push((StartupScope::User, up));
                        break;
                    }
                }
            }
        }

        let mut session_script_candidates = Vec::new();
        if let Some(h) = &home {
            session_script_candidates.push((StartupScope::User, h.join(".xprofile")));
            session_script_candidates.push((StartupScope::User, h.join(".xinitrc")));
        }
        if let Some(cfg) = &xdg_config_home {
            for sub in ["autostart-scripts", "plasma-workspace/env"] {
                if let Ok(rd) = fs::read_dir(cfg.join(sub)) {
                    let mut sc: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    sc.sort();
                    for p in sc {
                        session_script_candidates.push((StartupScope::User, p));
                    }
                }
            }
        }
        session_script_candidates.push((StartupScope::System, PathBuf::from("/etc/rc.local")));

        let path_dirs = std::env::var_os("PATH")
            .map(|v| std::env::split_paths(&v).collect())
            .unwrap_or_else(|| {
                vec![
                    PathBuf::from("/usr/local/bin"),
                    PathBuf::from("/usr/bin"),
                    PathBuf::from("/bin"),
                ]
            });

        let current_desktops = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        // SAFETY: `geteuid` is always thread-safe and cannot fail on Linux.
        let current_uid = unsafe { libc::geteuid() };

        Self {
            user_autostart_dir,
            system_autostart_dirs,
            user_systemd_dirs,
            system_systemd_dirs,
            cron_files,
            session_script_candidates,
            path_dirs,
            current_desktops,
            proc_root: PathBuf::from("/proc"),
            current_uid,
            sd_booted_override: None,
            user_systemd_active_override: None,
            mock_system_units_output: None,
            mock_user_units_output: None,
        }
    }

    fn is_sd_booted(&self) -> bool {
        self.sd_booted_override
            .unwrap_or_else(|| Path::new("/run/systemd/system").is_dir())
    }

    fn is_user_systemd_active(&self) -> bool {
        if let Some(ov) = self.user_systemd_active_override {
            return ov;
        }
        if !self.is_sd_booted() {
            return false;
        }
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(|rt| PathBuf::from(rt).join("systemd/private").exists())
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupActionRequest {
    SetXdgEnabled { desktop_id: String, enable: bool },
    RestoreXdgDefault { desktop_id: String },
    UndoXdgOverride(XdgUndoToken),
    SetSystemdUserEnabled { unit_name: String, enable: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdgUndoToken {
    pub user_override_path: PathBuf,
    pub previous_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ActionOutcome {
    pub success: bool,
    pub message: String,
    pub snapshot: StartupSnapshot,
    pub undo: Option<XdgUndoToken>,
}

#[derive(Debug, Clone)]
pub enum StartupWorkerEvent {
    Snapshot {
        epoch: u64,
        snapshot: StartupSnapshot,
    },
    ActionCompleted {
        epoch: u64,
        outcome: ActionOutcome,
    },
}

fn is_valid_cron_d_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.')
        || name.ends_with('~')
        || name.contains(".dpkg-")
        || name.contains(".ucf-")
        || name == "README"
    {
        return false;
    }
    path.is_file()
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_sensitive_key_name(key: &str) -> bool {
    let k = key
        .trim_start_matches('-')
        .trim_end_matches(':')
        .to_ascii_lowercase()
        .replace('_', "-");
    matches!(
        k.as_str(),
        "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "token"
            | "access-token"
            | "refresh-token"
            | "auth-token"
            | "api-key"
            | "apikey"
            | "gui-apikey"
            | "secret"
            | "secret-key"
            | "client-secret"
            | "private-key"
            | "bearer"
    ) || k.ends_with("-password")
        || k.ends_with("-passwd")
        || k.ends_with("-pass")
        || k.ends_with("-pwd")
        || k.ends_with("-token")
        || k.ends_with("-apikey")
        || k.ends_with("-api-key")
        || k.ends_with("-secret")
        || k.ends_with("-key")
}

fn split_shell_like_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == q {
                    quote = None;
                } else if q == '"' && ch == '\\' {
                    if let Some(escaped) = chars.next() {
                        cur.push(escaped);
                    }
                }
            }
            None => {
                if ch.is_whitespace() {
                    if in_tok {
                        tokens.push(std::mem::take(&mut cur));
                        in_tok = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    in_tok = true;
                    quote = Some(ch);
                    cur.push(ch);
                } else if ch == '\\' {
                    in_tok = true;
                    cur.push(ch);
                    if let Some(escaped) = chars.next() {
                        cur.push(escaped);
                    }
                } else {
                    in_tok = true;
                    cur.push(ch);
                }
            }
        }
    }
    if in_tok {
        tokens.push(cur);
    }
    tokens
}

fn redact_url_userinfo(tok: &str) -> String {
    let Some(scheme_sep) = tok.find("://") else {
        return tok.to_string();
    };
    let after_scheme = &tok[scheme_sep + 3..];
    let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return tok.to_string();
    };
    let userinfo = &authority[..at_pos];
    if !userinfo.contains(':') {
        return tok.to_string();
    }
    format!(
        "{}[REDACTED]@{}",
        &tok[..scheme_sep + 3],
        &after_scheme[at_pos + 1..]
    )
}

pub fn redact_sensitive_command(raw: &str) -> String {
    let tokens = split_shell_like_tokens(raw);
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for tok in tokens {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let unquoted = tok.trim_matches(|c: char| c == '"' || c == '\'');
        if let Some((lhs_raw, _rhs)) = unquoted.split_once('=') {
            let clean_lhs = lhs_raw.trim().trim_matches(|c: char| c == '"' || c == '\'');
            if !clean_lhs.is_empty() && is_sensitive_key_name(clean_lhs) {
                let prefix = tok.split_once('=').map(|(l, _)| l).unwrap_or(clean_lhs);
                let quote_suffix = if (tok.starts_with('"') && !prefix.starts_with('"'))
                    || (prefix.starts_with('"') && tok.ends_with('"'))
                {
                    if prefix.starts_with('"') {
                        "\""
                    } else {
                        ""
                    }
                } else {
                    ""
                };
                out.push(format!("{prefix}=[REDACTED]{quote_suffix}"));
                continue;
            }
        }
        if (unquoted.starts_with('-') && is_sensitive_key_name(unquoted))
            || unquoted.eq_ignore_ascii_case("bearer")
        {
            out.push(tok);
            redact_next = true;
            continue;
        }
        out.push(redact_url_userinfo(&tok));
    }

    out.join(" ")
}

pub fn read_source_preview(path: &Path) -> Result<String, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("Unable to inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular configuration file.",
            path.display()
        ));
    }
    let raw = read_bounded_utf8(path, MAX_SOURCE_PREVIEW_BYTES)
        .ok_or_else(|| format!("Unable to read configuration file {}.", path.display()))?;

    let mut sanitized = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            sanitized.push_str(line);
            sanitized.push('\n');
            continue;
        }
        if let Some(export_rest) = trimmed.strip_prefix("export ") {
            sanitized.push_str("export ");
            sanitized.push_str(&redact_sensitive_command(export_rest));
            sanitized.push('\n');
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key_clean = k.trim();
            if !key_clean.contains(char::is_whitespace) {
                if is_sensitive_key_name(key_clean) {
                    sanitized.push_str(&format!("{key_clean}=[REDACTED]\n"));
                } else if matches!(
                    key_clean,
                    "Exec" | "ExecStart" | "ExecStartPre" | "ExecStartPost" | "Environment"
                ) {
                    sanitized.push_str(&format!("{key_clean}={}\n", redact_sensitive_command(v)));
                } else {
                    sanitized.push_str(line);
                    sanitized.push('\n');
                }
                continue;
            }
        }
        sanitized.push_str(&redact_sensitive_command(line));
        sanitized.push('\n');
    }
    if meta.len() as usize > MAX_SOURCE_PREVIEW_BYTES {
        sanitized.push_str("\n# [Preview truncated at 16 KiB]\n");
    }
    Ok(sanitized)
}

#[derive(Default, Clone)]
struct DesktopFields {
    has_desktop_entry_header: bool,
    entry_type: Option<String>,
    name: Option<String>,
    localized_name_fallback: Option<String>,
    generic_name: Option<String>,
    comment: Option<String>,
    exec: Option<String>,
    try_exec: Option<String>,
    icon: Option<String>,
    hidden: Option<bool>,
    gnome_enabled: Option<bool>,
    mate_enabled: Option<bool>,
    kde_enabled: Option<bool>,
    only_show_in: Option<Vec<String>>,
    not_show_in: Option<Vec<String>>,
}

fn unescape_desktop_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_desktop_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn parse_semicolon_list(val: &str) -> Vec<String> {
    val.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn parse_desktop_fields(content: &str) -> DesktopFields {
    let mut fields = DesktopFields::default();
    let mut in_main_group = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            if section == "Desktop Entry" {
                fields.has_desktop_entry_header = true;
                in_main_group = true;
            } else {
                in_main_group = false;
            }
            continue;
        }
        if !in_main_group {
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = unescape_desktop_value(v_raw.trim());

        match key {
            "Type" => fields.entry_type = Some(val),
            "Name" => fields.name = Some(val),
            k if k.starts_with("Name[") && fields.localized_name_fallback.is_none() => {
                fields.localized_name_fallback = Some(val);
            }
            "GenericName" => fields.generic_name = Some(val),
            "Comment" => fields.comment = Some(val),
            "Exec" => fields.exec = Some(val),
            "TryExec" => fields.try_exec = Some(val),
            "Icon" => fields.icon = Some(val),
            "Hidden" => fields.hidden = parse_desktop_bool(&val),
            "X-GNOME-Autostart-enabled" => fields.gnome_enabled = parse_desktop_bool(&val),
            "X-MATE-Autostart-enabled" => fields.mate_enabled = parse_desktop_bool(&val),
            "X-KDE-autostart-enabled" => fields.kde_enabled = parse_desktop_bool(&val),
            "OnlyShowIn" => fields.only_show_in = Some(parse_semicolon_list(&val)),
            "NotShowIn" => fields.not_show_in = Some(parse_semicolon_list(&val)),
            _ => {}
        }
    }

    fields
}

fn merge_desktop_override(user: DesktopFields, vendor: Option<&DesktopFields>) -> DesktopFields {
    let Some(v) = vendor else {
        return user;
    };
    // Per FreeDesktop Autostart Spec: a full user `.desktop` file (defining its own `Exec=`) completely
    // replaces the shadowed vendor entry; only partial/minimal overrides (`user.exec.is_none()`, e.g.
    // `[Desktop Entry]\nHidden=true`) inherit display/execution fields from the vendor entry.
    if user.exec.is_some() {
        return user;
    }
    DesktopFields {
        has_desktop_entry_header: user.has_desktop_entry_header,
        entry_type: user.entry_type.or_else(|| v.entry_type.clone()),
        name: user.name.or_else(|| v.name.clone()),
        localized_name_fallback: user
            .localized_name_fallback
            .or_else(|| v.localized_name_fallback.clone()),
        generic_name: user.generic_name.or_else(|| v.generic_name.clone()),
        comment: user.comment.or_else(|| v.comment.clone()),
        exec: user.exec.or_else(|| v.exec.clone()),
        try_exec: user.try_exec.or_else(|| v.try_exec.clone()),
        icon: user.icon.or_else(|| v.icon.clone()),
        hidden: user.hidden.or(v.hidden),
        gnome_enabled: user.gnome_enabled.or(v.gnome_enabled),
        mate_enabled: user.mate_enabled.or(v.mate_enabled),
        kde_enabled: user.kde_enabled.or(v.kde_enabled),
        only_show_in: user.only_show_in.or_else(|| v.only_show_in.clone()),
        not_show_in: user.not_show_in.or_else(|| v.not_show_in.clone()),
    }
}

fn tokenize_desktop_exec(raw_exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw_exec.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(next_ch) = chars.next() {
                        current.push(next_ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some(_) => {}
            None => {
                if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    in_token = true;
                    quote = Some(ch);
                } else if ch == '\\' {
                    in_token = true;
                    if let Some(next_ch) = chars.next() {
                        current.push(next_ch);
                    }
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
        }
    }

    if in_token {
        tokens.push(current);
    }
    tokens
}

fn expand_exec_tokens(
    raw_exec: &str,
    entry_name: &str,
    icon: Option<&str>,
    source_path: &Path,
) -> (String, Option<String>) {
    let raw_tokens = tokenize_desktop_exec(raw_exec);
    let mut cleaned_tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());

    for tok in raw_tokens {
        if tok == "%i" {
            if let Some(ic) = icon.filter(|s| !s.is_empty()) {
                cleaned_tokens.push("--icon".to_string());
                cleaned_tokens.push(ic.to_string());
            }
            continue;
        }
        let mut expanded = String::with_capacity(tok.len());
        let mut had_field_code = false;
        let mut chars = tok.chars();
        while let Some(ch) = chars.next() {
            if ch == '%' {
                match chars.next() {
                    Some('%') => expanded.push('%'),
                    Some('c') => {
                        had_field_code = true;
                        expanded.push_str(entry_name);
                    }
                    Some('k') => {
                        had_field_code = true;
                        expanded.push_str(&source_path.to_string_lossy());
                    }
                    Some('f' | 'F' | 'u' | 'U' | 'd' | 'D' | 'n' | 'N' | 'i' | 'v' | 'm') => {
                        had_field_code = true;
                    }
                    Some(other) => {
                        expanded.push('%');
                        expanded.push(other);
                    }
                    None => expanded.push('%'),
                }
            } else {
                expanded.push(ch);
            }
        }
        if !expanded.is_empty() || !had_field_code {
            cleaned_tokens.push(expanded);
        }
    }

    // Identify primary executable (skipping leading KEY=VALUE env assignments)
    let primary_exec = cleaned_tokens
        .iter()
        .find(|t| !t.contains('=') || t.starts_with('/'))
        .cloned();

    let joined = redact_sensitive_command(&cleaned_tokens.join(" "));
    (joined, primary_exec)
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn check_try_exec_installed(try_exec: &str, path_dirs: &[PathBuf]) -> bool {
    let trimmed = try_exec.trim();
    if trimmed.is_empty() {
        return true;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() || trimmed.contains('/') {
        return is_executable_file(p);
    }
    path_dirs
        .iter()
        .any(|dir| is_executable_file(&dir.join(trimmed)))
}

fn is_generic_wrapper_binary(bin_name: &str) -> bool {
    matches!(
        bin_name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "fish"
            | "pwsh"
            | "env"
            | "nohup"
            | "nice"
            | "ionice"
            | "chrt"
            | "setsid"
            | "bwrap"
            | "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "php"
            | "lua"
            | "node"
            | "nodejs"
            | "java"
            | "dotnet"
            | "mono"
            | "wine"
            | "flatpak"
            | "snap"
            | "dbus-send"
            | "gdbus"
            | "qdbus"
            | "systemctl"
            | "xdg-open"
            | "gio"
            | "gtk-launch"
            | "true"
            | "false"
            | "sleep"
            | "echo"
    ) || bin_name.starts_with("python2.")
        || bin_name.starts_with("python3.")
        || bin_name.starts_with("perl5")
        || bin_name.starts_with("ruby")
        || bin_name.starts_with("php")
        || bin_name.starts_with("lua")
}

fn collect_user_process_executables(proc_root: &Path, target_uid: u32) -> HashMap<String, u32> {
    let mut by_basename: HashMap<String, u32> = HashMap::new();
    let Ok(rd) = fs::read_dir(proc_root) else {
        return by_basename;
    };

    for entry in rd.flatten() {
        let Some(pid_str) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let status_path = entry.path().join("status");
        let Some(status_txt) = read_bounded_utf8(&status_path, 8192) else {
            continue;
        };
        let uid_matches = status_txt.lines().any(|line| {
            line.strip_prefix("Uid:")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|u| u.parse::<u32>().ok())
                == Some(target_uid)
        });
        if !uid_matches {
            continue;
        }
        let cmd_path = entry.path().join("cmdline");
        let Ok(f) = File::open(&cmd_path) else {
            continue;
        };
        let mut cmd_buf = Vec::with_capacity(256);
        if f.take(4096).read_to_end(&mut cmd_buf).is_err() || cmd_buf.is_empty() {
            continue;
        }
        let args: Vec<String> = cmd_buf
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let Some(arg0) = args.first() else {
            continue;
        };
        let base0 = Path::new(arg0.as_str())
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(arg0.as_str())
            .trim();
        if base0.is_empty() {
            continue;
        }
        if !is_generic_wrapper_binary(base0) {
            by_basename.entry(base0.to_string()).or_insert(pid);
        } else if let Some(script_arg) = args
            .iter()
            .skip(1)
            .find(|a| !a.starts_with('-') && !a.contains('='))
        {
            let script_base = Path::new(script_arg.as_str())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(script_arg.as_str())
                .trim();
            if !script_base.is_empty() && !is_generic_wrapper_binary(script_base) {
                by_basename.entry(script_base.to_string()).or_insert(pid);
            }
        }
    }

    by_basename
}

fn deduplicate_dirs_by_inode(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        if let Ok(meta) = fs::metadata(dir) {
            if meta.is_dir() && seen.insert((meta.dev(), meta.ino())) {
                out.push(dir.clone());
            }
        }
    }
    out
}

fn validate_safe_desktop_id(desktop_id: &str) -> Result<(), String> {
    let trimmed = desktop_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || !trimmed.ends_with(".desktop")
        || trimmed == ".desktop"
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("..")
    {
        return Err(format!("Invalid desktop entry identifier '{desktop_id}'."));
    }
    if Path::new(trimmed).file_name() != Some(OsStr::new(trimmed)) {
        return Err(format!("Invalid desktop filename '{desktop_id}'."));
    }
    Ok(())
}

fn collect_xdg_autostart_entries(
    paths: &StartupDiscoveryPaths,
    user_procs: &HashMap<String, u32>,
) -> Vec<StartupEntry> {
    let mut vendor_map: HashMap<String, (PathBuf, DesktopFields)> = HashMap::new();
    for dir in deduplicate_dirs_by_inode(&paths.system_autostart_dirs) {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for path in files {
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if validate_safe_desktop_id(fname).is_err() {
                continue;
            }
            if let Some(raw) = read_bounded_utf8(&path, MAX_CONFIG_FILE_BYTES) {
                let parsed = parse_desktop_fields(&raw);
                if let Some((_, existing_fields)) = vendor_map.get_mut(fname) {
                    if existing_fields.exec.is_none() {
                        *existing_fields =
                            merge_desktop_override(existing_fields.clone(), Some(&parsed));
                    }
                } else {
                    vendor_map.insert(fname.to_string(), (path, parsed));
                }
            }
        }
    }

    let mut user_map: HashMap<String, (PathBuf, DesktopFields, bool)> = HashMap::new();
    if let Some(user_dir) = &paths.user_autostart_dir {
        if let Ok(rd) = fs::read_dir(user_dir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            for path in files {
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if validate_safe_desktop_id(fname).is_err() || user_map.contains_key(fname) {
                    continue;
                }
                let is_symlink = fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if let Some(raw) = read_bounded_utf8(&path, MAX_CONFIG_FILE_BYTES) {
                    user_map.insert(
                        fname.to_string(),
                        (path, parse_desktop_fields(&raw), is_symlink),
                    );
                }
            }
        }
    }

    let mut all_ids: Vec<String> = vendor_map.keys().chain(user_map.keys()).cloned().collect();
    all_ids.sort();
    all_ids.dedup();

    let mut out = Vec::with_capacity(all_ids.len());
    for desktop_id in all_ids {
        let vendor_entry = vendor_map.get(&desktop_id);
        let user_entry = user_map.remove(&desktop_id);

        let (scope, source_path, overridden_system_path, user_is_symlink, user_set_hidden, fields) =
            match (user_entry, vendor_entry) {
                (Some((u_path, u_fields, is_sym)), Some((v_path, v_fields))) => {
                    let u_hidden = u_fields.hidden == Some(true);
                    (
                        StartupScope::User,
                        u_path,
                        Some(v_path.clone()),
                        is_sym,
                        u_hidden,
                        merge_desktop_override(u_fields, Some(v_fields)),
                    )
                }
                (Some((u_path, u_fields, is_sym)), None) => {
                    let u_hidden = u_fields.hidden == Some(true);
                    (StartupScope::User, u_path, None, is_sym, u_hidden, u_fields)
                }
                (None, Some((v_path, v_fields))) => (
                    StartupScope::System,
                    v_path.clone(),
                    None,
                    false,
                    false,
                    v_fields.clone(),
                ),
                (None, None) => continue,
            };

        let display_name = fields
            .name
            .clone()
            .or_else(|| fields.localized_name_fallback.clone())
            .unwrap_or_else(|| desktop_id.trim_end_matches(".desktop").to_string());
        let description = fields
            .comment
            .clone()
            .or_else(|| fields.generic_name.clone());

        let valid_type = fields.entry_type.as_deref() == Some("Application");

        let (command_display, primary_bin) = match &fields.exec {
            Some(exec_raw) if !exec_raw.trim().is_empty() => {
                let (disp, bin) = expand_exec_tokens(
                    exec_raw,
                    &display_name,
                    fields.icon.as_deref(),
                    &source_path,
                );
                (Some(disp), bin)
            }
            _ => (None, None),
        };
        let raw_exec = fields.exec.as_deref().map(redact_sensitive_command);

        let mut env_or_tryexec_blocked: Option<String> = None;

        let (config_state, state_reason) = if !fields.has_desktop_entry_header
            || !valid_type
            || command_display.is_none()
        {
            (
                StartupConfigState::Invalid,
                "Malformed or incomplete [Desktop Entry] (missing header, Type=Application, or Exec command).".to_string(),
            )
        } else if fields.hidden == Some(true) {
            let origin = if user_set_hidden && overridden_system_path.is_some() {
                "user override (~/.config/autostart)"
            } else {
                "desktop entry"
            };
            (
                StartupConfigState::Disabled,
                format!("Disabled via Hidden=true in {origin}."),
            )
        } else if fields.gnome_enabled == Some(false) {
            (
                StartupConfigState::Disabled,
                "Disabled via X-GNOME-Autostart-enabled=false.".to_string(),
            )
        } else if fields.mate_enabled == Some(false) {
            (
                StartupConfigState::Disabled,
                "Disabled via X-MATE-Autostart-enabled=false.".to_string(),
            )
        } else if fields.kde_enabled == Some(false) {
            (
                StartupConfigState::Disabled,
                "Disabled via X-KDE-autostart-enabled=false.".to_string(),
            )
        } else if let Some(te) = fields
            .try_exec
            .as_deref()
            .filter(|te| !check_try_exec_installed(te, &paths.path_dirs))
        {
            let msg =
                format!("Inactive: TryExec binary '{te}' is not installed or not executable.");
            env_or_tryexec_blocked = Some(msg.clone());
            (StartupConfigState::Disabled, msg)
        } else if !paths.current_desktops.is_empty() {
            let only_list = fields.only_show_in.as_deref().unwrap_or(&[]);
            let not_list = fields.not_show_in.as_deref().unwrap_or(&[]);

            // Evaluate XDG_CURRENT_DESKTOP items in order per FreeDesktop Desktop Entry Spec
            let mut explicit_decision: Option<(bool, String)> = None;
            for cur in &paths.current_desktops {
                if not_list.iter().any(|n| n.eq_ignore_ascii_case(cur)) {
                    explicit_decision = Some((
                        false,
                        format!(
                            "Excluded in current desktop ({}); NotShowIn={}.",
                            paths.current_desktops.join(":"),
                            not_list.join(";")
                        ),
                    ));
                    break;
                }
                if only_list.iter().any(|o| o.eq_ignore_ascii_case(cur)) {
                    explicit_decision = Some((
                        true,
                        format!(
                            "Enabled for login session (matches OnlyShowIn={}).",
                            only_list.join(";")
                        ),
                    ));
                    break;
                }
            }

            match explicit_decision {
                Some((true, msg)) => (StartupConfigState::Enabled, msg),
                Some((false, msg)) => {
                    env_or_tryexec_blocked = Some(msg.clone());
                    (StartupConfigState::Disabled, msg)
                }
                None if !only_list.is_empty() => {
                    let msg = format!(
                        "Skipped in current desktop ({}); OnlyShowIn={}.",
                        paths.current_desktops.join(":"),
                        only_list.join(";")
                    );
                    env_or_tryexec_blocked = Some(msg.clone());
                    (StartupConfigState::Disabled, msg)
                }
                None => (
                    StartupConfigState::Enabled,
                    if overridden_system_path.is_some() {
                        "Enabled via user autostart override.".to_string()
                    } else {
                        "Enabled in XDG autostart configuration.".to_string()
                    },
                ),
            }
        } else if let Some(only) = fields.only_show_in.as_ref().filter(|l| !l.is_empty()) {
            (
                StartupConfigState::Enabled,
                format!(
                    "Configured as enabled (conditional on OnlyShowIn={}; active XDG_CURRENT_DESKTOP unset).",
                    only.join(";")
                ),
            )
        } else {
            (
                StartupConfigState::Enabled,
                "Enabled in XDG autostart configuration.".to_string(),
            )
        };

        let runtime_state = match primary_bin.as_deref() {
            Some(bin_raw) => {
                let base = Path::new(bin_raw)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(bin_raw);
                if base.is_empty() || is_generic_wrapper_binary(base) {
                    StartupRuntimeState::NotTracked
                } else if let Some(&pid) = user_procs.get(base) {
                    StartupRuntimeState::Running { pid: Some(pid) }
                } else {
                    StartupRuntimeState::Inactive
                }
            }
            None => StartupRuntimeState::NotTracked,
        };

        let eligibility = if config_state == StartupConfigState::Invalid {
            ActionEligibility::ReadOnly {
                reason: "Invalid desktop entry cannot be toggled automatically.".to_string(),
            }
        } else if user_is_symlink {
            ActionEligibility::ReadOnly {
                reason: "Read-only: user autostart entry is managed via a symbolic link."
                    .to_string(),
            }
        } else if let Some(block_reason) = env_or_tryexec_blocked {
            ActionEligibility::ReadOnly {
                reason: format!("Read-only ({block_reason})"),
            }
        } else if let Some(u_dir) = &paths.user_autostart_dir {
            ActionEligibility::XdgToggle {
                desktop_id: desktop_id.clone(),
                target_enable: config_state != StartupConfigState::Enabled,
                user_override_path: u_dir.join(&desktop_id),
            }
        } else {
            ActionEligibility::ReadOnly {
                reason: "User XDG autostart directory ($HOME/.config/autostart) is unavailable."
                    .to_string(),
            }
        };

        let source_readable = fs::metadata(&source_path)
            .map(|m| m.is_file())
            .unwrap_or(false);

        out.push(StartupEntry {
            id: format!("xdg:{desktop_id}"),
            desktop_or_unit_id: desktop_id,
            name: display_name,
            description,
            mechanism: StartupMechanism::XdgAutostart,
            scope,
            config_state,
            runtime_state,
            command_display,
            raw_exec,
            source_path,
            source_readable,
            overridden_system_path,
            state_reason,
            eligibility,
        });
    }

    out
}

#[derive(Default)]
struct ParsedUnitFile {
    description: Option<String>,
    exec_start: Option<String>,
    wanted_by: Vec<String>,
    required_by: Vec<String>,
    aliases: Vec<String>,
}

fn join_unit_continuations(content: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut acc = String::new();

    for raw in content.lines() {
        let trimmed_start = raw.trim_start();
        if acc.is_empty() && (trimmed_start.starts_with('#') || trimmed_start.starts_with(';')) {
            continue;
        }
        let trimmed_end = raw.trim_end();
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(without_slash.trim());
        } else if !acc.is_empty() {
            acc.push(' ');
            acc.push_str(raw.trim());
            logical.push(std::mem::take(&mut acc));
        } else {
            logical.push(raw.trim().to_string());
        }
    }
    if !acc.is_empty() {
        logical.push(acc);
    }
    logical
}

fn apply_unit_fragment(parsed: &mut ParsedUnitFile, content: &str) {
    let mut section = String::new();

    for line in join_unit_continuations(content) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match (section.as_str(), key) {
            ("Unit", "Description") => {
                if val.is_empty() {
                    parsed.description = None;
                } else {
                    parsed.description = Some(val.to_string());
                }
            }
            ("Service", "ExecStart") => {
                if val.is_empty() {
                    parsed.exec_start = None;
                } else if parsed.exec_start.is_none() {
                    let clean = val.trim_start_matches(['-', '@', '+', '!', ':']).trim();
                    if !clean.is_empty() {
                        parsed.exec_start = Some(clean.to_string());
                    }
                }
            }
            ("Install", "WantedBy") => {
                if val.is_empty() {
                    parsed.wanted_by.clear();
                } else {
                    for item in val.split_whitespace() {
                        parsed.wanted_by.push(item.to_string());
                    }
                }
            }
            ("Install", "RequiredBy") => {
                if val.is_empty() {
                    parsed.required_by.clear();
                } else {
                    for item in val.split_whitespace() {
                        parsed.required_by.push(item.to_string());
                    }
                }
            }
            ("Install", "Alias") => {
                if val.is_empty() {
                    parsed.aliases.clear();
                } else {
                    for item in val.split_whitespace() {
                        parsed.aliases.push(item.to_string());
                    }
                }
            }
            _ => {}
        }
    }
}

fn load_unit_with_dropins(
    base_path: &Path,
    unit_name: &str,
    dirs_high_to_low: &[PathBuf],
) -> ParsedUnitFile {
    let mut parsed = ParsedUnitFile::default();
    if let Some(base_txt) = read_bounded_utf8(base_path, MAX_CONFIG_FILE_BYTES) {
        apply_unit_fragment(&mut parsed, &base_txt);
    }
    let dropin_folder = format!("{unit_name}.d");
    // Apply drop-ins from lowest priority to highest priority so `/etc` overrides `/usr/lib`
    for dir in dirs_high_to_low.iter().rev() {
        let d_path = dir.join(&dropin_folder);
        let Ok(rd) = fs::read_dir(&d_path) else {
            continue;
        };
        let mut confs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension() == Some(OsStr::new("conf")))
            .collect();
        confs.sort();
        for conf in confs {
            if let Some(txt) = read_bounded_utf8(&conf, MAX_CONFIG_FILE_BYTES) {
                apply_unit_fragment(&mut parsed, &txt);
            }
        }
    }
    parsed
}

fn parse_systemctl_list_units(output: &str) -> HashMap<String, StartupRuntimeState> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let trimmed = line.trim_start_matches(|c: char| c == '●' || c == '*' || c.is_whitespace());
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(unit), Some(_load), Some(active), Some(sub)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let rt = match (active, sub) {
            ("active" | "reloading", "running") => StartupRuntimeState::Running { pid: None },
            ("active", "exited") => StartupRuntimeState::ActiveExited,
            ("failed", _) => StartupRuntimeState::Failed,
            _ => StartupRuntimeState::Inactive,
        };
        map.insert(unit.to_string(), rt);
    }
    map
}

fn query_live_systemctl_units(user_scope: bool) -> Option<String> {
    let mut cmd = Command::new("systemctl");
    if user_scope {
        cmd.arg("--user");
    }
    cmd.args([
        "list-units",
        "--type=service",
        "--all",
        "--no-pager",
        "--no-legend",
        "--plain",
    ]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn is_protected_user_unit(unit_name: &str) -> bool {
    matches!(
        unit_name,
        "dbus.service"
            | "dbus-broker.service"
            | "pipewire.service"
            | "pipewire-pulse.service"
            | "wireplumber.service"
            | "pulseaudio.service"
            | "at-spi-dbus-bus.service"
            | "gpg-agent.service"
            | "ssh-agent.service"
    ) || unit_name.starts_with("xdg-desktop-portal")
        || unit_name.starts_with("gnome-session")
        || unit_name.starts_with("plasma-")
        || unit_name.starts_with("systemd-")
}

fn validate_safe_systemd_unit(unit_name: &str) -> Result<(), String> {
    let trimmed = unit_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.starts_with('-')
        || !trimmed.ends_with(".service")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
    {
        return Err(format!("Invalid systemd service unit name '{unit_name}'."));
    }
    Ok(())
}

fn collect_systemd_scope_entries(
    scope: StartupScope,
    raw_dirs: &[PathBuf],
    sd_booted: bool,
    user_systemd_active: bool,
    runtime_map: Option<&HashMap<String, StartupRuntimeState>>,
) -> Vec<StartupEntry> {
    let dirs = deduplicate_dirs_by_inode(raw_dirs);

    // 1. Discover all `.wants/*.service` and `.requires/*.service` symlinks
    let mut wanted_in: HashMap<String, Vec<String>> = HashMap::new();
    let mut global_user_wanted: HashSet<String> = HashSet::new();
    let mut instantiated_templates: HashMap<String, (String, PathBuf)> = HashMap::new();

    for dir in &dirs {
        let dir_lossy = dir.to_string_lossy();
        let is_global_user_dir = scope == StartupScope::User
            && (dir_lossy.starts_with("/etc/")
                || dir_lossy.starts_with("/usr/")
                || dir_lossy.starts_with("/lib/")
                || dir_lossy.contains("/usr/lib/systemd/user")
                || dir_lossy.contains("/etc/systemd/user"));

        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for sub in rd.flatten() {
            let sub_path = sub.path();
            let Some(sub_name) = sub.file_name().to_str().map(String::from) else {
                continue;
            };
            if !(sub_name.ends_with(".wants") || sub_name.ends_with(".requires"))
                || !sub_path.is_dir()
            {
                continue;
            }
            let Ok(w_rd) = fs::read_dir(&sub_path) else {
                continue;
            };
            for link_ent in w_rd.flatten() {
                let Some(unit_link_name) = link_ent.file_name().to_str().map(String::from) else {
                    continue;
                };
                if !unit_link_name.ends_with(".service") {
                    continue;
                }
                let link_target = fs::read_link(link_ent.path()).ok();
                if link_target.as_deref() == Some(Path::new("/dev/null")) {
                    continue;
                }

                wanted_in
                    .entry(unit_link_name.clone())
                    .or_default()
                    .push(sub_name.clone());
                if is_global_user_dir {
                    global_user_wanted.insert(unit_link_name.clone());
                }

                if let Some(target) = link_target {
                    if let Some(t_base) = target.file_name().and_then(|n| n.to_str()) {
                        if t_base.ends_with(".service") && t_base != unit_link_name {
                            if t_base.ends_with("@.service") && unit_link_name.contains('@') {
                                instantiated_templates
                                    .entry(unit_link_name.clone())
                                    .or_insert_with(|| (t_base.to_string(), link_ent.path()));
                            } else {
                                wanted_in
                                    .entry(t_base.to_string())
                                    .or_default()
                                    .push(sub_name.clone());
                                if is_global_user_dir {
                                    global_user_wanted.insert(t_base.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Discover unit definitions in precedence order
    enum RawUnitEntry {
        Masked(PathBuf),
        File { path: PathBuf, dir: PathBuf },
    }

    let mut unit_defs: HashMap<String, RawUnitEntry> = HashMap::new();
    let mut template_files: HashMap<String, PathBuf> = HashMap::new();

    for dir in &dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();

        for path in entries {
            let Some(uname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !uname.ends_with(".service") {
                continue;
            }
            let Ok(sym_meta) = fs::symlink_metadata(&path) else {
                continue;
            };

            if sym_meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&path) {
                    if target == Path::new("/dev/null") {
                        unit_defs
                            .entry(uname.to_string())
                            .or_insert(RawUnitEntry::Masked(path));
                        continue;
                    }
                    // Skip alias symlinks (`dbus-org.bluez.service -> bluetooth.service`) ONLY when target exists in unit dirs
                    if let Some(t_name) = target.file_name().and_then(|n| n.to_str()) {
                        let target_in_dirs = dirs.iter().any(|d| d.join(t_name).exists());
                        if t_name.ends_with(".service") && t_name != uname && target_in_dirs {
                            if let Some(targets) = wanted_in.get(uname).cloned() {
                                wanted_in
                                    .entry(t_name.to_string())
                                    .or_default()
                                    .extend(targets);
                            }
                            if global_user_wanted.contains(uname) {
                                global_user_wanted.insert(t_name.to_string());
                            }
                            continue;
                        }
                    }
                }
            }

            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if meta.len() == 0 {
                unit_defs
                    .entry(uname.to_string())
                    .or_insert(RawUnitEntry::Masked(path));
                continue;
            }
            if uname.ends_with("@.service") {
                template_files.entry(uname.to_string()).or_insert(path);
                continue;
            }
            unit_defs
                .entry(uname.to_string())
                .or_insert_with(|| RawUnitEntry::File {
                    path,
                    dir: dir.clone(),
                });
        }
    }

    // Materialize instantiated templates (e.g. `getty@tty1.service` from `getty@.service`)
    for (inst_name, (tmpl_name, link_path)) in instantiated_templates {
        if unit_defs.contains_key(&inst_name) {
            continue;
        }
        if let Some(tmpl_path) = template_files.get(&tmpl_name) {
            unit_defs.insert(
                inst_name,
                RawUnitEntry::File {
                    path: tmpl_path.clone(),
                    dir: link_path.parent().unwrap_or(Path::new("")).to_path_buf(),
                },
            );
        }
    }

    let mut unit_names: Vec<String> = unit_defs.keys().cloned().collect();
    unit_names.sort();

    let scope_prefix = match scope {
        StartupScope::User => "systemd-user",
        StartupScope::System => "systemd-sys",
    };

    let mut out = Vec::with_capacity(unit_names.len());
    for unit_name in unit_names {
        let Some(def) = unit_defs.remove(&unit_name) else {
            continue;
        };

        let instance_arg = unit_name
            .strip_suffix(".service")
            .and_then(|stem| stem.split_once('@'))
            .map(|(_, inst)| inst.to_string());

        let (source_path, config_state, state_reason, description, raw_exec, installable) =
            match def {
                RawUnitEntry::Masked(p) => (
                    p,
                    StartupConfigState::Masked,
                    "Unit is masked (linked to /dev/null or empty override); cannot be started."
                        .to_string(),
                    None,
                    None,
                    false,
                ),
                RawUnitEntry::File { path, dir } => {
                    let parsed = load_unit_with_dropins(&path, &unit_name, &dirs);
                    let mut desc = parsed.description;
                    let mut exec = parsed.exec_start;
                    if let Some(inst) = &instance_arg {
                        if let Some(d) = &mut desc {
                            *d = d.replace("%I", inst).replace("%i", inst);
                        }
                        if let Some(ex) = &mut exec {
                            *ex = ex.replace("%I", inst).replace("%i", inst);
                        }
                    }

                    let dir_str = dir.to_string_lossy();
                    let is_generator = dir_str.contains("generator");
                    let is_transient_or_runtime = !is_generator
                        && (dir_str.contains("/transient")
                            || dir_str.contains("/run/systemd/")
                            || dir_str.contains("/run/user/"));
                    let has_install =
                        !parsed.wanted_by.is_empty() || !parsed.required_by.is_empty();

                    let mut matched_wants: Vec<String> =
                        wanted_in.get(&unit_name).cloned().unwrap_or_default();
                    for alias in &parsed.aliases {
                        if let Some(w) = wanted_in.get(alias) {
                            matched_wants.extend(w.iter().cloned());
                        }
                    }
                    matched_wants.sort();
                    matched_wants.dedup();

                    let (c_state, reason) = if is_generator {
                        (
                            StartupConfigState::Generated,
                            format!(
                                "Generated dynamically by systemd generator in {}.",
                                dir.display()
                            ),
                        )
                    } else if !matched_wants.is_empty() {
                        (
                            StartupConfigState::Enabled,
                            format!("Enabled via {}.", matched_wants.join(", ")),
                        )
                    } else if has_install {
                        let targets: Vec<&str> = parsed
                            .wanted_by
                            .iter()
                            .chain(parsed.required_by.iter())
                            .map(String::as_str)
                            .collect();
                        (
                            StartupConfigState::Disabled,
                            format!(
                                "Disabled at startup (installable for {}; not linked in target wants).",
                                targets.join(", ")
                            ),
                        )
                    } else if is_transient_or_runtime {
                        (
                            StartupConfigState::Transient,
                            format!("Transient runtime unit in {}.", dir.display()),
                        )
                    } else {
                        (
                            StartupConfigState::Static,
                            "Static unit (no [Install] WantedBy; started on demand by other units, sockets, or D-Bus)."
                                .to_string(),
                        )
                    };

                    (path, c_state, reason, desc, exec, has_install)
                }
            };

        let runtime_state = if !sd_booted {
            StartupRuntimeState::Unavailable
        } else if let Some(rmap) = runtime_map {
            rmap.get(&unit_name)
                .cloned()
                .unwrap_or(StartupRuntimeState::Inactive)
        } else {
            StartupRuntimeState::Unavailable
        };

        let redacted_exec = raw_exec.as_deref().map(redact_sensitive_command);
        let globally_wanted_user = global_user_wanted.contains(&unit_name);

        let eligibility = match (scope, config_state) {
            (StartupScope::System, _) => ActionEligibility::ReadOnly {
                reason: "Read-only: modifying system-wide systemd boot services requires administrator (root) privileges.".to_string(),
            },
            (StartupScope::User, StartupConfigState::Enabled | StartupConfigState::Disabled)
                if installable =>
            {
                if is_protected_user_unit(&unit_name) {
                    ActionEligibility::ReadOnly {
                        reason: "Protected core desktop session service — modification disabled for session safety.".to_string(),
                    }
                } else if globally_wanted_user && config_state == StartupConfigState::Enabled {
                    ActionEligibility::ReadOnly {
                        reason: "Read-only: enabled globally for all users via system user-unit configuration (/etc or /usr/lib).".to_string(),
                    }
                } else if !user_systemd_active {
                    ActionEligibility::ReadOnly {
                        reason: "Read-only: user systemd manager is not active in this session."
                            .to_string(),
                    }
                } else {
                    ActionEligibility::SystemdUserToggle {
                        unit_name: unit_name.clone(),
                        target_enable: config_state != StartupConfigState::Enabled,
                    }
                }
            }
            (StartupScope::User, _) => ActionEligibility::ReadOnly {
                reason: "Read-only: static, masked, or generated user units are controlled by dependencies or masks.".to_string(),
            },
        };

        let source_readable = fs::metadata(&source_path)
            .map(|m| m.is_file())
            .unwrap_or(false);

        out.push(StartupEntry {
            id: format!("{scope_prefix}:{unit_name}"),
            desktop_or_unit_id: unit_name.clone(),
            name: unit_name,
            description,
            mechanism: StartupMechanism::SystemdService,
            scope,
            config_state,
            runtime_state,
            command_display: redacted_exec.clone(),
            raw_exec: redacted_exec,
            source_path,
            source_readable,
            overridden_system_path: None,
            state_reason,
            eligibility,
        });
    }

    out
}

fn collect_cron_reboot_entries(paths: &StartupDiscoveryPaths) -> Vec<StartupEntry> {
    let mut out = Vec::new();
    for (scope, file_path) in &paths.cron_files {
        let Some(content) = read_bounded_utf8(file_path, MAX_CONFIG_FILE_BYTES) else {
            continue;
        };
        let is_system_crontab = *scope == StartupScope::System;
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(rest) = line.strip_prefix("@reboot") else {
                continue;
            };
            if !rest.starts_with(char::is_whitespace) {
                continue;
            }
            let trimmed_rest = rest.trim_start();
            if trimmed_rest.is_empty() {
                continue;
            }
            let (owner_note, cmd_raw) = if is_system_crontab {
                match trimmed_rest.split_once(char::is_whitespace) {
                    Some((user, cmd)) if !cmd.trim().is_empty() => (Some(user.trim()), cmd.trim()),
                    _ => continue,
                }
            } else {
                (None, trimmed_rest)
            };

            let redacted_cmd = redact_sensitive_command(cmd_raw);
            let first_tok = redacted_cmd.split_whitespace().next().unwrap_or("@reboot");
            let short_name = Path::new(first_tok)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(first_tok);
            let line_no = idx + 1;

            let desc = match owner_note {
                Some(u) => format!("Cron @reboot job (runs as '{u}', line {line_no})"),
                None => format!("Cron @reboot job (line {line_no})"),
            };

            out.push(StartupEntry {
                id: format!("cron:{}:{line_no}", file_path.display()),
                desktop_or_unit_id: format!(
                    "{}:{line_no}",
                    file_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("crontab")
                ),
                name: format!("{short_name} (@reboot)"),
                description: Some(desc),
                mechanism: StartupMechanism::CronReboot,
                scope: *scope,
                config_state: StartupConfigState::Enabled,
                runtime_state: StartupRuntimeState::NotTracked,
                command_display: Some(redacted_cmd.clone()),
                raw_exec: Some(redacted_cmd),
                source_path: file_path.clone(),
                source_readable: true,
                overridden_system_path: None,
                state_reason: format!(
                    "Scheduled via @reboot directive in {} (line {line_no}).",
                    file_path.display()
                ),
                eligibility: ActionEligibility::ReadOnly {
                    reason: "Read-only: cron @reboot schedules are inspected without modifying crontab files."
                        .to_string(),
                },
            });
        }
    }
    out
}

fn collect_session_script_entries(paths: &StartupDiscoveryPaths) -> Vec<StartupEntry> {
    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for (scope, path) in &paths.session_script_candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        // `/etc/rc.local` only runs on boot when the executable bit is set
        if *scope == StartupScope::System
            && path.file_name() == Some(OsStr::new("rc.local"))
            && (meta.permissions().mode() & 0o111) == 0
        {
            continue;
        }

        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("startup-script")
            .to_string();

        out.push(StartupEntry {
            id: format!("script:{}", path.display()),
            desktop_or_unit_id: fname.clone(),
            name: fname,
            description: Some(
                "Informational startup script (shell commands are not interpreted)".to_string(),
            ),
            mechanism: StartupMechanism::SessionScript,
            scope: *scope,
            config_state: StartupConfigState::Informational,
            runtime_state: StartupRuntimeState::NotTracked,
            command_display: Some(path.display().to_string()),
            raw_exec: None,
            source_path: path.clone(),
            source_readable: true,
            overridden_system_path: None,
            state_reason: format!(
                "Informational source at {}; arbitrary shell logic is intentionally not parsed or modified.",
                path.display()
            ),
            eligibility: ActionEligibility::ReadOnly {
                reason: "Informational shell startup script — use Inspect Source to review contents safely."
                    .to_string(),
            },
        });
    }

    out
}

pub fn collect_startup_snapshot(paths: &StartupDiscoveryPaths) -> StartupSnapshot {
    let sd_booted = paths.is_sd_booted();
    let user_systemd_active = paths.is_user_systemd_active();
    let user_procs = collect_user_process_executables(&paths.proc_root, paths.current_uid);

    let sys_rt_map = if sd_booted {
        paths
            .mock_system_units_output
            .clone()
            .or_else(|| query_live_systemctl_units(false))
            .map(|s| parse_systemctl_list_units(&s))
    } else {
        None
    };

    let usr_rt_map = if sd_booted && user_systemd_active {
        paths
            .mock_user_units_output
            .clone()
            .or_else(|| query_live_systemctl_units(true))
            .map(|s| parse_systemctl_list_units(&s))
    } else {
        None
    };

    let mut entries = collect_xdg_autostart_entries(paths, &user_procs);
    entries.extend(collect_systemd_scope_entries(
        StartupScope::User,
        &paths.user_systemd_dirs,
        sd_booted,
        user_systemd_active,
        usr_rt_map.as_ref(),
    ));
    entries.extend(collect_systemd_scope_entries(
        StartupScope::System,
        &paths.system_systemd_dirs,
        sd_booted,
        user_systemd_active,
        sys_rt_map.as_ref(),
    ));
    entries.extend(collect_cron_reboot_entries(paths));
    entries.extend(collect_session_script_entries(paths));

    // Default canonical order: XDG Autostart first, then User systemd, System systemd, Cron, Scripts, alphabetical by name
    entries.sort_by(|a, b| {
        mechanism_default_rank(a)
            .cmp(&mechanism_default_rank(b))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut counts = StartupSummaryCounts {
        total: entries.len(),
        ..StartupSummaryCounts::default()
    };
    for e in &entries {
        match e.scope {
            StartupScope::User => counts.user_count += 1,
            StartupScope::System => counts.system_count += 1,
        }
        match e.config_state {
            StartupConfigState::Enabled | StartupConfigState::Generated => counts.enabled += 1,
            StartupConfigState::Disabled => counts.disabled += 1,
            StartupConfigState::Static | StartupConfigState::Masked => {
                counts.static_or_masked += 1;
            }
            StartupConfigState::Transient
            | StartupConfigState::Informational
            | StartupConfigState::Invalid => {}
        }
        if matches!(e.runtime_state, StartupRuntimeState::Running { .. }) {
            counts.running_now += 1;
        }
    }

    StartupSnapshot {
        sampled_time_hms: current_time_hms(),
        systemd_booted: sd_booted,
        counts,
        entries,
    }
}

fn mechanism_default_rank(e: &StartupEntry) -> u8 {
    match (e.mechanism, e.scope) {
        (StartupMechanism::XdgAutostart, StartupScope::User) => 0,
        (StartupMechanism::XdgAutostart, StartupScope::System) => 1,
        (StartupMechanism::SystemdService, StartupScope::User) => 2,
        (StartupMechanism::CronReboot, _) => 3,
        (StartupMechanism::SessionScript, _) => 4,
        (StartupMechanism::SystemdService, StartupScope::System) => 5,
    }
}

pub fn query_startup_entries(entries: &[StartupEntry], query: &StartupQuery) -> Vec<usize> {
    let needle = query.search.trim().to_ascii_lowercase();

    let mut indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let scope_ok = match query.scope {
                ScopeFilter::All => true,
                ScopeFilter::User => e.scope == StartupScope::User,
                ScopeFilter::System => e.scope == StartupScope::System,
            };
            if !scope_ok {
                return false;
            }

            let mech_ok = match query.mechanism {
                MechanismFilter::All => true,
                MechanismFilter::XdgAutostart => e.mechanism == StartupMechanism::XdgAutostart,
                MechanismFilter::SystemdService => e.mechanism == StartupMechanism::SystemdService,
                MechanismFilter::Other => matches!(
                    e.mechanism,
                    StartupMechanism::CronReboot | StartupMechanism::SessionScript
                ),
            };
            if !mech_ok {
                return false;
            }

            let state_ok = match query.state {
                StateFilter::All => true,
                StateFilter::Enabled => {
                    matches!(
                        e.config_state,
                        StartupConfigState::Enabled | StartupConfigState::Generated
                    )
                }
                StateFilter::Disabled => e.config_state == StartupConfigState::Disabled,
            };
            if !state_ok {
                return false;
            }

            if needle.is_empty() {
                return true;
            }

            e.name.to_ascii_lowercase().contains(&needle)
                || e.desktop_or_unit_id.to_ascii_lowercase().contains(&needle)
                || e.description
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains(&needle))
                    .unwrap_or(false)
                || e.command_display
                    .as_deref()
                    .map(|c| d_contains(&c.to_ascii_lowercase(), &needle))
                    .unwrap_or(false)
                || e.source_path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&needle)
        })
        .map(|(idx, _)| idx)
        .collect();

    indices.sort_by(|&ia, &ib| {
        let a = &entries[ia];
        let b = &entries[ib];
        let ord = match query.sort_by {
            StartupSortKey::Name => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.id.cmp(&b.id)),
            StartupSortKey::State => a
                .config_state
                .sort_rank()
                .cmp(&b.config_state.sort_rank())
                .then_with(|| mechanism_default_rank(a).cmp(&mechanism_default_rank(b)))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
        };
        if query.ascending {
            ord
        } else {
            ord.reverse()
        }
    });

    indices
}

#[inline]
fn d_contains(haystack: &str, needle: &str) -> bool {
    haystack.contains(needle)
}

fn rewrite_desktop_entry_enabled(base_content: &str, enable: bool) -> String {
    let target_hidden = if enable { "false" } else { "true" };
    let target_de_enabled = if enable { "true" } else { "false" };

    let mut out = String::with_capacity(base_content.len() + 64);
    let mut in_main = false;
    let mut saw_main = false;
    let mut wrote_hidden = false;
    let mut wrote_gnome = false;
    let mut wrote_mate = false;
    let mut wrote_kde = false;

    for line in base_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_main && !wrote_hidden {
                out.push_str(&format!("Hidden={target_hidden}\n"));
                wrote_hidden = true;
            }
            in_main = trimmed == "[Desktop Entry]";
            if in_main {
                saw_main = true;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }

        if in_main {
            if let Some((k, _)) = trimmed.split_once('=') {
                match k.trim() {
                    "Hidden" => {
                        if !wrote_hidden {
                            out.push_str(&format!("Hidden={target_hidden}\n"));
                            wrote_hidden = true;
                        }
                        continue;
                    }
                    "X-GNOME-Autostart-enabled" => {
                        if !wrote_gnome {
                            out.push_str(&format!(
                                "X-GNOME-Autostart-enabled={target_de_enabled}\n"
                            ));
                            wrote_gnome = true;
                        }
                        continue;
                    }
                    "X-MATE-Autostart-enabled" => {
                        if !wrote_mate {
                            out.push_str(&format!(
                                "X-MATE-Autostart-enabled={target_de_enabled}\n"
                            ));
                            wrote_mate = true;
                        }
                        continue;
                    }
                    "X-KDE-autostart-enabled" => {
                        if !wrote_kde {
                            out.push_str(&format!("X-KDE-autostart-enabled={target_de_enabled}\n"));
                            wrote_kde = true;
                        }
                        continue;
                    }
                    _ => {}
                }
            }
        }

        out.push_str(line);
        out.push('\n');
    }

    if !saw_main {
        out.push_str("[Desktop Entry]\n");
        out.push_str(&format!("Hidden={target_hidden}\n"));
    } else if in_main && !wrote_hidden {
        out.push_str(&format!("Hidden={target_hidden}\n"));
    }

    out
}

fn strip_trailing_slashes_startup(raw: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = raw.as_os_str().as_bytes();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    PathBuf::from(OsStr::from_bytes(bytes))
}

struct StartupOwnedFd(libc::c_int);
impl Drop for StartupOwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

fn ensure_safe_autostart_parent(parent: &Path, create_if_missing: bool) -> Result<(), String> {
    let clean_parent = strip_trailing_slashes_startup(parent);
    let parent = clean_parent.as_path();
    if let Some(grandparent) = parent.parent() {
        let clean_gp = strip_trailing_slashes_startup(grandparent);
        if let Ok(gp_sym) = fs::symlink_metadata(&clean_gp) {
            if gp_sym.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to modify autostart files under symlinked parent {}.",
                    clean_gp.display()
                ));
            }
        }
    }

    match fs::symlink_metadata(parent) {
        Ok(sym) => {
            if sym.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to write into symlinked autostart directory {}.",
                    parent.display()
                ));
            }
            if !sym.file_type().is_dir() {
                return Err(format!(
                    "Autostart directory path {} is not a regular directory.",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if create_if_missing {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("Failed to create {}: {err}", parent.display()))?;
                let sym = fs::symlink_metadata(parent)
                    .map_err(|err| format!("Failed to verify {}: {err}", parent.display()))?;
                if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
                    return Err(format!(
                        "Autostart directory {} failed safety verification after creation.",
                        parent.display()
                    ));
                }
            }
        }
        Err(e) => {
            return Err(format!("Failed to inspect {}: {e}", parent.display()));
        }
    }
    Ok(())
}

fn read_regular_override_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let clean_path = strip_trailing_slashes_startup(path);
    let path = clean_path.as_path();
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid NUL in autostart path {}.", path.display()))?;

    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(code) if code == libc::ENOENT => Ok(None),
            Some(code) if code == libc::ELOOP => Err(format!(
                "Refusing to modify symlinked autostart file {}.",
                path.display()
            )),
            _ => Err(format!("Failed to open {}: {err}", path.display())),
        };
    }

    let f = unsafe { File::from_raw_fd(fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("Failed to stat {}: {err}", path.display()));
    }
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "Refusing to read non-regular autostart file {}.",
            path.display()
        ));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if file_len > MAX_CONFIG_FILE_BYTES as u64 {
        return Err(format!(
            "Refusing to modify oversized autostart file {} ({file_len} bytes).",
            path.display()
        ));
    }

    let mut buf = Vec::with_capacity((file_len as usize).min(65_536));
    f.take((MAX_CONFIG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    if buf.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "Refusing to modify oversized autostart file {}.",
            path.display()
        ));
    }
    Ok(Some(buf))
}

fn atomic_write_bytes(target_path: &Path, data: &[u8]) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let clean_target = strip_trailing_slashes_startup(target_path);
    let target_path = clean_target.as_path();
    let parent = target_path
        .parent()
        .ok_or_else(|| format!("Invalid target path {}.", target_path.display()))?;
    let leaf = target_path
        .file_name()
        .ok_or_else(|| format!("Invalid target filename {}.", target_path.display()))?;

    ensure_safe_autostart_parent(parent, true)?;

    let clean_parent = strip_trailing_slashes_startup(parent);
    let parent_c = CString::new(clean_parent.as_os_str().as_bytes())
        .map_err(|_| "Invalid NUL in autostart parent directory.".to_string())?;
    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| "Invalid NUL in autostart filename.".to_string())?;

    let raw_dir_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_dir_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "Refusing to open autostart directory {} safely: {err}",
            clean_parent.display()
        ));
    }
    let dir_fd = StartupOwnedFd(raw_dir_fd);

    let mut existing_st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        libc::fstatat(
            dir_fd.0,
            leaf_c.as_ptr(),
            existing_st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        let st = unsafe { existing_st.assume_init() };
        let fmt = st.st_mode & libc::S_IFMT;
        if fmt == libc::S_IFLNK {
            return Err(format!(
                "Refusing to overwrite symlinked autostart file {}.",
                target_path.display()
            ));
        }
        if fmt != libc::S_IFREG {
            return Err(format!(
                "Refusing to overwrite non-regular file {}.",
                target_path.display()
            ));
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".banyux-startup-{}-{seq}.tmp", std::process::id());
    let tmp_c =
        CString::new(tmp_name.as_bytes()).map_err(|_| "Invalid temporary filename.".to_string())?;

    let raw_tmp_fd = unsafe {
        libc::openat(
            dir_fd.0,
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if raw_tmp_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "Failed to create temporary file in {}: {err}",
            clean_parent.display()
        ));
    }
    let mut tmp_file = unsafe { File::from_raw_fd(raw_tmp_fd) };

    let write_res = (|| -> Result<(), String> {
        tmp_file
            .write_all(data)
            .map_err(|e| format!("Failed to write {tmp_name}: {e}"))?;
        let _ = tmp_file.set_permissions(fs::Permissions::from_mode(0o644));
        tmp_file
            .sync_all()
            .map_err(|e| format!("Failed to flush {tmp_name}: {e}"))?;
        drop(tmp_file);
        if unsafe { libc::renameat(dir_fd.0, tmp_c.as_ptr(), dir_fd.0, leaf_c.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "Failed to replace {} atomically: {err}",
                target_path.display()
            ));
        }
        Ok(())
    })();

    if write_res.is_err() {
        unsafe {
            let _ = libc::unlinkat(dir_fd.0, tmp_c.as_ptr(), 0);
        }
    }
    write_res
}

pub fn rollback_xdg_undo(undo: &XdgUndoToken) -> Result<(), String> {
    let clean_override = strip_trailing_slashes_startup(&undo.user_override_path);
    let override_path = clean_override.as_path();
    let parent = override_path
        .parent()
        .ok_or_else(|| format!("Invalid override path {}.", override_path.display()))?;
    ensure_safe_autostart_parent(parent, undo.previous_bytes.is_some())?;

    if let Ok(sym) = fs::symlink_metadata(override_path) {
        if sym.file_type().is_symlink() {
            return Err(format!(
                "Refusing to modify symlinked autostart file {}.",
                override_path.display()
            ));
        }
        if !sym.file_type().is_file() {
            return Err(format!(
                "Refusing to modify non-regular file {}.",
                override_path.display()
            ));
        }
    }

    match &undo.previous_bytes {
        Some(bytes) => atomic_write_bytes(override_path, bytes),
        None => {
            if fs::symlink_metadata(override_path).is_ok() {
                fs::remove_file(override_path).map_err(|e| {
                    format!(
                        "Failed to remove newly created override {}: {e}",
                        override_path.display()
                    )
                })?;
            }
            Ok(())
        }
    }
}

pub fn execute_startup_action(
    paths: &StartupDiscoveryPaths,
    req: &StartupActionRequest,
) -> Result<Option<XdgUndoToken>, String> {
    match req {
        StartupActionRequest::SetXdgEnabled { desktop_id, enable } => {
            validate_safe_desktop_id(desktop_id)?;
            let raw_user_dir = paths.user_autostart_dir.as_ref().ok_or_else(|| {
                "User XDG autostart directory ($HOME/.config/autostart) is not configured."
                    .to_string()
            })?;
            let user_dir = strip_trailing_slashes_startup(raw_user_dir);
            ensure_safe_autostart_parent(&user_dir, true)?;
            let user_path = user_dir.join(desktop_id);

            let previous_bytes = read_regular_override_bytes(&user_path)?;

            let vendor_source = paths
                .system_autostart_dirs
                .iter()
                .map(|d| d.join(desktop_id))
                .find(|p| p.is_file());

            let base_text = if let Some(prev) = &previous_bytes {
                String::from_utf8_lossy(prev).into_owned()
            } else if let Some(vp) = &vendor_source {
                read_bounded_utf8(vp, MAX_CONFIG_FILE_BYTES)
                    .ok_or_else(|| format!("Failed to read vendor entry {}.", vp.display()))?
            } else {
                return Err(format!(
                    "Desktop entry '{desktop_id}' was not found in user or system autostart directories."
                ));
            };

            let updated = rewrite_desktop_entry_enabled(&base_text, *enable);
            let undo = XdgUndoToken {
                user_override_path: user_path.clone(),
                previous_bytes,
            };

            atomic_write_bytes(&user_path, updated.as_bytes())?;

            // Post-write on-disk effective state verification with automatic rollback on mismatch
            let expected_state = if *enable {
                StartupConfigState::Enabled
            } else {
                StartupConfigState::Disabled
            };
            let resolved_entries = collect_xdg_autostart_entries(paths, &HashMap::new());
            let resolved = resolved_entries
                .iter()
                .find(|e| e.desktop_or_unit_id == *desktop_id);
            if resolved.map(|e| e.config_state) != Some(expected_state) {
                let _ = rollback_xdg_undo(&undo);
                let detail = resolved
                    .map(|e| e.state_reason.as_str())
                    .unwrap_or("unexpected effective configuration state");
                return Err(format!(
                    "Effective state did not change ({detail}); original configuration was restored."
                ));
            }

            Ok(Some(undo))
        }
        StartupActionRequest::RestoreXdgDefault { desktop_id } => {
            validate_safe_desktop_id(desktop_id)?;
            let raw_user_dir = paths.user_autostart_dir.as_ref().ok_or_else(|| {
                "User XDG autostart directory ($HOME/.config/autostart) is not configured."
                    .to_string()
            })?;
            let user_dir = strip_trailing_slashes_startup(raw_user_dir);
            ensure_safe_autostart_parent(&user_dir, false)?;
            let user_path = user_dir.join(desktop_id);

            let Some(prev) = read_regular_override_bytes(&user_path)? else {
                return Err(format!(
                    "No user override exists at {} to remove.",
                    user_path.display()
                ));
            };
            let has_vendor = paths
                .system_autostart_dirs
                .iter()
                .any(|d| d.join(desktop_id).is_file());
            if !has_vendor {
                return Err(format!(
                    "Refusing to remove standalone user entry '{}' without a system vendor fallback.",
                    user_path.display()
                ));
            }

            fs::remove_file(&user_path).map_err(|e| {
                format!(
                    "Failed to remove user override {}: {e}",
                    user_path.display()
                )
            })?;

            let undo = XdgUndoToken {
                user_override_path: user_path,
                previous_bytes: Some(prev),
            };

            let resolved_entries = collect_xdg_autostart_entries(paths, &HashMap::new());
            if !resolved_entries
                .iter()
                .any(|e| e.desktop_or_unit_id == *desktop_id && e.overridden_system_path.is_none())
            {
                let _ = rollback_xdg_undo(&undo);
                return Err(
                    "Post-restore verification failed to resolve vendor entry; user override was restored."
                        .to_string(),
                );
            }

            Ok(Some(undo))
        }
        StartupActionRequest::UndoXdgOverride(undo) => {
            rollback_xdg_undo(undo)?;
            Ok(None)
        }
        StartupActionRequest::SetSystemdUserEnabled { unit_name, enable } => {
            validate_safe_systemd_unit(unit_name)?;
            if is_protected_user_unit(unit_name) {
                return Err(format!(
                    "Refusing to modify protected desktop session unit '{unit_name}'."
                ));
            }
            if !paths.is_user_systemd_active() {
                return Err("User systemd manager is not active in this session.".to_string());
            }
            let precheck = collect_systemd_scope_entries(
                StartupScope::User,
                &paths.user_systemd_dirs,
                paths.is_sd_booted(),
                true,
                None,
            );
            if let Some(existing) = precheck.iter().find(|e| e.desktop_or_unit_id == *unit_name) {
                if let ActionEligibility::ReadOnly { reason } = &existing.eligibility {
                    return Err(format!(
                        "Refusing to modify read-only user unit '{unit_name}': {reason}"
                    ));
                }
            }
            let subcmd = if *enable { "enable" } else { "disable" };
            let out = Command::new("systemctl")
                .args(["--user", subcmd, "--", unit_name])
                .output()
                .map_err(|e| format!("Failed to invoke systemctl --user: {e}"))?;
            if !out.status.success() {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if err_txt.is_empty() {
                    format!(
                        "systemctl --user {subcmd} {unit_name} failed with {}",
                        out.status
                    )
                } else {
                    format!("systemctl --user {subcmd} failed: {err_txt}")
                });
            }

            let expected_state = if *enable {
                StartupConfigState::Enabled
            } else {
                StartupConfigState::Disabled
            };
            let verified = collect_systemd_scope_entries(
                StartupScope::User,
                &paths.user_systemd_dirs,
                paths.is_sd_booted(),
                true,
                None,
            );
            if let Some(u_entry) = verified.iter().find(|e| e.desktop_or_unit_id == *unit_name) {
                if u_entry.config_state != expected_state {
                    let inv_subcmd = if *enable { "disable" } else { "enable" };
                    let _ = Command::new("systemctl")
                        .args(["--user", inv_subcmd, "--", unit_name])
                        .output();
                    return Err(format!(
                        "Effective state for '{unit_name}' remained {} ({}).",
                        u_entry.config_state.label(),
                        u_entry.state_reason
                    ));
                }
            }

            Ok(None)
        }
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reap_finished_handles(handles: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < handles.len() {
        if handles[i].is_finished() {
            let h = handles.swap_remove(i);
            let _ = h.join();
        } else {
            i += 1;
        }
    }
}

pub struct StartupWorker {
    next_epoch: AtomicU64,
    snapshot_epoch: Arc<AtomicU64>,
    action_epoch: Arc<AtomicU64>,
    job_mutex: Arc<Mutex<()>>,
    in_flight_jobs: Arc<AtomicUsize>,
    in_flight_actions: Arc<AtomicUsize>,
    on_event: Arc<dyn Fn(StartupWorkerEvent) + Send + Sync>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl StartupWorker {
    pub fn new<F>(on_event: F) -> Self
    where
        F: Fn(StartupWorkerEvent) + Send + Sync + 'static,
    {
        Self {
            next_epoch: AtomicU64::new(1),
            snapshot_epoch: Arc::new(AtomicU64::new(0)),
            action_epoch: Arc::new(AtomicU64::new(0)),
            job_mutex: Arc::new(Mutex::new(())),
            in_flight_jobs: Arc::new(AtomicUsize::new(0)),
            in_flight_actions: Arc::new(AtomicUsize::new(0)),
            on_event: Arc::new(on_event),
            handles: Mutex::new(Vec::new()),
        }
    }

    pub fn request_refresh(&self) -> u64 {
        self.request_refresh_with_paths(StartupDiscoveryPaths::live_default())
    }

    pub fn request_refresh_with_paths(&self, paths: StartupDiscoveryPaths) -> u64 {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard);

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.snapshot_epoch.store(ep, Ordering::SeqCst);

        let snap_ep = self.snapshot_epoch.clone();
        let job_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let job_guard = InFlightGuard(self.in_flight_jobs.clone());

        match thread::Builder::new()
            .name("banyux-startup".to_string())
            .spawn(move || {
                let snap_opt = {
                    let _g = job_guard;
                    let _serial = job_lock.lock().unwrap_or_else(|e| e.into_inner());
                    if snap_ep.load(Ordering::SeqCst) != ep {
                        return;
                    }
                    let snap = collect_startup_snapshot(&paths);
                    if snap_ep.load(Ordering::SeqCst) == ep {
                        Some(snap)
                    } else {
                        None
                    }
                };
                if let Some(snap) = snap_opt {
                    cb(StartupWorkerEvent::Snapshot {
                        epoch: ep,
                        snapshot: snap,
                    });
                }
            }) {
            Ok(handle) => {
                guard.push(handle);
                ep
            }
            Err(_) => {
                let _ =
                    self.snapshot_epoch
                        .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn request_action(&self, req: StartupActionRequest) -> u64 {
        self.request_action_with_paths(StartupDiscoveryPaths::live_default(), req)
    }

    pub fn request_action_with_paths(
        &self,
        paths: StartupDiscoveryPaths,
        req: StartupActionRequest,
    ) -> u64 {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard);

        if self.in_flight_actions.load(Ordering::SeqCst) > 0 {
            return 0;
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.action_epoch.store(ep, Ordering::SeqCst);

        let act_ep = self.action_epoch.clone();
        let job_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let job_guard = InFlightGuard(self.in_flight_jobs.clone());
        self.in_flight_actions.fetch_add(1, Ordering::SeqCst);
        let action_guard = InFlightGuard(self.in_flight_actions.clone());

        match thread::Builder::new()
            .name("banyux-startup".to_string())
            .spawn(move || {
                let outcome_opt = {
                    let _g = job_guard;
                    let _ag = action_guard;
                    let _serial = job_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let (success, message, undo) = match execute_startup_action(&paths, &req) {
                        Ok(undo_tok) => {
                            let msg = match &req {
                                StartupActionRequest::SetXdgEnabled {
                                    desktop_id,
                                    enable: true,
                                } => format!("Enabled '{desktop_id}' in ~/.config/autostart."),
                                StartupActionRequest::SetXdgEnabled {
                                    desktop_id,
                                    enable: false,
                                } => format!(
                                    "Disabled '{desktop_id}' via ~/.config/autostart override."
                                ),
                                StartupActionRequest::RestoreXdgDefault { desktop_id } => {
                                    format!("Restored system vendor default for '{desktop_id}'.")
                                }
                                StartupActionRequest::UndoXdgOverride(u) => format!(
                                    "Reverted last change to {}.",
                                    u.user_override_path.display()
                                ),
                                StartupActionRequest::SetSystemdUserEnabled {
                                    unit_name,
                                    enable: true,
                                } => format!("Enabled user service '{unit_name}'."),
                                StartupActionRequest::SetSystemdUserEnabled {
                                    unit_name,
                                    enable: false,
                                } => format!("Disabled user service '{unit_name}'."),
                            };
                            (true, msg, undo_tok)
                        }
                        Err(err) => {
                            let preserved_undo = match req {
                                StartupActionRequest::UndoXdgOverride(u) => Some(u),
                                _ => None,
                            };
                            (false, err, preserved_undo)
                        }
                    };
                    let snapshot = collect_startup_snapshot(&paths);
                    if act_ep.load(Ordering::SeqCst) == ep {
                        Some(ActionOutcome {
                            success,
                            message,
                            snapshot,
                            undo,
                        })
                    } else {
                        None
                    }
                };
                if let Some(outcome) = outcome_opt {
                    cb(StartupWorkerEvent::ActionCompleted { epoch: ep, outcome });
                }
            }) {
            Ok(handle) => {
                guard.push(handle);
                ep
            }
            Err(_) => {
                let _ =
                    self.action_epoch
                        .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn cancel_pending(&self) {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        self.snapshot_epoch.store(0, Ordering::SeqCst);
        reap_finished_handles(&mut guard);
    }

    pub fn shutdown(&self) {
        let handles = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            self.snapshot_epoch.store(0, Ordering::SeqCst);
            self.action_epoch.store(0, Ordering::SeqCst);
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }

    pub fn active_epoch(&self) -> u64 {
        self.snapshot_epoch.load(Ordering::SeqCst)
    }

    pub fn active_action_epoch(&self) -> u64 {
        self.action_epoch.load(Ordering::SeqCst)
    }

    pub fn has_action_in_flight(&self) -> bool {
        self.action_epoch.load(Ordering::SeqCst) != 0
            && self.in_flight_actions.load(Ordering::SeqCst) > 0
    }

    pub fn is_worker_spawned(&self) -> bool {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard);
        (self.snapshot_epoch.load(Ordering::SeqCst) != 0
            || self.action_epoch.load(Ordering::SeqCst) != 0)
            && self.in_flight_jobs.load(Ordering::SeqCst) > 0
    }
}

impl Drop for StartupWorker {
    fn drop(&mut self) {
        let handles = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            self.snapshot_epoch.store(0, Ordering::SeqCst);
            self.action_epoch.store(0, Ordering::SeqCst);
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct TempFixture {
        root: PathBuf,
        paths: StartupDiscoveryPaths,
    }

    impl TempFixture {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("banyux_stage6_{tag}_{}_{id}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let user_auto = root.join("home/.config/autostart");
            let sys_auto_1 = root.join("etc/xdg/autostart");
            let sys_auto_2 = root.join("usr/share/gnome/autostart");
            let user_sysd_cfg = root.join("home/.config/systemd/user");
            let user_sysd_lib = root.join("usr/lib/systemd/user");
            let sys_sysd_etc = root.join("etc/systemd/system");
            let sys_sysd_gen = root.join("run/systemd/generator");
            let sys_sysd_lib = root.join("usr/lib/systemd/system");
            let bin_dir = root.join("usr/bin");
            let proc_dir = root.join("proc");

            for d in [
                &user_auto,
                &sys_auto_1,
                &sys_auto_2,
                &user_sysd_cfg,
                &user_sysd_lib,
                &sys_sysd_etc,
                &sys_sysd_gen,
                &sys_sysd_lib,
                &bin_dir,
                &proc_dir,
            ] {
                fs::create_dir_all(d).unwrap();
            }

            let crontab = root.join("etc/crontab");
            fs::create_dir_all(crontab.parent().unwrap()).unwrap();
            let xprofile = root.join("home/.xprofile");
            let rc_local = root.join("etc/rc.local");

            let paths = StartupDiscoveryPaths {
                user_autostart_dir: Some(user_auto),
                system_autostart_dirs: vec![sys_auto_1, sys_auto_2],
                user_systemd_dirs: vec![user_sysd_cfg, user_sysd_lib],
                system_systemd_dirs: vec![sys_sysd_etc, sys_sysd_gen, sys_sysd_lib],
                cron_files: vec![(StartupScope::System, crontab)],
                session_script_candidates: vec![
                    (StartupScope::User, xprofile),
                    (StartupScope::System, rc_local),
                ],
                path_dirs: vec![bin_dir],
                current_desktops: vec!["BANYUX".to_string(), "GNOME".to_string()],
                proc_root: proc_dir,
                current_uid: 1000,
                sd_booted_override: Some(true),
                user_systemd_active_override: Some(false),
                mock_system_units_output: None,
                mock_user_units_output: None,
            };

            Self { root, paths }
        }

        fn add_bin(&self, name: &str, executable: bool) -> PathBuf {
            let p = self.paths.path_dirs[0].join(name);
            fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
            let mode = if executable { 0o755 } else { 0o644 };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        }

        fn add_proc(&self, pid: u32, uid: u32, argv: &[&str]) {
            let pdir = self.paths.proc_root.join(pid.to_string());
            fs::create_dir_all(&pdir).unwrap();
            fs::write(
                pdir.join("status"),
                format!("Name:\t{}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", argv[0]),
            )
            .unwrap();
            let mut cmd = Vec::new();
            for a in argv {
                cmd.extend_from_slice(a.as_bytes());
                cmd.push(0);
            }
            fs::write(pdir.join("cmdline"), cmd).unwrap();
        }
    }

    impl Drop for TempFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn xdg_desktop_parsing_handles_exec_field_codes_actions_tryexec_showin_overrides_and_redaction()
    {
        let fx = TempFixture::new("xdg");
        fx.add_bin("nextcloud", true);
        fx.add_bin("nonexec-helper", false);
        fx.add_proc(2450, 1000, &["/usr/bin/nextcloud", "--background"]);
        fx.add_proc(2500, 1000, &["/bin/sh", "-c", "sleep 60"]);

        let user_dir = fx.paths.user_autostart_dir.as_ref().unwrap();
        let sys_dir_1 = &fx.paths.system_autostart_dirs[0];
        let sys_dir_2 = &fx.paths.system_autostart_dirs[1];

        fs::write(
            user_dir.join("nextcloud.desktop"),
            "\
[Desktop Entry]
Type=Application
Name=Nextcloud Desktop
Comment=Sync files with Nextcloud
TryExec=nextcloud
Exec=\"/usr/bin/nextcloud\" --background --token=supersecret99 %U %i %%
OnlyShowIn=GNOME;KDE;

[Desktop Action Quit]
Name=Quit Nextcloud
Exec=/usr/bin/nextcloud --quit
",
        )
        .unwrap();

        fs::write(
            sys_dir_1.join("steam.desktop"),
            "\
[Desktop Entry]
Type=Application
Name=Steam Client
Comment=Gaming platform
Exec=/usr/games/steam -silent %U
",
        )
        .unwrap();
        fs::write(
            user_dir.join("steam.desktop"),
            "[Desktop Entry]\nHidden=true\n",
        )
        .unwrap();

        fs::write(
            sys_dir_1.join("nm-applet.desktop"),
            "[Desktop Entry]\nType=Application\nName=NetworkManager Applet\nExec=nm-applet\n",
        )
        .unwrap();
        fs::write(
            sys_dir_2.join("nm-applet.desktop"),
            "[Desktop Entry]\nType=Application\nName=Shadowed Duplicate\nExec=nm-applet-old\n",
        )
        .unwrap();

        fs::write(
            sys_dir_1.join("vboxclient.desktop"),
            "[Desktop Entry]\nType=Application\nName=VirtualBox Guest\nTryExec=vboxclient-missing\nExec=vboxclient-all\n",
        )
        .unwrap();

        fs::write(
            sys_dir_1.join("kde-only.desktop"),
            "[Desktop Entry]\nType=Application\nName=KDE Helper\nExec=/bin/sh -c 'echo hi'\nNotShowIn=GNOME;\n",
        )
        .unwrap();

        fs::write(
            user_dir.join("broken.desktop"),
            "[Desktop Entry]\nType=Application\nName=Broken Entry\n",
        )
        .unwrap();

        let snap = collect_startup_snapshot(&fx.paths);

        let nc = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "nextcloud.desktop")
            .unwrap();
        assert_eq!(nc.name, "Nextcloud Desktop");
        assert_eq!(nc.config_state, StartupConfigState::Enabled);
        assert_eq!(
            nc.runtime_state,
            StartupRuntimeState::Running { pid: Some(2450) }
        );
        let cmd = nc.command_display.as_deref().unwrap();
        assert!(cmd.contains("/usr/bin/nextcloud --background"));
        assert!(cmd.contains("[REDACTED]"));
        assert!(!cmd.contains("supersecret99"));
        assert!(!cmd.contains("%U"));
        assert!(cmd.contains('%'));

        let steam = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "steam.desktop")
            .unwrap();
        assert_eq!(steam.name, "Steam Client");
        assert_eq!(steam.scope, StartupScope::User);
        assert_eq!(steam.config_state, StartupConfigState::Disabled);
        assert!(steam.overridden_system_path.is_some());
        assert!(steam.state_reason.contains("Hidden=true"));

        let nm_matches: Vec<_> = snap
            .entries
            .iter()
            .filter(|e| e.desktop_or_unit_id == "nm-applet.desktop")
            .collect();
        assert_eq!(nm_matches.len(), 1);
        assert_eq!(nm_matches[0].name, "NetworkManager Applet");
        assert_eq!(nm_matches[0].scope, StartupScope::System);

        let vbox = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "vboxclient.desktop")
            .unwrap();
        assert_eq!(vbox.config_state, StartupConfigState::Disabled);
        assert!(vbox.state_reason.contains("TryExec"));

        let kde = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "kde-only.desktop")
            .unwrap();
        assert_eq!(kde.config_state, StartupConfigState::Disabled);
        assert_eq!(kde.runtime_state, StartupRuntimeState::NotTracked);

        let broken = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "broken.desktop")
            .unwrap();
        assert_eq!(broken.config_state, StartupConfigState::Invalid);
    }

    #[test]
    fn systemd_cron_and_scripts_classify_enablement_vs_runtime_accurately() {
        let mut fx = TempFixture::new("systemd");
        let sys_etc = &fx.paths.system_systemd_dirs[0];
        let sys_gen = &fx.paths.system_systemd_dirs[1];
        let sys_lib = &fx.paths.system_systemd_dirs[2];
        let usr_cfg = &fx.paths.user_systemd_dirs[0];
        let usr_lib = &fx.paths.user_systemd_dirs[1];

        fs::write(
            sys_lib.join("cups.service"),
            "[Unit]\nDescription=CUPS Scheduler\n[Service]\nExecStart=/usr/sbin/cupsd -l\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        let multi_wants = sys_etc.join("multi-user.target.wants");
        fs::create_dir_all(&multi_wants).unwrap();
        symlink(
            sys_lib.join("cups.service"),
            multi_wants.join("cups.service"),
        )
        .unwrap();

        fs::write(
            sys_lib.join("docker.service"),
            "[Unit]\nDescription=Docker Application Container Engine\n[Service]\nExecStart=/usr/bin/dockerd\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();

        fs::write(
            sys_lib.join("polkit.service"),
            "[Unit]\nDescription=Authorization Manager\n[Service]\nExecStart=/usr/lib/polkit-1/polkitd\n",
        )
        .unwrap();

        fs::write(
            sys_lib.join("bluetooth.service"),
            "[Unit]\nDescription=Bluetooth service\n[Install]\nWantedBy=bluetooth.target\n",
        )
        .unwrap();
        symlink("/dev/null", sys_etc.join("bluetooth.service")).unwrap();

        fs::write(
            sys_lib.join("getty@.service"),
            "[Unit]\nDescription=Getty on %I\n[Service]\nExecStart=/sbin/agetty %I\n[Install]\nWantedBy=getty.target\n",
        )
        .unwrap();
        let getty_wants = sys_etc.join("getty.target.wants");
        fs::create_dir_all(&getty_wants).unwrap();
        symlink(
            sys_lib.join("getty@.service"),
            getty_wants.join("getty@tty1.service"),
        )
        .unwrap();

        fs::write(
            sys_gen.join("zfs-mount-generator.service"),
            "[Unit]\nDescription=Generated Mount Helper\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();

        fs::write(
            usr_lib.join("syncthing.service"),
            "[Unit]\nDescription=Syncthing File Sync\n[Service]\nExecStart=/usr/bin/syncthing serve --gui-apikey=mysecretkey\n[Install]\nWantedBy=default.target\n",
        )
        .unwrap();
        let usr_wants = usr_cfg.join("default.target.wants");
        fs::create_dir_all(&usr_wants).unwrap();
        symlink(
            usr_lib.join("syncthing.service"),
            usr_wants.join("syncthing.service"),
        )
        .unwrap();

        fs::write(
            &fx.paths.cron_files[0].1,
            "# system crontab\nSHELL=/bin/sh\n@reboot root /usr/local/bin/backup-check --password=topsecret\n0 4 * * * root /bin/true\n",
        )
        .unwrap();
        fs::write(
            &fx.paths.session_script_candidates[0].1,
            "export EDITOR=nvim\n",
        )
        .unwrap();

        fx.paths.mock_system_units_output = Some(
            "\
cups.service loaded inactive dead CUPS Scheduler
docker.service loaded active running Docker Application Container Engine
polkit.service loaded active running Authorization Manager
getty@tty1.service loaded active running Getty on tty1
"
            .to_string(),
        );
        fx.paths.mock_user_units_output =
            Some("syncthing.service loaded active running Syncthing File Sync\n".to_string());
        fx.paths.user_systemd_active_override = Some(true);

        let snap = collect_startup_snapshot(&fx.paths);

        assert!(snap
            .entries
            .iter()
            .all(|e| e.desktop_or_unit_id != "getty@.service"));
        let getty1 = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "getty@tty1.service")
            .unwrap();
        assert_eq!(getty1.config_state, StartupConfigState::Enabled);
        assert_eq!(
            getty1.runtime_state,
            StartupRuntimeState::Running { pid: None }
        );

        let cups = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "cups.service")
            .unwrap();
        assert_eq!(cups.config_state, StartupConfigState::Enabled);
        assert_eq!(cups.runtime_state, StartupRuntimeState::Inactive);
        assert!(matches!(
            cups.eligibility,
            ActionEligibility::ReadOnly { .. }
        ));

        let docker = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "docker.service")
            .unwrap();
        assert_eq!(docker.config_state, StartupConfigState::Disabled);
        assert_eq!(
            docker.runtime_state,
            StartupRuntimeState::Running { pid: None }
        );

        let polkit = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "polkit.service")
            .unwrap();
        assert_eq!(polkit.config_state, StartupConfigState::Static);
        assert_eq!(
            polkit.runtime_state,
            StartupRuntimeState::Running { pid: None }
        );

        let bt = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "bluetooth.service")
            .unwrap();
        assert_eq!(bt.config_state, StartupConfigState::Masked);

        let gen_u = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "zfs-mount-generator.service")
            .unwrap();
        assert_eq!(gen_u.config_state, StartupConfigState::Generated);

        let sync_u = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "syncthing.service")
            .unwrap();
        assert_eq!(sync_u.scope, StartupScope::User);
        assert_eq!(sync_u.config_state, StartupConfigState::Enabled);
        assert!(!sync_u
            .command_display
            .as_deref()
            .unwrap()
            .contains("mysecretkey"));
        assert!(matches!(
            sync_u.eligibility,
            ActionEligibility::SystemdUserToggle {
                target_enable: false,
                ..
            }
        ));

        let cron_e = snap
            .entries
            .iter()
            .find(|e| e.mechanism == StartupMechanism::CronReboot)
            .unwrap();
        assert!(!cron_e
            .command_display
            .as_deref()
            .unwrap()
            .contains("topsecret"));

        let script_e = snap
            .entries
            .iter()
            .find(|e| e.mechanism == StartupMechanism::SessionScript)
            .unwrap();
        assert_eq!(script_e.config_state, StartupConfigState::Informational);

        let q_sys_enabled = StartupQuery {
            search: "cups".to_string(),
            scope: ScopeFilter::System,
            mechanism: MechanismFilter::SystemdService,
            state: StateFilter::Enabled,
            sort_by: StartupSortKey::Name,
            ascending: true,
        };
        let filtered = query_startup_entries(&snap.entries, &q_sys_enabled);
        assert_eq!(filtered.len(), 1);
        assert_eq!(snap.entries[filtered[0]].desktop_or_unit_id, "cups.service");

        fx.paths.sd_booted_override = Some(false);
        let snap_offline = collect_startup_snapshot(&fx.paths);
        let cups_off = snap_offline
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "cups.service")
            .unwrap();
        assert_eq!(cups_off.runtime_state, StartupRuntimeState::Unavailable);
    }

    #[test]
    fn safe_xdg_actions_preserve_vendor_files_support_restore_rollback_and_reject_traversal() {
        let self_src = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/system/startup.rs"
        ))
        .unwrap();
        let prod_part = self_src.split("#[cfg(test)]").next().unwrap_or(&self_src);
        assert!(
            !prod_part.contains(".unwrap(") && !prod_part.contains(".expect("),
            "production startup.rs must not contain .unwrap( or .expect("
        );

        let fx = TempFixture::new("actions");
        let user_dir = fx.paths.user_autostart_dir.as_ref().unwrap().clone();
        let sys_dir = fx.paths.system_autostart_dirs[0].clone();

        let vendor_path = sys_dir.join("blueman.desktop");
        let vendor_original = "[Desktop Entry]\nType=Application\nName=Bluetooth Manager\nExec=blueman-applet\nX-GNOME-Autostart-enabled=true\n";
        fs::write(&vendor_path, vendor_original).unwrap();

        assert!(execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "../evil.desktop".to_string(),
                enable: false,
            }
        )
        .is_err());

        let undo_disable = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "blueman.desktop".to_string(),
                enable: false,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(fs::read_to_string(&vendor_path).unwrap(), vendor_original);
        assert!(user_dir.join("blueman.desktop").exists());

        let snap_disabled = collect_startup_snapshot(&fx.paths);
        let bm = snap_disabled
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "blueman.desktop")
            .unwrap();
        assert_eq!(bm.config_state, StartupConfigState::Disabled);
        assert!(bm.overridden_system_path.is_some());

        let undo_enable = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "blueman.desktop".to_string(),
                enable: true,
            },
        )
        .unwrap()
        .unwrap();
        let snap_enabled = collect_startup_snapshot(&fx.paths);
        let bm_en = snap_enabled
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "blueman.desktop")
            .unwrap();
        assert_eq!(bm_en.config_state, StartupConfigState::Enabled);

        rollback_xdg_undo(&undo_enable).unwrap();
        let snap_rolled = collect_startup_snapshot(&fx.paths);
        assert_eq!(
            snap_rolled
                .entries
                .iter()
                .find(|e| e.desktop_or_unit_id == "blueman.desktop")
                .unwrap()
                .config_state,
            StartupConfigState::Disabled
        );

        let _ = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::RestoreXdgDefault {
                desktop_id: "blueman.desktop".to_string(),
            },
        )
        .unwrap();
        assert!(!user_dir.join("blueman.desktop").exists());
        let snap_restored = collect_startup_snapshot(&fx.paths);
        let bm_rest = snap_restored
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "blueman.desktop")
            .unwrap();
        assert_eq!(bm_rest.scope, StartupScope::System);
        assert_eq!(bm_rest.config_state, StartupConfigState::Enabled);

        rollback_xdg_undo(&undo_disable).unwrap();
        assert!(!user_dir.join("blueman.desktop").exists());

        fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let err_res = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "blueman.desktop".to_string(),
                enable: false,
            },
        );
        fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o755)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(err_res.is_err());
        }
    }

    #[test]
    fn startup_worker_is_lazy_delivers_snapshot_and_exits_thread_when_idle() {
        let events: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_cb = events.clone();
        let worker = StartupWorker::new(move |ev| match ev {
            StartupWorkerEvent::Snapshot { epoch, .. }
            | StartupWorkerEvent::ActionCompleted { epoch, .. } => {
                ev_cb.lock().unwrap().push(epoch);
            }
        });

        assert!(!worker.is_worker_spawned());
        assert_eq!(worker.active_epoch(), 0);

        let ep = worker.request_refresh();
        assert_eq!(ep, 1);

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !events.lock().unwrap().contains(&ep) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(events.lock().unwrap().contains(&ep));

        let settle = Instant::now() + Duration::from_millis(500);
        while Instant::now() < settle && worker.is_worker_spawned() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !worker.is_worker_spawned(),
            "StartupWorker must exit its background thread immediately after delivering snapshot"
        );

        worker.cancel_pending();
        assert_eq!(worker.active_epoch(), 0);
    }

    #[test]
    fn review_regressions_symlinks_global_user_wants_quoted_secrets_dropins_and_shebang_procs() {
        let mut fx = TempFixture::new("review6");
        let user_dir = fx.paths.user_autostart_dir.as_ref().unwrap().clone();
        let sys_dir = fx.paths.system_autostart_dirs[0].clone();
        let usr_cfg = fx.paths.user_systemd_dirs[0].clone();
        let usr_lib = fx.paths.user_systemd_dirs[1].clone();
        let sys_etc = fx.paths.system_systemd_dirs[0].clone();
        let sys_lib = fx.paths.system_systemd_dirs[2].clone();

        // I3: Quoted multi-word secrets, Bearer token, *_KEY/*_PASS, URL user:pass@host, and session script redaction
        let redacted = redact_sensitive_command(
            "/usr/bin/sync --password=\"my secret phrase\" --api-key 'two words' AWS_SECRET_ACCESS_KEY=xyz987 Authorization: Bearer jwt_tok_123 https://alice:hunter2@example.com/hook",
        );
        assert!(!redacted.contains("secret phrase"));
        assert!(!redacted.contains("two words"));
        assert!(!redacted.contains("xyz987"));
        assert!(!redacted.contains("jwt_tok_123"));
        assert!(!redacted.contains("hunter2"));
        assert!(redacted.contains("example.com/hook"));

        let xprofile = fx.paths.session_script_candidates[0].1.clone();
        fs::write(
            &xprofile,
            "export SECRET_KEY=\"top secret value\"\nrclone mount remote: /mnt --pass swordfish99\n",
        )
        .unwrap();
        let preview = read_source_preview(&xprofile).unwrap();
        assert!(!preview.contains("top secret value"));
        assert!(!preview.contains("swordfish99"));

        // I1 & I2: Vendor Hidden=true overridden by full user .desktop (omitting Hidden) MUST be Enabled!
        // Plus X-KDE-autostart-enabled=false and missing Type=Application -> Invalid
        fs::write(
            sys_dir.join("vendor-off.desktop"),
            "[Desktop Entry]\nType=Application\nName=Vendor Disabled App\nExec=vendor-app\nHidden=true\n",
        )
        .unwrap();
        fs::write(
            user_dir.join("vendor-off.desktop"),
            "[Desktop Entry]\nType=Application\nName=Vendor Disabled App\nExec=vendor-app\n",
        )
        .unwrap();
        fs::write(
            sys_dir.join("kde-disabled.desktop"),
            "[Desktop Entry]\nType=Application\nName=KDE Disabled\nExec=kde-tool\nX-KDE-autostart-enabled=false\n",
        )
        .unwrap();
        fs::write(
            user_dir.join("notype.desktop"),
            "[Desktop Entry]\nName=Missing Type\nExec=/usr/bin/true\n",
        )
        .unwrap();
        // C3: Missing TryExec or NotShowIn desktop mismatch must be ReadOnly (not falsely toggleable!)
        fs::write(
            sys_dir.join("missing-try.desktop"),
            "[Desktop Entry]\nType=Application\nName=Missing TryExec\nTryExec=nonexistent_bin_xyz\nExec=nonexistent_bin_xyz\n",
        )
        .unwrap();

        // C2: Symlinked user autostart file must be ReadOnly and refused by SetXdgEnabled & RestoreXdgDefault!
        let dotfiles_target = fx.root.join("dotfiles_app.desktop");
        fs::write(
            &dotfiles_target,
            "[Desktop Entry]\nType=Application\nName=Dotfiles Managed\nExec=blueman-applet\n",
        )
        .unwrap();
        fs::write(
            sys_dir.join("dotfiles.desktop"),
            "[Desktop Entry]\nType=Application\nName=Dotfiles Vendor\nExec=blueman-applet\n",
        )
        .unwrap();
        symlink(&dotfiles_target, user_dir.join("dotfiles.desktop")).unwrap();

        // I5: Shebang python3.12 process running `/usr/bin/blueman-applet` matches blueman-applet, while generic python3.12 does NOT match unrelated python3.12 scripts!
        fx.add_proc(
            3100,
            1000,
            &["/usr/bin/python3.12", "/usr/bin/blueman-applet"],
        );
        fs::write(
            user_dir.join("py-generic.desktop"),
            "[Desktop Entry]\nType=Application\nName=Generic Python\nExec=python3.12 -m http.server\n",
        )
        .unwrap();

        // C3: User systemd unit enabled globally in /usr/lib/systemd/user/*.wants must be ReadOnly!
        fs::write(
            usr_lib.join("xdg-user-dirs.service"),
            "[Unit]\nDescription=User dirs update\n[Service]\nExecStart=/usr/bin/xdg-user-dirs-update\n[Install]\nWantedBy=default.target\n",
        )
        .unwrap();
        let global_usr_wants = usr_lib.join("default.target.wants");
        fs::create_dir_all(&global_usr_wants).unwrap();
        symlink(
            usr_lib.join("xdg-user-dirs.service"),
            global_usr_wants.join("xdg-user-dirs.service"),
        )
        .unwrap();

        // I4: systemd drop-in override (`foo.service.d/override.conf`) + `ExecStart=` empty reset + `\` line continuation + `.wants -> /dev/null` ignored
        fs::write(
            sys_lib.join("custom.service"),
            "[Unit]\nDescription=Base Desc\n[Service]\nExecStart=/usr/bin/old_cmd\n",
        )
        .unwrap();
        let dropin_dir = sys_etc.join("custom.service.d");
        fs::create_dir_all(&dropin_dir).unwrap();
        fs::write(
            dropin_dir.join("override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/new_cmd \\\n  --flag-one --token=dropinsecret\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        let m_wants = sys_etc.join("multi-user.target.wants");
        fs::create_dir_all(&m_wants).unwrap();
        symlink("/dev/null", m_wants.join("custom.service")).unwrap();

        // I4: User transient unit in $XDG_RUNTIME_DIR/systemd/transient
        let usr_transient = fx.root.join("run/user/1000/systemd/transient");
        fs::create_dir_all(&usr_transient).unwrap();
        fs::write(
            usr_transient.join("run-job.service"),
            "[Unit]\nDescription=Transient Job\n[Service]\nExecStart=/usr/bin/sleep 10\n",
        )
        .unwrap();
        fx.paths.user_systemd_dirs = vec![usr_cfg, usr_transient, usr_lib];
        fx.paths.user_systemd_active_override = Some(true);

        let snap = collect_startup_snapshot(&fx.paths);

        let v_off = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "vendor-off.desktop")
            .unwrap();
        assert_eq!(v_off.config_state, StartupConfigState::Enabled);

        let kde_dis = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "kde-disabled.desktop")
            .unwrap();
        assert_eq!(kde_dis.config_state, StartupConfigState::Disabled);

        let notype = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "notype.desktop")
            .unwrap();
        assert_eq!(notype.config_state, StartupConfigState::Invalid);

        let missing_try = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "missing-try.desktop")
            .unwrap();
        assert!(matches!(
            missing_try.eligibility,
            ActionEligibility::ReadOnly { .. }
        ));

        let dotf = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "dotfiles.desktop")
            .unwrap();
        assert!(matches!(
            dotf.eligibility,
            ActionEligibility::ReadOnly { .. }
        ));
        assert_eq!(
            dotf.runtime_state,
            StartupRuntimeState::Running { pid: Some(3100) }
        );
        assert!(dotf.source_readable);

        // Symlinked user file rejected by both SetXdgEnabled and RestoreXdgDefault
        assert!(execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "dotfiles.desktop".to_string(),
                enable: false,
            }
        )
        .is_err());
        assert!(execute_startup_action(
            &fx.paths,
            &StartupActionRequest::RestoreXdgDefault {
                desktop_id: "dotfiles.desktop".to_string(),
            }
        )
        .is_err());
        assert!(fs::symlink_metadata(user_dir.join("dotfiles.desktop"))
            .unwrap()
            .file_type()
            .is_symlink());

        // Generic python3.12 is NotTracked
        let py_gen = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "py-generic.desktop")
            .unwrap();
        assert_eq!(py_gen.runtime_state, StartupRuntimeState::NotTracked);

        // Global user wants -> ReadOnly
        let xdg_ud = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "xdg-user-dirs.service")
            .unwrap();
        assert_eq!(xdg_ud.config_state, StartupConfigState::Enabled);
        assert!(matches!(
            xdg_ud.eligibility,
            ActionEligibility::ReadOnly { .. }
        ));

        // Drop-in override + ExecStart reset + continuation + /dev/null .wants ignored -> Disabled (not Enabled!)
        let cust = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "custom.service")
            .unwrap();
        assert_eq!(cust.config_state, StartupConfigState::Disabled);
        let cust_cmd = cust.command_display.as_deref().unwrap();
        assert!(cust_cmd.contains("/usr/bin/new_cmd --flag-one"));
        assert!(!cust_cmd.contains("dropinsecret"));

        // Transient user unit
        let tr = snap
            .entries
            .iter()
            .find(|e| e.desktop_or_unit_id == "run-job.service")
            .unwrap();
        assert_eq!(tr.config_state, StartupConfigState::Transient);

        // M2: Search matches source_path
        let q_path = StartupQuery {
            search: "transient/run-job".to_string(),
            ..StartupQuery::default()
        };
        let path_hits = query_startup_entries(&snap.entries, &q_path);
        assert_eq!(path_hits.len(), 1);

        // M4: Malformed system crontab `@reboot root` without command is skipped cleanly
        let crontab = fx.paths.cron_files[0].1.clone();
        fs::write(
            &crontab,
            "@reboot root\n@reboot root /usr/local/bin/valid-boot-task\n",
        )
        .unwrap();
        let cron_entries = collect_cron_reboot_entries(&fx.paths);
        assert_eq!(cron_entries.len(), 1);
        assert!(cron_entries[0]
            .command_display
            .as_deref()
            .unwrap()
            .contains("valid-boot-task"));

        // C3: Attempting SetXdgEnabled(true) on missing TryExec entry rolls back automatically
        assert!(execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "missing-try.desktop".to_string(),
                enable: true,
            }
        )
        .is_err());
        assert!(!user_dir.join("missing-try.desktop").exists());

        // C1 & C4: StartupWorker serializes refresh + action, preserves ActionCompleted across cancel_pending(), and supports UndoXdgOverride
        fs::write(
            sys_dir.join("kde-toggle.desktop"),
            "[Desktop Entry]\nType=Application\nName=KDE Toggle\nExec=kde-toggle\nX-KDE-autostart-enabled=true\nX-GNOME-Autostart-enabled=true\n",
        )
        .unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<StartupWorkerEvent>();
        let worker = StartupWorker::new(move |ev| {
            let _ = tx.send(ev);
        });

        let act_ep = worker.request_action_with_paths(
            fx.paths.clone(),
            StartupActionRequest::SetXdgEnabled {
                desktop_id: "kde-toggle.desktop".to_string(),
                enable: false,
            },
        );
        let _ref_ep = worker.request_refresh_with_paths(fx.paths.clone());
        // Simulate transient navigation away before action completes: snapshot cancelled, action preserved!
        worker.cancel_pending();
        assert_eq!(worker.active_epoch(), 0);
        assert_eq!(worker.active_action_epoch(), act_ep);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got_outcome: Option<ActionOutcome> = None;
        while Instant::now() < deadline {
            if let Ok(StartupWorkerEvent::ActionCompleted { epoch, outcome }) =
                rx.recv_timeout(Duration::from_millis(50))
            {
                assert_eq!(epoch, act_ep);
                got_outcome = Some(outcome);
                break;
            }
        }
        let outcome = got_outcome.expect("ActionCompleted must not be dropped by cancel_pending");
        assert!(outcome.success);
        let undo_tok = outcome.undo.expect("SetXdgEnabled must return undo token");
        let overridden_txt = fs::read_to_string(user_dir.join("kde-toggle.desktop")).unwrap();
        assert!(overridden_txt.contains("Hidden=true"));
        assert!(overridden_txt.contains("X-KDE-autostart-enabled=false"));
        assert!(overridden_txt.contains("X-GNOME-Autostart-enabled=false"));

        // Off-thread UndoXdgOverride removes the newly created override cleanly
        let undo_ep = worker.request_action_with_paths(
            fx.paths.clone(),
            StartupActionRequest::UndoXdgOverride(undo_tok),
        );
        let mut undone = false;
        while Instant::now() < deadline {
            if let Ok(StartupWorkerEvent::ActionCompleted { epoch, outcome }) =
                rx.recv_timeout(Duration::from_millis(50))
            {
                if epoch == undo_ep {
                    assert!(outcome.success);
                    assert!(outcome.undo.is_none());
                    undone = true;
                    break;
                }
            }
        }
        assert!(undone);
        assert!(!user_dir.join("kde-toggle.desktop").exists());
        worker.shutdown();
        assert_eq!(worker.active_action_epoch(), 0);
    }

    #[test]
    fn final_audit_partial_override_preserves_custom_fields_and_trailing_slash_rejected() {
        let mut fx = TempFixture::new("final_audit_partial");
        let sys_dir = &fx.paths.system_autostart_dirs[0];
        let user_dir = fx.paths.user_autostart_dir.as_ref().unwrap().clone();

        fs::write(
            sys_dir.join("custom-delay.desktop"),
            "[Desktop Entry]\nType=Application\nName=Vendor App\nExec=/bin/sh\n",
        )
        .unwrap();
        // Partial user override without Exec= containing custom user settings
        fs::write(
            user_dir.join("custom-delay.desktop"),
            "[Desktop Entry]\nHidden=true\nName=My Tuned App\nX-GNOME-Autostart-Delay=15\n",
        )
        .unwrap();

        let out = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "custom-delay.desktop".to_string(),
                enable: true,
            },
        );
        assert!(out.is_ok());
        let updated = fs::read_to_string(user_dir.join("custom-delay.desktop")).unwrap();
        assert!(
            updated.contains("Name=My Tuned App")
                && updated.contains("X-GNOME-Autostart-Delay=15")
                && !updated.contains("Exec=/bin/sh"),
            "BUG-08: enabling partial user override must preserve user fields without copying vendor Exec=: got:\n{updated}"
        );

        // BUG-04: Trailing slash on symlinked user_autostart_dir must be rejected!
        let sym_auto = fx.root.join("sym_autostart");
        symlink(&user_dir, &sym_auto).unwrap();
        fx.paths.user_autostart_dir = Some(PathBuf::from(format!("{}/", sym_auto.display())));
        let sym_out = execute_startup_action(
            &fx.paths,
            &StartupActionRequest::SetXdgEnabled {
                desktop_id: "custom-delay.desktop".to_string(),
                enable: false,
            },
        );
        assert!(
            sym_out.is_err(),
            "BUG-04: trailing slash on symlinked autostart dir must be rejected"
        );
    }
}
