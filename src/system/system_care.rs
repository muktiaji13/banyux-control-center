// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::advisories::read_ubuntu_updates_stamp;
use crate::system::current_time_hms;
use crate::system::storage::has_path_prefix;
use crate::utils::format::format_bytes_short;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_ELIGIBLE_PREVIEW_ITEMS: usize = 64;
pub const MAX_EXCLUDED_PREVIEW_ITEMS: usize = 32;
pub const MAX_AUDIT_RECORDS: usize = 20;
pub const MIN_TEMP_IDLE_AGE_SECS: u64 = 86_400;

const MAX_SCAN_DEPTH: usize = 20;
const MAX_CLEANUP_DEPTH: usize = MAX_SCAN_DEPTH;
const CANCEL_CHECK_STRIDE: u64 = 64;
const PROGRESS_THROTTLE_MS: u64 = 100;

const ALLOWED_THUMBNAIL_SUBDIRS: [&str; 5] = ["normal", "large", "x-large", "xx-large", "fail"];

const ALLOWED_TOOLING_CACHES: [(&str, &[&str]); 7] = [
    ("pip", &["pip", "pip3", "uv"]),
    ("go-build", &["go", "gopls"]),
    ("deno", &["deno"]),
    ("npm", &["npm", "npx", "node"]),
    ("yarn", &["yarn", "node"]),
    ("pnpm", &["pnpm", "node"]),
    ("matplotlib", &["python", "python3", "ipython"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CareCategoryId {
    UserTempFiles,
    ThumbnailCache,
    ToolingCaches,
    UserTrash,
    UnclassifiedUserCache,
    SystemAptCache,
}

impl CareCategoryId {
    pub const ALL: [CareCategoryId; 6] = [
        Self::UserTempFiles,
        Self::ThumbnailCache,
        Self::ToolingCaches,
        Self::UserTrash,
        Self::UnclassifiedUserCache,
        Self::SystemAptCache,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::UserTempFiles => "user-temp",
            Self::ThumbnailCache => "thumbnail-cache",
            Self::ToolingCaches => "tooling-caches",
            Self::UserTrash => "user-trash",
            Self::UnclassifiedUserCache => "unclassified-cache",
            Self::SystemAptCache => "system-apt-cache",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::UserTempFiles => "User Temporary Files",
            Self::ThumbnailCache => "Thumbnail Preview Cache",
            Self::ToolingCaches => "Developer & Tooling Caches",
            Self::UserTrash => "User Trash",
            Self::UnclassifiedUserCache => "Protected & Unclassified ~/.cache",
            Self::SystemAptCache => "APT Package Archive Cache",
        }
    }

    pub fn is_readonly_category(self) -> bool {
        matches!(self, Self::UnclassifiedUserCache | Self::SystemAptCache)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CategoryStatus {
    Cleanable,
    CleanZero,
    ReadOnlyPolicy,
    PermissionLimited,
    #[default]
    Unavailable,
}

impl CategoryStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cleanable => "Cleanable",
            Self::CleanZero => "Clean",
            Self::ReadOnlyPolicy => "Read-Only",
            Self::PermissionLimited => "Permission Limited",
            Self::Unavailable => "Unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanConfidence {
    ExactVerified,
    PartialPermissions,
    UncertainReadOnly,
    #[default]
    Unavailable,
}

impl ScanConfidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExactVerified => "Verified Exact",
            Self::PartialPermissions => "Partial (Permission Limited)",
            Self::UncertainReadOnly => "Uncertain — Read-Only",
            Self::Unavailable => "Unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ExclusionReason {
    SymlinkSkipped,
    SpecialFileSkipped,
    CrossMountSkipped,
    InUseByRunningProcess,
    RecentActivity,
    ProtectedPattern,
    UnclassifiedEntry,
    PermissionDenied,
}

impl ExclusionReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::SymlinkSkipped => "Symlink (never followed or deleted)",
            Self::SpecialFileSkipped => "Special IPC/device file",
            Self::CrossMountSkipped => "Separate filesystem mount",
            Self::InUseByRunningProcess => "Active / in use by running process",
            Self::RecentActivity => "Modified within last 24 hours",
            Self::ProtectedPattern => "Protected session, lock, or log item",
            Self::UnclassifiedEntry => "Unclassified / read-only safety exclusion",
            Self::PermissionDenied => "Permission denied",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionBreakdown {
    pub symlinks_skipped: u64,
    pub special_files_skipped: u64,
    pub mounts_skipped: u64,
    pub in_use_skipped: u64,
    pub recent_skipped: u64,
    pub protected_skipped: u64,
    pub unclassified_skipped: u64,
    pub permission_denied: u64,
}

impl ExclusionBreakdown {
    pub fn total(&self) -> u64 {
        self.symlinks_skipped
            .saturating_add(self.special_files_skipped)
            .saturating_add(self.mounts_skipped)
            .saturating_add(self.in_use_skipped)
            .saturating_add(self.recent_skipped)
            .saturating_add(self.protected_skipped)
            .saturating_add(self.unclassified_skipped)
            .saturating_add(self.permission_denied)
    }

    fn record(&mut self, reason: ExclusionReason) {
        match reason {
            ExclusionReason::SymlinkSkipped => self.symlinks_skipped += 1,
            ExclusionReason::SpecialFileSkipped => self.special_files_skipped += 1,
            ExclusionReason::CrossMountSkipped => self.mounts_skipped += 1,
            ExclusionReason::InUseByRunningProcess => self.in_use_skipped += 1,
            ExclusionReason::RecentActivity => self.recent_skipped += 1,
            ExclusionReason::ProtectedPattern => self.protected_skipped += 1,
            ExclusionReason::UnclassifiedEntry => self.unclassified_skipped += 1,
            ExclusionReason::PermissionDenied => self.permission_denied += 1,
        }
    }

    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        if self.in_use_skipped > 0 {
            parts.push(format!("{} active", self.in_use_skipped));
        }
        if self.recent_skipped > 0 {
            parts.push(format!("{} recent (<24h)", self.recent_skipped));
        }
        if self.protected_skipped > 0 {
            parts.push(format!("{} protected", self.protected_skipped));
        }
        if self.symlinks_skipped > 0 {
            parts.push(format!("{} symlinks", self.symlinks_skipped));
        }
        if self.mounts_skipped > 0 {
            parts.push(format!("{} mounts", self.mounts_skipped));
        }
        if self.special_files_skipped > 0 {
            parts.push(format!("{} IPC/special", self.special_files_skipped));
        }
        if self.unclassified_skipped > 0 {
            parts.push(format!("{} unclassified", self.unclassified_skipped));
        }
        if self.permission_denied > 0 {
            parts.push(format!("{} permission-denied", self.permission_denied));
        }
        if parts.is_empty() {
            "No exclusions recorded".to_string()
        } else {
            parts.join(" • ")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreviewItem {
    pub size_bytes: u64,
    pub display_path: String,
    pub exclusion: Option<ExclusionReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CareCategoryReport {
    pub id: CareCategoryId,
    pub title: &'static str,
    pub description: &'static str,
    pub display_path: String,
    pub target_root: PathBuf,
    pub status: CategoryStatus,
    pub confidence: ScanConfidence,
    pub measured_bytes: Option<u64>,
    pub measured_items: u64,
    pub reclaimable_bytes: u64,
    pub eligible_items: u64,
    pub exclusions: ExclusionBreakdown,
    pub eligibility_reason: String,
    pub safety_note: String,
    pub eligible_preview: Vec<PreviewItem>,
    pub excluded_preview: Vec<PreviewItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemCareSummary {
    pub total_measured_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_eligible_items: u64,
    pub total_excluded_items: u64,
    pub temp_reclaimable_bytes: u64,
    pub user_cache_reclaimable_bytes: u64,
    pub unclassified_cache_bytes: u64,
    pub trash_reclaimable_bytes: u64,
    pub trash_items: u64,
    pub trash_available: bool,
    pub apt_cache_bytes: Option<u64>,
    pub apt_status: CategoryStatus,
    pub pending_updates: Option<(u32, u32)>,
    pub reboot_required: bool,
    pub overall_confidence: ScanConfidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCareSnapshot {
    pub sampled_time_hms: String,
    pub scan_duration_ms: u64,
    pub summary: SystemCareSummary,
    pub categories: Vec<CareCategoryReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanProgressInfo {
    pub current_category: &'static str,
    pub dirs_scanned: u64,
    pub files_scanned: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupResultStatus {
    Completed,
    PartialSuccess,
    NothingEligible,
    RejectedSafety,
    Failed,
}

impl CleanupResultStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::PartialSuccess => "Partial (With Warnings)",
            Self::NothingEligible => "Nothing Eligible",
            Self::RejectedSafety => "Blocked by Safety Policy",
            Self::Failed => "Failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupAuditRecord {
    pub timestamp_hms: String,
    pub category: CareCategoryId,
    pub status: CleanupResultStatus,
    pub files_removed: u64,
    pub dirs_removed: u64,
    pub bytes_reclaimed: u64,
    pub items_skipped: u64,
    pub failed_items: u64,
    pub verified_remaining_reclaimable_bytes: u64,
    pub summary_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupOutcome {
    pub status: CleanupResultStatus,
    pub message: String,
    pub audit: CleanupAuditRecord,
    pub errors: Vec<String>,
    pub snapshot: SystemCareSnapshot,
}

#[derive(Debug, Clone)]
pub enum SystemCareWorkerEvent {
    ScanProgress {
        epoch: u64,
        progress: ScanProgressInfo,
    },
    ScanCompleted {
        epoch: u64,
        snapshot: SystemCareSnapshot,
    },
    CleanupCompleted {
        epoch: u64,
        outcome: CleanupOutcome,
    },
}

#[derive(Debug, Clone)]
pub struct SystemCarePaths {
    pub home_dir: Option<PathBuf>,
    pub cache_home: Option<PathBuf>,
    pub trash_dir: Option<PathBuf>,
    pub tmp_dir: PathBuf,
    pub apt_archives_dir: PathBuf,
    pub updates_available_file: PathBuf,
    pub reboot_required_file: PathBuf,
    pub proc_root: PathBuf,
    pub mounts_file: PathBuf,
    pub current_uid: u32,
    pub now_unix_secs: Option<u64>,
    pub dev_overrides: HashMap<PathBuf, u64>,
}

fn strip_trailing_slashes_care(raw: &Path) -> PathBuf {
    let mut bytes = raw.as_os_str().as_bytes();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    PathBuf::from(OsStr::from_bytes(bytes))
}

fn has_unsafe_components(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn clean_abs_env_path(var_name: &str) -> Option<PathBuf> {
    std::env::var_os(var_name)
        .map(|os| strip_trailing_slashes_care(Path::new(&os)))
        .filter(|p| p.is_absolute() && !has_unsafe_components(p) && p != Path::new("/"))
}

impl SystemCarePaths {
    pub fn live_default() -> Self {
        let home_dir = clean_abs_env_path("HOME");
        let cache_home = clean_abs_env_path("XDG_CACHE_HOME")
            .or_else(|| home_dir.as_ref().map(|h| h.join(".cache")));
        let trash_dir = clean_abs_env_path("XDG_DATA_HOME")
            .map(|d| d.join("Trash"))
            .or_else(|| home_dir.as_ref().map(|h| h.join(".local/share/Trash")));

        Self {
            home_dir,
            cache_home,
            trash_dir,
            // Always pin system temporary directory to `/tmp` rather than trusting `$TMPDIR`.
            tmp_dir: PathBuf::from("/tmp"),
            apt_archives_dir: PathBuf::from("/var/cache/apt/archives"),
            updates_available_file: PathBuf::from("/var/lib/update-notifier/updates-available"),
            reboot_required_file: PathBuf::from("/var/run/reboot-required"),
            proc_root: PathBuf::from("/proc"),
            mounts_file: PathBuf::from("/proc/mounts"),
            current_uid: unsafe { libc::geteuid() },
            now_unix_secs: None,
            dev_overrides: HashMap::new(),
        }
    }

    fn effective_now_secs(&self) -> u64 {
        self.now_unix_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        })
    }

    pub fn abbreviate_path(&self, path: &Path) -> String {
        if let Some(home) = &self.home_dir {
            let clean_home = strip_trailing_slashes_care(home);
            if let Ok(rel) = path.strip_prefix(&clean_home) {
                let s = crate::utils::format::sanitize_display_text(&rel.display().to_string());
                return if s.is_empty() {
                    "~".to_string()
                } else {
                    format!("~/{s}")
                };
            }
        }
        crate::utils::format::sanitize_display_text(&path.display().to_string())
    }
}

fn effective_dev(path: &Path, raw_dev: u64, overrides: &HashMap<PathBuf, u64>) -> u64 {
    overrides.get(path).copied().unwrap_or(raw_dev)
}

fn parse_mount_points(mounts_file: &Path) -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    set.insert(PathBuf::from("/"));
    if let Ok(raw) = fs::read(mounts_file) {
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let mut parts = line.split(' ');
            let _dev = parts.next();
            if let Some(mnt) = parts.next() {
                let unescaped = mnt
                    .replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\");
                if !unescaped.is_empty() {
                    set.insert(PathBuf::from(unescaped));
                }
            }
        }
    }
    set
}

fn is_forbidden_system_prefix_for_paths(candidate: &Path, paths: &SystemCarePaths) -> bool {
    let path_str = candidate.to_string_lossy();
    if path_str == "/" || path_str == "/home" || path_str == "/media" {
        return true;
    }
    // Support ostree/immutable Linux layouts where `$HOME` is legitimately `/var/home/<user>`
    if let Some(home) = paths.home_dir.as_deref() {
        let home_str = home.to_string_lossy();
        if has_path_prefix(&home_str, "/var/home")
            && home != Path::new("/var/home")
            && candidate.starts_with(home)
        {
            return false;
        }
    }
    const SYSTEM_ROOTS: [&str; 17] = [
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/var", "/opt", "/boot", "/proc",
        "/sys", "/dev", "/run", "/snap", "/root", "/srv", "/mnt",
    ];
    SYSTEM_ROOTS.iter().any(|p| has_path_prefix(&path_str, p))
}

fn is_protected_user_top_dir(comp_lower: &str) -> bool {
    matches!(
        comp_lower,
        "documents"
            | "downloads"
            | "desktop"
            | "pictures"
            | "music"
            | "videos"
            | "projects"
            | "public"
            | "templates"
            | ".config"
            | ".ssh"
            | ".gnupg"
            | ".pki"
            | ".mozilla"
            | "snap"
    )
}

fn validate_safe_cache_home(cache_home: &Path, paths: &SystemCarePaths) -> Result<(), String> {
    let clean_cache = strip_trailing_slashes_care(cache_home);
    let cache_home = clean_cache.as_path();
    if !cache_home.is_absolute()
        || has_unsafe_components(cache_home)
        || cache_home == Path::new("/")
    {
        return Err(format!(
            "Unsafe cache root configuration '{}'.",
            cache_home.display()
        ));
    }
    if is_forbidden_system_prefix_for_paths(cache_home, paths) {
        return Err(format!(
            "Refusing cache root '{}' inside protected system hierarchy.",
            cache_home.display()
        ));
    }
    if cache_home == paths.tmp_dir || cache_home.starts_with(&paths.tmp_dir) {
        return Err(format!(
            "Refusing cache root '{}' overlapping temporary directory '{}'.",
            cache_home.display(),
            paths.tmp_dir.display()
        ));
    }
    if let Some(home) = paths.home_dir.as_deref() {
        if cache_home == home {
            return Err(format!(
                "Refusing XDG_CACHE_HOME equal to user home '{}'.",
                home.display()
            ));
        }
        if let Ok(rel) = cache_home.strip_prefix(home) {
            let mut comps = rel.components();
            let Some(Component::Normal(first)) = comps.next() else {
                return Err(format!(
                    "Invalid relative cache root '{}'.",
                    cache_home.display()
                ));
            };
            let first_lower = first.to_string_lossy().to_ascii_lowercase();
            if is_protected_user_top_dir(&first_lower) {
                return Err(format!(
                    "Refusing XDG_CACHE_HOME '{}' inside user data/config directory.",
                    cache_home.display()
                ));
            }
            let has_cache_marker = rel.components().any(|c| match c {
                Component::Normal(os) => {
                    os.to_string_lossy().to_ascii_lowercase().contains("cache")
                }
                _ => false,
            });
            if !has_cache_marker {
                return Err(format!(
                    "Refusing XDG_CACHE_HOME '{}' without an explicit cache directory component.",
                    cache_home.display()
                ));
            }
            return Ok(());
        }
    }

    // External cache directory outside `$HOME` (e.g. secondary SSD): require explicit `cache` name
    let leaf_ok = cache_home
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase().contains("cache"))
        .unwrap_or(false);
    if !leaf_ok {
        return Err(format!(
            "Refusing external XDG_CACHE_HOME '{}' whose directory name does not identify a cache.",
            cache_home.display()
        ));
    }
    if let Some(parent) = cache_home.parent() {
        if let Ok(psym) = fs::symlink_metadata(parent) {
            if psym.file_type().is_symlink() {
                return Err(format!(
                    "Refusing external XDG_CACHE_HOME under symlinked parent '{}'.",
                    parent.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_safe_trash_dir(trash_dir: &Path, paths: &SystemCarePaths) -> Result<(), String> {
    let clean_trash = strip_trailing_slashes_care(trash_dir);
    let trash_dir = clean_trash.as_path();
    if !trash_dir.is_absolute() || has_unsafe_components(trash_dir) || trash_dir == Path::new("/") {
        return Err(format!(
            "Unsafe Trash root configuration '{}'.",
            trash_dir.display()
        ));
    }
    if is_forbidden_system_prefix_for_paths(trash_dir, paths) {
        return Err(format!(
            "Refusing Trash root '{}' inside protected system hierarchy.",
            trash_dir.display()
        ));
    }
    if trash_dir == paths.tmp_dir || trash_dir.starts_with(&paths.tmp_dir) {
        return Err(format!(
            "Refusing Trash root '{}' overlapping temporary directory '{}'.",
            trash_dir.display(),
            paths.tmp_dir.display()
        ));
    }
    let leaf_ok = trash_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "Trash" || n.starts_with(".Trash"))
        .unwrap_or(false);
    if !leaf_ok {
        return Err(format!(
            "Refusing Trash root '{}' without explicit Trash directory leaf.",
            trash_dir.display()
        ));
    }
    if let Some(home) = paths.home_dir.as_deref() {
        if trash_dir == home {
            return Err(format!(
                "Refusing Trash root equal to user home '{}'.",
                home.display()
            ));
        }
        if let Ok(rel) = trash_dir.strip_prefix(home) {
            if let Some(Component::Normal(first)) = rel.components().next() {
                if is_protected_user_top_dir(&first.to_string_lossy().to_ascii_lowercase()) {
                    return Err(format!(
                        "Refusing Trash root '{}' inside user data/config directory.",
                        trash_dir.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn resolve_cleanup_anchor<'a>(base_dir: &'a Path, paths: &'a SystemCarePaths) -> &'a Path {
    if let Some(home) = paths.home_dir.as_deref() {
        if base_dir.starts_with(home) {
            return home;
        }
    }
    base_dir
}

pub fn validate_cleanup_root_path(candidate: &Path, paths: &SystemCarePaths) -> Result<(), String> {
    let clean_cand = strip_trailing_slashes_care(candidate);
    let candidate = clean_cand.as_path();
    if !candidate.is_absolute() {
        return Err(format!(
            "Rejected non-absolute cleanup path '{}'.",
            candidate.display()
        ));
    }
    if has_unsafe_components(candidate) {
        return Err(format!(
            "Rejected path '{}' containing relative traversal components.",
            candidate.display()
        ));
    }
    let cand_str = candidate.to_string_lossy();
    if cand_str == "/" {
        return Err("Refusing to clean filesystem root '/'.".to_string());
    }

    if is_forbidden_system_prefix_for_paths(candidate, paths) {
        return Err(format!(
            "Refusing to clean protected system path '{}'.",
            candidate.display()
        ));
    }

    if let Some(home) = &paths.home_dir {
        if candidate == home {
            return Err(format!(
                "Refusing to clean user home root '{}'.",
                home.display()
            ));
        }
    }
    if let Some(cache) = &paths.cache_home {
        if candidate == cache {
            return Err(format!(
                "Refusing to clean broad cache root '{}' without category scoping.",
                cache.display()
            ));
        }
    }
    if let Some(trash) = &paths.trash_dir {
        if candidate == trash {
            return Err(format!(
                "Refusing to delete Trash root '{}' itself.",
                trash.display()
            ));
        }
    }
    if candidate == paths.tmp_dir {
        return Err(format!(
            "Refusing to delete temporary directory root '{}' itself.",
            paths.tmp_dir.display()
        ));
    }

    // Check against mount roots from `/proc/mounts`
    let mount_points = parse_mount_points(&paths.mounts_file);
    if mount_points.contains(candidate) {
        return Err(format!(
            "Refusing to clean filesystem mount point '{}'.",
            candidate.display()
        ));
    }

    // Verify `candidate` falls strictly under one of the approved user cleanup roots
    let under_tmp = candidate.starts_with(&paths.tmp_dir) && candidate != paths.tmp_dir;
    let valid_cache_home = paths
        .cache_home
        .as_deref()
        .filter(|c| validate_safe_cache_home(c, paths).is_ok());
    let valid_trash_dir = paths
        .trash_dir
        .as_deref()
        .filter(|t| validate_safe_trash_dir(t, paths).is_ok());

    let under_thumbnails = valid_cache_home
        .map(|c| {
            let th = c.join("thumbnails");
            candidate == th || candidate.starts_with(&th)
        })
        .unwrap_or(false);
    let under_tooling = valid_cache_home
        .map(|c| {
            ALLOWED_TOOLING_CACHES.iter().any(|(sub, _)| {
                let dir = c.join(sub);
                candidate == dir || candidate.starts_with(&dir)
            })
        })
        .unwrap_or(false);
    let under_trash = valid_trash_dir
        .map(|t| {
            ["files", "info", "expunged"].iter().any(|sub| {
                let dir = t.join(sub);
                candidate == dir || candidate.starts_with(&dir)
            })
        })
        .unwrap_or(false);

    if !(under_tmp || under_thumbnails || under_tooling || under_trash) {
        return Err(format!(
            "Rejected path '{}' outside approved user cleanup roots.",
            candidate.display()
        ));
    }

    // Reject if candidate or any intermediate component from its base anchor is a symlink
    let anchor = if under_tmp {
        Some(paths.tmp_dir.as_path())
    } else if under_thumbnails || under_tooling {
        valid_cache_home.map(|c| resolve_cleanup_anchor(c, paths))
    } else {
        valid_trash_dir.map(|t| resolve_cleanup_anchor(t, paths))
    };
    if let Some(base) = anchor {
        if let Ok(base_sym) = fs::symlink_metadata(base) {
            if base_sym.file_type().is_symlink() {
                return Err(format!(
                    "Refusing cleanup under symlinked base '{}'.",
                    base.display()
                ));
            }
        }
        if let Ok(rel) = candidate.strip_prefix(base) {
            let mut cur = base.to_path_buf();
            for comp in rel.components() {
                cur.push(comp.as_os_str());
                if let Ok(sym) = fs::symlink_metadata(&cur) {
                    if sym.file_type().is_symlink() {
                        return Err(format!(
                            "Refusing cleanup across symlinked path '{}'.",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

struct ActiveProcessContext {
    running_bins: HashSet<String>,
    open_paths: HashSet<PathBuf>,
    scoped_cwds: HashSet<PathBuf>,
    open_inodes: HashSet<(u64, u64)>,
}

fn normalize_bin_basename(raw_arg: &str) -> Option<String> {
    let trimmed = raw_arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())?
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return None;
    }
    Some(base)
}

fn insert_bin_and_family(set: &mut HashSet<String>, raw_arg: &str) {
    let Some(base) = normalize_bin_basename(raw_arg) else {
        return;
    };
    if base.starts_with("python3.") {
        set.insert("python3".to_string());
    } else if base.starts_with("pip3.") {
        set.insert("pip3".to_string());
    }
    set.insert(base);
}

fn build_scoped_root_mappings(paths: &SystemCarePaths) -> Vec<(PathBuf, PathBuf)> {
    let mut mappings = Vec::with_capacity(6);
    for root_opt in [
        Some(paths.tmp_dir.as_path()),
        paths.cache_home.as_deref(),
        paths.trash_dir.as_deref(),
    ] {
        let Some(logical) = root_opt else {
            continue;
        };
        mappings.push((logical.to_path_buf(), logical.to_path_buf()));
        if let Ok(canon) = fs::canonicalize(logical) {
            if canon != logical {
                mappings.push((canon, logical.to_path_buf()));
            }
        }
    }
    mappings
}

fn map_to_scoped_logical(
    raw_target: &Path,
    mappings: &[(PathBuf, PathBuf)],
) -> Option<(PathBuf, bool)> {
    for (match_prefix, logical_root) in mappings {
        if let Ok(rel) = raw_target.strip_prefix(match_prefix) {
            let is_strict_descendant = !rel.as_os_str().is_empty();
            let mapped = if is_strict_descendant {
                logical_root.join(rel)
            } else {
                logical_root.clone()
            };
            return Some((mapped, is_strict_descendant));
        }
    }
    None
}

impl ActiveProcessContext {
    fn collect(paths: &SystemCarePaths) -> Self {
        let mut running_bins = HashSet::new();
        let mut open_paths = HashSet::new();
        let mut scoped_cwds = HashSet::new();
        let mut open_inodes = HashSet::new();

        let Ok(rd) = fs::read_dir(&paths.proc_root) else {
            return Self {
                running_bins,
                open_paths,
                scoped_cwds,
                open_inodes,
            };
        };

        let scoped_mappings = build_scoped_root_mappings(paths);

        for entry in rd.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pdir = entry.path();

            // Check same UID via status
            let Ok(status_file) = File::open(pdir.join("status")) else {
                continue;
            };
            let mut status_buf = String::new();
            if status_file
                .take(4096)
                .read_to_string(&mut status_buf)
                .is_err()
            {
                continue;
            }
            let same_uid = status_buf.lines().any(|line| {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    rest.split_whitespace()
                        .take(2)
                        .any(|tok| tok.parse::<u32>().ok() == Some(paths.current_uid))
                } else {
                    false
                }
            });
            if !same_uid {
                continue;
            }

            if let Ok(exe_target) = fs::read_link(pdir.join("exe")) {
                if let Some(s) = exe_target.to_str() {
                    insert_bin_and_family(&mut running_bins, s);
                }
            }

            if let Ok(cmd_file) = File::open(pdir.join("cmdline")) {
                let mut cmd_bytes = Vec::new();
                if cmd_file.take(4096).read_to_end(&mut cmd_bytes).is_ok() && !cmd_bytes.is_empty()
                {
                    for arg in cmd_bytes.split(|&b| b == 0).take(16) {
                        if !arg.is_empty() {
                            let s = String::from_utf8_lossy(arg);
                            if !s.starts_with('-') {
                                insert_bin_and_family(&mut running_bins, &s);
                            }
                        }
                    }
                }
            }

            if let Ok(cwd) = fs::read_link(pdir.join("cwd")) {
                if let Some((logical_cwd, is_strict_descendant)) =
                    map_to_scoped_logical(&cwd, &scoped_mappings)
                {
                    if is_strict_descendant {
                        if let Ok(meta) = fs::symlink_metadata(&cwd) {
                            let dev = effective_dev(&logical_cwd, meta.dev(), &paths.dev_overrides);
                            open_inodes.insert((dev, meta.ino()));
                        }
                        scoped_cwds.insert(logical_cwd.clone());
                        open_paths.insert(logical_cwd);
                    }
                }
            }

            if let Ok(fds) = fs::read_dir(pdir.join("fd")) {
                for fd_ent in fds.flatten() {
                    if let Ok(target) = fs::read_link(fd_ent.path()) {
                        if !target.is_absolute() {
                            continue;
                        }
                        if let Some((logical_target, _)) =
                            map_to_scoped_logical(&target, &scoped_mappings)
                        {
                            if let Ok(meta) = fs::symlink_metadata(&target) {
                                let dev = effective_dev(
                                    &logical_target,
                                    meta.dev(),
                                    &paths.dev_overrides,
                                );
                                open_inodes.insert((dev, meta.ino()));
                            }
                            open_paths.insert(logical_target);
                        }
                    }
                }
            }
        }

        Self {
            running_bins,
            open_paths,
            scoped_cwds,
            open_inodes,
        }
    }

    fn is_in_use(&self, path: &Path, inode: (u64, u64)) -> bool {
        if self.open_inodes.contains(&inode) || self.open_paths.contains(path) {
            return true;
        }
        if self
            .scoped_cwds
            .iter()
            .any(|cwd| path == cwd || path.starts_with(cwd) || cwd.starts_with(path))
        {
            return true;
        }
        self.open_paths.iter().any(|op| op.starts_with(path))
    }

    fn is_tooling_active(&self, cache_dir: &Path, bins: &[&str]) -> bool {
        if bins.iter().any(|b| self.running_bins.contains(*b)) {
            return true;
        }
        self.open_paths.iter().any(|op| op.starts_with(cache_dir))
            || self
                .scoped_cwds
                .iter()
                .any(|cwd| cwd.starts_with(cache_dir))
    }
}

fn is_protected_temp_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    const PROTECTED_PREFIXES: [&str; 22] = [
        "systemd-private-",
        "dbus-",
        "ssh-",
        "gpg-",
        "tmux-",
        "screen-",
        "wayland-",
        "pipewire-",
        "pulse-",
        "at-spi",
        "ibus",
        "gvfs",
        "snap.",
        "flatpak-",
        "krb5cc_",
        "runtime-",
        "sddm-",
        "gdm-",
        "kio-",
        "akonadi-",
        "core.",
        "banyux_stage",
    ];
    if PROTECTED_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    const PROTECTED_SUFFIXES: [&str; 10] = [
        ".sock", ".socket", ".pid", ".lock", ".lck", ".log", ".journal", ".dmp", ".mdmp", ".crash",
    ];
    if PROTECTED_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    lower.contains("apport")
}

fn is_valid_thumbnail_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".png") || lower.ends_with(".tmp")
}

struct BoundedPreviewCollector {
    eligible_heap: BinaryHeap<Reverse<PreviewItem>>,
    excluded_vec: Vec<PreviewItem>,
}

impl BoundedPreviewCollector {
    fn new() -> Self {
        Self {
            eligible_heap: BinaryHeap::with_capacity(MAX_ELIGIBLE_PREVIEW_ITEMS + 1),
            excluded_vec: Vec::with_capacity(MAX_EXCLUDED_PREVIEW_ITEMS),
        }
    }

    fn push_eligible(&mut self, display_path: String, size_bytes: u64) {
        let item = PreviewItem {
            size_bytes,
            display_path,
            exclusion: None,
        };
        if self.eligible_heap.len() < MAX_ELIGIBLE_PREVIEW_ITEMS {
            self.eligible_heap.push(Reverse(item));
        } else if let Some(smallest) = self.eligible_heap.peek() {
            if item.size_bytes > smallest.0.size_bytes {
                let _ = self.eligible_heap.pop();
                self.eligible_heap.push(Reverse(item));
            }
        }
    }

    fn push_excluded(&mut self, display_path: String, size_bytes: u64, reason: ExclusionReason) {
        if self.excluded_vec.len() < MAX_EXCLUDED_PREVIEW_ITEMS {
            self.excluded_vec.push(PreviewItem {
                size_bytes,
                display_path,
                exclusion: Some(reason),
            });
        }
    }

    fn finish(self) -> (Vec<PreviewItem>, Vec<PreviewItem>) {
        let mut elig: Vec<PreviewItem> = self.eligible_heap.into_iter().map(|r| r.0).collect();
        elig.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.display_path.cmp(&b.display_path))
        });
        (elig, self.excluded_vec)
    }
}

struct ProgressTracker<'a> {
    cancel: Option<&'a AtomicBool>,
    on_progress: Option<&'a dyn Fn(ScanProgressInfo)>,
    current_category: &'static str,
    dirs_scanned: u64,
    files_scanned: u64,
    ops: u64,
    last_emit: Instant,
}

impl<'a> ProgressTracker<'a> {
    fn new(
        cancel: Option<&'a AtomicBool>,
        on_progress: Option<&'a dyn Fn(ScanProgressInfo)>,
    ) -> Self {
        Self {
            cancel,
            on_progress,
            current_category: "",
            dirs_scanned: 0,
            files_scanned: 0,
            ops: 0,
            last_emit: Instant::now(),
        }
    }

    fn set_category(&mut self, title: &'static str) -> bool {
        self.current_category = title;
        !self.is_cancelled()
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    fn step_entry(&mut self, is_dir: bool) -> bool {
        if is_dir {
            self.dirs_scanned += 1;
        } else {
            self.files_scanned += 1;
        }
        self.ops += 1;
        if self.ops % CANCEL_CHECK_STRIDE == 0 {
            if self.is_cancelled() {
                return false;
            }
            if let Some(cb) = self.on_progress {
                if self.last_emit.elapsed() >= Duration::from_millis(PROGRESS_THROTTLE_MS) {
                    self.last_emit = Instant::now();
                    cb(ScanProgressInfo {
                        current_category: self.current_category,
                        dirs_scanned: self.dirs_scanned,
                        files_scanned: self.files_scanned,
                    });
                }
            }
        }
        true
    }
}

fn allocated_meta_bytes(meta: &fs::Metadata) -> u64 {
    meta.len().min(meta.blocks().saturating_mul(512))
}

fn allocated_stat_bytes(st: &libc::stat) -> u64 {
    let logical = st.st_size.max(0) as u64;
    let blocks = st.st_blocks.max(0) as u64;
    logical.min(blocks.saturating_mul(512))
}

#[derive(Default)]
struct SubtreeAccumulator {
    measured_bytes: u64,
    measured_items: u64,
    reclaimable_bytes: u64,
    eligible_items: u64,
    exclusions: ExclusionBreakdown,
    seen_measured_inodes: HashSet<(u64, u64)>,
    eligible_hardlinks: HashMap<(u64, u64), (u64, u64, u64)>,
}

impl SubtreeAccumulator {
    fn record_measured_file(&mut self, inode: (u64, u64), nlink: u64, fsize: u64) {
        self.measured_items += 1;
        if nlink <= 1 || self.seen_measured_inodes.insert(inode) {
            self.measured_bytes = self.measured_bytes.saturating_add(fsize);
        }
    }

    fn record_eligible_file(&mut self, inode: (u64, u64), nlink: u64, fsize: u64) {
        self.eligible_items += 1;
        if nlink <= 1 {
            self.reclaimable_bytes = self.reclaimable_bytes.saturating_add(fsize);
        } else {
            self.eligible_hardlinks
                .entry(inode)
                .and_modify(|e| e.1 += 1)
                .or_insert((nlink, 1, fsize));
        }
    }

    fn finalize_reclaimable(&mut self) {
        for (_inode, (nlink, seen_eligible, fsize)) in self.eligible_hardlinks.drain() {
            if seen_eligible >= nlink {
                self.reclaimable_bytes = self.reclaimable_bytes.saturating_add(fsize);
            }
        }
    }
}

enum SubtreeMode<'a> {
    EligibleAllOwnedRegular,
    ThumbnailFilesOnly,
    ReadOnlyMeasureOnly,
    TempChildren {
        now_secs: u64,
    },
    TrashInfo {
        files_unreadable: bool,
        preserved_stems: &'a HashMap<OsString, ExclusionReason>,
    },
}

fn trashinfo_stem_os(fname: &OsStr) -> Option<&OsStr> {
    let bytes = fname.as_bytes();
    let suffix = b".trashinfo";
    if bytes.len() > suffix.len() && bytes.ends_with(suffix) {
        Some(OsStr::from_bytes(&bytes[..bytes.len() - suffix.len()]))
    } else {
        None
    }
}

fn has_symlink_from_anchor(anchor: &Path, target: &Path) -> bool {
    let clean_anchor = strip_trailing_slashes_care(anchor);
    let clean_target = strip_trailing_slashes_care(target);
    if let Ok(sym) = fs::symlink_metadata(&clean_anchor) {
        if sym.file_type().is_symlink() {
            return true;
        }
    }
    let Ok(rel) = clean_target.strip_prefix(&clean_anchor) else {
        return false;
    };
    let mut cur = clean_anchor;
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(sym) = fs::symlink_metadata(&cur) {
            if sym.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn walk_subtree_for_scan(
    dir: &Path,
    root_dev: u64,
    depth: usize,
    mode: &SubtreeMode<'_>,
    forced_exclusion: Option<ExclusionReason>,
    ctx: &ActiveProcessContext,
    paths: &SystemCarePaths,
    mount_points: &HashSet<PathBuf>,
    acc: &mut SubtreeAccumulator,
    previews: &mut BoundedPreviewCollector,
    tracker: &mut ProgressTracker<'_>,
) -> bool {
    if !tracker.step_entry(true) {
        return false;
    }
    if depth > MAX_SCAN_DEPTH {
        acc.exclusions.record(ExclusionReason::UnclassifiedEntry);
        return true;
    }

    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            if matches!(e.kind(), ErrorKind::PermissionDenied) {
                acc.exclusions.record(ExclusionReason::PermissionDenied);
                previews.push_excluded(
                    paths.abbreviate_path(dir),
                    0,
                    ExclusionReason::PermissionDenied,
                );
            }
            return true;
        }
    };

    for ent_res in rd {
        if tracker.is_cancelled() {
            return false;
        }
        let Ok(ent) = ent_res else {
            acc.exclusions.record(ExclusionReason::PermissionDenied);
            continue;
        };
        let child_path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        let dev = effective_dev(&child_path, meta.dev(), &paths.dev_overrides);
        if dev != root_dev || mount_points.contains(&child_path) {
            acc.exclusions.record(ExclusionReason::CrossMountSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::CrossMountSkipped,
            );
            continue;
        }

        let ft = meta.file_type();
        if ft.is_symlink() {
            acc.exclusions.record(ExclusionReason::SymlinkSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::SymlinkSkipped,
            );
            continue;
        }

        let fname = ent.file_name();
        let fname_str = fname.to_string_lossy();

        if ft.is_dir() {
            let child_forced = forced_exclusion.or_else(|| {
                if !matches!(mode, SubtreeMode::ReadOnlyMeasureOnly)
                    && meta.uid() != paths.current_uid
                {
                    Some(ExclusionReason::PermissionDenied)
                } else if matches!(mode, SubtreeMode::TempChildren { .. })
                    && is_protected_temp_name(&fname_str)
                {
                    Some(ExclusionReason::ProtectedPattern)
                } else if !matches!(mode, SubtreeMode::ReadOnlyMeasureOnly)
                    && ctx.is_in_use(&child_path, (dev, meta.ino()))
                {
                    Some(ExclusionReason::InUseByRunningProcess)
                } else {
                    None
                }
            });
            if !walk_subtree_for_scan(
                &child_path,
                root_dev,
                depth + 1,
                mode,
                child_forced,
                ctx,
                paths,
                mount_points,
                acc,
                previews,
                tracker,
            ) {
                return false;
            }
            continue;
        }

        if !tracker.step_entry(false) {
            return false;
        }

        if !ft.is_file() {
            acc.exclusions.record(ExclusionReason::SpecialFileSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::SpecialFileSkipped,
            );
            continue;
        }

        let fsize = allocated_meta_bytes(&meta);
        acc.record_measured_file((dev, meta.ino()), meta.nlink(), fsize);

        if matches!(mode, SubtreeMode::ReadOnlyMeasureOnly) {
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                fsize,
                ExclusionReason::UnclassifiedEntry,
            );
            continue;
        }

        let exclusion = if let Some(forced) = forced_exclusion {
            Some(forced)
        } else if meta.uid() != paths.current_uid {
            Some(ExclusionReason::PermissionDenied)
        } else if ctx.is_in_use(&child_path, (dev, meta.ino())) {
            Some(ExclusionReason::InUseByRunningProcess)
        } else {
            match mode {
                SubtreeMode::EligibleAllOwnedRegular => None,
                SubtreeMode::ThumbnailFilesOnly => {
                    if is_valid_thumbnail_filename(&fname_str) {
                        None
                    } else {
                        Some(ExclusionReason::UnclassifiedEntry)
                    }
                }
                SubtreeMode::TempChildren { now_secs } => {
                    if is_protected_temp_name(&fname_str) {
                        Some(ExclusionReason::ProtectedPattern)
                    } else {
                        let mtime = u64::try_from(meta.mtime()).ok();
                        match mtime {
                            Some(mt)
                                if *now_secs >= mt
                                    && (*now_secs - mt) >= MIN_TEMP_IDLE_AGE_SECS =>
                            {
                                None
                            }
                            _ => Some(ExclusionReason::RecentActivity),
                        }
                    }
                }
                SubtreeMode::TrashInfo {
                    files_unreadable,
                    preserved_stems,
                } => {
                    if *files_unreadable {
                        Some(ExclusionReason::PermissionDenied)
                    } else if depth == 1 {
                        if let Some(stem) = trashinfo_stem_os(&fname) {
                            preserved_stems.get(stem).copied()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                SubtreeMode::ReadOnlyMeasureOnly => Some(ExclusionReason::UnclassifiedEntry),
            }
        };

        if let Some(reason) = exclusion {
            acc.exclusions.record(reason);
            previews.push_excluded(paths.abbreviate_path(&child_path), fsize, reason);
        } else {
            acc.record_eligible_file((dev, meta.ino()), meta.nlink(), fsize);
            previews.push_eligible(paths.abbreviate_path(&child_path), fsize);
        }
    }

    true
}

fn scan_user_temp_category(
    paths: &SystemCarePaths,
    ctx: &ActiveProcessContext,
    mount_points: &HashSet<PathBuf>,
    tracker: &mut ProgressTracker<'_>,
) -> Option<CareCategoryReport> {
    if !tracker.set_category(CareCategoryId::UserTempFiles.title()) {
        return None;
    }
    let tmp_root = strip_trailing_slashes_care(&paths.tmp_dir);
    let display_path = paths.abbreviate_path(&tmp_root);
    let desc = "User-owned temporary files in /tmp idle for at least 24 hours and not held open by active processes.";
    let safety = "Excludes system/other-user files, dot-files (.X11-unix), sockets, locks, logs, crash dumps, open FDs, and files modified < 24h ago.";

    let sym = match fs::symlink_metadata(&tmp_root) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::UserTempFiles,
                title: CareCategoryId::UserTempFiles.title(),
                description: desc,
                display_path,
                target_root: tmp_root.clone(),
                status: CategoryStatus::Unavailable,
                confidence: ScanConfidence::Unavailable,
                measured_bytes: None,
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Unavailable: /tmp directory was not found.".to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(CareCategoryReport {
                id: CareCategoryId::UserTempFiles,
                title: CareCategoryId::UserTempFiles.title(),
                description: desc,
                display_path,
                target_root: tmp_root.clone(),
                status: CategoryStatus::PermissionLimited,
                confidence: ScanConfidence::PartialPermissions,
                measured_bytes: None,
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown {
                    permission_denied: 1,
                    ..ExclusionBreakdown::default()
                },
                eligibility_reason: "Permission denied inspecting /tmp.".to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
    };

    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::UserTempFiles,
            title: CareCategoryId::UserTempFiles.title(),
            description: desc,
            display_path,
            target_root: tmp_root.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Read-only: /tmp is a symbolic link or non-directory on this host."
                .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let tmp_dev = effective_dev(&tmp_root, sym.dev(), &paths.dev_overrides);
    let now_secs = paths.effective_now_secs();
    let mut acc = SubtreeAccumulator::default();
    let mut previews = BoundedPreviewCollector::new();

    let Ok(rd) = fs::read_dir(&tmp_root) else {
        return Some(CareCategoryReport {
            id: CareCategoryId::UserTempFiles,
            title: CareCategoryId::UserTempFiles.title(),
            description: desc,
            display_path,
            target_root: tmp_root.clone(),
            status: CategoryStatus::PermissionLimited,
            confidence: ScanConfidence::PartialPermissions,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                permission_denied: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Permission denied listing /tmp.".to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    };

    for ent_res in rd {
        if tracker.is_cancelled() {
            return None;
        }
        let Ok(ent) = ent_res else {
            continue;
        };
        let child_path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        let dev = effective_dev(&child_path, meta.dev(), &paths.dev_overrides);
        if dev != tmp_dev || mount_points.contains(&child_path) {
            if meta.uid() == paths.current_uid || mount_points.contains(&child_path) {
                acc.exclusions.record(ExclusionReason::CrossMountSkipped);
                previews.push_excluded(
                    paths.abbreviate_path(&child_path),
                    0,
                    ExclusionReason::CrossMountSkipped,
                );
            }
            continue;
        }
        // Only inspect entries owned by the current user
        if meta.uid() != paths.current_uid {
            continue;
        }

        let ft = meta.file_type();
        if ft.is_symlink() {
            acc.exclusions.record(ExclusionReason::SymlinkSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::SymlinkSkipped,
            );
            continue;
        }

        let fname = ent.file_name();
        let fname_str = fname.to_string_lossy();
        let forced = if is_protected_temp_name(&fname_str) {
            Some(ExclusionReason::ProtectedPattern)
        } else if ctx.is_in_use(&child_path, (dev, meta.ino())) {
            Some(ExclusionReason::InUseByRunningProcess)
        } else {
            None
        };

        if ft.is_dir() {
            if !walk_subtree_for_scan(
                &child_path,
                tmp_dev,
                1,
                &SubtreeMode::TempChildren { now_secs },
                forced,
                ctx,
                paths,
                mount_points,
                &mut acc,
                &mut previews,
                tracker,
            ) {
                return None;
            }
        } else if ft.is_file() {
            if !tracker.step_entry(false) {
                return None;
            }
            let fsize = allocated_meta_bytes(&meta);
            acc.record_measured_file((dev, meta.ino()), meta.nlink(), fsize);
            let reason = forced.or_else(|| {
                let mtime = u64::try_from(meta.mtime()).ok();
                match mtime {
                    Some(mt) if now_secs >= mt && (now_secs - mt) >= MIN_TEMP_IDLE_AGE_SECS => None,
                    _ => Some(ExclusionReason::RecentActivity),
                }
            });
            if let Some(r) = reason {
                acc.exclusions.record(r);
                previews.push_excluded(paths.abbreviate_path(&child_path), fsize, r);
            } else {
                acc.record_eligible_file((dev, meta.ino()), meta.nlink(), fsize);
                previews.push_eligible(paths.abbreviate_path(&child_path), fsize);
            }
        } else {
            acc.exclusions.record(ExclusionReason::SpecialFileSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::SpecialFileSkipped,
            );
        }
    }

    acc.finalize_reclaimable();
    let (eligible_preview, excluded_preview) = previews.finish();
    let confidence = if acc.exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::ExactVerified
    };
    let status = if acc.eligible_items > 0 {
        CategoryStatus::Cleanable
    } else if acc.exclusions.permission_denied > 0 {
        CategoryStatus::PermissionLimited
    } else {
        CategoryStatus::CleanZero
    };
    let eligibility_reason = if acc.eligible_items > 0 {
        format!(
            "{} idle user temp file(s) (>=24h old, not open) eligible for safe removal.",
            acc.eligible_items
        )
    } else if acc.measured_items > 0 || acc.exclusions.total() > 0 {
        format!(
            "No stale temp files eligible ({}).",
            acc.exclusions.summary_line()
        )
    } else {
        "No user-owned temporary files present in /tmp.".to_string()
    };

    Some(CareCategoryReport {
        id: CareCategoryId::UserTempFiles,
        title: CareCategoryId::UserTempFiles.title(),
        description: desc,
        display_path,
        target_root: tmp_root.clone(),
        status,
        confidence,
        measured_bytes: Some(acc.measured_bytes),
        measured_items: acc.measured_items,
        reclaimable_bytes: acc.reclaimable_bytes,
        eligible_items: acc.eligible_items,
        exclusions: acc.exclusions,
        eligibility_reason,
        safety_note: safety.to_string(),
        eligible_preview,
        excluded_preview,
    })
}

fn scan_thumbnail_cache_category(
    paths: &SystemCarePaths,
    ctx: &ActiveProcessContext,
    mount_points: &HashSet<PathBuf>,
    tracker: &mut ProgressTracker<'_>,
) -> Option<CareCategoryReport> {
    if !tracker.set_category(CareCategoryId::ThumbnailCache.title()) {
        return None;
    }
    let desc = "FreeDesktop cached image, video, and document preview thumbnails under ~/.cache/thumbnails.";
    let safety = "Only removes regular .png/.tmp files inside standard normal/large/x-large/xx-large/fail folders; regenerated automatically on demand.";

    let Some(raw_cache_home) = &paths.cache_home else {
        return Some(unavailable_report(
            CareCategoryId::ThumbnailCache,
            desc,
            safety,
            PathBuf::from("~/.cache/thumbnails"),
            "Unavailable: $HOME/.cache is not configured.",
        ));
    };
    let cache_home_buf = strip_trailing_slashes_care(raw_cache_home);
    let cache_home = &cache_home_buf;
    let thumb_root = cache_home.join("thumbnails");
    let display_path = paths.abbreviate_path(&thumb_root);

    if let Err(reason) = validate_safe_cache_home(cache_home, paths) {
        return Some(CareCategoryReport {
            id: CareCategoryId::ThumbnailCache,
            title: CareCategoryId::ThumbnailCache.title(),
            description: desc,
            display_path,
            target_root: thumb_root,
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown::default(),
            eligibility_reason: format!("Blocked by safety policy: {reason}"),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }
    let anchor = resolve_cleanup_anchor(cache_home, paths);
    if has_symlink_from_anchor(anchor, cache_home) {
        return Some(CareCategoryReport {
            id: CareCategoryId::ThumbnailCache,
            title: CareCategoryId::ThumbnailCache.title(),
            description: desc,
            display_path,
            target_root: thumb_root,
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Blocked by safety policy: cache path traverses a symbolic link."
                .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let cache_sym = match fs::symlink_metadata(cache_home) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::ThumbnailCache,
                title: CareCategoryId::ThumbnailCache.title(),
                description: desc,
                display_path,
                target_root: thumb_root,
                status: CategoryStatus::CleanZero,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(0),
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Thumbnail cache directory has not been created yet (0 B)."
                    .to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(permission_limited_report(
                CareCategoryId::ThumbnailCache,
                desc,
                safety,
                thumb_root,
                display_path,
            ));
        }
    };
    if cache_sym.file_type().is_symlink() || !cache_sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::ThumbnailCache,
            title: CareCategoryId::ThumbnailCache.title(),
            description: desc,
            display_path,
            target_root: thumb_root,
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason:
                "Blocked by safety policy: cache root is a symlink rather than a regular directory."
                    .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }
    let cache_dev = effective_dev(cache_home, cache_sym.dev(), &paths.dev_overrides);

    let sym = match fs::symlink_metadata(&thumb_root) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::ThumbnailCache,
                title: CareCategoryId::ThumbnailCache.title(),
                description: desc,
                display_path,
                target_root: thumb_root,
                status: CategoryStatus::CleanZero,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(0),
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Thumbnail cache directory has not been created yet (0 B)."
                    .to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(permission_limited_report(
                CareCategoryId::ThumbnailCache,
                desc,
                safety,
                thumb_root,
                display_path,
            ));
        }
    };

    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::ThumbnailCache,
            title: CareCategoryId::ThumbnailCache.title(),
            description: desc,
            display_path,
            target_root: thumb_root,
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason:
                "Blocked by safety policy: ~/.cache/thumbnails is a symlink rather than a regular directory."
                    .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let root_dev = effective_dev(&thumb_root, sym.dev(), &paths.dev_overrides);
    if root_dev != cache_dev || mount_points.contains(&thumb_root) {
        return Some(CareCategoryReport {
            id: CareCategoryId::ThumbnailCache,
            title: CareCategoryId::ThumbnailCache.title(),
            description: desc,
            display_path,
            target_root: thumb_root,
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                mounts_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason:
                "Blocked by safety policy: thumbnails directory crosses a filesystem mount boundary."
                    .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }
    let mut acc = SubtreeAccumulator::default();
    let mut previews = BoundedPreviewCollector::new();

    let Ok(rd) = fs::read_dir(&thumb_root) else {
        return Some(permission_limited_report(
            CareCategoryId::ThumbnailCache,
            desc,
            safety,
            thumb_root,
            display_path,
        ));
    };

    for ent_res in rd {
        if tracker.is_cancelled() {
            return None;
        }
        let Ok(ent) = ent_res else {
            acc.exclusions.record(ExclusionReason::PermissionDenied);
            continue;
        };
        let child_path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        let dev = effective_dev(&child_path, meta.dev(), &paths.dev_overrides);
        if dev != root_dev || mount_points.contains(&child_path) {
            acc.exclusions.record(ExclusionReason::CrossMountSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::CrossMountSkipped,
            );
            continue;
        }
        let ft = meta.file_type();
        if ft.is_symlink() {
            acc.exclusions.record(ExclusionReason::SymlinkSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                0,
                ExclusionReason::SymlinkSkipped,
            );
            continue;
        }
        let fname = ent.file_name();
        let fname_str = fname.to_string_lossy();
        if ft.is_dir() {
            let forced = if !ALLOWED_THUMBNAIL_SUBDIRS.contains(&fname_str.as_ref()) {
                Some(ExclusionReason::UnclassifiedEntry)
            } else if meta.uid() != paths.current_uid {
                Some(ExclusionReason::PermissionDenied)
            } else if ctx.is_in_use(&child_path, (dev, meta.ino())) {
                Some(ExclusionReason::InUseByRunningProcess)
            } else {
                None
            };
            if !walk_subtree_for_scan(
                &child_path,
                root_dev,
                1,
                &SubtreeMode::ThumbnailFilesOnly,
                forced,
                ctx,
                paths,
                mount_points,
                &mut acc,
                &mut previews,
                tracker,
            ) {
                return None;
            }
        } else if ft.is_file() {
            let fsize = allocated_meta_bytes(&meta);
            acc.record_measured_file((dev, meta.ino()), meta.nlink(), fsize);
            acc.exclusions.record(ExclusionReason::UnclassifiedEntry);
            previews.push_excluded(
                paths.abbreviate_path(&child_path),
                fsize,
                ExclusionReason::UnclassifiedEntry,
            );
        } else {
            acc.exclusions.record(ExclusionReason::SpecialFileSkipped);
        }
    }

    acc.finalize_reclaimable();
    let (eligible_preview, excluded_preview) = previews.finish();
    let confidence = if acc.exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::ExactVerified
    };
    let status = if acc.eligible_items > 0 {
        CategoryStatus::Cleanable
    } else if acc.exclusions.permission_denied > 0 {
        CategoryStatus::PermissionLimited
    } else {
        CategoryStatus::CleanZero
    };
    let eligibility_reason = if acc.eligible_items > 0 {
        format!(
            "{} cached thumbnail file(s) verified safe to remove.",
            acc.eligible_items
        )
    } else if acc.exclusions.permission_denied > 0 {
        format!(
            "Permission denied reading thumbnail subdirectories ({}).",
            acc.exclusions.summary_line()
        )
    } else {
        "No cached thumbnail files to clean.".to_string()
    };

    Some(CareCategoryReport {
        id: CareCategoryId::ThumbnailCache,
        title: CareCategoryId::ThumbnailCache.title(),
        description: desc,
        display_path,
        target_root: thumb_root,
        status,
        confidence,
        measured_bytes: Some(acc.measured_bytes),
        measured_items: acc.measured_items,
        reclaimable_bytes: acc.reclaimable_bytes,
        eligible_items: acc.eligible_items,
        exclusions: acc.exclusions,
        eligibility_reason,
        safety_note: safety.to_string(),
        eligible_preview,
        excluded_preview,
    })
}

fn scan_tooling_caches_category(
    paths: &SystemCarePaths,
    ctx: &ActiveProcessContext,
    mount_points: &HashSet<PathBuf>,
    tracker: &mut ProgressTracker<'_>,
) -> Option<CareCategoryReport> {
    if !tracker.set_category(CareCategoryId::ToolingCaches.title()) {
        return None;
    }
    let desc = "Self-regenerating developer & package download caches (pip, go-build, deno, npm, yarn, pnpm, matplotlib).";
    let safety = "Automatically excludes any cache whose compiler or package manager is currently running; never touches source code or virtualenvs.";

    let Some(raw_cache_home) = &paths.cache_home else {
        return Some(unavailable_report(
            CareCategoryId::ToolingCaches,
            desc,
            safety,
            PathBuf::from("~/.cache"),
            "Unavailable: $HOME/.cache is not configured.",
        ));
    };
    let cache_home_buf = strip_trailing_slashes_care(raw_cache_home);
    let cache_home = &cache_home_buf;
    let display_path = format!(
        "{}/{{pip,go-build,deno,npm,…}}",
        paths.abbreviate_path(cache_home)
    );

    if let Err(reason) = validate_safe_cache_home(cache_home, paths) {
        return Some(CareCategoryReport {
            id: CareCategoryId::ToolingCaches,
            title: CareCategoryId::ToolingCaches.title(),
            description: desc,
            display_path,
            target_root: cache_home.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown::default(),
            eligibility_reason: format!("Blocked by safety policy: {reason}"),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }
    let anchor = resolve_cleanup_anchor(cache_home, paths);
    if has_symlink_from_anchor(anchor, cache_home) {
        return Some(CareCategoryReport {
            id: CareCategoryId::ToolingCaches,
            title: CareCategoryId::ToolingCaches.title(),
            description: desc,
            display_path,
            target_root: cache_home.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Blocked by safety policy: cache path traverses a symbolic link."
                .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let cache_sym = match fs::symlink_metadata(cache_home) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::ToolingCaches,
                title: CareCategoryId::ToolingCaches.title(),
                description: desc,
                display_path,
                target_root: cache_home.clone(),
                status: CategoryStatus::CleanZero,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(0),
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "No allowlisted tooling caches present.".to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(permission_limited_report(
                CareCategoryId::ToolingCaches,
                desc,
                safety,
                cache_home.clone(),
                display_path,
            ));
        }
    };
    if cache_sym.file_type().is_symlink() || !cache_sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::ToolingCaches,
            title: CareCategoryId::ToolingCaches.title(),
            description: desc,
            display_path,
            target_root: cache_home.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Read-only: ~/.cache is a symlink rather than a regular directory."
                .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let cache_dev = effective_dev(cache_home, cache_sym.dev(), &paths.dev_overrides);
    let mut acc = SubtreeAccumulator::default();
    let mut previews = BoundedPreviewCollector::new();
    let mut present_tools = Vec::new();
    let mut active_tools = Vec::new();

    for (subdir, bins) in ALLOWED_TOOLING_CACHES {
        if tracker.is_cancelled() {
            return None;
        }
        let dir_path = cache_home.join(subdir);
        let meta = match fs::symlink_metadata(&dir_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                acc.exclusions.record(ExclusionReason::PermissionDenied);
                continue;
            }
            Err(_) => continue,
        };
        let dev = effective_dev(&dir_path, meta.dev(), &paths.dev_overrides);
        if dev != cache_dev || mount_points.contains(&dir_path) {
            acc.exclusions.record(ExclusionReason::CrossMountSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&dir_path),
                0,
                ExclusionReason::CrossMountSkipped,
            );
            continue;
        }
        if meta.file_type().is_symlink() {
            acc.exclusions.record(ExclusionReason::SymlinkSkipped);
            previews.push_excluded(
                paths.abbreviate_path(&dir_path),
                0,
                ExclusionReason::SymlinkSkipped,
            );
            continue;
        }
        if !meta.file_type().is_dir() {
            continue;
        }

        present_tools.push(subdir);
        let forced = if meta.uid() != paths.current_uid {
            Some(ExclusionReason::PermissionDenied)
        } else if ctx.is_tooling_active(&dir_path, bins) {
            active_tools.push(subdir);
            Some(ExclusionReason::InUseByRunningProcess)
        } else {
            None
        };

        if !walk_subtree_for_scan(
            &dir_path,
            cache_dev,
            1,
            &SubtreeMode::EligibleAllOwnedRegular,
            forced,
            ctx,
            paths,
            mount_points,
            &mut acc,
            &mut previews,
            tracker,
        ) {
            return None;
        }
    }

    acc.finalize_reclaimable();
    let (eligible_preview, excluded_preview) = previews.finish();
    let confidence = if acc.exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::ExactVerified
    };
    let status = if acc.eligible_items > 0 {
        CategoryStatus::Cleanable
    } else if acc.exclusions.permission_denied > 0 {
        CategoryStatus::PermissionLimited
    } else {
        CategoryStatus::CleanZero
    };
    let eligibility_reason = if acc.eligible_items > 0 {
        if active_tools.is_empty() {
            format!(
                "Idle caches ({}) verified safe to clean.",
                present_tools.join(", ")
            )
        } else {
            format!(
                "Eligible idle caches ready; excluded active tool(s): {}.",
                active_tools.join(", ")
            )
        }
    } else if !active_tools.is_empty() {
        format!(
            "Skipped: {} currently in use by running process(es).",
            active_tools.join(", ")
        )
    } else if acc.exclusions.permission_denied > 0 {
        format!(
            "Permission denied reading tooling cache directory ({}).",
            acc.exclusions.summary_line()
        )
    } else {
        "No allowlisted developer/package caches currently populated.".to_string()
    };

    Some(CareCategoryReport {
        id: CareCategoryId::ToolingCaches,
        title: CareCategoryId::ToolingCaches.title(),
        description: desc,
        display_path,
        target_root: cache_home.clone(),
        status,
        confidence,
        measured_bytes: Some(acc.measured_bytes),
        measured_items: acc.measured_items,
        reclaimable_bytes: acc.reclaimable_bytes,
        eligible_items: acc.eligible_items,
        exclusions: acc.exclusions,
        eligibility_reason,
        safety_note: safety.to_string(),
        eligible_preview,
        excluded_preview,
    })
}

fn first_added_exclusion_reason(
    before: &ExclusionBreakdown,
    after: &ExclusionBreakdown,
) -> Option<ExclusionReason> {
    if after.in_use_skipped > before.in_use_skipped {
        Some(ExclusionReason::InUseByRunningProcess)
    } else if after.permission_denied > before.permission_denied {
        Some(ExclusionReason::PermissionDenied)
    } else if after.symlinks_skipped > before.symlinks_skipped {
        Some(ExclusionReason::SymlinkSkipped)
    } else if after.mounts_skipped > before.mounts_skipped {
        Some(ExclusionReason::CrossMountSkipped)
    } else if after.special_files_skipped > before.special_files_skipped {
        Some(ExclusionReason::SpecialFileSkipped)
    } else if after.protected_skipped > before.protected_skipped {
        Some(ExclusionReason::ProtectedPattern)
    } else if after.recent_skipped > before.recent_skipped {
        Some(ExclusionReason::RecentActivity)
    } else if after.unclassified_skipped > before.unclassified_skipped {
        Some(ExclusionReason::UnclassifiedEntry)
    } else {
        None
    }
}

fn scan_user_trash_category(
    paths: &SystemCarePaths,
    ctx: &ActiveProcessContext,
    mount_points: &HashSet<PathBuf>,
    tracker: &mut ProgressTracker<'_>,
) -> Option<CareCategoryReport> {
    if !tracker.set_category(CareCategoryId::UserTrash.title()) {
        return None;
    }
    let desc =
        "Items moved to the user desktop Trash (~/.local/share/Trash/files and metadata in info/).";
    let safety = "Emptying Trash permanently deletes trashed files while keeping Trash/files and Trash/info directories intact. Symlinks and mounted subtrees are never followed.";

    let Some(raw_trash_root) = &paths.trash_dir else {
        return Some(unavailable_report(
            CareCategoryId::UserTrash,
            desc,
            safety,
            PathBuf::from("~/.local/share/Trash"),
            "Unavailable: user Trash path could not be determined.",
        ));
    };
    let trash_root_buf = strip_trailing_slashes_care(raw_trash_root);
    let trash_root = &trash_root_buf;
    let display_path = paths.abbreviate_path(trash_root);

    if let Err(reason) = validate_safe_trash_dir(trash_root, paths) {
        return Some(CareCategoryReport {
            id: CareCategoryId::UserTrash,
            title: CareCategoryId::UserTrash.title(),
            description: desc,
            display_path,
            target_root: trash_root.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown::default(),
            eligibility_reason: format!("Blocked by safety policy: {reason}"),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }
    let anchor = resolve_cleanup_anchor(trash_root, paths);
    if has_symlink_from_anchor(anchor, trash_root) {
        return Some(CareCategoryReport {
            id: CareCategoryId::UserTrash,
            title: CareCategoryId::UserTrash.title(),
            description: desc,
            display_path,
            target_root: trash_root.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason: "Blocked by safety policy: Trash path traverses a symbolic link."
                .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let sym = match fs::symlink_metadata(trash_root) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::UserTrash,
                title: CareCategoryId::UserTrash.title(),
                description: desc,
                display_path,
                target_root: trash_root.clone(),
                status: CategoryStatus::CleanZero,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(0),
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "User Trash is empty (directory not yet initialized)."
                    .to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(permission_limited_report(
                CareCategoryId::UserTrash,
                desc,
                safety,
                trash_root.clone(),
                display_path,
            ));
        }
    };

    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::UserTrash,
            title: CareCategoryId::UserTrash.title(),
            description: desc,
            display_path,
            target_root: trash_root.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown {
                symlinks_skipped: 1,
                ..ExclusionBreakdown::default()
            },
            eligibility_reason:
                "Blocked by safety policy: Trash path is a symbolic link rather than a directory."
                    .to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let trash_dev = effective_dev(trash_root, sym.dev(), &paths.dev_overrides);
    let mut acc = SubtreeAccumulator::default();
    let mut previews = BoundedPreviewCollector::new();
    let mut preserved_stems: HashMap<OsString, ExclusionReason> = HashMap::new();
    let mut files_unreadable = false;

    // 1. Scan `Trash/files` first so preserved stems protect their paired `.trashinfo` files
    let files_path = trash_root.join("files");
    match fs::symlink_metadata(&files_path) {
        Ok(sub_meta) => {
            let dev = effective_dev(&files_path, sub_meta.dev(), &paths.dev_overrides);
            if dev != trash_dev || mount_points.contains(&files_path) {
                acc.exclusions.record(ExclusionReason::CrossMountSkipped);
                files_unreadable = true;
            } else if sub_meta.file_type().is_symlink() {
                acc.exclusions.record(ExclusionReason::SymlinkSkipped);
                files_unreadable = true;
            } else if sub_meta.file_type().is_dir() && sub_meta.uid() != paths.current_uid {
                acc.exclusions.record(ExclusionReason::PermissionDenied);
                files_unreadable = true;
            } else if sub_meta.file_type().is_dir() {
                if !tracker.step_entry(true) {
                    return None;
                }
                match fs::read_dir(&files_path) {
                    Ok(rd) => {
                        for ent_res in rd {
                            if tracker.is_cancelled() {
                                return None;
                            }
                            let Ok(ent) = ent_res else {
                                acc.exclusions.record(ExclusionReason::PermissionDenied);
                                files_unreadable = true;
                                continue;
                            };
                            let stem = ent.file_name();
                            let child_path = ent.path();
                            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                                continue;
                            };
                            let cdev = effective_dev(&child_path, meta.dev(), &paths.dev_overrides);
                            if cdev != trash_dev || mount_points.contains(&child_path) {
                                acc.exclusions.record(ExclusionReason::CrossMountSkipped);
                                previews.push_excluded(
                                    paths.abbreviate_path(&child_path),
                                    0,
                                    ExclusionReason::CrossMountSkipped,
                                );
                                preserved_stems.insert(stem, ExclusionReason::CrossMountSkipped);
                                continue;
                            }
                            let ft = meta.file_type();
                            if ft.is_symlink() {
                                acc.exclusions.record(ExclusionReason::SymlinkSkipped);
                                previews.push_excluded(
                                    paths.abbreviate_path(&child_path),
                                    0,
                                    ExclusionReason::SymlinkSkipped,
                                );
                                preserved_stems.insert(stem, ExclusionReason::SymlinkSkipped);
                                continue;
                            }
                            if ft.is_dir() {
                                let forced = if meta.uid() != paths.current_uid {
                                    Some(ExclusionReason::PermissionDenied)
                                } else if ctx.is_in_use(&child_path, (cdev, meta.ino())) {
                                    Some(ExclusionReason::InUseByRunningProcess)
                                } else {
                                    None
                                };
                                let before = acc.exclusions.clone();
                                if !walk_subtree_for_scan(
                                    &child_path,
                                    trash_dev,
                                    2,
                                    &SubtreeMode::EligibleAllOwnedRegular,
                                    forced,
                                    ctx,
                                    paths,
                                    mount_points,
                                    &mut acc,
                                    &mut previews,
                                    tracker,
                                ) {
                                    return None;
                                }
                                if let Some(r) = forced.or_else(|| {
                                    first_added_exclusion_reason(&before, &acc.exclusions)
                                }) {
                                    preserved_stems.insert(stem, r);
                                }
                            } else if ft.is_file() {
                                if !tracker.step_entry(false) {
                                    return None;
                                }
                                let fsize = allocated_meta_bytes(&meta);
                                acc.record_measured_file((cdev, meta.ino()), meta.nlink(), fsize);
                                let excl = if meta.uid() != paths.current_uid {
                                    Some(ExclusionReason::PermissionDenied)
                                } else if ctx.is_in_use(&child_path, (cdev, meta.ino())) {
                                    Some(ExclusionReason::InUseByRunningProcess)
                                } else {
                                    None
                                };
                                if let Some(r) = excl {
                                    acc.exclusions.record(r);
                                    previews.push_excluded(
                                        paths.abbreviate_path(&child_path),
                                        fsize,
                                        r,
                                    );
                                    preserved_stems.insert(stem, r);
                                } else {
                                    acc.record_eligible_file(
                                        (cdev, meta.ino()),
                                        meta.nlink(),
                                        fsize,
                                    );
                                    previews
                                        .push_eligible(paths.abbreviate_path(&child_path), fsize);
                                }
                            } else {
                                acc.exclusions.record(ExclusionReason::SpecialFileSkipped);
                                previews.push_excluded(
                                    paths.abbreviate_path(&child_path),
                                    0,
                                    ExclusionReason::SpecialFileSkipped,
                                );
                                preserved_stems.insert(stem, ExclusionReason::SpecialFileSkipped);
                            }
                        }
                    }
                    Err(e) => {
                        files_unreadable = true;
                        if e.kind() == ErrorKind::PermissionDenied {
                            acc.exclusions.record(ExclusionReason::PermissionDenied);
                        }
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            files_unreadable = true;
            if e.kind() == ErrorKind::PermissionDenied {
                acc.exclusions.record(ExclusionReason::PermissionDenied);
            }
        }
    }

    // 2. Scan `Trash/expunged` and `Trash/info` (pairing `.trashinfo` with preserved `Trash/files` stems)
    for (sub, is_info) in [("expunged", false), ("info", true)] {
        let sub_path = trash_root.join(sub);
        let sub_meta = match fs::symlink_metadata(&sub_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                acc.exclusions.record(ExclusionReason::PermissionDenied);
                continue;
            }
            Err(_) => continue,
        };
        let dev = effective_dev(&sub_path, sub_meta.dev(), &paths.dev_overrides);
        if dev != trash_dev || mount_points.contains(&sub_path) {
            acc.exclusions.record(ExclusionReason::CrossMountSkipped);
            continue;
        }
        if sub_meta.file_type().is_symlink() {
            acc.exclusions.record(ExclusionReason::SymlinkSkipped);
            continue;
        }
        if sub_meta.file_type().is_dir() && sub_meta.uid() != paths.current_uid {
            acc.exclusions.record(ExclusionReason::PermissionDenied);
            continue;
        }
        if sub_meta.file_type().is_dir() {
            let mode = if is_info {
                SubtreeMode::TrashInfo {
                    files_unreadable,
                    preserved_stems: &preserved_stems,
                }
            } else {
                SubtreeMode::EligibleAllOwnedRegular
            };
            if !walk_subtree_for_scan(
                &sub_path,
                trash_dev,
                1,
                &mode,
                None,
                ctx,
                paths,
                mount_points,
                &mut acc,
                &mut previews,
                tracker,
            ) {
                return None;
            }
        }
    }

    acc.finalize_reclaimable();
    let (eligible_preview, excluded_preview) = previews.finish();
    let confidence = if acc.exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::ExactVerified
    };
    let status = if acc.eligible_items > 0 {
        CategoryStatus::Cleanable
    } else if acc.exclusions.permission_denied > 0 {
        CategoryStatus::PermissionLimited
    } else {
        CategoryStatus::CleanZero
    };
    let eligibility_reason = if acc.eligible_items > 0 {
        format!(
            "{} trashed item(s) ({}) ready for permanent removal.",
            acc.eligible_items,
            format_bytes_short(acc.reclaimable_bytes)
        )
    } else if acc.exclusions.total() > 0 {
        format!(
            "No trashed items eligible ({}).",
            acc.exclusions.summary_line()
        )
    } else {
        "User Trash is currently empty.".to_string()
    };

    Some(CareCategoryReport {
        id: CareCategoryId::UserTrash,
        title: CareCategoryId::UserTrash.title(),
        description: desc,
        display_path,
        target_root: trash_root.clone(),
        status,
        confidence,
        measured_bytes: Some(acc.measured_bytes),
        measured_items: acc.measured_items,
        reclaimable_bytes: acc.reclaimable_bytes,
        eligible_items: acc.eligible_items,
        exclusions: acc.exclusions,
        eligibility_reason,
        safety_note: safety.to_string(),
        eligible_preview,
        excluded_preview,
    })
}

fn scan_unclassified_cache_category(
    paths: &SystemCarePaths,
    ctx: &ActiveProcessContext,
    mount_points: &HashSet<PathBuf>,
    tracker: &mut ProgressTracker<'_>,
) -> Option<CareCategoryReport> {
    if !tracker.set_category(CareCategoryId::UnclassifiedUserCache.title()) {
        return None;
    }
    let desc = "Browser caches, desktop session state (dconf, at-spi, kwin, mesa), and unclassified ~/.cache directories.";
    let safety = "Strictly read-only: automatic deletion is disabled to protect active desktop sessions, shader caches, and browser state.";

    let Some(raw_cache_home) = &paths.cache_home else {
        return Some(unavailable_report(
            CareCategoryId::UnclassifiedUserCache,
            desc,
            safety,
            PathBuf::from("~/.cache"),
            "Unavailable: $HOME/.cache is not configured.",
        ));
    };
    let cache_home_buf = strip_trailing_slashes_care(raw_cache_home);
    let cache_home = &cache_home_buf;
    let display_path = format!("{}/* (read-only)", paths.abbreviate_path(cache_home));

    if let Err(reason) = validate_safe_cache_home(cache_home, paths) {
        return Some(CareCategoryReport {
            id: CareCategoryId::UnclassifiedUserCache,
            title: CareCategoryId::UnclassifiedUserCache.title(),
            description: desc,
            display_path,
            target_root: cache_home.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown::default(),
            eligibility_reason: format!("Read-only: {reason}"),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let cache_sym = match fs::symlink_metadata(cache_home) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(CareCategoryReport {
                id: CareCategoryId::UnclassifiedUserCache,
                title: CareCategoryId::UnclassifiedUserCache.title(),
                description: desc,
                display_path,
                target_root: cache_home.clone(),
                status: CategoryStatus::ReadOnlyPolicy,
                confidence: ScanConfidence::UncertainReadOnly,
                measured_bytes: Some(0),
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Read-only inspection (0 B present).".to_string(),
                safety_note: safety.to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            });
        }
        Err(_) => {
            return Some(permission_limited_report(
                CareCategoryId::UnclassifiedUserCache,
                desc,
                safety,
                cache_home.clone(),
                display_path,
            ));
        }
    };
    if cache_sym.file_type().is_symlink() || !cache_sym.file_type().is_dir() {
        return Some(CareCategoryReport {
            id: CareCategoryId::UnclassifiedUserCache,
            title: CareCategoryId::UnclassifiedUserCache.title(),
            description: desc,
            display_path,
            target_root: cache_home.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence: ScanConfidence::UncertainReadOnly,
            measured_bytes: None,
            measured_items: 0,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions: ExclusionBreakdown::default(),
            eligibility_reason: "Read-only: ~/.cache is a symlink.".to_string(),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview: Vec::new(),
        });
    }

    let cache_dev = effective_dev(cache_home, cache_sym.dev(), &paths.dev_overrides);
    let mut acc = SubtreeAccumulator::default();
    let mut previews = BoundedPreviewCollector::new();
    let mut subdir_count = 0u64;

    match fs::read_dir(cache_home) {
        Ok(rd) => {
            for ent_res in rd {
                if tracker.is_cancelled() {
                    return None;
                }
                let Ok(ent) = ent_res else {
                    acc.exclusions.record(ExclusionReason::PermissionDenied);
                    continue;
                };
                let fname = ent.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str == "thumbnails"
                    || ALLOWED_TOOLING_CACHES
                        .iter()
                        .any(|(allowed, _)| *allowed == fname_str)
                {
                    continue;
                }

                let child_path = ent.path();
                let Ok(meta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                let dev = effective_dev(&child_path, meta.dev(), &paths.dev_overrides);
                if dev != cache_dev || mount_points.contains(&child_path) {
                    acc.exclusions.record(ExclusionReason::CrossMountSkipped);
                    previews.push_excluded(
                        paths.abbreviate_path(&child_path),
                        0,
                        ExclusionReason::CrossMountSkipped,
                    );
                    continue;
                }
                let ft = meta.file_type();
                if ft.is_symlink() {
                    acc.exclusions.record(ExclusionReason::SymlinkSkipped);
                    continue;
                }
                if ft.is_dir() {
                    subdir_count += 1;
                    acc.exclusions.record(ExclusionReason::UnclassifiedEntry);
                    if !walk_subtree_for_scan(
                        &child_path,
                        cache_dev,
                        1,
                        &SubtreeMode::ReadOnlyMeasureOnly,
                        Some(ExclusionReason::UnclassifiedEntry),
                        ctx,
                        paths,
                        mount_points,
                        &mut acc,
                        &mut previews,
                        tracker,
                    ) {
                        return None;
                    }
                } else if ft.is_file() {
                    let fsize = allocated_meta_bytes(&meta);
                    acc.record_measured_file((dev, meta.ino()), meta.nlink(), fsize);
                    acc.exclusions.record(ExclusionReason::UnclassifiedEntry);
                    previews.push_excluded(
                        paths.abbreviate_path(&child_path),
                        fsize,
                        ExclusionReason::UnclassifiedEntry,
                    );
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Some(permission_limited_report(
                CareCategoryId::UnclassifiedUserCache,
                desc,
                safety,
                cache_home.clone(),
                display_path,
            ));
        }
        Err(_) => {}
    }

    let (_, excluded_preview) = previews.finish();
    let confidence = if acc.exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::UncertainReadOnly
    };
    Some(CareCategoryReport {
        id: CareCategoryId::UnclassifiedUserCache,
        title: CareCategoryId::UnclassifiedUserCache.title(),
        description: desc,
        display_path,
        target_root: cache_home.clone(),
        status: CategoryStatus::ReadOnlyPolicy,
        confidence,
        measured_bytes: Some(acc.measured_bytes),
        measured_items: acc.measured_items,
        reclaimable_bytes: 0,
        eligible_items: 0,
        exclusions: acc.exclusions,
        eligibility_reason: format!(
            "Read-only: {subdir_count} browser/session/app cache folder(s) measured ({}) but excluded from automatic deletion.",
            format_bytes_short(acc.measured_bytes)
        ),
        safety_note: safety.to_string(),
        eligible_preview: Vec::new(),
        excluded_preview,
    })
}

struct AptScanResult {
    report: CareCategoryReport,
    pending_updates: Option<(u32, u32)>,
    reboot_required: bool,
}

fn scan_system_apt_category(
    paths: &SystemCarePaths,
    tracker: &mut ProgressTracker<'_>,
) -> Option<AptScanResult> {
    if !tracker.set_category(CareCategoryId::SystemAptCache.title()) {
        return None;
    }
    let pending_updates = read_ubuntu_updates_stamp(&paths.updates_available_file);
    let reboot_required = paths.reboot_required_file.is_file();

    let apt_dir = &paths.apt_archives_dir;
    let display_path = apt_dir.display().to_string();
    let desc = "Downloaded Debian/Ubuntu .deb package archives in /var/cache/apt/archives and pending OS update indicators.";
    let safety = "Read-only in Stage 7: system package caches require administrator privileges (`sudo apt-get clean`) and are never modified silently.";

    let sym = match fs::symlink_metadata(apt_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Some(AptScanResult {
                report: unavailable_report(
                    CareCategoryId::SystemAptCache,
                    desc,
                    safety,
                    apt_dir.clone(),
                    "Unavailable: /var/cache/apt/archives is not present on this system.",
                ),
                pending_updates,
                reboot_required,
            });
        }
        Err(_) => {
            return Some(AptScanResult {
                report: permission_limited_report(
                    CareCategoryId::SystemAptCache,
                    desc,
                    safety,
                    apt_dir.clone(),
                    display_path,
                ),
                pending_updates,
                reboot_required,
            });
        }
    };

    if !sym.file_type().is_dir() {
        return Some(AptScanResult {
            report: unavailable_report(
                CareCategoryId::SystemAptCache,
                desc,
                safety,
                apt_dir.clone(),
                "Unavailable: APT archive path is not a directory.",
            ),
            pending_updates,
            reboot_required,
        });
    }

    let rd = match fs::read_dir(apt_dir) {
        Ok(r) => r,
        Err(_) => {
            return Some(AptScanResult {
                report: permission_limited_report(
                    CareCategoryId::SystemAptCache,
                    desc,
                    safety,
                    apt_dir.clone(),
                    display_path,
                ),
                pending_updates,
                reboot_required,
            });
        }
    };

    let mut deb_bytes = 0u64;
    let mut deb_count = 0u64;
    let mut seen_inodes = HashSet::new();
    let mut previews = BoundedPreviewCollector::new();
    let mut exclusions = ExclusionBreakdown::default();

    for ent_res in rd {
        if tracker.is_cancelled() {
            return None;
        }
        let Ok(ent) = ent_res else {
            exclusions.record(ExclusionReason::PermissionDenied);
            continue;
        };
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) == Some("deb") {
            let sz = meta.len();
            deb_count += 1;
            if seen_inodes.insert((meta.dev(), meta.ino())) {
                deb_bytes = deb_bytes.saturating_add(sz);
            }
            previews.push_excluded(
                p.display().to_string(),
                sz,
                ExclusionReason::ProtectedPattern,
            );
        }
    }

    let (_, excluded_preview) = previews.finish();
    let mut extra_notes = Vec::new();
    extra_notes.push(format!(
        "Read-only system cache: {deb_count} .deb archive(s) ({})",
        format_bytes_short(deb_bytes)
    ));
    if let Some((tot, sec)) = pending_updates {
        if tot > 0 {
            extra_notes.push(format!("{tot} pending update(s) ({sec} security)"));
        }
    }
    if reboot_required {
        extra_notes.push("System restart required".to_string());
    }

    let confidence = if exclusions.permission_denied > 0 {
        ScanConfidence::PartialPermissions
    } else {
        ScanConfidence::ExactVerified
    };

    Some(AptScanResult {
        report: CareCategoryReport {
            id: CareCategoryId::SystemAptCache,
            title: CareCategoryId::SystemAptCache.title(),
            description: desc,
            display_path,
            target_root: apt_dir.clone(),
            status: CategoryStatus::ReadOnlyPolicy,
            confidence,
            measured_bytes: Some(deb_bytes),
            measured_items: deb_count,
            reclaimable_bytes: 0,
            eligible_items: 0,
            exclusions,
            eligibility_reason: format!("{}.", extra_notes.join(" • ")),
            safety_note: safety.to_string(),
            eligible_preview: Vec::new(),
            excluded_preview,
        },
        pending_updates,
        reboot_required,
    })
}

fn unavailable_report(
    id: CareCategoryId,
    description: &'static str,
    safety_note: &str,
    target_root: PathBuf,
    reason: &str,
) -> CareCategoryReport {
    let display_path = target_root.display().to_string();
    CareCategoryReport {
        id,
        title: id.title(),
        description,
        display_path,
        target_root,
        status: CategoryStatus::Unavailable,
        confidence: ScanConfidence::Unavailable,
        measured_bytes: None,
        measured_items: 0,
        reclaimable_bytes: 0,
        eligible_items: 0,
        exclusions: ExclusionBreakdown::default(),
        eligibility_reason: reason.to_string(),
        safety_note: safety_note.to_string(),
        eligible_preview: Vec::new(),
        excluded_preview: Vec::new(),
    }
}

fn permission_limited_report(
    id: CareCategoryId,
    description: &'static str,
    safety_note: &str,
    target_root: PathBuf,
    display_path: String,
) -> CareCategoryReport {
    CareCategoryReport {
        id,
        title: id.title(),
        description,
        display_path,
        target_root,
        status: CategoryStatus::PermissionLimited,
        confidence: ScanConfidence::PartialPermissions,
        measured_bytes: None,
        measured_items: 0,
        reclaimable_bytes: 0,
        eligible_items: 0,
        exclusions: ExclusionBreakdown {
            permission_denied: 1,
            ..ExclusionBreakdown::default()
        },
        eligibility_reason: "Permission denied reading directory metadata.".to_string(),
        safety_note: safety_note.to_string(),
        eligible_preview: Vec::new(),
        excluded_preview: Vec::new(),
    }
}

pub fn collect_system_care_snapshot(
    paths: &SystemCarePaths,
    cancel: Option<&AtomicBool>,
    on_progress: Option<&dyn Fn(ScanProgressInfo)>,
) -> Option<SystemCareSnapshot> {
    let start = Instant::now();
    let mut tracker = ProgressTracker::new(cancel, on_progress);
    if tracker.is_cancelled() {
        return None;
    }

    let ctx = ActiveProcessContext::collect(paths);
    let mount_points = parse_mount_points(&paths.mounts_file);

    let c_temp = scan_user_temp_category(paths, &ctx, &mount_points, &mut tracker)?;
    let c_thumb = scan_thumbnail_cache_category(paths, &ctx, &mount_points, &mut tracker)?;
    let c_tool = scan_tooling_caches_category(paths, &ctx, &mount_points, &mut tracker)?;
    let c_trash = scan_user_trash_category(paths, &ctx, &mount_points, &mut tracker)?;
    let c_unclass = scan_unclassified_cache_category(paths, &ctx, &mount_points, &mut tracker)?;
    let apt_res = scan_system_apt_category(paths, &mut tracker)?;
    let pending_updates = apt_res.pending_updates;
    let reboot_required = apt_res.reboot_required;

    let categories = vec![c_temp, c_thumb, c_tool, c_trash, c_unclass, apt_res.report];

    let mut summary = SystemCareSummary {
        pending_updates,
        reboot_required,
        overall_confidence: ScanConfidence::ExactVerified,
        ..SystemCareSummary::default()
    };

    let mut any_perm_limited = false;
    for cat in &categories {
        if let Some(mb) = cat.measured_bytes {
            summary.total_measured_bytes = summary.total_measured_bytes.saturating_add(mb);
        }
        summary.total_reclaimable_bytes = summary
            .total_reclaimable_bytes
            .saturating_add(cat.reclaimable_bytes);
        summary.total_eligible_items = summary
            .total_eligible_items
            .saturating_add(cat.eligible_items);
        summary.total_excluded_items = summary
            .total_excluded_items
            .saturating_add(cat.exclusions.total());

        if cat.confidence == ScanConfidence::PartialPermissions
            || cat.status == CategoryStatus::PermissionLimited
            || cat.exclusions.permission_denied > 0
        {
            any_perm_limited = true;
        }

        match cat.id {
            CareCategoryId::UserTempFiles => {
                summary.temp_reclaimable_bytes = cat.reclaimable_bytes;
            }
            CareCategoryId::ThumbnailCache | CareCategoryId::ToolingCaches => {
                summary.user_cache_reclaimable_bytes = summary
                    .user_cache_reclaimable_bytes
                    .saturating_add(cat.reclaimable_bytes);
            }
            CareCategoryId::UserTrash => {
                summary.trash_reclaimable_bytes = cat.reclaimable_bytes;
                summary.trash_items = cat.eligible_items;
                summary.trash_available = cat.status != CategoryStatus::Unavailable;
            }
            CareCategoryId::UnclassifiedUserCache => {
                summary.unclassified_cache_bytes = cat.measured_bytes.unwrap_or(0);
            }
            CareCategoryId::SystemAptCache => {
                summary.apt_cache_bytes = cat.measured_bytes;
                summary.apt_status = cat.status;
            }
        }
    }

    if any_perm_limited {
        summary.overall_confidence = ScanConfidence::PartialPermissions;
    }

    Some(SystemCareSnapshot {
        sampled_time_hms: current_time_hms(),
        scan_duration_ms: start.elapsed().as_millis() as u64,
        summary,
        categories,
    })
}

// ============================================================================
// Descriptor-Pinned Safe Cleanup Engine (`openat` / `fstatat` / `unlinkat`)
// ============================================================================

struct OwnedDirFd(libc::c_int);

impl Drop for OwnedDirFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

struct OwnedDirStream(*mut libc::DIR);

impl Drop for OwnedDirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = libc::closedir(self.0);
            }
        }
    }
}

fn os_to_cstring(s: &OsStr) -> Result<CString, String> {
    CString::new(s.as_bytes()).map_err(|_| "Path component contains interior NUL byte.".to_string())
}

fn open_anchor_nofollow(anchor: &Path) -> Result<(OwnedDirFd, libc::stat), String> {
    let clean_anchor = strip_trailing_slashes_care(anchor);
    let anchor = clean_anchor.as_path();
    let sym = fs::symlink_metadata(anchor)
        .map_err(|e| format!("Failed to inspect '{}': {e}", anchor.display()))?;
    if sym.file_type().is_symlink() {
        return Err(format!(
            "Refusing to open symlinked base directory '{}'.",
            anchor.display()
        ));
    }
    if !sym.file_type().is_dir() {
        return Err(format!(
            "Base path '{}' is not a directory.",
            anchor.display()
        ));
    }
    let c_path = os_to_cstring(anchor.as_os_str())?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("Failed to open '{}': {err}", anchor.display()));
    }
    let dir_fd = OwnedDirFd(fd);
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(dir_fd.0, st.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("fstat failed on '{}': {err}", anchor.display()));
    }
    Ok((dir_fd, unsafe { st.assume_init() }))
}

fn open_descendant_nofollow(
    anchor: &Path,
    target: &Path,
    require_uid: Option<u32>,
    paths: &SystemCarePaths,
    mount_points: &HashSet<PathBuf>,
) -> Result<Option<(OwnedDirFd, u64)>, (CleanupResultStatus, String)> {
    let clean_anchor = strip_trailing_slashes_care(anchor);
    let clean_target = strip_trailing_slashes_care(target);
    let anchor = clean_anchor.as_path();
    let target = clean_target.as_path();
    let rel = target.strip_prefix(anchor).map_err(|_| {
        (
            CleanupResultStatus::RejectedSafety,
            format!(
                "Target '{}' is outside base anchor '{}'.",
                target.display(),
                anchor.display()
            ),
        )
    })?;

    let (mut cur_fd, mut cur_st) = match open_anchor_nofollow(anchor) {
        Ok(pair) => pair,
        Err(msg) => return Err((CleanupResultStatus::RejectedSafety, msg)),
    };
    #[allow(clippy::unnecessary_cast)]
    let anchor_dev = effective_dev(anchor, cur_st.st_dev as u64, &paths.dev_overrides);
    let mut cur_path = anchor.to_path_buf();

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err((
                CleanupResultStatus::RejectedSafety,
                format!("Unsafe component in '{}'.", target.display()),
            ));
        };
        cur_path.push(part);
        if mount_points.contains(&cur_path) {
            return Err((
                CleanupResultStatus::RejectedSafety,
                format!(
                    "Blocked by safety policy: '{}' crosses a filesystem mount boundary.",
                    cur_path.display()
                ),
            ));
        }
        let Ok(c_name) = os_to_cstring(part) else {
            return Err((
                CleanupResultStatus::RejectedSafety,
                "Invalid NUL in component.".to_string(),
            ));
        };

        let next_fd = unsafe {
            libc::openat(
                cur_fd.0,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let io_err = std::io::Error::last_os_error();
            return match io_err.raw_os_error() {
                Some(code) if code == libc::ENOENT => Ok(None),
                Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => Err((
                    CleanupResultStatus::RejectedSafety,
                    format!(
                        "Blocked by safety policy: '{}' is a symbolic link or non-directory.",
                        cur_path.display()
                    ),
                )),
                _ => Err((
                    CleanupResultStatus::Failed,
                    format!("Cannot open '{}': {io_err}", cur_path.display()),
                )),
            };
        }

        let next_owned = OwnedDirFd(next_fd);
        let mut next_st = MaybeUninit::<libc::stat>::zeroed();
        if unsafe { libc::fstat(next_owned.0, next_st.as_mut_ptr()) } != 0 {
            let io_err = std::io::Error::last_os_error();
            return Err((
                CleanupResultStatus::Failed,
                format!("fstat failed on '{}': {io_err}", cur_path.display()),
            ));
        }
        let next_st = unsafe { next_st.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        let step_dev = effective_dev(&cur_path, next_st.st_dev as u64, &paths.dev_overrides);
        if step_dev != anchor_dev {
            return Err((
                CleanupResultStatus::RejectedSafety,
                format!(
                    "Blocked by safety policy: '{}' crosses a filesystem mount boundary.",
                    cur_path.display()
                ),
            ));
        }
        cur_st = next_st;
        cur_fd = next_owned;
    }

    if let Some(uid) = require_uid {
        if cur_st.st_uid != uid {
            return Err((
                CleanupResultStatus::RejectedSafety,
                format!(
                    "Rejected '{}': owned by UID {} instead of current UID {uid}.",
                    target.display(),
                    cur_st.st_uid
                ),
            ));
        }
    }

    Ok(Some((cur_fd, anchor_dev)))
}

struct PinnedChildDir {
    fd: OwnedDirFd,
    path: PathBuf,
    ino: u64,
}

fn open_child_dir_pinned(
    parent_fd: &OwnedDirFd,
    parent_path: &Path,
    child_name: &str,
    expected_dev: u64,
    expected_uid: u32,
    paths: &SystemCarePaths,
    mount_points: &HashSet<PathBuf>,
) -> Result<Option<PinnedChildDir>, (CleanupResultStatus, String)> {
    let child_path = parent_path.join(child_name);
    if mount_points.contains(&child_path) {
        return Err((
            CleanupResultStatus::RejectedSafety,
            format!(
                "Blocked by safety policy: '{}' crosses a filesystem mount boundary.",
                child_path.display()
            ),
        ));
    }
    let c_name = os_to_cstring(OsStr::new(child_name))
        .map_err(|msg| (CleanupResultStatus::RejectedSafety, msg))?;

    let mut st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        libc::fstatat(
            parent_fd.0,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let io_err = std::io::Error::last_os_error();
        return match io_err.raw_os_error() {
            Some(code) if code == libc::ENOENT => Ok(None),
            _ => Err((
                CleanupResultStatus::Failed,
                format!("Cannot inspect '{}': {io_err}", child_path.display()),
            )),
        };
    }
    let st = unsafe { st.assume_init() };
    let mode_fmt = st.st_mode & libc::S_IFMT;
    if mode_fmt == libc::S_IFLNK || mode_fmt != libc::S_IFDIR {
        return Err((
            CleanupResultStatus::RejectedSafety,
            format!(
                "Blocked by safety policy: '{}' is a symbolic link or non-directory.",
                child_path.display()
            ),
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let pre_dev = effective_dev(&child_path, st.st_dev as u64, &paths.dev_overrides);
    #[allow(clippy::unnecessary_cast)]
    let pre_ino = st.st_ino as u64;
    if pre_dev != expected_dev {
        return Err((
            CleanupResultStatus::RejectedSafety,
            format!(
                "Blocked by safety policy: '{}' crosses a filesystem mount boundary.",
                child_path.display()
            ),
        ));
    }
    if st.st_uid != expected_uid {
        return Err((
            CleanupResultStatus::RejectedSafety,
            format!(
                "Rejected '{}': owned by UID {} instead of current UID {expected_uid}.",
                child_path.display(),
                st.st_uid
            ),
        ));
    }

    let next_fd = unsafe {
        libc::openat(
            parent_fd.0,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if next_fd < 0 {
        let io_err = std::io::Error::last_os_error();
        return match io_err.raw_os_error() {
            Some(code) if code == libc::ENOENT => Ok(None),
            Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => Err((
                CleanupResultStatus::RejectedSafety,
                format!(
                    "Blocked by safety policy: '{}' is a symbolic link or non-directory.",
                    child_path.display()
                ),
            )),
            _ => Err((
                CleanupResultStatus::Failed,
                format!("Cannot open '{}': {io_err}", child_path.display()),
            )),
        };
    }

    let owned = OwnedDirFd(next_fd);
    let mut post_st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(owned.0, post_st.as_mut_ptr()) } != 0 {
        let io_err = std::io::Error::last_os_error();
        return Err((
            CleanupResultStatus::Failed,
            format!("fstat failed on '{}': {io_err}", child_path.display()),
        ));
    }
    let post_st = unsafe { post_st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let post_dev = effective_dev(&child_path, post_st.st_dev as u64, &paths.dev_overrides);
    #[allow(clippy::unnecessary_cast)]
    let post_ino = post_st.st_ino as u64;
    if post_dev != expected_dev || post_ino != pre_ino || post_st.st_uid != expected_uid {
        return Err((
            CleanupResultStatus::RejectedSafety,
            format!(
                "Blocked by safety policy: directory identity changed on '{}'.",
                child_path.display()
            ),
        ));
    }

    Ok(Some(PinnedChildDir {
        fd: owned,
        path: child_path,
        ino: post_ino,
    }))
}

#[derive(Default)]
struct CleanupExecStats {
    files_removed: u64,
    dirs_removed: u64,
    bytes_reclaimed: u64,
    items_skipped: u64,
    failed_items: u64,
    errors: Vec<String>,
}

impl CleanupExecStats {
    fn push_error(&mut self, msg: String) {
        self.failed_items += 1;
        if self.errors.len() < 16 {
            self.errors.push(msg);
        }
    }
}

enum CleanupFileRule<'a> {
    AllOwnedRegular,
    ThumbnailFilesOnly,
    TempIdle { now_secs: u64 },
    TrashInfoPaired { files_fd: Option<&'a OwnedDirFd> },
}

fn trash_counterpart_absent(files_fd: Option<&OwnedDirFd>, info_c_name: &CStr) -> bool {
    let bytes = info_c_name.to_bytes();
    let suffix = b".trashinfo";
    if bytes.len() <= suffix.len() || !bytes.ends_with(suffix) {
        return true;
    }
    let Some(ffd) = files_fd else {
        // No `Trash/files` directory exists -> orphaned `.trashinfo` can be removed
        return true;
    };
    let stem_bytes = &bytes[..bytes.len() - suffix.len()];
    let Ok(stem_c) = CString::new(stem_bytes) else {
        return false;
    };
    let mut probe_st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        libc::fstatat(
            ffd.0,
            stem_c.as_ptr(),
            probe_st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        // Paired `Trash/files/<stem>` still exists (preserved symlink, active file, or failed unlink)
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
}

#[allow(clippy::too_many_arguments)]
fn clean_pinned_dir_contents(
    dir_fd: &OwnedDirFd,
    dir_path: &Path,
    root_dev: u64,
    depth: usize,
    remove_empty_subdirs: bool,
    rule: &CleanupFileRule<'_>,
    ctx: &ActiveProcessContext,
    paths: &SystemCarePaths,
    mount_points: &HashSet<PathBuf>,
    stats: &mut CleanupExecStats,
) -> bool {
    if depth > MAX_CLEANUP_DEPTH {
        stats.items_skipped += 1;
        return false;
    }

    let dup_fd = unsafe { libc::fcntl(dir_fd.0, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        let err = std::io::Error::last_os_error();
        stats.push_error(format!(
            "dup failed on '{}': {err}",
            paths.abbreviate_path(dir_path)
        ));
        return false;
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::close(dup_fd);
        }
        stats.push_error(format!(
            "fdopendir failed on '{}': {err}",
            paths.abbreviate_path(dir_path)
        ));
        return false;
    }
    let stream = OwnedDirStream(dir_ptr);

    let mut child_names: Vec<CString> = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let ent_ptr = unsafe { libc::readdir(stream.0) };
        if ent_ptr.is_null() {
            let err_no = unsafe { *libc::__errno_location() };
            if err_no != 0 {
                let err = std::io::Error::from_raw_os_error(err_no);
                stats.push_error(format!(
                    "readdir failed on '{}': {err}",
                    paths.abbreviate_path(dir_path)
                ));
                return false;
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*ent_ptr).d_name.as_ptr()) };
        let bytes = c_name.to_bytes();
        if bytes == b"." || bytes == b".." || bytes.is_empty() || bytes.contains(&b'/') {
            continue;
        }
        child_names.push(c_name.to_owned());
    }
    drop(stream);

    let mut all_removed = true;

    for c_name in child_names {
        let name_os = OsStr::from_bytes(c_name.to_bytes());
        let name_str = name_os.to_string_lossy();
        let child_path = dir_path.join(name_os);

        let mut st = MaybeUninit::<libc::stat>::zeroed();
        if unsafe {
            libc::fstatat(
                dir_fd.0,
                c_name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let io_err = std::io::Error::last_os_error();
            if io_err.raw_os_error() != Some(libc::ENOENT) {
                stats.push_error(format!(
                    "fstatat failed on '{}': {io_err}",
                    paths.abbreviate_path(&child_path)
                ));
                all_removed = false;
            }
            continue;
        }
        let st = unsafe { st.assume_init() };

        #[allow(clippy::unnecessary_cast)]
        let dev = effective_dev(&child_path, st.st_dev as u64, &paths.dev_overrides);
        #[allow(clippy::unnecessary_cast)]
        let ino = st.st_ino as u64;

        if dev != root_dev || mount_points.contains(&child_path) {
            stats.items_skipped += 1;
            all_removed = false;
            continue;
        }

        let mode_fmt = st.st_mode & libc::S_IFMT;
        if mode_fmt == libc::S_IFLNK {
            // Mandatory protection: never follow symlinks and never delete symlink entries or targets
            stats.items_skipped += 1;
            all_removed = false;
            continue;
        }

        if mode_fmt == libc::S_IFDIR {
            if st.st_uid != paths.current_uid {
                if !matches!(rule, CleanupFileRule::TempIdle { .. }) || depth > 0 {
                    stats.items_skipped += 1;
                }
                all_removed = false;
                continue;
            }
            if matches!(rule, CleanupFileRule::TempIdle { .. }) && is_protected_temp_name(&name_str)
            {
                stats.items_skipped += 1;
                all_removed = false;
                continue;
            }
            if ctx.is_in_use(&child_path, (dev, ino)) {
                stats.items_skipped += 1;
                all_removed = false;
                continue;
            }

            let sub_fd_raw = unsafe {
                libc::openat(
                    dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if sub_fd_raw < 0 {
                let io_err = std::io::Error::last_os_error();
                match io_err.raw_os_error() {
                    Some(code) if code == libc::ENOENT => {}
                    Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => {
                        stats.items_skipped += 1;
                        all_removed = false;
                    }
                    _ => {
                        stats.push_error(format!(
                            "Cannot open '{}': {io_err}",
                            paths.abbreviate_path(&child_path)
                        ));
                        all_removed = false;
                    }
                }
                continue;
            }
            let sub_fd = OwnedDirFd(sub_fd_raw);
            let mut sub_st = MaybeUninit::<libc::stat>::zeroed();
            if unsafe { libc::fstat(sub_fd.0, sub_st.as_mut_ptr()) } != 0 {
                stats.push_error(format!(
                    "fstat failed on '{}'",
                    paths.abbreviate_path(&child_path)
                ));
                all_removed = false;
                continue;
            }
            let sub_st = unsafe { sub_st.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            let sub_dev = effective_dev(&child_path, sub_st.st_dev as u64, &paths.dev_overrides);
            #[allow(clippy::unnecessary_cast)]
            let sub_ino = sub_st.st_ino as u64;
            if sub_dev != root_dev
                || sub_ino != ino
                || sub_st.st_uid != paths.current_uid
                || mount_points.contains(&child_path)
                || ctx.is_in_use(&child_path, (sub_dev, sub_ino))
            {
                stats.items_skipped += 1;
                all_removed = false;
                continue;
            }

            let child_emptied = clean_pinned_dir_contents(
                &sub_fd,
                &child_path,
                root_dev,
                depth + 1,
                true,
                rule,
                ctx,
                paths,
                mount_points,
                stats,
            );
            drop(sub_fd);

            let dir_age_ok = match rule {
                CleanupFileRule::TempIdle { now_secs } => u64::try_from(sub_st.st_mtime)
                    .ok()
                    .map(|mt| *now_secs >= mt && (*now_secs - mt) >= MIN_TEMP_IDLE_AGE_SECS)
                    .unwrap_or(false),
                _ => true,
            };

            if remove_empty_subdirs && child_emptied && dir_age_ok {
                if unsafe { libc::unlinkat(dir_fd.0, c_name.as_ptr(), libc::AT_REMOVEDIR) } == 0 {
                    stats.dirs_removed += 1;
                } else {
                    let io_err = std::io::Error::last_os_error();
                    if io_err.raw_os_error() != Some(libc::ENOENT) {
                        all_removed = false;
                    }
                }
            } else {
                all_removed = false;
            }
            continue;
        }

        if mode_fmt != libc::S_IFREG {
            stats.items_skipped += 1;
            all_removed = false;
            continue;
        }

        if st.st_uid != paths.current_uid {
            if !matches!(rule, CleanupFileRule::TempIdle { .. }) || depth > 0 {
                stats.items_skipped += 1;
            }
            all_removed = false;
            continue;
        }

        let file_eligible = if ctx.is_in_use(&child_path, (dev, ino)) {
            false
        } else {
            match rule {
                CleanupFileRule::AllOwnedRegular => true,
                CleanupFileRule::ThumbnailFilesOnly => is_valid_thumbnail_filename(&name_str),
                CleanupFileRule::TempIdle { now_secs } => {
                    !is_protected_temp_name(&name_str)
                        && u64::try_from(st.st_mtime)
                            .ok()
                            .map(|mt| *now_secs >= mt && (*now_secs - mt) >= MIN_TEMP_IDLE_AGE_SECS)
                            .unwrap_or(false)
                }
                CleanupFileRule::TrashInfoPaired { files_fd } => {
                    if depth == 1 {
                        trash_counterpart_absent(*files_fd, &c_name)
                    } else {
                        true
                    }
                }
            }
        };

        if !file_eligible {
            stats.items_skipped += 1;
            all_removed = false;
            continue;
        }

        if unsafe { libc::unlinkat(dir_fd.0, c_name.as_ptr(), 0) } == 0 {
            stats.files_removed += 1;
            #[allow(clippy::unnecessary_cast)]
            let nlink_before = st.st_nlink as u64;
            if nlink_before <= 1 {
                let sz = allocated_stat_bytes(&st);
                stats.bytes_reclaimed = stats.bytes_reclaimed.saturating_add(sz);
            }
        } else {
            let io_err = std::io::Error::last_os_error();
            if io_err.raw_os_error() != Some(libc::ENOENT) {
                stats.push_error(format!(
                    "Failed to remove '{}': {io_err}",
                    paths.abbreviate_path(&child_path)
                ));
                all_removed = false;
            }
        }
    }

    all_removed
}

fn empty_fallback_snapshot() -> SystemCareSnapshot {
    SystemCareSnapshot {
        sampled_time_hms: current_time_hms(),
        scan_duration_ms: 0,
        summary: SystemCareSummary::default(),
        categories: Vec::new(),
    }
}

fn build_cleanup_outcome(
    paths: &SystemCarePaths,
    category: CareCategoryId,
    status: CleanupResultStatus,
    stats: CleanupExecStats,
    explicit_msg: Option<String>,
) -> CleanupOutcome {
    let snapshot =
        collect_system_care_snapshot(paths, None, None).unwrap_or_else(empty_fallback_snapshot);
    let verified_remaining = snapshot
        .categories
        .iter()
        .find(|c| c.id == category)
        .map(|c| c.reclaimable_bytes)
        .unwrap_or(0);

    let message = explicit_msg.unwrap_or_else(|| match status {
        CleanupResultStatus::Completed => format!(
            "Cleaned {}: removed {} file(s) ({}), verified {} remaining.",
            category.title(),
            stats.files_removed,
            format_bytes_short(stats.bytes_reclaimed),
            format_bytes_short(verified_remaining)
        ),
        CleanupResultStatus::PartialSuccess => format!(
            "Partially cleaned {}: removed {} file(s) ({}), {} item(s) failed ({} skipped).",
            category.title(),
            stats.files_removed,
            format_bytes_short(stats.bytes_reclaimed),
            stats.failed_items,
            stats.items_skipped
        ),
        CleanupResultStatus::NothingEligible => format!(
            "No eligible items were removed from {} ({} active/protected item(s) skipped).",
            category.title(),
            stats.items_skipped
        ),
        CleanupResultStatus::RejectedSafety => {
            format!("Safety policy blocked cleanup for {}.", category.title())
        }
        CleanupResultStatus::Failed => format!(
            "Cleanup failed for {} ({} error(s)).",
            category.title(),
            stats.failed_items
        ),
    });

    let audit = CleanupAuditRecord {
        timestamp_hms: current_time_hms(),
        category,
        status,
        files_removed: stats.files_removed,
        dirs_removed: stats.dirs_removed,
        bytes_reclaimed: stats.bytes_reclaimed,
        items_skipped: stats.items_skipped,
        failed_items: stats.failed_items,
        verified_remaining_reclaimable_bytes: verified_remaining,
        summary_message: message.clone(),
    };

    CleanupOutcome {
        status,
        message,
        audit,
        errors: stats.errors,
        snapshot,
    }
}

pub fn execute_category_cleanup(
    paths: &SystemCarePaths,
    category: CareCategoryId,
) -> CleanupOutcome {
    if category.is_readonly_category() {
        return build_cleanup_outcome(
            paths,
            category,
            CleanupResultStatus::RejectedSafety,
            CleanupExecStats::default(),
            Some(format!(
                "Safety policy: '{}' is strictly read-only in Stage 7.",
                category.title()
            )),
        );
    }

    // Re-collect live running processes and open FDs right before unlinking (TOCTOU guard)
    let ctx = ActiveProcessContext::collect(paths);
    let mount_points = parse_mount_points(&paths.mounts_file);
    let mut stats = CleanupExecStats::default();

    match category {
        CareCategoryId::UserTempFiles => {
            let clean_tmp = strip_trailing_slashes_care(&paths.tmp_dir);
            let probe_child = clean_tmp.join("__banyux_probe__");
            if let Err(reason) = validate_cleanup_root_path(&probe_child, paths) {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some(reason),
                );
            }
            let (tmp_fd, tmp_st) = match open_anchor_nofollow(&clean_tmp) {
                Ok(p) => p,
                Err(reason) => {
                    return build_cleanup_outcome(
                        paths,
                        category,
                        CleanupResultStatus::RejectedSafety,
                        stats,
                        Some(reason),
                    );
                }
            };
            #[allow(clippy::unnecessary_cast)]
            let tmp_dev = effective_dev(&clean_tmp, tmp_st.st_dev as u64, &paths.dev_overrides);
            let now_secs = paths.effective_now_secs();
            let _ = clean_pinned_dir_contents(
                &tmp_fd,
                &clean_tmp,
                tmp_dev,
                0,
                true,
                &CleanupFileRule::TempIdle { now_secs },
                &ctx,
                paths,
                &mount_points,
                &mut stats,
            );
        }
        CareCategoryId::ThumbnailCache => {
            let Some(raw_cache_home) = &paths.cache_home else {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some("User cache directory is not configured.".to_string()),
                );
            };
            let cache_home_buf = strip_trailing_slashes_care(raw_cache_home);
            let cache_home = &cache_home_buf;
            if let Err(reason) = validate_safe_cache_home(cache_home, paths) {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some(reason),
                );
            }
            let thumb_root = cache_home.join("thumbnails");
            if let Err(reason) = validate_cleanup_root_path(&thumb_root, paths) {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some(reason),
                );
            }
            let anchor = resolve_cleanup_anchor(cache_home, paths);
            let (cache_fd, cache_dev) = match open_descendant_nofollow(
                anchor,
                cache_home,
                Some(paths.current_uid),
                paths,
                &mount_points,
            ) {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return build_cleanup_outcome(
                        paths,
                        category,
                        CleanupResultStatus::NothingEligible,
                        stats,
                        None,
                    );
                }
                Err((st_kind, msg)) => {
                    return build_cleanup_outcome(paths, category, st_kind, stats, Some(msg));
                }
            };
            let PinnedChildDir {
                fd: thumb_fd,
                path: thumb_path,
                ..
            } = match open_child_dir_pinned(
                &cache_fd,
                cache_home,
                "thumbnails",
                cache_dev,
                paths.current_uid,
                paths,
                &mount_points,
            ) {
                Ok(Some(pinned)) => pinned,
                Ok(None) => {
                    return build_cleanup_outcome(
                        paths,
                        category,
                        CleanupResultStatus::NothingEligible,
                        stats,
                        None,
                    );
                }
                Err((st_kind, msg)) => {
                    return build_cleanup_outcome(paths, category, st_kind, stats, Some(msg));
                }
            };

            for sub in ALLOWED_THUMBNAIL_SUBDIRS {
                let candidate_sub = thumb_path.join(sub);
                if validate_cleanup_root_path(&candidate_sub, paths).is_err() {
                    stats.items_skipped += 1;
                    continue;
                }
                match open_child_dir_pinned(
                    &thumb_fd,
                    &thumb_path,
                    sub,
                    cache_dev,
                    paths.current_uid,
                    paths,
                    &mount_points,
                ) {
                    Ok(Some(sub_dir)) => {
                        if ctx.is_in_use(&sub_dir.path, (cache_dev, sub_dir.ino)) {
                            stats.items_skipped += 1;
                            continue;
                        }
                        let _ = clean_pinned_dir_contents(
                            &sub_dir.fd,
                            &sub_dir.path,
                            cache_dev,
                            1,
                            true,
                            &CleanupFileRule::ThumbnailFilesOnly,
                            &ctx,
                            paths,
                            &mount_points,
                            &mut stats,
                        );
                    }
                    Ok(None) => {}
                    Err((CleanupResultStatus::RejectedSafety, _)) => {
                        stats.items_skipped += 1;
                    }
                    Err((_, msg)) => {
                        stats.push_error(msg);
                    }
                }
            }
        }
        CareCategoryId::ToolingCaches => {
            let Some(raw_cache_home) = &paths.cache_home else {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some("User cache directory is not configured.".to_string()),
                );
            };
            let cache_home_buf = strip_trailing_slashes_care(raw_cache_home);
            let cache_home = &cache_home_buf;
            if let Err(reason) = validate_safe_cache_home(cache_home, paths) {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some(reason),
                );
            }
            let anchor = resolve_cleanup_anchor(cache_home, paths);
            let (cache_fd, cache_dev) = match open_descendant_nofollow(
                anchor,
                cache_home,
                Some(paths.current_uid),
                paths,
                &mount_points,
            ) {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return build_cleanup_outcome(
                        paths,
                        category,
                        CleanupResultStatus::NothingEligible,
                        stats,
                        None,
                    );
                }
                Err((st_kind, msg)) => {
                    return build_cleanup_outcome(paths, category, st_kind, stats, Some(msg));
                }
            };

            for (subdir, bins) in ALLOWED_TOOLING_CACHES {
                let dir_path = cache_home.join(subdir);
                if fs::symlink_metadata(&dir_path).is_err() {
                    continue;
                }
                if validate_cleanup_root_path(&dir_path, paths).is_err() {
                    stats.items_skipped += 1;
                    continue;
                }
                if ctx.is_tooling_active(&dir_path, bins) {
                    stats.items_skipped += 1;
                    continue;
                }
                match open_child_dir_pinned(
                    &cache_fd,
                    cache_home,
                    subdir,
                    cache_dev,
                    paths.current_uid,
                    paths,
                    &mount_points,
                ) {
                    Ok(Some(sub_dir)) => {
                        if ctx.is_in_use(&sub_dir.path, (cache_dev, sub_dir.ino)) {
                            stats.items_skipped += 1;
                            continue;
                        }
                        let _ = clean_pinned_dir_contents(
                            &sub_dir.fd,
                            &sub_dir.path,
                            cache_dev,
                            1,
                            true,
                            &CleanupFileRule::AllOwnedRegular,
                            &ctx,
                            paths,
                            &mount_points,
                            &mut stats,
                        );
                    }
                    Ok(None) => {}
                    Err((CleanupResultStatus::RejectedSafety, _)) => {
                        stats.items_skipped += 1;
                    }
                    Err((_, msg)) => {
                        stats.push_error(msg);
                    }
                }
            }
        }
        CareCategoryId::UserTrash => {
            let Some(raw_trash_root) = &paths.trash_dir else {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some("User Trash directory is not configured.".to_string()),
                );
            };
            let trash_root_buf = strip_trailing_slashes_care(raw_trash_root);
            let trash_root = &trash_root_buf;
            if let Err(reason) = validate_safe_trash_dir(trash_root, paths) {
                return build_cleanup_outcome(
                    paths,
                    category,
                    CleanupResultStatus::RejectedSafety,
                    stats,
                    Some(reason),
                );
            }
            let anchor = resolve_cleanup_anchor(trash_root, paths);
            let (trash_fd, trash_dev) = match open_descendant_nofollow(
                anchor,
                trash_root,
                Some(paths.current_uid),
                paths,
                &mount_points,
            ) {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return build_cleanup_outcome(
                        paths,
                        category,
                        CleanupResultStatus::NothingEligible,
                        stats,
                        None,
                    );
                }
                Err((st_kind, msg)) => {
                    return build_cleanup_outcome(paths, category, st_kind, stats, Some(msg));
                }
            };

            // 1. Clean `Trash/files` first while retaining `files_fd` to pair `.trashinfo` removal
            let mut files_fd_keep: Option<OwnedDirFd> = None;
            let mut files_open_blocked = false;
            let files_sub = trash_root.join("files");
            if validate_cleanup_root_path(&files_sub, paths).is_err() {
                stats.items_skipped += 1;
                files_open_blocked = true;
            } else {
                match open_child_dir_pinned(
                    &trash_fd,
                    trash_root,
                    "files",
                    trash_dev,
                    paths.current_uid,
                    paths,
                    &mount_points,
                ) {
                    Ok(Some(sub_dir)) => {
                        if ctx.is_in_use(&sub_dir.path, (trash_dev, sub_dir.ino)) {
                            stats.items_skipped += 1;
                            files_open_blocked = true;
                        } else {
                            let _ = clean_pinned_dir_contents(
                                &sub_dir.fd,
                                &sub_dir.path,
                                trash_dev,
                                1,
                                true,
                                &CleanupFileRule::AllOwnedRegular,
                                &ctx,
                                paths,
                                &mount_points,
                                &mut stats,
                            );
                            files_fd_keep = Some(sub_dir.fd);
                        }
                    }
                    Ok(None) => {}
                    Err((CleanupResultStatus::RejectedSafety, _)) => {
                        stats.items_skipped += 1;
                        files_open_blocked = true;
                    }
                    Err((_, msg)) => {
                        stats.push_error(msg);
                        files_open_blocked = true;
                    }
                }
            }

            // 2. Clean `Trash/expunged`
            let exp_sub = trash_root.join("expunged");
            if fs::symlink_metadata(&exp_sub).is_ok() {
                if validate_cleanup_root_path(&exp_sub, paths).is_err() {
                    stats.items_skipped += 1;
                } else {
                    match open_child_dir_pinned(
                        &trash_fd,
                        trash_root,
                        "expunged",
                        trash_dev,
                        paths.current_uid,
                        paths,
                        &mount_points,
                    ) {
                        Ok(Some(sub_dir)) => {
                            if ctx.is_in_use(&sub_dir.path, (trash_dev, sub_dir.ino)) {
                                stats.items_skipped += 1;
                            } else {
                                let _ = clean_pinned_dir_contents(
                                    &sub_dir.fd,
                                    &sub_dir.path,
                                    trash_dev,
                                    1,
                                    true,
                                    &CleanupFileRule::AllOwnedRegular,
                                    &ctx,
                                    paths,
                                    &mount_points,
                                    &mut stats,
                                );
                            }
                        }
                        Ok(None) => {}
                        Err((CleanupResultStatus::RejectedSafety, _)) => {
                            stats.items_skipped += 1;
                        }
                        Err((_, msg)) => {
                            stats.push_error(msg);
                        }
                    }
                }
            }

            // 3. Clean `Trash/info`, unlinking `<stem>.trashinfo` ONLY if `Trash/files/<stem>` is absent
            let info_sub = trash_root.join("info");
            if files_open_blocked {
                if fs::symlink_metadata(&info_sub).is_ok() {
                    stats.items_skipped += 1;
                }
            } else if validate_cleanup_root_path(&info_sub, paths).is_err() {
                stats.items_skipped += 1;
            } else {
                match open_child_dir_pinned(
                    &trash_fd,
                    trash_root,
                    "info",
                    trash_dev,
                    paths.current_uid,
                    paths,
                    &mount_points,
                ) {
                    Ok(Some(sub_dir)) => {
                        if ctx.is_in_use(&sub_dir.path, (trash_dev, sub_dir.ino)) {
                            stats.items_skipped += 1;
                        } else {
                            let _ = clean_pinned_dir_contents(
                                &sub_dir.fd,
                                &sub_dir.path,
                                trash_dev,
                                1,
                                true,
                                &CleanupFileRule::TrashInfoPaired {
                                    files_fd: files_fd_keep.as_ref(),
                                },
                                &ctx,
                                paths,
                                &mount_points,
                                &mut stats,
                            );
                        }
                    }
                    Ok(None) => {}
                    Err((CleanupResultStatus::RejectedSafety, _)) => {
                        stats.items_skipped += 1;
                    }
                    Err((_, msg)) => {
                        stats.push_error(msg);
                    }
                }
            }
        }
        CareCategoryId::UnclassifiedUserCache | CareCategoryId::SystemAptCache => {}
    }

    let status = if stats.failed_items > 0 {
        if stats.files_removed > 0 || stats.dirs_removed > 0 {
            CleanupResultStatus::PartialSuccess
        } else {
            CleanupResultStatus::Failed
        }
    } else if stats.files_removed > 0 || stats.dirs_removed > 0 {
        CleanupResultStatus::Completed
    } else {
        CleanupResultStatus::NothingEligible
    };

    build_cleanup_outcome(paths, category, status, stats, None)
}

// ============================================================================
// Serialized, Coalescing, Non-Persistent `SystemCareWorker`
// ============================================================================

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

struct WorkerSlot {
    current_scan_cancel: Option<Arc<AtomicBool>>,
    handles: Vec<JoinHandle<()>>,
}

pub struct SystemCareWorker {
    next_epoch: AtomicU64,
    scan_epoch: Arc<AtomicU64>,
    cleanup_epoch: Arc<AtomicU64>,
    job_mutex: Arc<Mutex<()>>,
    in_flight_jobs: Arc<AtomicUsize>,
    in_flight_cleanups: Arc<AtomicUsize>,
    on_event: Arc<dyn Fn(SystemCareWorkerEvent) + Send + Sync>,
    slot: Mutex<WorkerSlot>,
}

impl SystemCareWorker {
    pub fn new<F>(on_event: F) -> Self
    where
        F: Fn(SystemCareWorkerEvent) + Send + Sync + 'static,
    {
        Self {
            next_epoch: AtomicU64::new(1),
            scan_epoch: Arc::new(AtomicU64::new(0)),
            cleanup_epoch: Arc::new(AtomicU64::new(0)),
            job_mutex: Arc::new(Mutex::new(())),
            in_flight_jobs: Arc::new(AtomicUsize::new(0)),
            in_flight_cleanups: Arc::new(AtomicUsize::new(0)),
            on_event: Arc::new(on_event),
            slot: Mutex::new(WorkerSlot {
                current_scan_cancel: None,
                handles: Vec::new(),
            }),
        }
    }

    pub fn request_scan(&self) -> u64 {
        self.request_scan_with_paths(SystemCarePaths::live_default())
    }

    pub fn request_scan_with_paths(&self, paths: SystemCarePaths) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard.handles);

        if let Some(prev_cancel) = guard.current_scan_cancel.take() {
            prev_cancel.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.scan_epoch.store(ep, Ordering::SeqCst);

        let cancel = Arc::new(AtomicBool::new(false));
        guard.current_scan_cancel = Some(cancel.clone());

        let scan_ep = self.scan_epoch.clone();
        let job_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let job_guard = InFlightGuard(self.in_flight_jobs.clone());

        match thread::Builder::new()
            .name("banyux-care".to_string())
            .spawn(move || {
                let snap_opt = {
                    let _g = job_guard;
                    let _serial = job_lock.lock().unwrap_or_else(|e| e.into_inner());
                    if cancel.load(Ordering::Relaxed) || scan_ep.load(Ordering::SeqCst) != ep {
                        return;
                    }
                    let cb_prog = cb.clone();
                    let scan_ep_prog = scan_ep.clone();
                    let on_prog = move |progress: ScanProgressInfo| {
                        if scan_ep_prog.load(Ordering::SeqCst) == ep {
                            cb_prog(SystemCareWorkerEvent::ScanProgress {
                                epoch: ep,
                                progress,
                            });
                        }
                    };
                    collect_system_care_snapshot(&paths, Some(&cancel), Some(&on_prog)).filter(
                        |_| !cancel.load(Ordering::Relaxed) && scan_ep.load(Ordering::SeqCst) == ep,
                    )
                };
                if let Some(snapshot) = snap_opt {
                    cb(SystemCareWorkerEvent::ScanCompleted {
                        epoch: ep,
                        snapshot,
                    });
                }
            }) {
            Ok(handle) => {
                guard.handles.push(handle);
                ep
            }
            Err(_) => {
                let _ = self
                    .scan_epoch
                    .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn request_cleanup(&self, category: CareCategoryId) -> u64 {
        self.request_cleanup_with_paths(SystemCarePaths::live_default(), category)
    }

    pub fn request_cleanup_with_paths(
        &self,
        paths: SystemCarePaths,
        category: CareCategoryId,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard.handles);

        // Prevent duplicate concurrent cleanup operations
        if self.in_flight_cleanups.load(Ordering::SeqCst) > 0 {
            return 0;
        }

        // Cancel any superseded scan so cleanup acquires `job_mutex` without delay
        if let Some(prev_cancel) = guard.current_scan_cancel.take() {
            prev_cancel.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.cleanup_epoch.store(ep, Ordering::SeqCst);

        let clean_ep = self.cleanup_epoch.clone();
        let job_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let job_guard = InFlightGuard(self.in_flight_jobs.clone());
        self.in_flight_cleanups.fetch_add(1, Ordering::SeqCst);
        let clean_guard = InFlightGuard(self.in_flight_cleanups.clone());

        match thread::Builder::new()
            .name("banyux-care".to_string())
            .spawn(move || {
                let outcome_opt = {
                    let _g = job_guard;
                    let _cg = clean_guard;
                    let _serial = job_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let outcome = execute_category_cleanup(&paths, category);
                    if clean_ep.load(Ordering::SeqCst) == ep {
                        Some(outcome)
                    } else {
                        None
                    }
                };
                if let Some(outcome) = outcome_opt {
                    cb(SystemCareWorkerEvent::CleanupCompleted { epoch: ep, outcome });
                }
            }) {
            Ok(handle) => {
                guard.handles.push(handle);
                ep
            }
            Err(_) => {
                let _ =
                    self.cleanup_epoch
                        .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn cancel_scan(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        self.scan_epoch.store(0, Ordering::SeqCst);
        if let Some(cancel) = guard.current_scan_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        reap_finished_handles(&mut guard.handles);
    }

    pub fn shutdown(&self) {
        let handles = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            self.scan_epoch.store(0, Ordering::SeqCst);
            self.cleanup_epoch.store(0, Ordering::SeqCst);
            if let Some(cancel) = guard.current_scan_cancel.take() {
                cancel.store(true, Ordering::Relaxed);
            }
            std::mem::take(&mut guard.handles)
        };
        for h in handles {
            let _ = h.join();
        }
    }

    pub fn active_scan_epoch(&self) -> u64 {
        self.scan_epoch.load(Ordering::SeqCst)
    }

    pub fn active_cleanup_epoch(&self) -> u64 {
        self.cleanup_epoch.load(Ordering::SeqCst)
    }

    pub fn has_cleanup_in_flight(&self) -> bool {
        self.cleanup_epoch.load(Ordering::SeqCst) != 0
            && self.in_flight_cleanups.load(Ordering::SeqCst) > 0
    }

    pub fn is_worker_spawned(&self) -> bool {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard.handles);
        self.in_flight_jobs.load(Ordering::SeqCst) > 0 || !guard.handles.is_empty()
    }
}

impl Drop for SystemCareWorker {
    fn drop(&mut self) {
        let handles = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            self.scan_epoch.store(0, Ordering::SeqCst);
            self.cleanup_epoch.store(0, Ordering::SeqCst);
            if let Some(cancel) = guard.current_scan_cancel.take() {
                cancel.store(true, Ordering::Relaxed);
            }
            std::mem::take(&mut guard.handles)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const TEST_NOW_SECS: u64 = 1_800_000_000;

    struct CareFixture {
        root: PathBuf,
        paths: SystemCarePaths,
    }

    impl CareFixture {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("banyux_stage7_{tag}_{}_{id}", std::process::id()));
            let _ = fs::remove_dir_all(&root);

            let home = root.join("home/mukti");
            let cache_home = home.join(".cache");
            let trash_dir = home.join(".local/share/Trash");
            let tmp_dir = root.join("tmp");
            let apt_dir = root.join("var/cache/apt/archives");
            let updates_file = root.join("var/lib/update-notifier/updates-available");
            let reboot_file = root.join("var/run/reboot-required");
            let proc_dir = root.join("proc");
            let mounts_file = root.join("proc/mounts");

            for d in [
                &home,
                &cache_home,
                &trash_dir.join("files"),
                &trash_dir.join("info"),
                &tmp_dir,
                &apt_dir,
                updates_file.parent().unwrap(),
                reboot_file.parent().unwrap(),
                &proc_dir,
            ] {
                fs::create_dir_all(d).unwrap();
            }
            fs::write(&mounts_file, "tmpfs / tmpfs rw 0 0\n").unwrap();

            let uid = unsafe { libc::geteuid() };
            Self {
                root,
                paths: SystemCarePaths {
                    home_dir: Some(home),
                    cache_home: Some(cache_home),
                    trash_dir: Some(trash_dir),
                    tmp_dir,
                    apt_archives_dir: apt_dir,
                    updates_available_file: updates_file,
                    reboot_required_file: reboot_file,
                    proc_root: proc_dir,
                    mounts_file,
                    current_uid: uid,
                    now_unix_secs: Some(TEST_NOW_SECS),
                    dev_overrides: HashMap::new(),
                },
            }
        }

        fn set_mtime_secs(path: &Path, mtime_secs: i64) {
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: mtime_secs,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: mtime_secs,
                    tv_nsec: 0,
                },
            ];
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(rc, 0, "utimensat failed for {}", path.display());
        }

        fn add_mock_proc(&self, pid: u32, uid: u32, argv: &[&str], open_targets: &[&Path]) {
            let pdir = self.paths.proc_root.join(pid.to_string());
            let fd_dir = pdir.join("fd");
            fs::create_dir_all(&fd_dir).unwrap();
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
            for (i, target) in open_targets.iter().enumerate() {
                symlink(target, fd_dir.join(i.to_string())).unwrap();
            }
        }
    }

    impl Drop for CareFixture {
        fn drop(&mut self) {
            if let Ok(rd) = fs::read_dir(&self.root) {
                for e in rd.flatten() {
                    let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o755));
                }
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn categories_classify_measured_vs_reclaimable_dedup_hardlinks_and_bound_large_previews() {
        let fx = CareFixture::new("classify");
        let cache = fx.paths.cache_home.as_ref().unwrap();
        let trash = fx.paths.trash_dir.as_ref().unwrap();

        // 1. UserTempFiles: 2 old files (2048 B each, hardlinked to same inode -> counted once = 2048 B)
        let old_tmp = fx.paths.tmp_dir.join("work_stale_a.tmp");
        let old_tmp_hardlink = fx.paths.tmp_dir.join("work_stale_b.tmp");
        fs::write(&old_tmp, vec![b'x'; 2048]).unwrap();
        CareFixture::set_mtime_secs(&old_tmp, (TEST_NOW_SECS - 100_000) as i64);
        fs::hard_link(&old_tmp, &old_tmp_hardlink).unwrap();

        // 2. ThumbnailCache: 320 valid .png files (100 B each = 32_000 B) + 1 unclassified .sqlite file (500 B)
        let thumb_norm = cache.join("thumbnails/normal");
        fs::create_dir_all(&thumb_norm).unwrap();
        for i in 0..320u32 {
            fs::write(thumb_norm.join(format!("thumb_{i:03}.png")), [0u8; 100]).unwrap();
        }
        fs::write(cache.join("thumbnails/stray.sqlite"), [1u8; 500]).unwrap();

        // 3. ToolingCaches: go-build with 4096 B
        let go_dir = cache.join("go-build/00");
        fs::create_dir_all(&go_dir).unwrap();
        fs::write(go_dir.join("obj.a"), vec![b'g'; 4096]).unwrap();

        // 4. UserTrash: 1 trashed file (1024 B) + 1 .trashinfo (256 B) = 1280 B
        fs::write(trash.join("files/report.pdf"), vec![b'p'; 1024]).unwrap();
        fs::write(trash.join("info/report.pdf.trashinfo"), vec![b'i'; 256]).unwrap();

        // 5. UnclassifiedUserCache: BraveSoftware = 8192 B (Read-Only, reclaimable = 0)
        let brave_dir = cache.join("BraveSoftware/Default");
        fs::create_dir_all(&brave_dir).unwrap();
        fs::write(brave_dir.join("CacheData"), vec![b'b'; 8192]).unwrap();

        // 6. SystemAptCache: 2 .deb files (16_384 B) + partial/inprog.deb (ignored) + updates + reboot
        fs::create_dir_all(fx.paths.apt_archives_dir.join("partial")).unwrap();
        fs::write(
            fx.paths.apt_archives_dir.join("pkg1.deb"),
            vec![b'd'; 10_000],
        )
        .unwrap();
        fs::write(
            fx.paths.apt_archives_dir.join("pkg2.deb"),
            vec![b'd'; 6_384],
        )
        .unwrap();
        fs::write(
            fx.paths.apt_archives_dir.join("partial/inprog.deb"),
            vec![b'p'; 9_999],
        )
        .unwrap();
        fs::write(
            &fx.paths.updates_available_file,
            "4 updates can be applied immediately.\n2 of these updates are standard security updates.\n",
        )
        .unwrap();
        fs::write(
            &fx.paths.reboot_required_file,
            "*** System restart required ***\n",
        )
        .unwrap();

        let snap = collect_system_care_snapshot(&fx.paths, None, None)
            .expect("scan must succeed when not cancelled");

        assert_eq!(snap.categories.len(), 6);
        assert_eq!(snap.summary.temp_reclaimable_bytes, 2048);
        assert_eq!(snap.summary.user_cache_reclaimable_bytes, 32_000 + 4096);
        assert_eq!(snap.summary.trash_reclaimable_bytes, 1280);
        assert_eq!(snap.summary.unclassified_cache_bytes, 8192);
        assert_eq!(snap.summary.apt_cache_bytes, Some(16_384));
        assert_eq!(snap.summary.pending_updates, Some((4, 2)));
        assert!(snap.summary.reboot_required);

        let thumb_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::ThumbnailCache)
            .unwrap();
        assert_eq!(thumb_cat.status, CategoryStatus::Cleanable);
        assert_eq!(thumb_cat.measured_bytes, Some(32_500));
        assert_eq!(thumb_cat.reclaimable_bytes, 32_000);
        assert_eq!(thumb_cat.exclusions.unclassified_skipped, 1);
        assert!(thumb_cat.eligible_preview.len() <= MAX_ELIGIBLE_PREVIEW_ITEMS);
        assert!(thumb_cat.excluded_preview.len() <= MAX_EXCLUDED_PREVIEW_ITEMS);

        let unclass_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UnclassifiedUserCache)
            .unwrap();
        assert_eq!(unclass_cat.status, CategoryStatus::ReadOnlyPolicy);
        assert_eq!(unclass_cat.reclaimable_bytes, 0);

        let apt_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::SystemAptCache)
            .unwrap();
        assert_eq!(apt_cat.status, CategoryStatus::ReadOnlyPolicy);
        assert_eq!(apt_cat.reclaimable_bytes, 0);

        // Missing APT directory -> Unavailable
        let mut missing_apt = fx.paths.clone();
        missing_apt.apt_archives_dir = fx.root.join("nonexistent_apt");
        let snap_missing = collect_system_care_snapshot(&missing_apt, None, None).unwrap();
        assert_eq!(snap_missing.summary.apt_status, CategoryStatus::Unavailable);
        assert_eq!(snap_missing.summary.apt_cache_bytes, None);
    }

    #[test]
    fn user_temp_and_tooling_caches_enforce_age_open_fds_running_apps_symlinks_and_mounts() {
        let mut fx = CareFixture::new("policies");
        let cache = fx.paths.cache_home.as_ref().unwrap().clone();

        let precious_doc = fx.root.join("precious_document.txt");
        fs::write(&precious_doc, vec![b'S'; 50_000]).unwrap();

        let recent_tmp = fx.paths.tmp_dir.join("recent_note.tmp");
        fs::write(&recent_tmp, vec![b'r'; 1024]).unwrap();
        CareFixture::set_mtime_secs(&recent_tmp, (TEST_NOW_SECS - 3600) as i64);

        let open_tmp = fx.paths.tmp_dir.join("active_editor_buf.tmp");
        fs::write(&open_tmp, vec![b'o'; 2048]).unwrap();
        CareFixture::set_mtime_secs(&open_tmp, (TEST_NOW_SECS - 200_000) as i64);
        fx.add_mock_proc(4200, fx.paths.current_uid, &["nvim"], &[&open_tmp]);

        for name in [
            ".X11-unix",
            "systemd-private-xyz",
            "session.lock",
            "app.log",
            "crash.dmp",
            "core.1234",
        ] {
            let p = fx.paths.tmp_dir.join(name);
            fs::write(&p, b"protected").unwrap();
            CareFixture::set_mtime_secs(&p, (TEST_NOW_SECS - 200_000) as i64);
        }

        symlink(&precious_doc, fx.paths.tmp_dir.join("doc_link.tmp")).unwrap();
        let fifo_path = fx.paths.tmp_dir.join("ipc.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };

        let eligible_tmp = fx.paths.tmp_dir.join("stale_export_99.tmp");
        fs::write(&eligible_tmp, vec![b'e'; 4096]).unwrap();
        CareFixture::set_mtime_secs(&eligible_tmp, (TEST_NOW_SECS - 120_000) as i64);

        let pip_dir = cache.join("pip/http");
        let deno_dir = cache.join("deno/deps");
        fs::create_dir_all(&pip_dir).unwrap();
        fs::create_dir_all(&deno_dir).unwrap();
        fs::write(pip_dir.join("wheel.whl"), vec![b'w'; 8192]).unwrap();
        fs::write(deno_dir.join("mod.ts"), vec![b'd'; 3072]).unwrap();
        fx.add_mock_proc(
            4201,
            fx.paths.current_uid,
            &["/usr/bin/pip3", "install"],
            &[],
        );

        let fuse_doc = cache.join("doc");
        fs::create_dir_all(&fuse_doc).unwrap();
        fs::write(fuse_doc.join("portal_secret.pdf"), vec![b'p'; 99_999]).unwrap();
        fx.paths.dev_overrides.insert(fuse_doc, 999_999_999);

        let snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();

        let tmp_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTempFiles)
            .unwrap();
        assert_eq!(tmp_cat.reclaimable_bytes, 4096);
        assert_eq!(tmp_cat.eligible_items, 1);
        assert!(tmp_cat.exclusions.recent_skipped >= 1);
        assert!(tmp_cat.exclusions.in_use_skipped >= 1);
        assert!(tmp_cat.exclusions.protected_skipped >= 6);
        assert!(tmp_cat.exclusions.symlinks_skipped >= 1);
        assert!(tmp_cat.exclusions.special_files_skipped >= 1);

        let tool_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::ToolingCaches)
            .unwrap();
        assert_eq!(tool_cat.reclaimable_bytes, 3072);
        assert!(tool_cat.exclusions.in_use_skipped >= 1);

        let unclass_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UnclassifiedUserCache)
            .unwrap();
        assert_eq!(unclass_cat.exclusions.mounts_skipped, 1);
        assert_eq!(unclass_cat.measured_bytes, Some(0));

        let cancel = AtomicBool::new(true);
        assert!(collect_system_care_snapshot(&fx.paths, Some(&cancel), None).is_none());
    }

    #[test]
    fn cleanup_engine_rejects_unsafe_roots_preserves_symlinks_targets_mounts_and_active_files() {
        let mut fx = CareFixture::new("cleanup_safety");
        let home = fx.paths.home_dir.as_ref().unwrap().clone();
        let cache = fx.paths.cache_home.as_ref().unwrap().clone();
        let trash = fx.paths.trash_dir.as_ref().unwrap().clone();

        for forbidden in [
            Path::new("/"),
            home.as_path(),
            cache.as_path(),
            fx.paths.tmp_dir.as_path(),
            Path::new("/etc"),
            Path::new("/usr"),
            Path::new("/var/log"),
            Path::new("relative/cache"),
            &cache.join("thumbnails/../../Documents"),
        ] {
            assert!(
                validate_cleanup_root_path(forbidden, &fx.paths).is_err(),
                "must reject unsafe cleanup root {}",
                forbidden.display()
            );
        }

        assert_eq!(
            execute_category_cleanup(&fx.paths, CareCategoryId::SystemAptCache).status,
            CleanupResultStatus::RejectedSafety
        );
        assert_eq!(
            execute_category_cleanup(&fx.paths, CareCategoryId::UnclassifiedUserCache).status,
            CleanupResultStatus::RejectedSafety
        );

        let docs = home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        let important_doc = docs.join("thesis.png");
        fs::write(&important_doc, vec![b'T'; 4096]).unwrap();
        symlink(&docs, cache.join("thumbnails")).unwrap();

        let sym_root_res = execute_category_cleanup(&fx.paths, CareCategoryId::ThumbnailCache);
        assert!(matches!(
            sym_root_res.status,
            CleanupResultStatus::RejectedSafety | CleanupResultStatus::Failed
        ));
        assert!(
            important_doc.exists(),
            "symlink target must never be deleted"
        );
        fs::remove_file(cache.join("thumbnails")).unwrap();

        fs::write(trash.join("files/old.iso"), vec![b'i'; 8192]).unwrap();
        fs::write(trash.join("info/old.iso.trashinfo"), b"[Trash Info]\n").unwrap();
        symlink(&important_doc, trash.join("files/thesis_link.png")).unwrap();
        let mounted_sub = trash.join("files/mounted_drive");
        fs::create_dir_all(&mounted_sub).unwrap();
        fs::write(mounted_sub.join("keep.dat"), b"mounted").unwrap();
        fx.paths.dev_overrides.insert(mounted_sub.clone(), 777_777);

        let trash_out = execute_category_cleanup(&fx.paths, CareCategoryId::UserTrash);
        assert_eq!(trash_out.status, CleanupResultStatus::Completed);
        assert!(!trash.join("files/old.iso").exists());
        assert!(!trash.join("info/old.iso.trashinfo").exists());
        assert!(
            trash.join("files").is_dir(),
            "Trash/files skeleton preserved"
        );
        assert!(trash.join("info").is_dir(), "Trash/info skeleton preserved");
        assert!(
            fs::symlink_metadata(trash.join("files/thesis_link.png")).is_ok(),
            "symlink itself preserved"
        );
        assert!(important_doc.exists(), "symlink target preserved");
        assert!(
            mounted_sub.join("keep.dat").exists(),
            "cross-mount subtree preserved"
        );
        assert_eq!(trash_out.audit.verified_remaining_reclaimable_bytes, 0);

        let toctou_tmp = fx.paths.tmp_dir.join("became_active.tmp");
        fs::write(&toctou_tmp, vec![b'a'; 2048]).unwrap();
        CareFixture::set_mtime_secs(&toctou_tmp, (TEST_NOW_SECS - 150_000) as i64);
        let pre_snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
        let pre_tmp = pre_snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTempFiles)
            .unwrap();
        assert_eq!(pre_tmp.reclaimable_bytes, 2048);

        fx.add_mock_proc(9001, fx.paths.current_uid, &["krita"], &[&toctou_tmp]);
        let tmp_out = execute_category_cleanup(&fx.paths, CareCategoryId::UserTempFiles);
        assert!(
            toctou_tmp.exists(),
            "file opened after scan must be protected by pre-cleanup re-validation"
        );
        assert_eq!(tmp_out.audit.files_removed, 0);

        let t_norm = cache.join("thumbnails/normal");
        let t_large = cache.join("thumbnails/large");
        fs::create_dir_all(&t_norm).unwrap();
        fs::create_dir_all(&t_large).unwrap();
        fs::write(t_norm.join("ok.png"), [1u8; 512]).unwrap();
        let locked_png = t_large.join("locked.png");
        fs::write(&locked_png, [2u8; 512]).unwrap();
        if fx.paths.current_uid != 0 {
            fs::set_permissions(&t_large, fs::Permissions::from_mode(0o500)).unwrap();
            let part_out = execute_category_cleanup(&fx.paths, CareCategoryId::ThumbnailCache);
            fs::set_permissions(&t_large, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(part_out.status, CleanupResultStatus::PartialSuccess);
            assert!(!t_norm.join("ok.png").exists());
            assert!(locked_png.exists());
            assert!(part_out.audit.failed_items >= 1);
        }

        let src = include_str!("system_care.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
        for (idx, line) in prod.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains(".unwrap(") && !code.contains(".expect("),
                "production system_care.rs line {} contains unwrap/expect: {line}",
                idx + 1
            );
        }
    }

    #[test]
    fn system_care_worker_serializes_scan_and_cleanup_cancels_scans_and_shuts_down_cleanly() {
        let fx = CareFixture::new("worker");
        let cache = fx.paths.cache_home.as_ref().unwrap();
        let thumb_norm = cache.join("thumbnails/normal");
        fs::create_dir_all(&thumb_norm).unwrap();
        fs::write(thumb_norm.join("a.png"), vec![b'p'; 1024]).unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<SystemCareWorkerEvent>();
        let worker = SystemCareWorker::new(move |ev| {
            let _ = tx.send(ev);
        });
        assert!(!worker.is_worker_spawned());

        let clean_ep =
            worker.request_cleanup_with_paths(fx.paths.clone(), CareCategoryId::ThumbnailCache);
        assert!(clean_ep > 0);
        let _scan_ep = worker.request_scan_with_paths(fx.paths.clone());
        worker.cancel_scan();
        assert_eq!(worker.active_scan_epoch(), 0);
        assert_eq!(worker.active_cleanup_epoch(), clean_ep);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got_cleanup = None;
        while Instant::now() < deadline {
            if let Ok(SystemCareWorkerEvent::CleanupCompleted { epoch, outcome }) =
                rx.recv_timeout(Duration::from_millis(50))
            {
                assert_eq!(epoch, clean_ep);
                got_cleanup = Some(outcome);
                break;
            }
        }
        let outcome = got_cleanup.expect("CleanupCompleted must be delivered");
        assert_eq!(outcome.status, CleanupResultStatus::Completed);
        assert!(!thumb_norm.join("a.png").exists());

        while Instant::now() < deadline && worker.is_worker_spawned() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!worker.is_worker_spawned());
        worker.shutdown();
        assert_eq!(worker.active_cleanup_epoch(), 0);
    }

    #[test]
    fn review_regressions_xdg_misconfig_trashinfo_pairing_mount_toctou_cwd_sparse_hardlinks_and_perms(
    ) {
        let mut fx = CareFixture::new("review7");
        let home = fx.paths.home_dir.as_ref().unwrap().clone();
        let cache = fx.paths.cache_home.as_ref().unwrap().clone();
        let trash = fx.paths.trash_dir.as_ref().unwrap().clone();

        // C1a: validate_cleanup_root_path must reject forbidden system prefixes even if cache_home is misconfigured to /etc
        let mut sys_misconfig = fx.paths.clone();
        sys_misconfig.cache_home = Some(PathBuf::from("/etc"));
        assert!(
            validate_cleanup_root_path(Path::new("/etc/pip"), &sys_misconfig).is_err(),
            "must unconditionally reject /etc/pip even when cache_home=/etc"
        );

        // C1b: Misconfigured XDG_CACHE_HOME pointing to $HOME or $HOME/Documents must be blocked (never clean ~/npm or ~/Documents/pip!)
        let user_proj_npm = home.join("Documents/npm");
        fs::create_dir_all(&user_proj_npm).unwrap();
        let proj_src = user_proj_npm.join("index.js");
        fs::write(&proj_src, b"console.log('keep me');").unwrap();
        let mut docs_misconfig = fx.paths.clone();
        docs_misconfig.cache_home = Some(home.join("Documents"));
        assert!(validate_cleanup_root_path(&user_proj_npm, &docs_misconfig).is_err());
        let bad_xdg_out = execute_category_cleanup(&docs_misconfig, CareCategoryId::ToolingCaches);
        assert_eq!(bad_xdg_out.status, CleanupResultStatus::RejectedSafety);
        assert!(proj_src.exists(), "must never delete ~/Documents/npm");

        // C1c: Legitimate external user-owned XDG_CACHE_HOME outside $HOME (e.g. secondary disk) must scan & clean safely!
        let ext_cache = fx.root.join("fastdisk/mukti-cache");
        fs::create_dir_all(ext_cache.join("thumbnails/normal")).unwrap();
        fs::write(ext_cache.join("thumbnails/normal/ext.png"), [4u8; 1024]).unwrap();
        let mut ext_paths = fx.paths.clone();
        ext_paths.cache_home = Some(ext_cache.clone());
        let ext_out = execute_category_cleanup(&ext_paths, CareCategoryId::ThumbnailCache);
        assert_eq!(ext_out.status, CleanupResultStatus::Completed);
        assert!(!ext_cache.join("thumbnails/normal/ext.png").exists());

        // C2: UserTrash must preserve `<name>.trashinfo` whenever `Trash/files/<name>` is preserved (e.g. symlink or active open FD)!
        let ext_target = home.join("keep_target.txt");
        fs::write(&ext_target, b"important").unwrap();
        symlink(&ext_target, trash.join("files/keep_link")).unwrap();
        fs::write(
            trash.join("info/keep_link.trashinfo"),
            b"[Trash Info]\nPath=/home/mukti/keep_target.txt\n",
        )
        .unwrap();
        let active_trashed = trash.join("files/open_in_viewer.pdf");
        fs::write(&active_trashed, vec![b'P'; 4096]).unwrap();
        fs::write(
            trash.join("info/open_in_viewer.pdf.trashinfo"),
            b"[Trash Info]\nPath=/home/mukti/open_in_viewer.pdf\n",
        )
        .unwrap();
        fx.add_mock_proc(7100, fx.paths.current_uid, &["evince"], &[&active_trashed]);

        let trash_snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
        let trash_rep = trash_snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTrash)
            .unwrap();
        assert_eq!(
            trash_rep.reclaimable_bytes, 0,
            "paired .trashinfo for excluded Trash/files entries must also be excluded"
        );

        let trash_clean = execute_category_cleanup(&fx.paths, CareCategoryId::UserTrash);
        assert_eq!(trash_clean.status, CleanupResultStatus::NothingEligible);
        assert!(
            trash.join("info/keep_link.trashinfo").exists(),
            "must preserve .trashinfo for preserved symlink"
        );
        assert!(
            trash.join("info/open_in_viewer.pdf.trashinfo").exists(),
            "must preserve .trashinfo for active open file"
        );
        // Clean up trash test items for next checks
        fs::remove_file(trash.join("files/keep_link")).unwrap();
        fs::remove_file(trash.join("info/keep_link.trashinfo")).unwrap();
        fs::remove_file(&active_trashed).unwrap();
        fs::remove_file(trash.join("info/open_in_viewer.pdf.trashinfo")).unwrap();

        // C3: Mount-boundary check on category subroots (`~/.cache/pip` or `Trash/files` mounted on different st_dev)
        let mounted_pip = cache.join("pip");
        fs::create_dir_all(&mounted_pip).unwrap();
        let mounted_whl = mounted_pip.join("mounted.whl");
        fs::write(&mounted_whl, vec![b'm'; 2048]).unwrap();
        fx.paths.dev_overrides.insert(mounted_pip.clone(), 888_888);
        let mount_clean = execute_category_cleanup(&fx.paths, CareCategoryId::ToolingCaches);
        assert!(
            mounted_whl.exists(),
            "cleanup must not enter subroot mounted on a different st_dev"
        );
        assert_eq!(mount_clean.audit.files_removed, 0);
        fx.paths.dev_overrides.remove(&mounted_pip);
        fs::remove_dir_all(&mounted_pip).unwrap();

        // I4: Process with CWD inside `/tmp/work_tree` protects `/tmp/work_tree/sub/data.tmp`,
        // and `python3 -u -W ignore -m pip install pkg` detects `pip` past arg 3!
        let work_sub = fx.paths.tmp_dir.join("work_tree/sub");
        fs::create_dir_all(&work_sub).unwrap();
        let cwd_child = work_sub.join("data.tmp");
        fs::write(&cwd_child, vec![b'c'; 2048]).unwrap();
        CareFixture::set_mtime_secs(&cwd_child, (TEST_NOW_SECS - 200_000) as i64);
        CareFixture::set_mtime_secs(&work_sub, (TEST_NOW_SECS - 200_000) as i64);
        CareFixture::set_mtime_secs(
            &fx.paths.tmp_dir.join("work_tree"),
            (TEST_NOW_SECS - 200_000) as i64,
        );
        let p7200 = fx.paths.proc_root.join("7200");
        fs::create_dir_all(p7200.join("fd")).unwrap();
        fs::write(
            p7200.join("status"),
            format!(
                "Name:\tpython3\nUid:\t{}\t{}\t{}\t{}\n",
                fx.paths.current_uid,
                fx.paths.current_uid,
                fx.paths.current_uid,
                fx.paths.current_uid
            ),
        )
        .unwrap();
        fs::write(
            p7200.join("cmdline"),
            b"python3\0-u\0-W\0ignore\0-m\0pip\0install\0requests\0",
        )
        .unwrap();
        symlink(fx.paths.tmp_dir.join("work_tree"), p7200.join("cwd")).unwrap();

        let pip_sub = cache.join("pip/http");
        fs::create_dir_all(&pip_sub).unwrap();
        let pip_file = pip_sub.join("cached.whl");
        fs::write(&pip_file, vec![b'w'; 1024]).unwrap();

        let _ = execute_category_cleanup(&fx.paths, CareCategoryId::UserTempFiles);
        assert!(
            cwd_child.exists(),
            "file under active process CWD subtree must be preserved"
        );
        let _ = execute_category_cleanup(&fx.paths, CareCategoryId::ToolingCaches);
        assert!(
            pip_file.exists(),
            "`python3 -u -W ignore -m pip` must mark pip cache active"
        );

        // I6: Sparse file (`set_len` with 0 disk blocks) & external hardlink (`st_nlink == 2` to ~/Documents) must report 0 reclaimable bytes!
        let sparse_tmp = fx.paths.tmp_dir.join("sparse_zero_blocks.tmp");
        let sf = File::create(&sparse_tmp).unwrap();
        sf.set_len(10 * 1024 * 1024).unwrap();
        drop(sf);
        CareFixture::set_mtime_secs(&sparse_tmp, (TEST_NOW_SECS - 200_000) as i64);

        let external_master = home.join("master_archive.bin");
        fs::write(&external_master, vec![b'M'; 16_384]).unwrap();
        CareFixture::set_mtime_secs(&external_master, (TEST_NOW_SECS - 200_000) as i64);
        let tmp_hardlink_to_ext = fx.paths.tmp_dir.join("ext_hardlink.tmp");
        fs::hard_link(&external_master, &tmp_hardlink_to_ext).unwrap();

        let sparse_snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
        let tmp_rep = sparse_snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTempFiles)
            .unwrap();
        assert_eq!(
            tmp_rep.reclaimable_bytes, 0,
            "0-block sparse file and external hardlink must report 0 B reclaimable"
        );
        let ext_hl_clean = execute_category_cleanup(&fx.paths, CareCategoryId::UserTempFiles);
        assert_eq!(
            ext_hl_clean.audit.bytes_reclaimed, 0,
            "unlinking external hardlink frees 0 disk blocks"
        );
        assert!(external_master.exists());

        // I8: Permission-denied category with 0 eligible items must report CategoryStatus::PermissionLimited (not CleanZero)
        if fx.paths.current_uid != 0 {
            let locked_thumb = cache.join("thumbnails/normal");
            fs::create_dir_all(&locked_thumb).unwrap();
            fs::write(locked_thumb.join("hidden.png"), [1u8; 256]).unwrap();
            fs::set_permissions(&locked_thumb, fs::Permissions::from_mode(0o000)).unwrap();
            let perm_snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
            fs::set_permissions(&locked_thumb, fs::Permissions::from_mode(0o755)).unwrap();
            let th_rep = perm_snap
                .categories
                .iter()
                .find(|c| c.id == CareCategoryId::ThumbnailCache)
                .unwrap();
            assert_eq!(th_rep.status, CategoryStatus::PermissionLimited);

            let locked_unclass = cache.join("locked_unclassified_app");
            fs::create_dir_all(&locked_unclass).unwrap();
            fs::set_permissions(&locked_unclass, fs::Permissions::from_mode(0o000)).unwrap();
            let unclass_perm_snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
            fs::set_permissions(&locked_unclass, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                unclass_perm_snap.summary.overall_confidence,
                ScanConfidence::PartialPermissions
            );
        }
    }

    #[test]
    fn final_audit_regressions_same_dev_bind_mount_trailing_slash_and_intermediate_symlinks() {
        // BUG-01: Same-device bind mount inside Trash/files (identical st_dev, listed in /proc/mounts) MUST NEVER be deleted!
        let fx = CareFixture::new("final_audit_bind");
        let trash_files = fx.paths.trash_dir.as_ref().unwrap().join("files");
        let bind_sub = trash_files.join("mounted_photos");
        fs::create_dir_all(&bind_sub).unwrap();
        let precious_photo = bind_sub.join("family_album.jpg");
        fs::write(&precious_photo, vec![0xAAu8; 4096]).unwrap();
        let normal_trash = trash_files.join("discarded.tmp");
        fs::write(&normal_trash, vec![0x11u8; 1024]).unwrap();

        fs::write(
            &fx.paths.mounts_file,
            format!(
                "tmpfs / tmpfs rw 0 0\n/dev/nvme0n1p2 {} ext4 rw 0 0\n",
                bind_sub.display()
            ),
        )
        .unwrap();

        let snap = collect_system_care_snapshot(&fx.paths, None, None).unwrap();
        let trash_cat = snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTrash)
            .unwrap();
        assert_eq!(trash_cat.reclaimable_bytes, 1024);

        let clean_out = execute_category_cleanup(&fx.paths, CareCategoryId::UserTrash);
        assert!(
            precious_photo.exists(),
            "BUG-01: same-device bind mount inside Trash/files must NEVER be entered or unlinked!"
        );
        assert!(!normal_trash.exists());
        assert!(clean_out.audit.items_skipped >= 1);

        // BUG-04a: Trailing slash on symlinked XDG_CACHE_HOME must NOT follow symlink!
        let mut fx_slash = CareFixture::new("final_audit_slash");
        let real_ext = fx_slash.root.join("real_external_cache");
        fs::create_dir_all(real_ext.join("thumbnails/normal")).unwrap();
        let ext_thumb = real_ext.join("thumbnails/normal/pic.png");
        fs::write(&ext_thumb, vec![0x22u8; 512]).unwrap();
        let sym_cache = fx_slash.root.join("sym_cache");
        symlink(&real_ext, &sym_cache).unwrap();
        fx_slash.paths.cache_home = Some(PathBuf::from(format!("{}/", sym_cache.display())));

        let slash_clean = execute_category_cleanup(&fx_slash.paths, CareCategoryId::ThumbnailCache);
        assert_eq!(slash_clean.status, CleanupResultStatus::RejectedSafety);
        assert!(ext_thumb.exists());

        // BUG-04b: Symlinked intermediate `~/.local` must be flagged ReadOnlyPolicy during scan (matching cleanup)!
        let fx_inter = CareFixture::new("final_audit_inter_sym");
        let home_inter = fx_inter.paths.home_dir.as_ref().unwrap().clone();
        let moved_local = fx_inter.root.join("moved_dot_local");
        fs::remove_dir_all(home_inter.join(".local")).unwrap();
        fs::create_dir_all(moved_local.join("share/Trash/files")).unwrap();
        fs::create_dir_all(moved_local.join("share/Trash/info")).unwrap();
        fs::write(moved_local.join("share/Trash/files/old.bin"), b"trash").unwrap();
        symlink(&moved_local, home_inter.join(".local")).unwrap();

        let inter_snap = collect_system_care_snapshot(&fx_inter.paths, None, None).unwrap();
        let inter_trash = inter_snap
            .categories
            .iter()
            .find(|c| c.id == CareCategoryId::UserTrash)
            .unwrap();
        assert_eq!(
            inter_trash.status,
            CategoryStatus::ReadOnlyPolicy,
            "BUG-04b: symlinked intermediate ~/.local must not report Cleanable when cleanup blocks O_NOFOLLOW"
        );
    }
}
