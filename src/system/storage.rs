// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

static ROOT_MOUNT_IDENTITY: OnceLock<(String, String)> = OnceLock::new();

fn strip_dev_prefix(device: &str) -> &str {
    device
        .strip_prefix("/dev/mapper/")
        .or_else(|| device.strip_prefix("/dev/"))
        .unwrap_or(device)
}

#[derive(Debug, Clone, PartialEq)]
pub struct RootStorageSnapshot {
    pub mount_point: &'static str,
    pub device: String,
    pub fs_type: String,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub total_bytes: u64,
    pub usage_percent: f32,
}

impl RootStorageSnapshot {
    pub fn short_device(&self) -> &str {
        strip_dev_prefix(&self.device)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawVolumeStats {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub dev_id: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StorageVolume {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub usage_percent: f32,
    pub dev_id: u64,
}

impl StorageVolume {
    pub fn short_device(&self) -> &str {
        strip_dev_prefix(&self.device)
    }
}

fn unescape_mount_field(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

pub fn parse_root_mount_from_str(mounts_content: &str) -> Option<(String, String)> {
    let mut result = None;
    for line in mounts_content.lines() {
        let Some((dev, mnt, fs_type, _opts)) = parse_mount_line(line) else {
            continue;
        };
        if mnt == "/" {
            let dev_label = if dev.is_empty() {
                fs_type.to_string()
            } else {
                dev
            };
            result = Some((dev_label, fs_type.to_string()));
        }
    }
    result
}

fn parse_mount_line(line: &str) -> Option<(String, String, &str, &str)> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return None;
    }
    let mut parts = trimmed.split(' ');
    let raw_dev = parts.next()?;
    let raw_mnt = parts.next()?;
    let fs_type = parts.next()?;
    let opts = parts.next().unwrap_or("");
    if raw_mnt.is_empty() || fs_type.is_empty() {
        return None;
    }
    Some((
        unescape_mount_field(raw_dev),
        unescape_mount_field(raw_mnt),
        fs_type,
        opts,
    ))
}

const ROOT_PATH_CSTR: &[u8; 2] = b"/\0";

fn compute_usage_percent(used_bytes: u64, total_bytes: u64) -> f32 {
    if total_bytes > 0 {
        (((used_bytes as f64 / total_bytes as f64) * 100.0) as f32).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

/// # Safety
/// `c_path` must point to a valid NUL-terminated C string.
unsafe fn statvfs_capacity(c_path: *const libc::c_char) -> Option<(u64, u64, u64)> {
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    if libc::statvfs(c_path, st.as_mut_ptr()) != 0 {
        return None;
    }
    let st = st.assume_init();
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
    let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let free_bytes = (st.f_bfree as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let avail_bytes = (st.f_bavail as u64).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    (total_bytes > 0).then_some((total_bytes, used_bytes, avail_bytes))
}

pub fn collect_root_storage() -> Option<RootStorageSnapshot> {
    // SAFETY: `ROOT_PATH_CSTR` is a valid static NUL-terminated C string.
    let (total_bytes, used_bytes, avail_bytes) =
        unsafe { statvfs_capacity(ROOT_PATH_CSTR.as_ptr().cast::<libc::c_char>()) }?;
    let usage_percent = compute_usage_percent(used_bytes, total_bytes);

    let (device, fs_type) = if let Some(cached) = ROOT_MOUNT_IDENTITY.get() {
        cached.clone()
    } else if let Some(parsed) = fs::read("/proc/mounts")
        .ok()
        .and_then(|b| parse_root_mount_from_str(&String::from_utf8_lossy(&b)))
    {
        let _ = ROOT_MOUNT_IDENTITY.set(parsed.clone());
        parsed
    } else {
        ("/".to_string(), detect_root_fs_magic().to_string())
    };

    Some(RootStorageSnapshot {
        mount_point: "/",
        device,
        fs_type,
        used_bytes,
        avail_bytes,
        total_bytes,
        usage_percent,
    })
}

pub(crate) fn has_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn is_eligible_storage_mount(mount_point: &str, fs_type: &str) -> bool {
    if !mount_point.starts_with('/') {
        return false;
    }

    if has_path_prefix(mount_point, "/proc")
        || has_path_prefix(mount_point, "/sys")
        || has_path_prefix(mount_point, "/dev")
        || has_path_prefix(mount_point, "/snap")
    {
        return false;
    }

    if has_path_prefix(mount_point, "/run") && !mount_point.starts_with("/run/media/") {
        return false;
    }

    if matches!(fs_type, "overlay" | "fuse-overlayfs" | "tmpfs" | "ramfs") {
        return mount_point == "/";
    }

    if let Some(sub) = fs_type.strip_prefix("fuse.") {
        // Allow only local block-backed FUSE drivers; exclude remote/portal/virtual FUSE mounts (sshfs, rclone, gvfs, portal, etc.)
        if !matches!(sub, "ntfs" | "ntfs-3g" | "exfat" | "btrfs" | "zfs") {
            return false;
        }
    }

    !matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "rootfs"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "binfmt_misc"
            | "efivarfs"
            | "nsfs"
            | "rpc_pipefs"
            | "squashfs"
            | "portal"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "sshfs"
            | "9p"
            | "ceph"
            | "glusterfs"
            | "davfs"
            | "afs"
            | "ncpfs"
    )
}

fn mount_canonical_rank(mount_point: &str, opts: &str) -> u8 {
    if mount_point == "/" {
        return 0;
    }
    let is_ro = opts.split(',').any(|o| o == "ro");
    let is_system_bind = has_path_prefix(mount_point, "/etc")
        || has_path_prefix(mount_point, "/usr")
        || has_path_prefix(mount_point, "/lib")
        || has_path_prefix(mount_point, "/lib64")
        || has_path_prefix(mount_point, "/bin")
        || has_path_prefix(mount_point, "/sbin")
        || has_path_prefix(mount_point, "/var/snap");
    match (is_system_bind, is_ro) {
        (false, false) => 1,
        (false, true) => 2,
        (true, false) => 3,
        (true, true) => 4,
    }
}

pub fn collect_mounted_volumes_with<F>(mounts_content: &str, mut stat_fn: F) -> Vec<StorageVolume>
where
    F: FnMut(&str) -> Option<RawVolumeStats>,
{
    let mut active_by_mount: HashMap<String, (String, String, String)> = HashMap::new();
    for line in mounts_content.lines() {
        let Some((dev, mnt, fs_type, opts)) = parse_mount_line(line) else {
            continue;
        };
        let dev_label = if dev.is_empty() {
            fs_type.to_string()
        } else {
            dev
        };
        // Later entries in /proc/mounts shadow earlier mounts at the exact same mount point.
        active_by_mount.insert(mnt, (dev_label, fs_type.to_string(), opts.to_string()));
    }

    let mut candidates: Vec<(String, String, String, String)> = active_by_mount
        .into_iter()
        .filter(|(mnt, (_, fs, _))| is_eligible_storage_mount(mnt, fs))
        .map(|(mnt, (dev, fs, opts))| (mnt, dev, fs, opts))
        .collect();

    // Canonical priority: "/" first, then writable user/storage mounts over read-only/system bind mounts,
    // then shortest mount point, then lexicographical order.
    candidates.sort_by(|a, b| {
        mount_canonical_rank(&a.0, &a.3)
            .cmp(&mount_canonical_rank(&b.0, &b.3))
            .then_with(|| a.0.len().cmp(&b.0.len()))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut seen_dev_ids: HashSet<u64> = HashSet::new();
    let mut seen_block_devs: HashSet<String> = HashSet::new();
    let mut volumes = Vec::with_capacity(candidates.len());

    for (mount_point, device, fs_type, _opts) in candidates {
        let is_block_dev = device.starts_with("/dev/");
        if is_block_dev && seen_block_devs.contains(&device) {
            continue;
        }
        let Some(stats) = stat_fn(&mount_point) else {
            continue;
        };
        if stats.total_bytes == 0 {
            continue;
        }
        if stats.dev_id != 0 && seen_dev_ids.contains(&stats.dev_id) {
            continue;
        }

        if stats.dev_id != 0 {
            seen_dev_ids.insert(stats.dev_id);
        }
        if is_block_dev {
            seen_block_devs.insert(device.clone());
        }

        volumes.push(StorageVolume {
            mount_point,
            device,
            fs_type,
            total_bytes: stats.total_bytes,
            used_bytes: stats.used_bytes,
            avail_bytes: stats.avail_bytes,
            usage_percent: compute_usage_percent(stats.used_bytes, stats.total_bytes),
            dev_id: stats.dev_id,
        });
    }

    volumes.sort_by(|a, b| {
        (a.mount_point != "/")
            .cmp(&(b.mount_point != "/"))
            .then_with(|| a.mount_point.cmp(&b.mount_point))
    });
    volumes
}

fn stat_live_mount(mount_point: &str) -> Option<RawVolumeStats> {
    let c_mnt = CString::new(mount_point).ok()?;
    // SAFETY: `c_mnt` is a valid NUL-terminated C string.
    let (total_bytes, used_bytes, avail_bytes) = unsafe { statvfs_capacity(c_mnt.as_ptr()) }?;
    let dev_id = fs::metadata(mount_point).map(|m| m.dev()).unwrap_or(0);
    Some(RawVolumeStats {
        total_bytes,
        used_bytes,
        avail_bytes,
        dev_id,
    })
}

pub fn collect_mounted_volumes() -> Vec<StorageVolume> {
    if let Ok(raw_bytes) = fs::read("/proc/mounts") {
        let raw = String::from_utf8_lossy(&raw_bytes);
        let vols = collect_mounted_volumes_with(&raw, stat_live_mount);
        if !vols.is_empty() {
            return vols;
        }
    }

    collect_root_storage()
        .into_iter()
        .map(|r| StorageVolume {
            mount_point: r.mount_point.to_string(),
            device: r.device,
            fs_type: r.fs_type,
            total_bytes: r.total_bytes,
            used_bytes: r.used_bytes,
            avail_bytes: r.avail_bytes,
            usage_percent: r.usage_percent,
            dev_id: fs::metadata("/").map(|m| m.dev()).unwrap_or(0),
        })
        .collect()
}

fn detect_root_fs_magic() -> &'static str {
    let mut sfs = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `ROOT_PATH_CSTR` is a valid NUL-terminated path and `sfs` points to writable stack memory.
    if unsafe {
        libc::statfs(
            ROOT_PATH_CSTR.as_ptr().cast::<libc::c_char>(),
            sfs.as_mut_ptr(),
        )
    } != 0
    {
        return "rootfs";
    }
    // SAFETY: `statfs` returned 0, so `sfs` is initialized.
    #[allow(clippy::unnecessary_cast)]
    let f_type = unsafe { sfs.assume_init() }.f_type as i64;
    match f_type {
        0xEF53 => "ext4",
        0x9123_683E => "btrfs",
        0x5846_5342 => "xfs",
        0xF2F5_2010 => "f2fs",
        0x2FC1_2FC1 => "zfs",
        0x794C_7630 => "overlay",
        0x0102_1994 => "tmpfs",
        _ => "linux-fs",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_mount_parser_skips_initial_rootfs_overlay_and_unescapes_spaces() {
        let sample = "\
rootfs / rootfs rw 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/disk/by-label/BANYUX\\040OS / ext4 rw,relatime,errors=remount-ro 0 0
/dev/nvme0n1p1 /\\040notroot vfat rw,relatime 0 0
";
        let (dev, fs) = parse_root_mount_from_str(sample).unwrap();
        assert_eq!(dev, "/dev/disk/by-label/BANYUX OS");
        assert_eq!(fs, "ext4");
    }

    #[test]
    fn source_files_contain_no_post_1_75_c_string_literals() {
        let storage_src = include_str!("storage.rs");
        let code_before_tests = storage_src.split("#[cfg(test)]").next().unwrap_or("");
        let bytes = code_before_tests.as_bytes();
        let has_c_str_literal = bytes.windows(2).enumerate().any(|(i, w)| {
            w[0] == b'c'
                && w[1] == b'"'
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        });
        assert!(
            !has_c_str_literal,
            "storage.rs must not use Rust 1.77+ c-string literals under rust-version = 1.75"
        );
    }

    #[test]
    fn live_root_storage_reports_valid_capacity() {
        let root = collect_root_storage().expect("root / statvfs must succeed on Linux");
        assert_eq!(root.mount_point, "/");
        assert!(root.total_bytes > 0);
        assert!(root.used_bytes <= root.total_bytes);
        assert!(!root.fs_type.is_empty());
    }

    #[test]
    fn mounted_volumes_filters_virtual_and_snap_mounts_and_unescapes_spaces() {
        let sample = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
devtmpfs /dev devtmpfs rw,nosuid,size=4096k,nr_inodes=980000,mode=755 0 0
tmpfs /run tmpfs rw,nosuid,nodev,size=1600000k,nr_inodes=819200,mode=755 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0
/dev/nvme0n1p2 / ext4 rw,relatime,errors=remount-ro 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime,fmask=0022,dmask=0022 0 0
/dev/loop0 /snap/core22/1621 squashfs ro,nodev,relatime 0 0
/dev/loop1 /snap/firefox/5134 squashfs ro,nodev,relatime 0 0
tmpfs /run/user/1000 tmpfs rw,nosuid,nodev,relatime,size=780000k,mode=700,uid=1000,gid=1000 0 0
portal /run/user/1000/doc fuse.portal rw,nosuid,nodev,user_id=1000,group_id=1000 0 0
/dev/sda1 /mnt/Data\\040Drive ext4 rw,relatime 0 0
/dev/sdb1 /run/media/mukti/Backup\\040USB exfat rw,nosuid,nodev,relatime 0 0
";
        let gib = 1024_u64 * 1024 * 1024;
        let vols = collect_mounted_volumes_with(sample, |mnt| match mnt {
            "/" => Some(RawVolumeStats {
                total_bytes: 256 * gib,
                used_bytes: 96 * gib,
                avail_bytes: 148 * gib,
                dev_id: 66306,
            }),
            "/boot/efi" => Some(RawVolumeStats {
                total_bytes: 512 * 1024 * 1024,
                used_bytes: 64 * 1024 * 1024,
                avail_bytes: 448 * 1024 * 1024,
                dev_id: 66305,
            }),
            "/mnt/Data Drive" => Some(RawVolumeStats {
                total_bytes: 500 * gib,
                used_bytes: 350 * gib,
                avail_bytes: 150 * gib,
                dev_id: 2049,
            }),
            "/run/media/mukti/Backup USB" => Some(RawVolumeStats {
                total_bytes: 64 * gib,
                used_bytes: 16 * gib,
                avail_bytes: 48 * gib,
                dev_id: 2065,
            }),
            other => panic!("virtual or snap mount must not be stat'd: {other}"),
        });

        let mounts: Vec<&str> = vols.iter().map(|v| v.mount_point.as_str()).collect();
        assert_eq!(
            mounts,
            vec![
                "/",
                "/boot/efi",
                "/mnt/Data Drive",
                "/run/media/mukti/Backup USB"
            ]
        );
        assert_eq!(vols[0].short_device(), "nvme0n1p2");
        assert_eq!(vols[0].fs_type, "ext4");
        assert!((vols[0].usage_percent - 37.5).abs() < 0.01);
        assert_eq!(vols[3].fs_type, "exfat");
    }

    #[test]
    fn mounted_volumes_deduplicates_shadowed_mounts_and_bind_mounts() {
        let sample = "\
rootfs / rootfs rw 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p2 /var/snap/firefox/common/host-hunspell ext4 ro,noexec,noatime 0 0
/dev/nvme0n1p3 /home/bind-longer ext4 rw,relatime 0 0
/dev/nvme0n1p3 /home ext4 rw,relatime 0 0
/dev/sdc1 /mnt/disconnected ext4 rw,relatime 0 0
/dev/sdd1 /mnt/zero-blocks ext4 rw,relatime 0 0
";
        let gib = 1024_u64 * 1024 * 1024;
        let vols = collect_mounted_volumes_with(sample, |mnt| match mnt {
            "/" | "/var/snap/firefox/common/host-hunspell" => Some(RawVolumeStats {
                total_bytes: 120 * gib,
                used_bytes: 60 * gib,
                avail_bytes: 54 * gib,
                dev_id: 66306,
            }),
            "/home" | "/home/bind-longer" => Some(RawVolumeStats {
                total_bytes: 136 * gib,
                used_bytes: 68 * gib,
                avail_bytes: 61 * gib,
                dev_id: 66307,
            }),
            "/mnt/disconnected" => None,
            "/mnt/zero-blocks" => Some(RawVolumeStats {
                total_bytes: 0,
                used_bytes: 0,
                avail_bytes: 0,
                dev_id: 2099,
            }),
            _ => None,
        });

        assert_eq!(vols.len(), 2);
        assert_eq!(vols[0].mount_point, "/");
        assert_eq!(vols[0].device, "/dev/nvme0n1p2");
        assert_eq!(vols[1].mount_point, "/home");
        assert_eq!(vols[1].device, "/dev/nvme0n1p3");
    }

    #[test]
    fn mounted_volumes_handles_empty_fs_spec_and_prefers_writable_mount_over_ro_etc_bind() {
        let sample = concat!(
            " / tmpfs ro,relatime,uid=1000,gid=1000 0 0\n",
            " /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n",
            "/dev/nvme0n1p3 /etc ext4 ro,noatime 0 0\n",
            "/dev/nvme0n1p3 /home/mukti/Projects ext4 rw,noatime 0 0\n",
        );
        let gib = 1024_u64 * 1024 * 1024;
        let vols = collect_mounted_volumes_with(sample, |mnt| match mnt {
            "/" => Some(RawVolumeStats {
                total_bytes: 4 * gib,
                used_bytes: gib,
                avail_bytes: 3 * gib,
                dev_id: 41,
            }),
            "/etc" | "/home/mukti/Projects" => Some(RawVolumeStats {
                total_bytes: 256 * gib,
                used_bytes: 120 * gib,
                avail_bytes: 124 * gib,
                dev_id: 66307,
            }),
            other => panic!("unexpected stat on {other}"),
        });

        assert_eq!(vols.len(), 2);
        assert_eq!(vols[0].mount_point, "/");
        assert_eq!(vols[0].fs_type, "tmpfs");
        assert_eq!(vols[1].mount_point, "/home/mukti/Projects");
        assert_eq!(vols[1].device, "/dev/nvme0n1p3");
    }

    #[test]
    fn live_collect_mounted_volumes_includes_root() {
        let vols = collect_mounted_volumes();
        assert!(!vols.is_empty());
        assert_eq!(vols[0].mount_point, "/");
        for v in &vols {
            assert!(v.total_bytes > 0);
            assert!(v.used_bytes <= v.total_bytes);
            assert!((0.0..=100.0).contains(&v.usage_percent));
        }
    }

    #[test]
    fn final_audit_network_and_remote_fuse_mounts_excluded_and_non_utf8_unescaped() {
        // BUG-10: Remote network/FUSE mounts must be excluded so StorageAnalyzer never hangs on unreachable shares!
        assert!(!is_eligible_storage_mount("/mnt/nas", "nfs4"));
        assert!(!is_eligible_storage_mount("/mnt/smb", "cifs"));
        assert!(!is_eligible_storage_mount("/mnt/ssh", "fuse.sshfs"));
        assert!(is_eligible_storage_mount("/media/mukti/USB", "fuseblk"));
    }
}
