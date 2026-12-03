// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fs;
use std::mem::MaybeUninit;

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
        self.device
            .strip_prefix("/dev/mapper/")
            .or_else(|| self.device.strip_prefix("/dev/"))
            .unwrap_or(&self.device)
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
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mnt) = parts.next() else { continue };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        if unescape_mount_field(mnt) == "/" {
            result = Some((unescape_mount_field(dev), fs_type.to_string()));
        }
    }
    result
}

pub fn collect_root_storage() -> Option<RootStorageSnapshot> {
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c"/"` is a valid NUL-terminated static C string and `st` points to valid writable stack memory.
    let rc = unsafe { libc::statvfs(c"/".as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `statvfs` returned 0, so `st` is initialized.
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
    let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let free_bytes = (st.f_bfree as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let avail_bytes = (st.f_bavail as u64).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    let usage_percent = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 100.0) as f32
    } else {
        0.0
    }
    .clamp(0.0, 100.0);

    let (device, fs_type) = fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|s| parse_root_mount_from_str(&s))
        .unwrap_or_else(|| ("/".to_string(), detect_root_fs_magic().to_string()));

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

fn detect_root_fs_magic() -> &'static str {
    let mut sfs = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c"/"` is a valid NUL-terminated path and `sfs` points to valid writable stack memory.
    if unsafe { libc::statfs(c"/".as_ptr(), sfs.as_mut_ptr()) } != 0 {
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
/dev/nvme0n1p2 / ext4 rw,relatime,errors=remount-ro 0 0
/dev/nvme0n1p1 /boot/efi\\040part vfat rw,relatime 0 0
";
        let (dev, fs) = parse_root_mount_from_str(sample).unwrap();
        assert_eq!(dev, "/dev/nvme0n1p2");
        assert_eq!(fs, "ext4");

        let snap = RootStorageSnapshot {
            mount_point: "/",
            device: dev,
            fs_type: fs,
            used_bytes: 10,
            avail_bytes: 90,
            total_bytes: 100,
            usage_percent: 10.0,
        };
        assert_eq!(snap.short_device(), "nvme0n1p2");
    }

    #[test]
    fn live_root_storage_reports_valid_capacity() {
        let root = collect_root_storage().expect("root / statvfs must succeed on Linux");
        assert_eq!(root.mount_point, "/");
        assert!(root.total_bytes > 0);
        assert!(root.used_bytes <= root.total_bytes);
        assert!(!root.fs_type.is_empty());
    }
}
