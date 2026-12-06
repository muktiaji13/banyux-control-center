// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct OwnedFd(pub libc::c_int);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned file descriptor closed once on drop.
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_space = false;
    for ch in input.chars() {
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        ) {
            continue;
        }
        if matches!(ch, '\n' | '\r' | '\t') {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        last_space = ch == ' ';
        out.push(ch);
    }
    out
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn validate_single_filename(name: &str) -> Result<(), TunerError> {
    if name.is_empty() || name.len() > 200 || name.contains('\0') || name.contains('/') {
        return Err(TunerError::SafetyViolation(format!(
            "Invalid filename '{}'",
            sanitize_text(name)
        )));
    }
    if name == "." || name == ".." {
        return Err(TunerError::SafetyViolation(
            "Relative directory segments are forbidden".to_string(),
        ));
    }
    Ok(())
}

/// Validates raw POSIX path bytes: must start with `/`, strips trailing `/`,
/// and strictly rejects any empty interior segment (`//`), `.`, or `..` BEFORE
/// `std::path::Path` can normalize away trailing `/.` segments!
pub fn strip_trailing_slashes_path(path: &Path) -> Result<PathBuf, TunerError> {
    let mut bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(TunerError::SafetyViolation(
            "Empty or NUL-containing path rejected".to_string(),
        ));
    }
    if bytes[0] != b'/' {
        return Err(TunerError::SafetyViolation(format!(
            "Non-absolute path '{}' rejected",
            sanitize_text(&path.display().to_string())
        )));
    }
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    if bytes == b"/" {
        return Ok(PathBuf::from("/"));
    }
    for seg in bytes[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." {
            return Err(TunerError::SafetyViolation(format!(
                "Disallowed empty, '.', or '..' segment in '{}'",
                sanitize_text(&path.display().to_string())
            )));
        }
    }
    Ok(PathBuf::from(OsStr::from_bytes(bytes)))
}

pub fn ensure_safe_dir_chain(dir: &Path, dir_mode: u32) -> Result<OwnedFd, TunerError> {
    let clean_dir = strip_trailing_slashes_path(dir)?;
    let bytes = clean_dir.as_os_str().as_bytes();

    // SAFETY:Static NUL-terminated root path `"/"`.
    let root_fd = unsafe {
        libc::open(
            b"/\0".as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(TunerError::Io(format!(
            "Cannot open root '/': {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut cur_fd = OwnedFd(root_fd);
    if bytes == b"/" {
        return Ok(cur_fd);
    }

    for seg in bytes[1..].split(|&b| b == b'/') {
        let c_seg = CString::new(seg)
            .map_err(|_| TunerError::SafetyViolation("Segment contains NUL".to_string()))?;
        // Attempt descriptor-pinned `openat` with `O_NOFOLLOW | O_DIRECTORY` first
        // SAFETY: `cur_fd.0` is an open directory FD and `c_seg` is NUL-terminated.
        let mut next_fd = unsafe {
            libc::openat(
                cur_fd.0,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(TunerError::SafetyViolation(format!(
                    "Refusing symlink or non-directory component in '{}'",
                    sanitize_text(&clean_dir.display().to_string())
                )));
            }
            if err.raw_os_error() == Some(libc::ENOENT) {
                // Create directory relative to pinned parent `cur_fd`
                // SAFETY: `mkdirat` creates a directory inside pinned `cur_fd.0`.
                let mk_rc =
                    unsafe { libc::mkdirat(cur_fd.0, c_seg.as_ptr(), dir_mode as libc::mode_t) };
                if mk_rc != 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() == std::io::ErrorKind::PermissionDenied {
                        return Err(TunerError::PermissionDenied(format!(
                            "Permission denied creating directory in '{}'",
                            sanitize_text(&clean_dir.display().to_string())
                        )));
                    }
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(TunerError::Io(format!(
                            "Failed creating directory in '{}': {}",
                            sanitize_text(&clean_dir.display().to_string()),
                            mk_err
                        )));
                    }
                }
                next_fd = unsafe {
                    libc::openat(
                        cur_fd.0,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if next_fd >= 0 && mk_rc == 0 {
                    unsafe {
                        let _ = libc::fchmod(next_fd, dir_mode as libc::mode_t);
                    }
                }
            }
        }
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(TunerError::SafetyViolation(format!(
                    "Refusing symlink directory component in '{}'",
                    sanitize_text(&clean_dir.display().to_string())
                )));
            }
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(TunerError::PermissionDenied(format!(
                    "Permission denied opening '{}'",
                    sanitize_text(&clean_dir.display().to_string())
                )));
            }
            return Err(TunerError::Io(format!(
                "Cannot open directory '{}': {}",
                sanitize_text(&clean_dir.display().to_string()),
                err
            )));
        }
        cur_fd = OwnedFd(next_fd);
    }

    Ok(cur_fd)
}

/// Walks every directory component from `/` using `openat(..., O_NOFOLLOW | O_DIRECTORY)`
/// so intermediate symlinks, leaf symlinks, and `/.` tricks are all rejected without TOCTOU gaps,
/// and maps `ENOENT` deterministically to `TunerError::NotFound` regardless of `LC_ALL` locale!
pub fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, TunerError> {
    let clean = strip_trailing_slashes_path(dir)?;
    let bytes = clean.as_os_str().as_bytes();

    // SAFETY: Static NUL-terminated `"/"`.
    let root_fd = unsafe {
        libc::open(
            b"/\0".as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(TunerError::Io(format!(
            "Cannot open '/': {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut cur_fd = OwnedFd(root_fd);
    if bytes == b"/" {
        return Ok(cur_fd);
    }

    for seg in bytes[1..].split(|&b| b == b'/') {
        let c_seg = CString::new(seg).map_err(|_| {
            TunerError::SafetyViolation("Directory segment contains NUL".to_string())
        })?;
        // SAFETY: `cur_fd.0` is open and `c_seg` is NUL-terminated.
        let next_fd = unsafe {
            libc::openat(
                cur_fd.0,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    Err(TunerError::SafetyViolation(format!(
                        "Refusing symlink or non-directory component in '{}'",
                        sanitize_text(&clean.display().to_string())
                    )))
                }
                Some(libc::ENOENT) => Err(TunerError::NotFound(format!(
                    "Directory '{}' does not exist",
                    sanitize_text(&clean.display().to_string())
                ))),
                Some(libc::EACCES) | Some(libc::EPERM) => {
                    Err(TunerError::PermissionDenied(format!(
                        "Permission denied opening '{}'",
                        sanitize_text(&clean.display().to_string())
                    )))
                }
                _ => Err(TunerError::Io(format!(
                    "Cannot open directory '{}': {}",
                    sanitize_text(&clean.display().to_string()),
                    err
                ))),
            };
        }
        cur_fd = OwnedFd(next_fd);
    }
    Ok(cur_fd)
}

pub fn read_regular_file_nofollow(
    parent_dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, u32)>, TunerError> {
    validate_single_filename(filename)?;
    let dir_fd = match open_dir_nofollow(parent_dir) {
        Ok(fd) => fd,
        Err(TunerError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let c_name = CString::new(filename.as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Filename contains NUL".to_string()))?;

    // SAFETY: `openat` with `O_NOFOLLOW` atomically opens without following leaf symlinks.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.0,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) => Err(TunerError::SafetyViolation(format!(
                "Refusing symlink target '{}/{}'",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename)
            ))),
            Some(libc::EACCES) | Some(libc::EPERM) => Err(TunerError::PermissionDenied(format!(
                "Permission denied reading '{}/{}'",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename)
            ))),
            _ => Err(TunerError::Io(format!(
                "Cannot open '{}/{}': {}",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename),
                err
            ))),
        };
    }

    // SAFETY: Transfer ownership of `raw_fd` immediately to `File`.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `raw_fd` is valid while `file` is alive.
    if unsafe { libc::fstat(raw_fd, st.as_mut_ptr()) } != 0 {
        return Err(TunerError::Io(format!(
            "fstat failed on '{filename}': {}",
            std::io::Error::last_os_error()
        )));
    }
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(TunerError::SafetyViolation(format!(
            "Target '{}/{}' is not a regular file",
            sanitize_text(&parent_dir.display().to_string()),
            sanitize_text(filename)
        )));
    }

    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| TunerError::Io(format!("Read error on '{filename}': {e}")))?;
    if buf.len() > max_bytes {
        return Err(TunerError::Validation(format!(
            "File '{filename}' exceeds maximum size limit ({max_bytes} bytes)"
        )));
    }
    #[allow(clippy::unnecessary_cast)]
    let mode = (st.st_mode & 0o777) as u32;
    Ok(Some((buf, mode)))
}

pub fn write_regular_file_atomic(
    parent_dir: &Path,
    filename: &str,
    content: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> Result<(), TunerError> {
    validate_single_filename(filename)?;
    let dir_fd = ensure_safe_dir_chain(parent_dir, dir_mode)?;
    let c_target = CString::new(filename.as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Filename contains NUL".to_string()))?;

    let mut existing_st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd.0` is open and `c_target` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.0,
            c_target.as_ptr(),
            existing_st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        let st = unsafe { existing_st.assume_init() };
        let ft = st.st_mode & libc::S_IFMT;
        if ft == libc::S_IFLNK {
            return Err(TunerError::SafetyViolation(format!(
                "Refusing to overwrite symlink '{}/{}'",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename)
            )));
        }
        if ft != libc::S_IFREG {
            return Err(TunerError::SafetyViolation(format!(
                "Refusing to overwrite non-regular file '{}/{}'",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename)
            )));
        }
    }

    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.banyux-tmp-{}-{nonce}", std::process::id());
    let c_tmp = CString::new(tmp_name.as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Temporary filename contains NUL".to_string()))?;

    // SAFETY: `openat` creates an exclusive staging file inside pinned `dir_fd`.
    let tmp_fd = unsafe {
        libc::openat(
            dir_fd.0,
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            file_mode as libc::c_uint,
        )
    };
    if tmp_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(TunerError::PermissionDenied(format!(
                "Permission denied writing temporary file in '{}'",
                sanitize_text(&parent_dir.display().to_string())
            )));
        }
        return Err(TunerError::Io(format!(
            "Failed creating staging file in '{}': {}",
            sanitize_text(&parent_dir.display().to_string()),
            err
        )));
    }

    // Explicitly enforce exact `file_mode` via `fchmod` regardless of caller `umask` (e.g. umask 0077)!
    // SAFETY: `tmp_fd` is a newly created regular file descriptor owned by this process.
    let chmod_rc = unsafe { libc::fchmod(tmp_fd, file_mode as libc::mode_t) };

    // SAFETY: Transfer ownership to `File` for write + flush.
    let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
    let write_res = (|| -> Result<(), TunerError> {
        if chmod_rc != 0 {
            return Err(TunerError::Io(format!(
                "fchmod failed on staging file for '{filename}': {}",
                std::io::Error::last_os_error()
            )));
        }
        tmp_file
            .write_all(content)
            .map_err(|e| TunerError::Io(format!("Write failed for '{filename}': {e}")))?;
        tmp_file
            .sync_data()
            .map_err(|e| TunerError::Io(format!("fdatasync failed for '{filename}': {e}")))?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(e) = write_res {
        unsafe {
            let _ = libc::unlinkat(dir_fd.0, c_tmp.as_ptr(), 0);
        }
        return Err(e);
    }

    // SAFETY: Atomically replace target within the pinned directory descriptor.
    let ren_rc = unsafe { libc::renameat(dir_fd.0, c_tmp.as_ptr(), dir_fd.0, c_target.as_ptr()) };
    if ren_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::unlinkat(dir_fd.0, c_tmp.as_ptr(), 0);
        }
        return Err(TunerError::Io(format!(
            "Atomic rename failed for '{filename}': {err}"
        )));
    }

    unsafe {
        let _ = libc::fsync(dir_fd.0);
    }
    Ok(())
}

pub fn unlink_regular_file_nofollow(parent_dir: &Path, filename: &str) -> Result<bool, TunerError> {
    validate_single_filename(filename)?;
    let dir_fd = match open_dir_nofollow(parent_dir) {
        Ok(fd) => fd,
        Err(TunerError::NotFound(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    let c_name = CString::new(filename.as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Filename contains NUL".to_string()))?;

    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd.0` is open and `c_name` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.0,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(TunerError::Io(format!(
            "stat failed on '{filename}': {err}"
        )));
    }
    let st = unsafe { st.assume_init() };
    let ft = st.st_mode & libc::S_IFMT;
    if ft == libc::S_IFLNK || ft != libc::S_IFREG {
        return Err(TunerError::SafetyViolation(format!(
            "Refusing to unlink non-regular or symlink file '{filename}'"
        )));
    }
    let ul = unsafe { libc::unlinkat(dir_fd.0, c_name.as_ptr(), 0) };
    if ul != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(TunerError::Io(format!(
            "unlink failed on '{filename}': {err}"
        )));
    }
    unsafe {
        let _ = libc::fsync(dir_fd.0);
    }
    Ok(true)
}

pub fn open_existing_regular_write_nofollow(leaf_path: &Path) -> Result<File, TunerError> {
    let parent = leaf_path.parent().ok_or_else(|| {
        TunerError::SafetyViolation("Leaf path missing parent directory".to_string())
    })?;
    let fname = leaf_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| TunerError::SafetyViolation("Invalid leaf filename".to_string()))?;
    validate_single_filename(fname)?;

    let clean_leaf = strip_trailing_slashes_path(leaf_path)?;
    let _ = parent;
    let c_path = CString::new(clean_leaf.as_os_str().as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Path contains NUL".to_string()))?;

    // Note: kernel `/sys/devices/system/cpu/cpufreq/policy0` may itself be a sysfs kobject symlink,
    // whereas leaf attribute files (`scaling_governor`, `/proc/sys/vm/swappiness`) are ALWAYS regular files!
    // Opening the leaf with `O_WRONLY | O_NOFOLLOW | O_CLOEXEC` (without `O_CREAT`) + `fstat` `S_IFREG`
    // closes any TOCTOU window on the leaf without breaking kernel sysfs policy symlinks.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(TunerError::SafetyViolation(format!(
                "Refusing symlink target '{}'",
                sanitize_text(&clean_leaf.display().to_string())
            ))),
            Some(libc::EACCES) | Some(libc::EPERM) => Err(TunerError::PermissionDenied(format!(
                "Permission denied opening '{}'",
                sanitize_text(&clean_leaf.display().to_string())
            ))),
            Some(libc::ENOENT) => Err(TunerError::NotFound(format!(
                "Kernel attribute '{}' unavailable",
                sanitize_text(&clean_leaf.display().to_string())
            ))),
            _ => Err(TunerError::Io(format!(
                "Cannot open '{}': {}",
                sanitize_text(&clean_leaf.display().to_string()),
                err
            ))),
        };
    }

    // SAFETY: Transfer ownership to `File` immediately.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(TunerError::Io(format!(
            "fstat failed on '{}'",
            sanitize_text(&clean_leaf.display().to_string())
        )));
    }
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(TunerError::SafetyViolation(format!(
            "Target '{}' is not a regular file",
            sanitize_text(&clean_leaf.display().to_string())
        )));
    }
    Ok(file)
}
