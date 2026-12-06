// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use crate::paths::clean_abs_dir;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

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

pub fn strip_trailing_slashes_path(path: &Path) -> Result<PathBuf, TunerError> {
    let mut bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(TunerError::SafetyViolation(
            "Empty or NUL-containing path rejected".to_string(),
        ));
    }
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    let cleaned = PathBuf::from(OsStr::from_bytes(bytes));
    if !cleaned.is_absolute() {
        return Err(TunerError::SafetyViolation(format!(
            "Non-absolute path '{}' rejected",
            sanitize_text(&cleaned.display().to_string())
        )));
    }
    for comp in cleaned.components() {
        if matches!(comp, Component::CurDir | Component::ParentDir) {
            return Err(TunerError::SafetyViolation(format!(
                "Path traversal segment rejected in '{}'",
                sanitize_text(&cleaned.display().to_string())
            )));
        }
    }
    Ok(cleaned)
}

pub fn ensure_safe_dir_chain(dir: &Path, dir_mode: u32) -> Result<OwnedFd, TunerError> {
    let Some(clean_dir) = clean_abs_dir(dir.as_os_str()) else {
        return Err(TunerError::SafetyViolation(format!(
            "Unsafe directory path '{}'",
            sanitize_text(&dir.display().to_string())
        )));
    };

    // Reject if any existing component along the chain is a symlink
    let mut cursor = PathBuf::from("/");
    for comp in clean_dir.components() {
        if let Component::Normal(seg) = comp {
            cursor.push(seg);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(TunerError::SafetyViolation(format!(
                            "Refusing symlinked directory component '{}'",
                            sanitize_text(&cursor.display().to_string())
                        )));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(TunerError::SafetyViolation(format!(
                            "Path component '{}' is not a directory",
                            sanitize_text(&cursor.display().to_string())
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let c_p = CString::new(cursor.as_os_str().as_bytes()).map_err(|_| {
                        TunerError::SafetyViolation("Path contains NUL".to_string())
                    })?;
                    // SAFETY: `c_p` is a valid NUL-terminated path.
                    let rc = unsafe { libc::mkdir(c_p.as_ptr(), dir_mode as libc::mode_t) };
                    if rc != 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(TunerError::Io(format!(
                                "Failed creating directory '{}': {}",
                                sanitize_text(&cursor.display().to_string()),
                                err
                            )));
                        }
                    }
                }
                Err(e) => {
                    return Err(TunerError::Io(format!(
                        "Cannot inspect '{}': {}",
                        sanitize_text(&cursor.display().to_string()),
                        e
                    )));
                }
            }
        }
    }

    open_dir_nofollow(&clean_dir)
}

pub fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, TunerError> {
    let clean = strip_trailing_slashes_path(dir)?;
    if let Ok(meta) = fs::symlink_metadata(&clean) {
        if meta.file_type().is_symlink() {
            return Err(TunerError::SafetyViolation(format!(
                "Refusing symlink directory '{}'",
                sanitize_text(&clean.display().to_string())
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(TunerError::SafetyViolation(format!(
                "Target '{}' is not a directory",
                sanitize_text(&clean.display().to_string())
            )));
        }
    }
    let c_dir = CString::new(clean.as_os_str().as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Directory path contains NUL".to_string()))?;
    // SAFETY: `c_dir` is a valid NUL-terminated C string.
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(TunerError::SafetyViolation(format!(
                "Refusing symlink or non-directory '{}'",
                sanitize_text(&clean.display().to_string())
            )));
        }
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(TunerError::PermissionDenied(format!(
                "Permission denied opening '{}'",
                sanitize_text(&clean.display().to_string())
            )));
        }
        return Err(TunerError::Io(format!(
            "Cannot open directory '{}': {}",
            sanitize_text(&clean.display().to_string()),
            err
        )));
    }
    Ok(OwnedFd(fd))
}

pub fn read_regular_file_nofollow(
    parent_dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, u32)>, TunerError> {
    validate_single_filename(filename)?;
    let dir_fd = match open_dir_nofollow(parent_dir) {
        Ok(fd) => fd,
        Err(TunerError::Io(msg)) if msg.contains("No such file or directory") => return Ok(None),
        Err(e) => return Err(e),
    };
    let c_name = CString::new(filename.as_bytes())
        .map_err(|_| TunerError::SafetyViolation("Filename contains NUL".to_string()))?;

    // Check lstat via fstatat AT_SYMLINK_NOFOLLOW first so symlinks are explicitly rejected
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd.0` is open and `c_name` is NUL-terminated.
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.0,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(TunerError::Io(format!(
            "Cannot stat '{}/{}': {}",
            sanitize_text(&parent_dir.display().to_string()),
            sanitize_text(filename),
            err
        )));
    }
    // SAFETY: `fstatat` succeeded.
    let st = unsafe { st.assume_init() };
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFLNK {
        return Err(TunerError::SafetyViolation(format!(
            "Refusing symlink target '{}/{}'",
            sanitize_text(&parent_dir.display().to_string()),
            sanitize_text(filename)
        )));
    }
    if ftype != libc::S_IFREG {
        return Err(TunerError::SafetyViolation(format!(
            "Target '{}/{}' is not a regular file",
            sanitize_text(&parent_dir.display().to_string()),
            sanitize_text(filename)
        )));
    }

    // SAFETY: `openat` with `O_NOFOLLOW` prevents TOCTOU symlink replacement between `fstatat` and `openat`.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.0,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(TunerError::SafetyViolation(format!(
                "Symlink detected opening '{}/{}'",
                sanitize_text(&parent_dir.display().to_string()),
                sanitize_text(filename)
            )));
        }
        return Err(TunerError::Io(format!(
            "Cannot open '{}/{}': {}",
            sanitize_text(&parent_dir.display().to_string()),
            sanitize_text(filename),
            err
        )));
    }
    // SAFETY: Transfer ownership of `raw_fd` immediately to `File`.
    let file = unsafe { File::from_raw_fd(raw_fd) };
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

    // Reject overwriting an existing symlink or non-regular file!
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
        // SAFETY: `fstatat` returned 0.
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

    // SAFETY: `openat` creates an exclusive temporary regular file inside pinned `dir_fd`.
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

    // SAFETY: Transfer ownership to `File` for write + flush.
    let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
    let write_res = (|| -> Result<(), TunerError> {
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

    // Flush directory metadata
    unsafe {
        let _ = libc::fsync(dir_fd.0);
    }
    Ok(())
}

pub fn unlink_regular_file_nofollow(parent_dir: &Path, filename: &str) -> Result<bool, TunerError> {
    validate_single_filename(filename)?;
    let dir_fd = match open_dir_nofollow(parent_dir) {
        Ok(fd) => fd,
        Err(TunerError::Io(msg)) if msg.contains("No such file or directory") => return Ok(false),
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
    // SAFETY: `fstatat` succeeded.
    let st = unsafe { st.assume_init() };
    let ft = st.st_mode & libc::S_IFMT;
    if ft == libc::S_IFLNK || ft != libc::S_IFREG {
        return Err(TunerError::SafetyViolation(format!(
            "Refusing to unlink non-regular or symlink file '{filename}'"
        )));
    }
    // SAFETY: `unlinkat` without `AT_REMOVEDIR` removes only directory entries.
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
