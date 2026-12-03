// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MANIFEST_SCHEMA_V1: &str = "BANYUX-BACKUP-MANIFEST-V1";
pub const MANIFEST_SCHEMA_PREFIX: &str = "BANYUX-BACKUP-MANIFEST-V";
pub const MANIFEST_FILENAME: &str = "manifest.v1.banyux";
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MANIFEST_LINE_BYTES: usize = 16_384;
pub const MAX_MANIFEST_ENTRIES: usize = 250_000;
pub const MAX_BACKUP_DEPTH: usize = 32;

const MAX_HEADER_VALUE_BYTES: usize = 512;
const MAX_REL_PATH_BYTES: usize = 4096;
const MAX_COMPONENT_BYTES: usize = 255;
const MIN_VALID_MTIME_SECS: i64 = -2_208_988_800; // 1900-01-01T00:00:00Z
const MAX_VALID_MTIME_SECS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let need = 64 - self.block_len;
            if data.len() < need {
                self.block[self.block_len..self.block_len + data.len()].copy_from_slice(data);
                self.block_len += data.len();
                return;
            }
            self.block[self.block_len..64].copy_from_slice(&data[..need]);
            let full = self.block;
            compress_sha256_block(&mut self.state, &full);
            self.block_len = 0;
            data = &data[need..];
        }

        while data.len() >= 64 {
            let mut full = [0u8; 64];
            full.copy_from_slice(&data[..64]);
            compress_sha256_block(&mut self.state, &full);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = ((self.total_bytes as u128) * 8) as u64;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            for b in &mut self.block[self.block_len..64] {
                *b = 0;
            }
            let full = self.block;
            compress_sha256_block(&mut self.state, &full);
            self.block_len = 0;
        }

        for b in &mut self.block[self.block_len..56] {
            *b = 0;
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.block;
        compress_sha256_block(&mut self.state, &final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        format_hex_lower(&self.finalize())
    }
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (word, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for (&k, &wi) in SHA256_K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn format_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn parse_lower_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[i * 2])?;
        let lo = decode_lower_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_upper_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SnapshotConsistency {
    #[default]
    Exact,
    UncertainModified,
}

impl SnapshotConsistency {
    pub fn as_token(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::UncertainModified => "uncertain_modified",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Exact => "Exact Snapshot",
            Self::UncertainModified => "Uncertain (Modified During Backup)",
        }
    }

    fn from_token(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(Self::Exact),
            "uncertain_modified" => Some(Self::UncertainModified),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileConsistency {
    #[default]
    Exact,
    ModifiedDuringRead,
}

impl FileConsistency {
    fn as_token(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::ModifiedDuringRead => "modified",
        }
    }

    fn from_token(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(Self::Exact),
            "modified" => Some(Self::ModifiedDuringRead),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IntegrityStatus {
    Verified,
    Failed,
    Incomplete,
    Unsupported,
    #[default]
    Unchecked,
}

impl IntegrityStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::Failed => "Failed",
            Self::Incomplete => "Incomplete",
            Self::Unsupported => "Unsupported",
            Self::Unchecked => "Unchecked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestEntryKind {
    Directory,
    RegularFile {
        size: u64,
        sha256: [u8; 32],
        consistency: FileConsistency,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub rel_path: PathBuf,
    pub mode: u32,
    pub mtime_secs: i64,
    pub kind: ManifestEntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    pub snapshot_id: String,
    pub created_unix_secs: i64,
    pub created_display: String,
    pub app_version: String,
    pub source_name: String,
    pub source_display: String,
    pub consistency: SnapshotConsistency,
    pub dir_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    pub excluded_count: u64,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    UnsupportedVersion(String),
    Incomplete(String),
    ChecksumMismatch,
    Malformed(String),
    UnsafePath(String),
    DuplicatePath(String),
    UnsafeMode(u32),
    InconsistentTotals(String),
    Io(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "Unsupported manifest schema version '{v}'"),
            Self::Incomplete(msg) => write!(f, "Incomplete backup manifest: {msg}"),
            Self::ChecksumMismatch => {
                write!(f, "Manifest SHA-256 seal mismatch (corrupt or tampered)")
            }
            Self::Malformed(msg) => write!(f, "Malformed backup manifest: {msg}"),
            Self::UnsafePath(p) => write!(f, "Unsafe path in backup manifest: {p}"),
            Self::DuplicatePath(p) => write!(f, "Duplicate or colliding path in manifest: {p}"),
            Self::UnsafeMode(m) => write!(f, "Unsafe permission mode 0o{m:04o} in manifest"),
            Self::InconsistentTotals(msg) => write!(f, "Inconsistent manifest totals: {msg}"),
            Self::Io(msg) => write!(f, "Manifest I/O error: {msg}"),
        }
    }
}

pub fn is_bidi_override_char(ch: char) -> bool {
    matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub fn sanitize_display_text(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_control() || is_bidi_override_char(ch) {
                '\u{FFFD}'
            } else {
                ch
            }
        })
        .collect()
}

pub fn validate_snapshot_id(id: &str) -> Result<(), ManifestError> {
    if !id.starts_with("banyux-backup-") || id.len() < 16 || id.len() > 80 {
        return Err(ManifestError::UnsafePath(format!(
            "Invalid snapshot_id '{id}'"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ManifestError::UnsafePath(format!(
            "snapshot_id '{id}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_header_text(field: &str, value: &str) -> Result<(), ManifestError> {
    if value.is_empty() || value.len() > MAX_HEADER_VALUE_BYTES {
        return Err(ManifestError::Malformed(format!(
            "Header '{field}' is empty or exceeds {MAX_HEADER_VALUE_BYTES} bytes"
        )));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || is_bidi_override_char(ch))
    {
        return Err(ManifestError::Malformed(format!(
            "Header '{field}' contains control or Bidi override characters"
        )));
    }
    Ok(())
}

fn is_reserved_banyux_component(comp_bytes: &[u8]) -> bool {
    comp_bytes.starts_with(b".banyux-staging-")
        || comp_bytes.starts_with(b".banyux-restore-")
        || comp_bytes == MANIFEST_FILENAME.as_bytes()
        || comp_bytes == b"manifest.v1.banyux.tmp"
}

fn validate_raw_segment_bytes(seg: &[u8]) -> Result<(), ManifestError> {
    if seg.is_empty() || seg.len() > MAX_COMPONENT_BYTES {
        return Err(ManifestError::UnsafePath(
            "Empty or overlong path component".to_string(),
        ));
    }
    if seg == b"." || seg == b".." {
        return Err(ManifestError::UnsafePath(
            "Relative '.' or '..' traversal component".to_string(),
        ));
    }
    if seg.contains(&0) || seg.contains(&b'/') || seg.contains(&b'\\') {
        return Err(ManifestError::UnsafePath(
            "Disallowed NUL, slash, or backslash in path component".to_string(),
        ));
    }
    if is_reserved_banyux_component(seg) {
        return Err(ManifestError::UnsafePath(
            "Reserved BANYUX staging/manifest component".to_string(),
        ));
    }
    Ok(())
}

fn push_percent_hex(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0F) as usize] as char);
}

fn encode_utf8_chunk(s: &str, out: &mut String) {
    for ch in s.chars() {
        let code = ch as u32;
        if code <= 0x1F
            || code == 0x7F
            || ch == '%'
            || ch == '/'
            || ch == '\\'
            || is_bidi_override_char(ch)
        {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                push_percent_hex(out, b);
            }
        } else {
            out.push(ch);
        }
    }
}

pub fn encode_manifest_rel_path(path: &Path) -> Result<String, ManifestError> {
    let raw_total = path.as_os_str().as_bytes();
    if raw_total.is_empty() || raw_total.len() > MAX_REL_PATH_BYTES {
        return Err(ManifestError::UnsafePath(
            "Empty or overlong relative path".to_string(),
        ));
    }
    if path.is_absolute() || raw_total.ends_with(b"/") || raw_total.windows(2).any(|w| w == b"//") {
        return Err(ManifestError::UnsafePath(
            "Absolute, trailing-slash, or empty-segment path".to_string(),
        ));
    }

    let mut out = String::with_capacity(raw_total.len() + 8);
    let mut depth = 0usize;

    for comp in path.components() {
        let Component::Normal(part) = comp else {
            return Err(ManifestError::UnsafePath(
                "Non-normal path component".to_string(),
            ));
        };
        let bytes = part.as_bytes();
        validate_raw_segment_bytes(bytes)?;
        depth += 1;
        if depth > MAX_BACKUP_DEPTH {
            return Err(ManifestError::UnsafePath(format!(
                "Path exceeds maximum depth {MAX_BACKUP_DEPTH}"
            )));
        }
        if depth > 1 {
            out.push('/');
        }

        let mut rest = bytes;
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    encode_utf8_chunk(valid, &mut out);
                    break;
                }
                Err(e) => {
                    let valid_len = e.valid_up_to();
                    if valid_len > 0 {
                        if let Ok(valid_prefix) = std::str::from_utf8(&rest[..valid_len]) {
                            encode_utf8_chunk(valid_prefix, &mut out);
                        }
                    }
                    let err_len = e.error_len().unwrap_or(rest.len() - valid_len);
                    for &bad_byte in &rest[valid_len..valid_len + err_len] {
                        push_percent_hex(&mut out, bad_byte);
                    }
                    rest = &rest[valid_len + err_len..];
                }
            }
        }
    }

    if depth == 0 {
        return Err(ManifestError::UnsafePath("Empty path".to_string()));
    }
    Ok(out)
}

pub fn decode_manifest_rel_path(encoded: &str) -> Result<PathBuf, ManifestError> {
    if encoded.is_empty()
        || encoded.len() > MAX_REL_PATH_BYTES * 3
        || encoded.starts_with('/')
        || encoded.ends_with('/')
        || encoded.contains("//")
    {
        return Err(ManifestError::UnsafePath(
            "Malformed or absolute manifest relative path".to_string(),
        ));
    }
    if encoded
        .chars()
        .any(|ch| ch.is_control() || ch == '\\' || is_bidi_override_char(ch))
    {
        return Err(ManifestError::UnsafePath(
            "Raw control, backslash, or Bidi char in encoded path".to_string(),
        ));
    }

    let mut out = PathBuf::new();
    let mut depth = 0usize;

    for seg_str in encoded.split('/') {
        if seg_str.is_empty() {
            return Err(ManifestError::UnsafePath("Empty path segment".to_string()));
        }
        depth += 1;
        if depth > MAX_BACKUP_DEPTH {
            return Err(ManifestError::UnsafePath(format!(
                "Path exceeds maximum depth {MAX_BACKUP_DEPTH}"
            )));
        }

        let sb = seg_str.as_bytes();
        let mut decoded = Vec::with_capacity(sb.len());
        let mut i = 0usize;
        while i < sb.len() {
            if sb[i] == b'%' {
                if i + 2 >= sb.len() {
                    return Err(ManifestError::UnsafePath(
                        "Truncated percent escape in path".to_string(),
                    ));
                }
                let Some(hi) = decode_upper_hex_nibble(sb[i + 1]) else {
                    return Err(ManifestError::UnsafePath(
                        "Invalid or lowercase percent escape in path".to_string(),
                    ));
                };
                let Some(lo) = decode_upper_hex_nibble(sb[i + 2]) else {
                    return Err(ManifestError::UnsafePath(
                        "Invalid or lowercase percent escape in path".to_string(),
                    ));
                };
                decoded.push((hi << 4) | lo);
                i += 3;
            } else {
                decoded.push(sb[i]);
                i += 1;
            }
        }

        validate_raw_segment_bytes(&decoded)?;
        out.push(OsStr::from_bytes(&decoded));
    }

    if out.as_os_str().as_bytes().len() > MAX_REL_PATH_BYTES {
        return Err(ManifestError::UnsafePath(
            "Decoded relative path exceeds 4096 bytes".to_string(),
        ));
    }

    // Enforce canonical encoding round-trip (rejects redundant `%41`, non-canonical UTF-8 escapes, etc.)
    let reencoded = encode_manifest_rel_path(&out)?;
    if reencoded != encoded {
        return Err(ManifestError::UnsafePath(
            "Non-canonical percent-encoding in manifest path".to_string(),
        ));
    }

    Ok(out)
}

fn validate_manifest_semantics(manifest: &BackupManifest) -> Result<(), ManifestError> {
    validate_snapshot_id(&manifest.snapshot_id)?;
    if !(MIN_VALID_MTIME_SECS..=MAX_VALID_MTIME_SECS).contains(&manifest.created_unix_secs) {
        return Err(ManifestError::Malformed(
            "created_unix_secs out of valid timestamp range".to_string(),
        ));
    }
    validate_header_text("created_display", &manifest.created_display)?;
    validate_header_text("app_version", &manifest.app_version)?;
    validate_header_text("source_name", &manifest.source_name)?;
    validate_header_text("source_display", &manifest.source_display)?;

    if manifest.entries.len() > MAX_MANIFEST_ENTRIES {
        return Err(ManifestError::Malformed(format!(
            "Entry count exceeds maximum {MAX_MANIFEST_ENTRIES}"
        )));
    }

    let mut seen_all: HashSet<PathBuf> = HashSet::with_capacity(manifest.entries.len());
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut actual_dirs = 0u64;
    let mut actual_files = 0u64;
    let mut actual_bytes = 0u64;
    let mut any_modified = false;

    for entry in &manifest.entries {
        let _ = encode_manifest_rel_path(&entry.rel_path)?;
        if entry.mode > 0o777 {
            return Err(ManifestError::UnsafeMode(entry.mode));
        }
        if !(MIN_VALID_MTIME_SECS..=MAX_VALID_MTIME_SECS).contains(&entry.mtime_secs) {
            return Err(ManifestError::Malformed(format!(
                "Out-of-range mtime_secs {} on '{}'",
                entry.mtime_secs,
                entry.rel_path.display()
            )));
        }

        if let Some(parent) = entry.rel_path.parent() {
            if !parent.as_os_str().is_empty() && !seen_dirs.contains(parent) {
                return Err(ManifestError::Malformed(format!(
                    "Entry '{}' lacks a preceding parent directory declaration '{}'",
                    entry.rel_path.display(),
                    parent.display()
                )));
            }
        }

        if !seen_all.insert(entry.rel_path.clone()) {
            return Err(ManifestError::DuplicatePath(
                entry.rel_path.display().to_string(),
            ));
        }

        match &entry.kind {
            ManifestEntryKind::Directory => {
                actual_dirs += 1;
                seen_dirs.insert(entry.rel_path.clone());
            }
            ManifestEntryKind::RegularFile {
                size, consistency, ..
            } => {
                actual_files += 1;
                actual_bytes = actual_bytes.checked_add(*size).ok_or_else(|| {
                    ManifestError::InconsistentTotals("u64 byte sum overflow".to_string())
                })?;
                if *consistency == FileConsistency::ModifiedDuringRead {
                    any_modified = true;
                }
            }
        }
    }

    if actual_dirs != manifest.dir_count {
        return Err(ManifestError::InconsistentTotals(format!(
            "dir_count header ({}) != actual directory entries ({actual_dirs})",
            manifest.dir_count
        )));
    }
    if actual_files != manifest.file_count {
        return Err(ManifestError::InconsistentTotals(format!(
            "file_count header ({}) != actual file entries ({actual_files})",
            manifest.file_count
        )));
    }
    if actual_bytes != manifest.total_bytes {
        return Err(ManifestError::InconsistentTotals(format!(
            "total_bytes header ({}) != sum of file sizes ({actual_bytes})",
            manifest.total_bytes
        )));
    }
    if any_modified && manifest.consistency == SnapshotConsistency::Exact {
        return Err(ManifestError::InconsistentTotals(
            "Manifest marked 'exact' despite ModifiedDuringRead file entry".to_string(),
        ));
    }

    Ok(())
}

struct Sha256TeeWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for Sha256TeeWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub fn write_manifest_v1<W: Write>(
    manifest: &BackupManifest,
    writer: W,
) -> Result<(), ManifestError> {
    validate_manifest_semantics(manifest)?;

    let mut tee = Sha256TeeWriter {
        inner: writer,
        hasher: Sha256::new(),
    };

    let map_io = |e: std::io::Error| ManifestError::Io(e.to_string());

    writeln!(tee, "{MANIFEST_SCHEMA_V1}").map_err(map_io)?;
    writeln!(tee, "snapshot_id\t{}", manifest.snapshot_id).map_err(map_io)?;
    writeln!(tee, "created_unix_secs\t{}", manifest.created_unix_secs).map_err(map_io)?;
    writeln!(tee, "created_display\t{}", manifest.created_display).map_err(map_io)?;
    writeln!(tee, "app_version\t{}", manifest.app_version).map_err(map_io)?;
    writeln!(tee, "source_name\t{}", manifest.source_name).map_err(map_io)?;
    writeln!(tee, "source_display\t{}", manifest.source_display).map_err(map_io)?;
    writeln!(tee, "consistency\t{}", manifest.consistency.as_token()).map_err(map_io)?;
    writeln!(tee, "dir_count\t{}", manifest.dir_count).map_err(map_io)?;
    writeln!(tee, "file_count\t{}", manifest.file_count).map_err(map_io)?;
    writeln!(tee, "total_bytes\t{}", manifest.total_bytes).map_err(map_io)?;
    writeln!(tee, "excluded_count\t{}", manifest.excluded_count).map_err(map_io)?;
    writeln!(tee, "---ENTRIES---").map_err(map_io)?;

    for entry in &manifest.entries {
        let enc_path = encode_manifest_rel_path(&entry.rel_path)?;
        match &entry.kind {
            ManifestEntryKind::Directory => {
                writeln!(
                    tee,
                    "D\t{:04o}\t0\t{}\t{enc_path}",
                    entry.mode, entry.mtime_secs
                )
                .map_err(map_io)?;
            }
            ManifestEntryKind::RegularFile {
                size,
                sha256,
                consistency,
            } => {
                writeln!(
                    tee,
                    "F\t{:04o}\t{}\t{}\t{}\t{}\t{enc_path}",
                    entry.mode,
                    size,
                    entry.mtime_secs,
                    format_hex_lower(sha256),
                    consistency.as_token(),
                )
                .map_err(map_io)?;
            }
        }
    }

    writeln!(tee, "---END-ENTRIES---").map_err(map_io)?;
    let seal_hex = tee.hasher.finalize_hex();
    writeln!(tee.inner, "manifest_sha256\t{seal_hex}").map_err(map_io)?;
    tee.inner.flush().map_err(map_io)?;
    Ok(())
}

pub fn serialize_manifest_v1(manifest: &BackupManifest) -> Result<Vec<u8>, ManifestError> {
    let mut out = Vec::with_capacity(512 + manifest.entries.len() * 112);
    write_manifest_v1(manifest, &mut out)?;
    Ok(out)
}

fn read_bounded_line<B: BufRead>(
    reader: &mut B,
    buf: &mut Vec<u8>,
    total_read: &mut u64,
) -> Result<bool, ManifestError> {
    buf.clear();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| ManifestError::Io(e.to_string()))?;
        if available.is_empty() {
            return Ok(!buf.is_empty());
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = nl_pos + 1;
            if buf.len() + take_len > MAX_MANIFEST_LINE_BYTES {
                return Err(ManifestError::Malformed(format!(
                    "Line exceeds maximum {MAX_MANIFEST_LINE_BYTES} bytes"
                )));
            }
            *total_read = total_read.saturating_add(take_len as u64);
            if *total_read > MAX_MANIFEST_BYTES {
                return Err(ManifestError::Malformed(
                    "Manifest exceeds maximum 64 MiB limit".to_string(),
                ));
            }
            buf.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            return Ok(true);
        } else {
            let chunk_len = available.len();
            if buf.len() + chunk_len > MAX_MANIFEST_LINE_BYTES {
                return Err(ManifestError::Malformed(format!(
                    "Single line without newline exceeds {MAX_MANIFEST_LINE_BYTES} bytes"
                )));
            }
            *total_read = total_read.saturating_add(chunk_len as u64);
            if *total_read > MAX_MANIFEST_BYTES {
                return Err(ManifestError::Malformed(
                    "Manifest exceeds maximum 64 MiB limit".to_string(),
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(chunk_len);
        }
    }
}

fn strip_exact_lf(raw_line: &[u8]) -> Result<&str, ManifestError> {
    let Some(without_lf) = raw_line.strip_suffix(b"\n") else {
        return Err(ManifestError::Incomplete(
            "Truncated manifest line (missing trailing LF)".to_string(),
        ));
    };
    if without_lf.ends_with(b"\r") {
        return Err(ManifestError::Malformed(
            "Unexpected CR byte in manifest line".to_string(),
        ));
    }
    std::str::from_utf8(without_lf)
        .map_err(|_| ManifestError::Malformed("Invalid UTF-8 in manifest line".to_string()))
}

pub fn parse_and_validate_manifest_reader<R: Read>(
    reader: R,
) -> Result<BackupManifest, ManifestError> {
    let mut capped = BufReader::new(reader.take(MAX_MANIFEST_BYTES + 1));
    let mut line_buf = Vec::with_capacity(256);
    let mut total_read = 0u64;
    let mut body_hasher = Sha256::new();

    if !read_bounded_line(&mut capped, &mut line_buf, &mut total_read)? {
        return Err(ManifestError::Incomplete("Empty manifest file".to_string()));
    }
    body_hasher.update(&line_buf);
    let schema_line = strip_exact_lf(&line_buf)?;
    if schema_line != MANIFEST_SCHEMA_V1 {
        if let Some(ver) = schema_line.strip_prefix(MANIFEST_SCHEMA_PREFIX) {
            return Err(ManifestError::UnsupportedVersion(ver.to_string()));
        }
        return Err(ManifestError::Malformed(
            "Missing BANYUX-BACKUP-MANIFEST-V1 header".to_string(),
        ));
    }

    let mut snapshot_id: Option<String> = None;
    let mut created_unix_secs: Option<i64> = None;
    let mut created_display: Option<String> = None;
    let mut app_version: Option<String> = None;
    let mut source_name: Option<String> = None;
    let mut source_display: Option<String> = None;
    let mut consistency: Option<SnapshotConsistency> = None;
    let mut dir_count: Option<u64> = None;
    let mut file_count: Option<u64> = None;
    let mut total_bytes: Option<u64> = None;
    let mut excluded_count: Option<u64> = None;

    let mut saw_entries_start = false;
    while read_bounded_line(&mut capped, &mut line_buf, &mut total_read)? {
        body_hasher.update(&line_buf);
        let line = strip_exact_lf(&line_buf)?;
        if line == "---ENTRIES---" {
            saw_entries_start = true;
            break;
        }
        let Some((key, val)) = line.split_once('\t') else {
            return Err(ManifestError::Malformed(
                "Invalid header key-value row".to_string(),
            ));
        };
        if val.contains('\t') {
            return Err(ManifestError::Malformed(
                "Unexpected extra tab in header value".to_string(),
            ));
        }
        match key {
            "snapshot_id" if snapshot_id.is_none() => snapshot_id = Some(val.to_string()),
            "created_unix_secs" if created_unix_secs.is_none() => {
                created_unix_secs = Some(val.parse::<i64>().map_err(|_| {
                    ManifestError::Malformed("Invalid created_unix_secs".to_string())
                })?);
            }
            "created_display" if created_display.is_none() => {
                created_display = Some(val.to_string())
            }
            "app_version" if app_version.is_none() => app_version = Some(val.to_string()),
            "source_name" if source_name.is_none() => source_name = Some(val.to_string()),
            "source_display" if source_display.is_none() => source_display = Some(val.to_string()),
            "consistency" if consistency.is_none() => {
                consistency = Some(SnapshotConsistency::from_token(val).ok_or_else(|| {
                    ManifestError::Malformed("Invalid consistency token".to_string())
                })?);
            }
            "dir_count" if dir_count.is_none() => {
                dir_count = Some(
                    val.parse::<u64>()
                        .map_err(|_| ManifestError::Malformed("Invalid dir_count".to_string()))?,
                );
            }
            "file_count" if file_count.is_none() => {
                file_count = Some(
                    val.parse::<u64>()
                        .map_err(|_| ManifestError::Malformed("Invalid file_count".to_string()))?,
                );
            }
            "total_bytes" if total_bytes.is_none() => {
                total_bytes =
                    Some(val.parse::<u64>().map_err(|_| {
                        ManifestError::Malformed("Invalid total_bytes".to_string())
                    })?);
            }
            "excluded_count" if excluded_count.is_none() => {
                excluded_count =
                    Some(val.parse::<u64>().map_err(|_| {
                        ManifestError::Malformed("Invalid excluded_count".to_string())
                    })?);
            }
            _ => {
                return Err(ManifestError::Malformed(format!(
                    "Unknown or duplicate header key '{key}'"
                )));
            }
        }
    }

    if !saw_entries_start {
        return Err(ManifestError::Incomplete(
            "Missing ---ENTRIES--- section".to_string(),
        ));
    }

    let expected_total_entries = dir_count
        .unwrap_or(0)
        .saturating_add(file_count.unwrap_or(0))
        .min(MAX_MANIFEST_ENTRIES as u64) as usize;
    let mut entries = Vec::with_capacity(expected_total_entries.min(4096));

    let mut saw_entries_end = false;
    while read_bounded_line(&mut capped, &mut line_buf, &mut total_read)? {
        body_hasher.update(&line_buf);
        let line = strip_exact_lf(&line_buf)?;
        if line == "---END-ENTRIES---" {
            saw_entries_end = true;
            break;
        }
        if entries.len() >= MAX_MANIFEST_ENTRIES {
            return Err(ManifestError::Malformed(format!(
                "Manifest exceeds {MAX_MANIFEST_ENTRIES} entries"
            )));
        }

        let cols: Vec<&str> = line.split('\t').collect();
        match cols.first().copied() {
            Some("D") if cols.len() == 5 => {
                let mode = parse_octal_mode_4(cols[1])?;
                if cols[2] != "0" {
                    return Err(ManifestError::Malformed(
                        "Directory size column must be 0".to_string(),
                    ));
                }
                let mtime_secs = cols[3]
                    .parse::<i64>()
                    .map_err(|_| ManifestError::Malformed("Invalid directory mtime".to_string()))?;
                let rel_path = decode_manifest_rel_path(cols[4])?;
                entries.push(ManifestEntry {
                    rel_path,
                    mode,
                    mtime_secs,
                    kind: ManifestEntryKind::Directory,
                });
            }
            Some("F") if cols.len() == 7 => {
                let mode = parse_octal_mode_4(cols[1])?;
                let size = cols[2]
                    .parse::<u64>()
                    .map_err(|_| ManifestError::Malformed("Invalid file size".to_string()))?;
                let mtime_secs = cols[3]
                    .parse::<i64>()
                    .map_err(|_| ManifestError::Malformed("Invalid file mtime".to_string()))?;
                let sha256 = parse_lower_hex_32(cols[4]).ok_or_else(|| {
                    ManifestError::Malformed("Invalid 64-hex SHA-256 in file row".to_string())
                })?;
                let f_cons = FileConsistency::from_token(cols[5]).ok_or_else(|| {
                    ManifestError::Malformed("Invalid file consistency token".to_string())
                })?;
                let rel_path = decode_manifest_rel_path(cols[6])?;
                entries.push(ManifestEntry {
                    rel_path,
                    mode,
                    mtime_secs,
                    kind: ManifestEntryKind::RegularFile {
                        size,
                        sha256,
                        consistency: f_cons,
                    },
                });
            }
            _ => {
                return Err(ManifestError::Malformed(
                    "Invalid manifest entry row format".to_string(),
                ));
            }
        }
    }

    if !saw_entries_end {
        return Err(ManifestError::Incomplete(
            "Missing ---END-ENTRIES--- marker".to_string(),
        ));
    }

    if !read_bounded_line(&mut capped, &mut line_buf, &mut total_read)? {
        return Err(ManifestError::Incomplete(
            "Missing manifest_sha256 seal footer".to_string(),
        ));
    }
    let seal_line = strip_exact_lf(&line_buf)?;
    let Some(expected_seal_hex) = seal_line.strip_prefix("manifest_sha256\t") else {
        return Err(ManifestError::Malformed(
            "Malformed manifest_sha256 footer line".to_string(),
        ));
    };
    let Some(expected_seal) = parse_lower_hex_32(expected_seal_hex) else {
        return Err(ManifestError::Malformed(
            "Invalid hex in manifest_sha256 footer".to_string(),
        ));
    };

    // Ensure zero trailing lines after footer seal
    if read_bounded_line(&mut capped, &mut line_buf, &mut total_read)? {
        return Err(ManifestError::Malformed(
            "Unexpected trailing data after manifest_sha256 footer".to_string(),
        ));
    }

    let computed_seal = body_hasher.finalize();
    if computed_seal != expected_seal {
        return Err(ManifestError::ChecksumMismatch);
    }

    let manifest = BackupManifest {
        snapshot_id: snapshot_id
            .ok_or_else(|| ManifestError::Malformed("Missing snapshot_id".to_string()))?,
        created_unix_secs: created_unix_secs
            .ok_or_else(|| ManifestError::Malformed("Missing created_unix_secs".to_string()))?,
        created_display: created_display
            .ok_or_else(|| ManifestError::Malformed("Missing created_display".to_string()))?,
        app_version: app_version
            .ok_or_else(|| ManifestError::Malformed("Missing app_version".to_string()))?,
        source_name: source_name
            .ok_or_else(|| ManifestError::Malformed("Missing source_name".to_string()))?,
        source_display: source_display
            .ok_or_else(|| ManifestError::Malformed("Missing source_display".to_string()))?,
        consistency: consistency
            .ok_or_else(|| ManifestError::Malformed("Missing consistency".to_string()))?,
        dir_count: dir_count
            .ok_or_else(|| ManifestError::Malformed("Missing dir_count".to_string()))?,
        file_count: file_count
            .ok_or_else(|| ManifestError::Malformed("Missing file_count".to_string()))?,
        total_bytes: total_bytes
            .ok_or_else(|| ManifestError::Malformed("Missing total_bytes".to_string()))?,
        excluded_count: excluded_count
            .ok_or_else(|| ManifestError::Malformed("Missing excluded_count".to_string()))?,
        entries,
    };

    validate_manifest_semantics(&manifest)?;
    Ok(manifest)
}

fn parse_octal_mode_4(s: &str) -> Result<u32, ManifestError> {
    if s.len() != 4 || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(ManifestError::Malformed(format!(
            "Invalid 4-digit octal mode '{s}'"
        )));
    }
    let mode = u32::from_str_radix(s, 8)
        .map_err(|_| ManifestError::Malformed(format!("Invalid octal mode '{s}'")))?;
    if mode > 0o777 {
        return Err(ManifestError::UnsafeMode(mode));
    }
    Ok(mode)
}

pub const MIN_FREE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
pub const STREAM_BUFFER_BYTES: usize = 65_536;
pub const MAX_PREVIEW_FILES: usize = 64;
pub const MAX_PREVIEW_EXCLUSIONS: usize = 32;
pub const MAX_DIAGNOSTIC_ISSUES: usize = 64;

pub const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
pub const EXFAT_SUPER_MAGIC: i64 = 0x2011_BAB0;

pub type MidReadHook = Arc<dyn Fn(&Path) + Send + Sync>;

#[derive(Clone)]
pub struct BackupEnvConfig {
    pub home_dir: Option<PathBuf>,
    pub mounts_file: PathBuf,
    pub forbidden_roots: Vec<PathBuf>,
    pub bare_mount_parents: Vec<PathBuf>,
    pub dev_overrides: HashMap<PathBuf, u64>,
    pub avail_bytes_override: Option<u64>,
    pub dest_fs_magic_override: Option<i64>,
    pub max_write_bytes_for_test: Option<u64>,
    pub now_unix_secs: Option<i64>,
    pub mid_read_hook: Option<MidReadHook>,
}

impl std::fmt::Debug for BackupEnvConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupEnvConfig")
            .field("home_dir", &self.home_dir)
            .field("mounts_file", &self.mounts_file)
            .field("forbidden_roots", &self.forbidden_roots)
            .field("bare_mount_parents", &self.bare_mount_parents)
            .field("dev_overrides", &self.dev_overrides)
            .field("avail_bytes_override", &self.avail_bytes_override)
            .field("dest_fs_magic_override", &self.dest_fs_magic_override)
            .field("max_write_bytes_for_test", &self.max_write_bytes_for_test)
            .field("now_unix_secs", &self.now_unix_secs)
            .field("has_mid_read_hook", &self.mid_read_hook.is_some())
            .finish()
    }
}

impl BackupEnvConfig {
    pub fn live_default() -> Self {
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p != Path::new("/"));
        Self {
            home_dir,
            mounts_file: PathBuf::from("/proc/mounts"),
            forbidden_roots: vec![
                PathBuf::from("/proc"),
                PathBuf::from("/sys"),
                PathBuf::from("/dev"),
                PathBuf::from("/boot"),
                PathBuf::from("/etc"),
                PathBuf::from("/usr"),
                PathBuf::from("/bin"),
                PathBuf::from("/sbin"),
                PathBuf::from("/lib"),
                PathBuf::from("/lib64"),
                PathBuf::from("/var"),
                PathBuf::from("/snap"),
                PathBuf::from("/root"),
            ],
            bare_mount_parents: vec![
                PathBuf::from("/"),
                PathBuf::from("/home"),
                PathBuf::from("/root"),
                PathBuf::from("/media"),
                PathBuf::from("/mnt"),
                PathBuf::from("/run/media"),
            ],
            dev_overrides: HashMap::new(),
            avail_bytes_override: None,
            dest_fs_magic_override: None,
            max_write_bytes_for_test: None,
            now_unix_secs: None,
            mid_read_hook: None,
        }
    }

    pub fn abbreviate_path(&self, path: &Path) -> String {
        if let Some(home) = &self.home_dir {
            if let Ok(rel) = path.strip_prefix(home) {
                let s = sanitize_display_text(&rel.display().to_string());
                return if s.is_empty() {
                    "~".to_string()
                } else {
                    format!("~/{s}")
                };
            }
        }
        sanitize_display_text(&path.display().to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupExclusionBreakdown {
    pub symlinks_skipped: u64,
    pub special_files_skipped: u64,
    pub cross_mount_skipped: u64,
    pub permission_denied: u64,
    pub depth_limit_skipped: u64,
    pub reserved_skipped: u64,
    pub vanished_during_run: u64,
}

impl BackupExclusionBreakdown {
    pub fn total(&self) -> u64 {
        self.symlinks_skipped
            .saturating_add(self.special_files_skipped)
            .saturating_add(self.cross_mount_skipped)
            .saturating_add(self.permission_denied)
            .saturating_add(self.depth_limit_skipped)
            .saturating_add(self.reserved_skipped)
            .saturating_add(self.vanished_during_run)
    }

    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        if self.symlinks_skipped > 0 {
            parts.push(format!("{} symlink(s)", self.symlinks_skipped));
        }
        if self.special_files_skipped > 0 {
            parts.push(format!("{} special/FIFO", self.special_files_skipped));
        }
        if self.cross_mount_skipped > 0 {
            parts.push(format!("{} mount/cycle", self.cross_mount_skipped));
        }
        if self.permission_denied > 0 {
            parts.push(format!("{} permission-denied", self.permission_denied));
        }
        if self.depth_limit_skipped > 0 {
            parts.push(format!("{} depth-capped", self.depth_limit_skipped));
        }
        if self.reserved_skipped > 0 {
            parts.push(format!("{} reserved", self.reserved_skipped));
        }
        if self.vanished_during_run > 0 {
            parts.push(format!("{} vanished", self.vanished_during_run));
        }
        if parts.is_empty() {
            "0 excluded".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPreviewItem {
    pub rel_display: String,
    pub bytes: u64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceBackupPreview {
    pub source_canonical: PathBuf,
    pub source_display: String,
    pub dest_canonical: PathBuf,
    pub dest_display: String,
    pub dir_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    pub dest_avail_bytes: u64,
    pub required_bytes_with_headroom: u64,
    pub has_sufficient_space: bool,
    pub has_fs_incompatibility: bool,
    pub compatibility_warnings: Vec<String>,
    pub exclusions: BackupExclusionBreakdown,
    pub included_preview: Vec<BackupPreviewItem>,
    pub excluded_preview: Vec<BackupPreviewItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupOpStatus {
    Completed,
    CompletedWithWarnings,
    PartialFailure,
    Cancelled,
    Failed,
    RejectedSafety,
}

impl BackupOpStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::CompletedWithWarnings => "Completed with Warnings",
            Self::PartialFailure => "Partial Failure",
            Self::Cancelled => "Cancelled",
            Self::Failed => "Failed",
            Self::RejectedSafety => "Blocked by Safety Policy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupProgressPhase {
    ScanningSource,
    BackingUp,
    Verifying,
    PreviewingRestore,
    Restoring,
}

impl BackupProgressPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::ScanningSource => "Scanning source…",
            Self::BackingUp => "Backing up…",
            Self::Verifying => "Verifying integrity…",
            Self::PreviewingRestore => "Previewing restore…",
            Self::Restoring => "Restoring files…",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupProgressInfo {
    pub phase: BackupProgressPhase,
    pub files_done: u64,
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    pub current_item: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSnapshotSummary {
    pub snapshot_id: String,
    pub bundle_path: PathBuf,
    pub created_unix_secs: i64,
    pub created_display: String,
    pub source_name: String,
    pub source_display: String,
    pub dir_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    pub excluded_count: u64,
    pub consistency: SnapshotConsistency,
    pub integrity: IntegrityStatus,
    pub status_note: String,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub snapshot_id: String,
    pub bundle_path: PathBuf,
    pub status: IntegrityStatus,
    pub consistency: Option<SnapshotConsistency>,
    pub dirs_verified: u64,
    pub files_verified: u64,
    pub bytes_verified: u64,
    pub duration_ms: u64,
    pub summary_message: String,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRunOutcome {
    pub status: BackupOpStatus,
    pub snapshot_id: Option<String>,
    pub bundle_path: Option<PathBuf>,
    pub consistency: SnapshotConsistency,
    pub dirs_copied: u64,
    pub files_copied: u64,
    pub bytes_copied: u64,
    pub exclusions: BackupExclusionBreakdown,
    pub failed_items: u64,
    pub duration_ms: u64,
    pub summary_message: String,
    pub warnings_and_errors: Vec<String>,
}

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

struct OwnedFileFd(libc::c_int);

impl Drop for OwnedFileFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

impl Read for &OwnedFileFd {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_fd_retry(self.0, buf)
    }
}

impl Write for &OwnedFileFd {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            let n = unsafe { libc::write(self.0, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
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

fn read_fd_retry(fd: libc::c_int, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn write_all_fd_retry(fd: libc::c_int, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "zero-byte write to file descriptor",
            ));
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

fn os_to_cstring(s: &OsStr) -> Result<CString, String> {
    CString::new(s.as_bytes()).map_err(|_| "Path contains an interior NUL byte.".to_string())
}

fn fstat_fd(fd: libc::c_int) -> std::io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(parent_fd: libc::c_int, name: &CStr) -> std::io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        libc::fstatat(
            parent_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { st.assume_init() })
}

fn fstatvfs_avail_bytes(fd: libc::c_int, override_avail: Option<u64>) -> u64 {
    if let Some(ov) = override_avail {
        return ov;
    }
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::fstatvfs(fd, st.as_mut_ptr()) } != 0 {
        return 0;
    }
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    (st.f_bavail as u64).saturating_mul(frsize)
}

fn fstatfs_magic(fd: libc::c_int, override_magic: Option<i64>) -> Option<i64> {
    if let Some(ov) = override_magic {
        return Some(ov);
    }
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(fd, st.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Some(st.f_type as i64)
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

fn current_unix_secs(env: &BackupEnvConfig) -> i64 {
    if let Some(fixed) = env.now_unix_secs {
        return fixed;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_timestamp_pair(unix_secs: i64) -> (String, String) {
    #[allow(clippy::unnecessary_cast)]
    let t = unix_secs as libc::time_t;
    let mut tm = MaybeUninit::<libc::tm>::zeroed();
    let ptr = unsafe { libc::localtime_r(&t, tm.as_mut_ptr()) };
    if !ptr.is_null() {
        let tm = unsafe { tm.assume_init() };
        let year = tm.tm_year + 1900;
        let mon = (tm.tm_mon + 1).clamp(1, 12);
        let day = tm.tm_mday.clamp(1, 31);
        let hour = tm.tm_hour.clamp(0, 23);
        let min = tm.tm_min.clamp(0, 59);
        let sec = tm.tm_sec.clamp(0, 60);
        let slug = format!("{year:04}{mon:02}{day:02}-{hour:02}{min:02}{sec:02}");
        let display = format!("{year:04}-{mon:02}-{day:02} {hour:02}:{min:02}:{sec:02}");
        return (slug, display);
    }
    (
        "19700101-000000".to_string(),
        "1970-01-01 00:00:00".to_string(),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootRole {
    Source,
    DestinationWrite,
    DestinationRead,
    #[allow(dead_code)]
    RestoreTarget,
}

struct PinnedRoot {
    canonical: PathBuf,
    fd: OwnedDirFd,
    dev: u64,
    ino: u64,
    ancestor_dev_inos: HashSet<(u64, u64)>,
}

fn has_portal_doc_prefix(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/run/user/") {
        return false;
    }
    let mut comps = path.components();
    let _root = comps.next();
    let _run = comps.next();
    let _user = comps.next();
    let _uid = comps.next();
    matches!(comps.next(), Some(Component::Normal(c)) if c == OsStr::new("doc"))
}

fn check_role_forbidden_prefixes(
    path: &Path,
    role: RootRole,
    env: &BackupEnvConfig,
) -> Result<(), String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err("Selected folder path must be an absolute directory path.".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err("Selected folder path contains disallowed '.' or '..' segments.".to_string());
    }
    if has_portal_doc_prefix(path) {
        return Err(
            "Selected folder is an XDG document-portal virtual path (/run/user/.../doc); please select the folder directly on the host filesystem."
                .to_string(),
        );
    }

    if path == Path::new("/") {
        return Err(
            "Blocked by safety policy: '/' root filesystem cannot be selected.".to_string(),
        );
    }

    for bare in &env.bare_mount_parents {
        if path == bare {
            return Err(format!(
                "Blocked by safety policy: '{}' is a bare system/mount parent directory; please select a specific folder inside it.",
                sanitize_display_text(&path.display().to_string())
            ));
        }
    }

    for forbidden in &env.forbidden_roots {
        if path == forbidden || path.starts_with(forbidden) {
            return Err(format!(
                "Blocked by safety policy: '{}' is inside protected system hierarchy '{}'.",
                sanitize_display_text(&path.display().to_string()),
                forbidden.display()
            ));
        }
    }

    if path.starts_with("/run") {
        if !path.starts_with("/run/media") {
            return Err(format!(
                "Blocked by safety policy: '{}' is inside volatile runtime hierarchy '/run'.",
                sanitize_display_text(&path.display().to_string())
            ));
        }
        // `/run/media` (3) and `/run/media/<user>` (4) are bare mount parents; require >= 5 components
        if path.components().count() < 5 {
            return Err(format!(
                "Blocked by safety policy: '{}' is a mount parent; select a mounted drive or subfolder inside it.",
                sanitize_display_text(&path.display().to_string())
            ));
        }
    }

    for comp in path.components() {
        if let Component::Normal(part) = comp {
            let b = part.as_bytes();
            if b.starts_with(b".banyux-staging-") || b.starts_with(b".banyux-restore-") {
                return Err(
                    "Blocked by safety policy: temporary BANYUX staging directory cannot be selected."
                        .to_string(),
                );
            }
            if matches!(role, RootRole::DestinationWrite | RootRole::DestinationRead)
                && b.starts_with(b"banyux-backup-")
            {
                return Err(
                    "Destination must be the parent folder that holds backup snapshots, not inside an existing 'banyux-backup-*' bundle."
                        .to_string(),
                );
            }
        }
    }

    Ok(())
}

fn collect_ancestor_dev_inos(canonical: &Path, env: &BackupEnvConfig) -> HashSet<(u64, u64)> {
    let mut set = HashSet::new();
    for anc in canonical.ancestors() {
        if anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            let dev = effective_dev(anc, meta.dev(), &env.dev_overrides);
            set.insert((dev, meta.ino()));
        }
    }
    set
}

fn open_validated_root(
    raw_path: &Path,
    role: RootRole,
    env: &BackupEnvConfig,
) -> Result<PinnedRoot, String> {
    check_role_forbidden_prefixes(raw_path, role, env)?;

    let sym = fs::symlink_metadata(raw_path).map_err(|e| {
        format!(
            "Cannot inspect '{}': {e}",
            sanitize_display_text(&raw_path.display().to_string())
        )
    })?;
    if sym.file_type().is_symlink() {
        return Err(format!(
            "Blocked by safety policy: '{}' is a symbolic link rather than a regular directory.",
            sanitize_display_text(&raw_path.display().to_string())
        ));
    }
    if !sym.file_type().is_dir() {
        return Err(format!(
            "Selected path '{}' is not a directory.",
            sanitize_display_text(&raw_path.display().to_string())
        ));
    }

    let canonical = fs::canonicalize(raw_path).map_err(|e| {
        format!(
            "Cannot canonicalize '{}': {e}",
            sanitize_display_text(&raw_path.display().to_string())
        )
    })?;
    check_role_forbidden_prefixes(&canonical, role, env)?;

    let c_canon = os_to_cstring(canonical.as_os_str())?;
    let raw_fd = unsafe {
        libc::open(
            c_canon.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "Cannot open directory '{}': {err}",
            sanitize_display_text(&canonical.display().to_string())
        ));
    }
    let fd = OwnedDirFd(raw_fd);
    let st = fstat_fd(fd.0).map_err(|e| {
        format!(
            "Cannot stat open directory '{}': {e}",
            sanitize_display_text(&canonical.display().to_string())
        )
    })?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!(
            "Blocked by safety policy: '{}' is not a regular directory.",
            sanitize_display_text(&canonical.display().to_string())
        ));
    }

    #[allow(clippy::unnecessary_cast)]
    let raw_st_dev = st.st_dev as u64;
    #[allow(clippy::unnecessary_cast)]
    let st_ino = st.st_ino as u64;
    if raw_st_dev != sym.dev() || st_ino != sym.ino() {
        return Err(format!(
            "Blocked by safety policy: directory identity changed on '{}'.",
            sanitize_display_text(&canonical.display().to_string())
        ));
    }

    if matches!(role, RootRole::DestinationWrite | RootRole::RestoreTarget) {
        let writable = unsafe {
            libc::faccessat(
                fd.0,
                b".\0".as_ptr().cast::<libc::c_char>(),
                libc::W_OK | libc::X_OK,
                libc::AT_EACCESS,
            )
        };
        if writable != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "Destination directory '{}' is not writable ({err}).",
                sanitize_display_text(&canonical.display().to_string())
            ));
        }
    }

    let dev = effective_dev(&canonical, raw_st_dev, &env.dev_overrides);
    let mut ancestor_dev_inos = collect_ancestor_dev_inos(&canonical, env);
    ancestor_dev_inos.insert((dev, st_ino));

    Ok(PinnedRoot {
        canonical,
        fd,
        dev,
        ino: st_ino,
        ancestor_dev_inos,
    })
}

fn validate_non_overlapping_roots(
    a: &PinnedRoot,
    a_label: &str,
    b: &PinnedRoot,
    b_label: &str,
) -> Result<(), String> {
    if a.canonical == b.canonical || (a.dev == b.dev && a.ino == b.ino) {
        return Err(format!(
            "Blocked by safety policy: {a_label} and {b_label} refer to the exact same folder ('{}').",
            sanitize_display_text(&a.canonical.display().to_string())
        ));
    }
    if b.canonical.starts_with(&a.canonical)
        || a.canonical.starts_with(&b.canonical)
        || b.ancestor_dev_inos.contains(&(a.dev, a.ino))
        || a.ancestor_dev_inos.contains(&(b.dev, b.ino))
    {
        return Err(format!(
            "Blocked by safety policy: {a_label} ('{}') and {b_label} ('{}') overlap or nest inside each other.",
            sanitize_display_text(&a.canonical.display().to_string()),
            sanitize_display_text(&b.canonical.display().to_string())
        ));
    }
    Ok(())
}

pub fn validate_source_and_destination(
    source: &Path,
    dest_parent: &Path,
    env: &BackupEnvConfig,
) -> Result<(), String> {
    let src_root = open_validated_root(source, RootRole::Source, env)?;
    let dst_root = open_validated_root(dest_parent, RootRole::DestinationWrite, env)?;
    validate_non_overlapping_roots(&src_root, "Source folder", &dst_root, "Destination folder")
}

fn read_sorted_dir_entries(dir_fd: libc::c_int) -> std::io::Result<Vec<CString>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::close(dup_fd);
        }
        return Err(err);
    }
    let stream = OwnedDirStream(dir_ptr);
    let mut names = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let ent = unsafe { libc::readdir(stream.0) };
        if ent.is_null() {
            let err_no = unsafe { *libc::__errno_location() };
            if err_no != 0 {
                return Err(std::io::Error::from_raw_os_error(err_no));
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let b = c_name.to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        names.push(c_name.to_owned());
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

fn check_fat_exfat_name_hazard(comp_bytes: &[u8]) -> Option<&'static str> {
    if comp_bytes.ends_with(b" ") || comp_bytes.ends_with(b".") {
        return Some("ends with space or dot (rejected by FAT32/exFAT)");
    }
    for &b in comp_bytes {
        if b <= 0x1F || matches!(b, b'<' | b'>' | b':' | b'"' | b'\\' | b'|' | b'?' | b'*') {
            return Some("contains character disallowed on FAT32/exFAT (e.g. : ? * \" < > |)");
        }
    }
    None
}

struct PreviewWalkState<'a> {
    source_root_dev: u64,
    mount_points: &'a HashSet<PathBuf>,
    env: &'a BackupEnvConfig,
    dest_fs_magic: Option<i64>,
    euid: u32,
    cancel: Option<&'a AtomicBool>,
    on_progress: Option<&'a dyn Fn(BackupProgressInfo)>,
    last_progress_emit: Instant,
    active_ancestors: HashSet<(u64, u64)>,
    dir_count: u64,
    file_count: u64,
    total_bytes: u64,
    exclusions: BackupExclusionBreakdown,
    included_preview: Vec<BackupPreviewItem>,
    excluded_preview: Vec<BackupPreviewItem>,
    compatibility_warnings: Vec<String>,
    has_fs_incompatibility: bool,
}

impl<'a> PreviewWalkState<'a> {
    fn is_cancelled(&self) -> bool {
        self.cancel
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    fn maybe_emit_progress(&mut self, rel: &Path) {
        let Some(cb) = self.on_progress else {
            return;
        };
        if self.last_progress_emit.elapsed().as_millis() >= 80 {
            self.last_progress_emit = Instant::now();
            cb(BackupProgressInfo {
                phase: BackupProgressPhase::ScanningSource,
                files_done: self.file_count,
                files_total: None,
                bytes_done: self.total_bytes,
                bytes_total: None,
                current_item: sanitize_display_text(&rel.display().to_string()),
            });
        }
    }

    fn push_excluded(&mut self, rel: &Path, bytes: u64, note: &str) {
        if self.excluded_preview.len() < MAX_PREVIEW_EXCLUSIONS {
            self.excluded_preview.push(BackupPreviewItem {
                rel_display: sanitize_display_text(&rel.display().to_string()),
                bytes,
                note: note.to_string(),
            });
        }
    }

    fn record_compat_warning(&mut self, msg: String) {
        self.has_fs_incompatibility = true;
        if self.compatibility_warnings.len() < 16 {
            self.compatibility_warnings.push(msg);
        }
    }
}

fn walk_source_preview(
    dir_fd: &OwnedDirFd,
    abs_dir: &Path,
    rel_dir: &Path,
    depth: usize,
    st: &mut PreviewWalkState<'_>,
) -> Result<bool, String> {
    if st.is_cancelled() {
        return Ok(false);
    }

    let entries = match read_sorted_dir_entries(dir_fd.0) {
        Ok(list) => list,
        Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) => {
            st.exclusions.permission_denied += 1;
            st.push_excluded(rel_dir, 0, "Permission denied reading directory");
            return Ok(true);
        }
        Err(e) => {
            return Err(format!(
                "Failed reading source directory '{}': {e}",
                sanitize_display_text(&abs_dir.display().to_string())
            ));
        }
    };

    let is_fat_family = matches!(
        st.dest_fs_magic,
        Some(MSDOS_SUPER_MAGIC) | Some(EXFAT_SUPER_MAGIC)
    );
    let is_fat32 = st.dest_fs_magic == Some(MSDOS_SUPER_MAGIC);

    for c_name in entries {
        if st.is_cancelled() {
            return Ok(false);
        }
        let name_bytes = c_name.to_bytes();
        let os_name = OsStr::from_bytes(name_bytes);
        let child_abs = abs_dir.join(os_name);
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(os_name)
        } else {
            rel_dir.join(os_name)
        };

        if is_reserved_banyux_component(name_bytes) {
            st.exclusions.reserved_skipped += 1;
            st.push_excluded(&child_rel, 0, "Reserved BANYUX artifact skipped");
            continue;
        }

        let meta_st = match fstatat_nofollow(dir_fd.0, &c_name) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                st.exclusions.vanished_during_run += 1;
                continue;
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) => {
                st.exclusions.permission_denied += 1;
                st.push_excluded(&child_rel, 0, "Permission denied");
                continue;
            }
            Err(_) => {
                st.exclusions.permission_denied += 1;
                continue;
            }
        };

        let mode_fmt = meta_st.st_mode & libc::S_IFMT;
        if mode_fmt == libc::S_IFLNK {
            st.exclusions.symlinks_skipped += 1;
            st.push_excluded(&child_rel, 0, "Symbolic link skipped (never followed)");
            continue;
        }

        #[allow(clippy::unnecessary_cast)]
        let child_dev = effective_dev(&child_abs, meta_st.st_dev as u64, &st.env.dev_overrides);
        #[allow(clippy::unnecessary_cast)]
        let child_ino = meta_st.st_ino as u64;

        if child_dev != st.source_root_dev || st.mount_points.contains(&child_abs) {
            st.exclusions.cross_mount_skipped += 1;
            st.push_excluded(&child_rel, 0, "Cross-filesystem mount boundary skipped");
            continue;
        }

        if mode_fmt == libc::S_IFDIR {
            if depth + 1 > MAX_BACKUP_DEPTH {
                st.exclusions.depth_limit_skipped += 1;
                st.push_excluded(
                    &child_rel,
                    0,
                    "Exceeds maximum directory nesting depth (32)",
                );
                continue;
            }
            if encode_manifest_rel_path(&child_rel).is_err() {
                st.exclusions.reserved_skipped += 1;
                st.push_excluded(&child_rel, 0, "Path exceeds manifest limits");
                continue;
            }
            if !st.active_ancestors.contains(&(child_dev, child_ino)) {
                let raw_sub_fd = unsafe {
                    libc::openat(
                        dir_fd.0,
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if raw_sub_fd < 0 {
                    let io_err = std::io::Error::last_os_error();
                    match io_err.raw_os_error() {
                        Some(libc::EACCES) | Some(libc::EPERM) => {
                            st.exclusions.permission_denied += 1;
                            st.push_excluded(
                                &child_rel,
                                0,
                                "Permission denied opening subdirectory",
                            );
                        }
                        Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                            st.exclusions.symlinks_skipped += 1;
                            st.push_excluded(&child_rel, 0, "Symbolic link skipped");
                        }
                        Some(libc::ENOENT) => {
                            st.exclusions.vanished_during_run += 1;
                        }
                        _ => {
                            st.exclusions.permission_denied += 1;
                            st.push_excluded(&child_rel, 0, "Unreadable subdirectory");
                        }
                    }
                    continue;
                }
                let sub_fd = OwnedDirFd(raw_sub_fd);
                let Ok(post_st) = fstat_fd(sub_fd.0) else {
                    st.exclusions.permission_denied += 1;
                    continue;
                };
                #[allow(clippy::unnecessary_cast)]
                let post_dev =
                    effective_dev(&child_abs, post_st.st_dev as u64, &st.env.dev_overrides);
                #[allow(clippy::unnecessary_cast)]
                let post_ino = post_st.st_ino as u64;
                if post_dev != st.source_root_dev || post_ino != child_ino {
                    st.exclusions.cross_mount_skipped += 1;
                    st.push_excluded(&child_rel, 0, "Subdirectory changed or crossed mount");
                    continue;
                }
                if !st.active_ancestors.insert((post_dev, post_ino)) {
                    st.exclusions.cross_mount_skipped += 1;
                    st.push_excluded(&child_rel, 0, "Directory cycle skipped");
                    continue;
                }

                if is_fat_family {
                    if let Some(reason) = check_fat_exfat_name_hazard(name_bytes) {
                        st.record_compat_warning(format!(
                            "'{}' {reason}",
                            sanitize_display_text(&child_rel.display().to_string())
                        ));
                    }
                }

                st.dir_count += 1;
                if (st.dir_count + st.file_count) as usize > MAX_MANIFEST_ENTRIES {
                    return Err(format!(
                        "Selected source exceeds maximum {MAX_MANIFEST_ENTRIES} entries for a single snapshot; please select a smaller subfolder."
                    ));
                }

                let keep_going =
                    walk_source_preview(&sub_fd, &child_abs, &child_rel, depth + 1, st)?;
                st.active_ancestors.remove(&(post_dev, post_ino));
                if !keep_going {
                    return Ok(false);
                }
            } else {
                st.exclusions.cross_mount_skipped += 1;
                st.push_excluded(&child_rel, 0, "Bind-mount directory cycle skipped");
            }
        } else if mode_fmt == libc::S_IFREG {
            if encode_manifest_rel_path(&child_rel).is_err() {
                st.exclusions.reserved_skipped += 1;
                st.push_excluded(&child_rel, 0, "Path exceeds manifest limits");
                continue;
            }

            // Probe readability when owner/mode bits indicate potential unreadable file
            let mode_perm = meta_st.st_mode & 0o777;
            let maybe_unreadable = if st.euid != 0 {
                if meta_st.st_uid == st.euid {
                    (mode_perm & 0o400) == 0
                } else {
                    (mode_perm & 0o004) == 0
                }
            } else {
                false
            };
            if maybe_unreadable {
                let probe_fd = unsafe {
                    libc::openat(
                        dir_fd.0,
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if probe_fd < 0 {
                    st.exclusions.permission_denied += 1;
                    st.push_excluded(&child_rel, 0, "Permission denied reading file");
                    continue;
                }
                unsafe {
                    let _ = libc::close(probe_fd);
                }
            }

            let file_size = u64::try_from(meta_st.st_size).unwrap_or(0);
            if is_fat_family {
                if let Some(reason) = check_fat_exfat_name_hazard(name_bytes) {
                    st.record_compat_warning(format!(
                        "'{}' {reason}",
                        sanitize_display_text(&child_rel.display().to_string())
                    ));
                }
                if is_fat32 && file_size >= u32::MAX as u64 {
                    st.record_compat_warning(format!(
                        "'{}' ({} B) exceeds FAT32 4 GiB single-file limit",
                        sanitize_display_text(&child_rel.display().to_string()),
                        file_size
                    ));
                }
            }

            st.file_count += 1;
            if (st.dir_count + st.file_count) as usize > MAX_MANIFEST_ENTRIES {
                return Err(format!(
                    "Selected source exceeds maximum {MAX_MANIFEST_ENTRIES} entries for a single snapshot; please select a smaller subfolder."
                ));
            }
            st.total_bytes = st.total_bytes.saturating_add(file_size);
            if st.included_preview.len() < MAX_PREVIEW_FILES {
                st.included_preview.push(BackupPreviewItem {
                    rel_display: sanitize_display_text(&child_rel.display().to_string()),
                    bytes: file_size,
                    note: format!("0o{mode_perm:04o}"),
                });
            }
            st.maybe_emit_progress(&child_rel);
        } else {
            st.exclusions.special_files_skipped += 1;
            st.push_excluded(&child_rel, 0, "Special file (FIFO/socket/device) skipped");
        }
    }

    Ok(true)
}

pub fn preview_backup_source(
    source: &Path,
    dest_parent: &Path,
    env: &BackupEnvConfig,
    cancel: Option<&AtomicBool>,
    on_progress: Option<&dyn Fn(BackupProgressInfo)>,
) -> Result<Option<SourceBackupPreview>, String> {
    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return Ok(None);
    }

    let src_root = open_validated_root(source, RootRole::Source, env)?;
    let dst_root = open_validated_root(dest_parent, RootRole::DestinationWrite, env)?;
    validate_non_overlapping_roots(&src_root, "Source folder", &dst_root, "Destination folder")?;

    let dest_avail_bytes = fstatvfs_avail_bytes(dst_root.fd.0, env.avail_bytes_override);
    let dest_fs_magic = fstatfs_magic(dst_root.fd.0, env.dest_fs_magic_override);
    let mount_points = parse_mount_points(&env.mounts_file);

    let mut active_ancestors = HashSet::new();
    active_ancestors.insert((src_root.dev, src_root.ino));

    let mut state = PreviewWalkState {
        source_root_dev: src_root.dev,
        mount_points: &mount_points,
        env,
        dest_fs_magic,
        euid: unsafe { libc::geteuid() },
        cancel,
        on_progress,
        last_progress_emit: Instant::now(),
        active_ancestors,
        dir_count: 0,
        file_count: 0,
        total_bytes: 0,
        exclusions: BackupExclusionBreakdown::default(),
        included_preview: Vec::new(),
        excluded_preview: Vec::new(),
        compatibility_warnings: Vec::new(),
        has_fs_incompatibility: false,
    };

    let completed = walk_source_preview(
        &src_root.fd,
        &src_root.canonical,
        Path::new(""),
        0,
        &mut state,
    )?;
    if !completed {
        return Ok(None);
    }

    let required_bytes_with_headroom = state.total_bytes.saturating_add(MIN_FREE_HEADROOM_BYTES);
    let has_sufficient_space = dest_avail_bytes >= required_bytes_with_headroom;

    Ok(Some(SourceBackupPreview {
        source_display: env.abbreviate_path(&src_root.canonical),
        source_canonical: src_root.canonical,
        dest_display: env.abbreviate_path(&dst_root.canonical),
        dest_canonical: dst_root.canonical,
        dir_count: state.dir_count,
        file_count: state.file_count,
        total_bytes: state.total_bytes,
        dest_avail_bytes,
        required_bytes_with_headroom,
        has_sufficient_space,
        has_fs_incompatibility: state.has_fs_incompatibility,
        compatibility_warnings: state.compatibility_warnings,
        exclusions: state.exclusions,
        included_preview: state.included_preview,
        excluded_preview: state.excluded_preview,
    }))
}

fn best_effort_fchmod(fd: libc::c_int, mode: libc::mode_t) {
    let _ = unsafe { libc::fchmod(fd, mode) };
}

fn best_effort_futimens_secs(fd: libc::c_int, mtime_secs: i64) {
    #[allow(clippy::unnecessary_cast)]
    let sec = mtime_secs as libc::time_t;
    let times = [
        libc::timespec {
            tv_sec: sec,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: sec,
            tv_nsec: 0,
        },
    ];
    let _ = unsafe { libc::futimens(fd, times.as_ptr()) };
}

fn best_effort_utimensat_dir_secs(parent_fd: libc::c_int, c_name: &CStr, mtime_secs: i64) {
    #[allow(clippy::unnecessary_cast)]
    let sec = mtime_secs as libc::time_t;
    let times = [
        libc::timespec {
            tv_sec: sec,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: sec,
            tv_nsec: 0,
        },
    ];
    let _ = unsafe {
        libc::utimensat(
            parent_fd,
            c_name.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
}

fn best_effort_fsync_dir(dir_fd: libc::c_int) {
    let _ = unsafe { libc::fsync(dir_fd) };
}

fn remove_staging_contents_recursive(dir_fd: &OwnedDirFd, depth: usize) {
    if depth > MAX_BACKUP_DEPTH + 4 {
        return;
    }
    best_effort_fchmod(dir_fd.0, 0o700);
    let Ok(entries) = read_sorted_dir_entries(dir_fd.0) else {
        return;
    };
    for c_name in entries {
        let Ok(st) = fstatat_nofollow(dir_fd.0, &c_name) else {
            continue;
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let sub_raw = unsafe {
                libc::openat(
                    dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if sub_raw >= 0 {
                let sub_fd = OwnedDirFd(sub_raw);
                remove_staging_contents_recursive(&sub_fd, depth + 1);
            }
            let _ = unsafe { libc::unlinkat(dir_fd.0, c_name.as_ptr(), libc::AT_REMOVEDIR) };
        } else {
            let _ = unsafe { libc::unlinkat(dir_fd.0, c_name.as_ptr(), 0) };
        }
    }
}

fn cleanup_staging_dir(dest_fd: &OwnedDirFd, staging_c_name: &CStr) {
    let raw = unsafe {
        libc::openat(
            dest_fd.0,
            staging_c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        let sfd = OwnedDirFd(raw);
        remove_staging_contents_recursive(&sfd, 0);
    }
    let _ = unsafe { libc::unlinkat(dest_fd.0, staging_c_name.as_ptr(), libc::AT_REMOVEDIR) };
}

fn commit_dir_noreplace(
    parent_fd: libc::c_int,
    old_c: &CStr,
    new_c: &CStr,
) -> Result<(), std::io::Error> {
    let rc = unsafe {
        libc::renameat2(
            parent_fd,
            old_c.as_ptr(),
            parent_fd,
            new_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => {
            match fstatat_nofollow(parent_fd, new_c) {
                Ok(_) => Err(std::io::Error::from_raw_os_error(libc::EEXIST)),
                Err(probe_err) if probe_err.raw_os_error() == Some(libc::ENOENT) => {
                    if unsafe {
                        libc::renameat(parent_fd, old_c.as_ptr(), parent_fd, new_c.as_ptr())
                    } == 0
                    {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                }
                Err(probe_err) => Err(probe_err),
            }
        }
        _ => Err(err),
    }
}

enum BackupAbort {
    Cancelled,
    Fatal(String),
}

struct BackupStreamState<'a> {
    source_root_dev: u64,
    mount_points: &'a HashSet<PathBuf>,
    env: &'a BackupEnvConfig,
    cancel: Option<&'a AtomicBool>,
    on_progress: Option<&'a dyn Fn(BackupProgressInfo)>,
    last_progress_emit: Instant,
    active_ancestors: HashSet<(u64, u64)>,
    buf: Vec<u8>,
    entries: Vec<ManifestEntry>,
    dirs_copied: u64,
    files_copied: u64,
    bytes_copied: u64,
    consistency: SnapshotConsistency,
    exclusions: BackupExclusionBreakdown,
    warnings_and_errors: Vec<String>,
}

impl<'a> BackupStreamState<'a> {
    fn is_cancelled(&self) -> bool {
        self.cancel
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    fn push_diag(&mut self, msg: String) {
        if self.warnings_and_errors.len() < MAX_DIAGNOSTIC_ISSUES {
            self.warnings_and_errors.push(msg);
        }
    }

    fn maybe_emit_progress(&mut self, rel: &Path, force: bool) {
        let Some(cb) = self.on_progress else {
            return;
        };
        if force || self.last_progress_emit.elapsed().as_millis() >= 80 {
            self.last_progress_emit = Instant::now();
            cb(BackupProgressInfo {
                phase: BackupProgressPhase::BackingUp,
                files_done: self.files_copied,
                files_total: None,
                bytes_done: self.bytes_copied,
                bytes_total: None,
                current_item: sanitize_display_text(&rel.display().to_string()),
            });
        }
    }
}

fn stream_backup_dir(
    src_dir_fd: &OwnedDirFd,
    dst_dir_fd: &OwnedDirFd,
    abs_src_dir: &Path,
    rel_dir: &Path,
    depth: usize,
    st: &mut BackupStreamState<'_>,
) -> Result<(), BackupAbort> {
    if st.is_cancelled() {
        return Err(BackupAbort::Cancelled);
    }

    let entries = match read_sorted_dir_entries(src_dir_fd.0) {
        Ok(list) => list,
        Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) => {
            st.exclusions.permission_denied += 1;
            st.push_diag(format!(
                "Skipped unreadable directory '{}': {e}",
                sanitize_display_text(&rel_dir.display().to_string())
            ));
            return Ok(());
        }
        Err(e) => {
            return Err(BackupAbort::Fatal(format!(
                "Error reading source directory '{}': {e}",
                sanitize_display_text(&abs_src_dir.display().to_string())
            )));
        }
    };

    // Keep track of subdirectories to apply final permissions/mtimes after children are written
    let mut staged_subdirs: Vec<(CString, u32, i64)> = Vec::new();

    for c_name in entries {
        if st.is_cancelled() {
            return Err(BackupAbort::Cancelled);
        }
        let name_bytes = c_name.to_bytes();
        let os_name = OsStr::from_bytes(name_bytes);
        let child_abs = abs_src_dir.join(os_name);
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(os_name)
        } else {
            rel_dir.join(os_name)
        };

        if is_reserved_banyux_component(name_bytes) {
            st.exclusions.reserved_skipped += 1;
            continue;
        }

        let meta_st = match fstatat_nofollow(src_dir_fd.0, &c_name) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                st.exclusions.vanished_during_run += 1;
                st.push_diag(format!(
                    "Skipped '{}': vanished during backup",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) => {
                st.exclusions.permission_denied += 1;
                st.push_diag(format!(
                    "Skipped '{}': permission denied",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
            Err(e) => {
                st.exclusions.permission_denied += 1;
                st.push_diag(format!(
                    "Skipped '{}': {e}",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
        };

        let mode_fmt = meta_st.st_mode & libc::S_IFMT;
        if mode_fmt == libc::S_IFLNK {
            st.exclusions.symlinks_skipped += 1;
            continue;
        }

        #[allow(clippy::unnecessary_cast)]
        let child_dev = effective_dev(&child_abs, meta_st.st_dev as u64, &st.env.dev_overrides);
        #[allow(clippy::unnecessary_cast)]
        let child_ino = meta_st.st_ino as u64;

        if child_dev != st.source_root_dev || st.mount_points.contains(&child_abs) {
            st.exclusions.cross_mount_skipped += 1;
            continue;
        }

        if mode_fmt == libc::S_IFDIR {
            if depth + 1 > MAX_BACKUP_DEPTH {
                st.exclusions.depth_limit_skipped += 1;
                st.push_diag(format!(
                    "Skipped '{}': exceeds depth limit ({MAX_BACKUP_DEPTH})",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
            if encode_manifest_rel_path(&child_rel).is_err() {
                st.exclusions.reserved_skipped += 1;
                continue;
            }
            if st.entries.len() >= MAX_MANIFEST_ENTRIES {
                return Err(BackupAbort::Fatal(format!(
                    "Backup exceeds maximum {MAX_MANIFEST_ENTRIES} entries."
                )));
            }

            let raw_src_sub = unsafe {
                libc::openat(
                    src_dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if raw_src_sub < 0 {
                let io_err = std::io::Error::last_os_error();
                match io_err.raw_os_error() {
                    Some(libc::EACCES) | Some(libc::EPERM) => {
                        st.exclusions.permission_denied += 1;
                        st.push_diag(format!(
                            "Skipped unreadable directory '{}'",
                            sanitize_display_text(&child_rel.display().to_string())
                        ));
                    }
                    Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                        st.exclusions.symlinks_skipped += 1;
                    }
                    _ => {
                        st.exclusions.vanished_during_run += 1;
                    }
                }
                continue;
            }
            let src_sub_fd = OwnedDirFd(raw_src_sub);
            let Ok(post_sub_st) = fstat_fd(src_sub_fd.0) else {
                st.exclusions.permission_denied += 1;
                continue;
            };
            #[allow(clippy::unnecessary_cast)]
            let post_dev =
                effective_dev(&child_abs, post_sub_st.st_dev as u64, &st.env.dev_overrides);
            #[allow(clippy::unnecessary_cast)]
            let post_ino = post_sub_st.st_ino as u64;
            if post_dev != st.source_root_dev || post_ino != child_ino {
                st.exclusions.cross_mount_skipped += 1;
                continue;
            }
            if !st.active_ancestors.insert((post_dev, post_ino)) {
                st.exclusions.cross_mount_skipped += 1;
                continue;
            }

            let orig_mode = post_sub_st.st_mode & 0o777;
            // Always keep owner rwx (`| 0o700`) during staging so read-only `0o555` source dirs can hold children & clean up cleanly!
            let staging_dir_mode = ((orig_mode & 0o755) | 0o700) as libc::mode_t;
            if unsafe { libc::mkdirat(dst_dir_fd.0, c_name.as_ptr(), staging_dir_mode) } != 0 {
                st.active_ancestors.remove(&(post_dev, post_ino));
                let err = std::io::Error::last_os_error();
                return Err(BackupAbort::Fatal(format!(
                    "Failed creating staged directory '{}': {err}",
                    sanitize_display_text(&child_rel.display().to_string())
                )));
            }
            let raw_dst_sub = unsafe {
                libc::openat(
                    dst_dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if raw_dst_sub < 0 {
                st.active_ancestors.remove(&(post_dev, post_ino));
                let err = std::io::Error::last_os_error();
                return Err(BackupAbort::Fatal(format!(
                    "Failed opening staged directory '{}': {err}",
                    sanitize_display_text(&child_rel.display().to_string())
                )));
            }
            let dst_sub_fd = OwnedDirFd(raw_dst_sub);

            #[allow(clippy::unnecessary_cast)]
            let mtime_secs =
                (post_sub_st.st_mtime as i64).clamp(MIN_VALID_MTIME_SECS, MAX_VALID_MTIME_SECS);
            st.dirs_copied += 1;
            st.entries.push(ManifestEntry {
                rel_path: child_rel.clone(),
                mode: orig_mode,
                mtime_secs,
                kind: ManifestEntryKind::Directory,
            });

            let res = stream_backup_dir(
                &src_sub_fd,
                &dst_sub_fd,
                &child_abs,
                &child_rel,
                depth + 1,
                st,
            );
            st.active_ancestors.remove(&(post_dev, post_ino));
            res?;

            staged_subdirs.push((c_name, (orig_mode & 0o755) | 0o700, mtime_secs));
        } else if mode_fmt == libc::S_IFREG {
            if encode_manifest_rel_path(&child_rel).is_err() {
                st.exclusions.reserved_skipped += 1;
                continue;
            }
            if st.entries.len() >= MAX_MANIFEST_ENTRIES {
                return Err(BackupAbort::Fatal(format!(
                    "Backup exceeds maximum {MAX_MANIFEST_ENTRIES} entries."
                )));
            }

            // Open with O_NONBLOCK | O_NOFOLLOW first so a raced FIFO never blocks the kernel!
            let raw_src_file = unsafe {
                libc::openat(
                    src_dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_src_file < 0 {
                let io_err = std::io::Error::last_os_error();
                match io_err.raw_os_error() {
                    Some(libc::EACCES) | Some(libc::EPERM) => {
                        st.exclusions.permission_denied += 1;
                        st.push_diag(format!(
                            "Skipped unreadable file '{}'",
                            sanitize_display_text(&child_rel.display().to_string())
                        ));
                    }
                    Some(libc::ELOOP) => {
                        st.exclusions.symlinks_skipped += 1;
                    }
                    Some(libc::ENOENT) => {
                        st.exclusions.vanished_during_run += 1;
                    }
                    _ => {
                        st.exclusions.permission_denied += 1;
                        st.push_diag(format!(
                            "Skipped '{}': {io_err}",
                            sanitize_display_text(&child_rel.display().to_string())
                        ));
                    }
                }
                continue;
            }
            let src_file_fd = OwnedFileFd(raw_src_file);
            let Ok(pre_st) = fstat_fd(src_file_fd.0) else {
                st.exclusions.permission_denied += 1;
                continue;
            };
            if (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                st.exclusions.special_files_skipped += 1;
                continue;
            }
            #[allow(clippy::unnecessary_cast)]
            let f_dev = effective_dev(&child_abs, pre_st.st_dev as u64, &st.env.dev_overrides);
            if f_dev != st.source_root_dev {
                st.exclusions.cross_mount_skipped += 1;
                continue;
            }

            // Clear O_NONBLOCK now that S_IFREG is confirmed
            let cur_flags = unsafe { libc::fcntl(src_file_fd.0, libc::F_GETFL) };
            if cur_flags >= 0 {
                let _ = unsafe {
                    libc::fcntl(src_file_fd.0, libc::F_SETFL, cur_flags & !libc::O_NONBLOCK)
                };
            }

            if let Some(hook) = &st.env.mid_read_hook {
                hook(&child_rel);
            }

            let raw_dst_file = unsafe {
                libc::openat(
                    dst_dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if raw_dst_file < 0 {
                let err = std::io::Error::last_os_error();
                return Err(BackupAbort::Fatal(format!(
                    "Failed creating staged file '{}': {err}",
                    sanitize_display_text(&child_rel.display().to_string())
                )));
            }
            let dst_file_fd = OwnedFileFd(raw_dst_file);

            let mut hasher = Sha256::new();
            let mut file_bytes_copied = 0u64;
            loop {
                if st.is_cancelled() {
                    return Err(BackupAbort::Cancelled);
                }
                let n = read_fd_retry(src_file_fd.0, &mut st.buf).map_err(|e| {
                    BackupAbort::Fatal(format!(
                        "Read error on source file '{}': {e}",
                        sanitize_display_text(&child_rel.display().to_string())
                    ))
                })?;
                if n == 0 {
                    break;
                }
                if let Some(limit) = st.env.max_write_bytes_for_test {
                    if st.bytes_copied.saturating_add(n as u64) > limit {
                        return Err(BackupAbort::Fatal(format!(
                            "No space left on destination device while writing '{}' (ENOSPC).",
                            sanitize_display_text(&child_rel.display().to_string())
                        )));
                    }
                }
                write_all_fd_retry(dst_file_fd.0, &st.buf[..n]).map_err(|e| {
                    BackupAbort::Fatal(format!(
                        "Failed writing '{}' to backup destination: {e}",
                        sanitize_display_text(&child_rel.display().to_string())
                    ))
                })?;
                hasher.update(&st.buf[..n]);
                file_bytes_copied = file_bytes_copied.saturating_add(n as u64);
                st.bytes_copied = st.bytes_copied.saturating_add(n as u64);
                st.maybe_emit_progress(&child_rel, false);
            }

            let orig_mode = pre_st.st_mode & 0o777;
            let safe_payload_mode = ((orig_mode & 0o755) | 0o600) as libc::mode_t;
            best_effort_fchmod(dst_file_fd.0, safe_payload_mode);

            let post_st = fstat_fd(src_file_fd.0).unwrap_or(pre_st);
            let pre_size = u64::try_from(pre_st.st_size).unwrap_or(0);
            let modified_mid_read = file_bytes_copied != pre_size
                || post_st.st_size != pre_st.st_size
                || post_st.st_mtime != pre_st.st_mtime
                || post_st.st_mtime_nsec != pre_st.st_mtime_nsec;

            let file_consistency = if modified_mid_read {
                st.consistency = SnapshotConsistency::UncertainModified;
                st.push_diag(format!(
                    "File '{}' was modified while being backed up ({} B recorded; snapshot marked Uncertain).",
                    sanitize_display_text(&child_rel.display().to_string()),
                    file_bytes_copied
                ));
                FileConsistency::ModifiedDuringRead
            } else {
                FileConsistency::Exact
            };

            #[allow(clippy::unnecessary_cast)]
            let mtime_secs =
                (post_st.st_mtime as i64).clamp(MIN_VALID_MTIME_SECS, MAX_VALID_MTIME_SECS);
            best_effort_futimens_secs(dst_file_fd.0, mtime_secs);

            st.files_copied += 1;
            st.entries.push(ManifestEntry {
                rel_path: child_rel.clone(),
                mode: orig_mode,
                mtime_secs,
                kind: ManifestEntryKind::RegularFile {
                    size: file_bytes_copied,
                    sha256: hasher.finalize(),
                    consistency: file_consistency,
                },
            });
            st.maybe_emit_progress(&child_rel, false);
        } else {
            st.exclusions.special_files_skipped += 1;
        }
    }

    for (c_sub, mode, mtime_secs) in staged_subdirs {
        best_effort_utimensat_dir_secs(dst_dir_fd.0, &c_sub, mtime_secs);
        let _ = mode;
    }

    Ok(())
}

pub fn execute_backup(
    source: &Path,
    dest_parent: &Path,
    env: &BackupEnvConfig,
    cancel: Option<&AtomicBool>,
    on_progress: Option<&dyn Fn(BackupProgressInfo)>,
) -> BackupRunOutcome {
    let started = Instant::now();

    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return BackupRunOutcome {
            status: BackupOpStatus::Cancelled,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 0,
            duration_ms: 0,
            summary_message: "Backup cancelled before start.".to_string(),
            warnings_and_errors: Vec::new(),
        };
    }

    let src_root = match open_validated_root(source, RootRole::Source, env) {
        Ok(r) => r,
        Err(msg) => {
            return BackupRunOutcome {
                status: BackupOpStatus::RejectedSafety,
                snapshot_id: None,
                bundle_path: None,
                consistency: SnapshotConsistency::Exact,
                dirs_copied: 0,
                files_copied: 0,
                bytes_copied: 0,
                exclusions: BackupExclusionBreakdown::default(),
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                warnings_and_errors: vec![msg],
            };
        }
    };

    let dst_root = match open_validated_root(dest_parent, RootRole::DestinationWrite, env) {
        Ok(r) => r,
        Err(msg) => {
            return BackupRunOutcome {
                status: BackupOpStatus::RejectedSafety,
                snapshot_id: None,
                bundle_path: None,
                consistency: SnapshotConsistency::Exact,
                dirs_copied: 0,
                files_copied: 0,
                bytes_copied: 0,
                exclusions: BackupExclusionBreakdown::default(),
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                warnings_and_errors: vec![msg],
            };
        }
    };

    if let Err(msg) =
        validate_non_overlapping_roots(&src_root, "Source folder", &dst_root, "Destination folder")
    {
        return BackupRunOutcome {
            status: BackupOpStatus::RejectedSafety,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    }

    let dest_avail = fstatvfs_avail_bytes(dst_root.fd.0, env.avail_bytes_override);
    if dest_avail < MIN_FREE_HEADROOM_BYTES {
        let msg = format!(
            "Insufficient free space on destination '{}' ({} B available; at least 64 MiB emergency headroom required).",
            env.abbreviate_path(&dst_root.canonical),
            dest_avail
        );
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    }

    let now_secs = current_unix_secs(env);
    let (ts_slug, ts_display) = format_timestamp_pair(now_secs);
    static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();

    let mut staging_c_opt: Option<(String, CString)> = None;
    for attempt in 0..64u64 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed) + attempt;
        let sname = format!(".banyux-staging-{ts_slug}-{pid}-{seq}");
        let Ok(c_sname) = CString::new(sname.as_bytes()) else {
            continue;
        };
        if unsafe { libc::mkdirat(dst_root.fd.0, c_sname.as_ptr(), 0o700) } == 0 {
            staging_c_opt = Some((sname, c_sname));
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            break;
        }
    }

    let Some((_staging_name, staging_c)) = staging_c_opt else {
        let err = std::io::Error::last_os_error();
        let msg = format!("Failed creating staging directory in destination: {err}");
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    };

    let raw_staging_fd = unsafe {
        libc::openat(
            dst_root.fd.0,
            staging_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_staging_fd < 0 {
        let err = std::io::Error::last_os_error();
        cleanup_staging_dir(&dst_root.fd, &staging_c);
        let msg = format!("Failed opening staging directory: {err}");
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    }
    let staging_fd = OwnedDirFd(raw_staging_fd);

    let payload_c = b"payload\0";
    if unsafe {
        libc::mkdirat(
            staging_fd.0,
            payload_c.as_ptr().cast::<libc::c_char>(),
            0o700,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        drop(staging_fd);
        cleanup_staging_dir(&dst_root.fd, &staging_c);
        let msg = format!("Failed creating staging payload directory: {err}");
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    }

    let raw_payload_fd = unsafe {
        libc::openat(
            staging_fd.0,
            payload_c.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_payload_fd < 0 {
        let err = std::io::Error::last_os_error();
        drop(staging_fd);
        cleanup_staging_dir(&dst_root.fd, &staging_c);
        let msg = format!("Failed opening staging payload directory: {err}");
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: SnapshotConsistency::Exact,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: BackupExclusionBreakdown::default(),
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            warnings_and_errors: vec![msg],
        };
    }
    let payload_fd = OwnedDirFd(raw_payload_fd);

    let mount_points = parse_mount_points(&env.mounts_file);
    let mut active_ancestors = HashSet::new();
    active_ancestors.insert((src_root.dev, src_root.ino));

    let mut stream_state = BackupStreamState {
        source_root_dev: src_root.dev,
        mount_points: &mount_points,
        env,
        cancel,
        on_progress,
        last_progress_emit: Instant::now(),
        active_ancestors,
        buf: vec![0u8; STREAM_BUFFER_BYTES],
        entries: Vec::new(),
        dirs_copied: 0,
        files_copied: 0,
        bytes_copied: 0,
        consistency: SnapshotConsistency::Exact,
        exclusions: BackupExclusionBreakdown::default(),
        warnings_and_errors: Vec::new(),
    };

    stream_state.maybe_emit_progress(Path::new(""), true);

    let stream_res = stream_backup_dir(
        &src_root.fd,
        &payload_fd,
        &src_root.canonical,
        Path::new(""),
        0,
        &mut stream_state,
    );
    drop(payload_fd);

    match stream_res {
        Err(BackupAbort::Cancelled) => {
            drop(staging_fd);
            cleanup_staging_dir(&dst_root.fd, &staging_c);
            return BackupRunOutcome {
                status: BackupOpStatus::Cancelled,
                snapshot_id: None,
                bundle_path: None,
                consistency: stream_state.consistency,
                dirs_copied: 0,
                files_copied: 0,
                bytes_copied: 0,
                exclusions: stream_state.exclusions,
                failed_items: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: "Backup cancelled; temporary staging directory removed cleanly."
                    .to_string(),
                warnings_and_errors: stream_state.warnings_and_errors,
            };
        }
        Err(BackupAbort::Fatal(msg)) => {
            drop(staging_fd);
            cleanup_staging_dir(&dst_root.fd, &staging_c);
            let mut errs = stream_state.warnings_and_errors;
            errs.insert(0, msg.clone());
            return BackupRunOutcome {
                status: BackupOpStatus::Failed,
                snapshot_id: None,
                bundle_path: None,
                consistency: stream_state.consistency,
                dirs_copied: 0,
                files_copied: 0,
                bytes_copied: 0,
                exclusions: stream_state.exclusions,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg,
                warnings_and_errors: errs,
            };
        }
        Ok(()) => {}
    }

    if stream_state.is_cancelled() {
        drop(staging_fd);
        cleanup_staging_dir(&dst_root.fd, &staging_c);
        return BackupRunOutcome {
            status: BackupOpStatus::Cancelled,
            snapshot_id: None,
            bundle_path: None,
            consistency: stream_state.consistency,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: stream_state.exclusions,
            failed_items: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message:
                "Backup cancelled before sealing; temporary staging directory removed.".to_string(),
            warnings_and_errors: stream_state.warnings_and_errors,
        };
    }

    // Batch-flush all staged payload data & metadata before writing the sealed manifest
    if unsafe { libc::syncfs(staging_fd.0) } != 0 {
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) {
            drop(staging_fd);
            cleanup_staging_dir(&dst_root.fd, &staging_c);
            let msg = format!("Filesystem writeback failed during backup staging: {err}");
            return BackupRunOutcome {
                status: BackupOpStatus::Failed,
                snapshot_id: None,
                bundle_path: None,
                consistency: stream_state.consistency,
                dirs_copied: 0,
                files_copied: 0,
                bytes_copied: 0,
                exclusions: stream_state.exclusions,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                warnings_and_errors: vec![msg],
            };
        }
    }

    let source_name = src_root
        .canonical
        .file_name()
        .map(|n| sanitize_display_text(&n.to_string_lossy()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Folder".to_string());
    let source_display = env.abbreviate_path(&src_root.canonical);
    let excluded_total = stream_state.exclusions.total();

    let mf_tmp_c = b"manifest.v1.banyux.tmp\0";
    let mf_final_c = b"manifest.v1.banyux\0";

    let mut committed_snapshot_id: Option<String> = None;
    let mut commit_err: Option<String> = None;

    for seq in 1..=9999u32 {
        let candidate_id = format!("banyux-backup-{ts_slug}-{seq:04}");
        let Ok(candidate_c) = CString::new(candidate_id.as_bytes()) else {
            break;
        };

        // Fast-skip existing snapshot names before writing manifest
        if fstatat_nofollow(dst_root.fd.0, &candidate_c).is_ok() {
            continue;
        }

        let manifest = BackupManifest {
            snapshot_id: candidate_id.clone(),
            created_unix_secs: now_secs,
            created_display: ts_display.clone(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            source_name: source_name.clone(),
            source_display: source_display.clone(),
            consistency: stream_state.consistency,
            dir_count: stream_state.dirs_copied,
            file_count: stream_state.files_copied,
            total_bytes: stream_state.bytes_copied,
            excluded_count: excluded_total,
            entries: stream_state.entries.clone(),
        };

        let raw_mf_fd = unsafe {
            libc::openat(
                staging_fd.0,
                mf_tmp_c.as_ptr().cast::<libc::c_char>(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw_mf_fd < 0 {
            let err = std::io::Error::last_os_error();
            commit_err = Some(format!("Failed creating temporary manifest file: {err}"));
            break;
        }
        let mf_fd = OwnedFileFd(raw_mf_fd);
        if let Err(e) = write_manifest_v1(&manifest, &mf_fd) {
            commit_err = Some(format!("Failed writing backup manifest: {e}"));
            break;
        }
        if unsafe { libc::fsync(mf_fd.0) } != 0 {
            let err = std::io::Error::last_os_error();
            commit_err = Some(format!("Failed syncing backup manifest to disk: {err}"));
            break;
        }
        best_effort_fchmod(mf_fd.0, 0o644);
        drop(mf_fd);

        if unsafe {
            libc::renameat(
                staging_fd.0,
                mf_tmp_c.as_ptr().cast::<libc::c_char>(),
                staging_fd.0,
                mf_final_c.as_ptr().cast::<libc::c_char>(),
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            commit_err = Some(format!("Failed finalizing manifest.v1.banyux: {err}"));
            break;
        }

        best_effort_fchmod(staging_fd.0, 0o755);
        best_effort_fsync_dir(staging_fd.0);

        // Atomic finalization point (ignores cancel so outcome matches disk truth)
        match commit_dir_noreplace(dst_root.fd.0, &staging_c, &candidate_c) {
            Ok(()) => {
                best_effort_fsync_dir(dst_root.fd.0);
                committed_snapshot_id = Some(candidate_id);
                break;
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                best_effort_fchmod(staging_fd.0, 0o700);
                continue;
            }
            Err(e) => {
                commit_err = Some(format!(
                    "Failed committing staged backup into destination: {e}"
                ));
                break;
            }
        }
    }

    drop(staging_fd);

    let Some(final_id) = committed_snapshot_id else {
        cleanup_staging_dir(&dst_root.fd, &staging_c);
        let msg = commit_err
            .unwrap_or_else(|| "Failed allocating unique snapshot ID in destination.".to_string());
        let mut errs = stream_state.warnings_and_errors;
        errs.insert(0, msg.clone());
        return BackupRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: None,
            bundle_path: None,
            consistency: stream_state.consistency,
            dirs_copied: 0,
            files_copied: 0,
            bytes_copied: 0,
            exclusions: stream_state.exclusions,
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg,
            warnings_and_errors: errs,
        };
    };

    let bundle_path = dst_root.canonical.join(&final_id);
    let has_warnings = stream_state.consistency == SnapshotConsistency::UncertainModified
        || stream_state.exclusions.total() > 0;
    let status = if has_warnings {
        BackupOpStatus::CompletedWithWarnings
    } else {
        BackupOpStatus::Completed
    };

    let summary_message = if has_warnings {
        format!(
            "Created snapshot '{final_id}' ({} file(s), {} B; {}, {}).",
            stream_state.files_copied,
            stream_state.bytes_copied,
            stream_state.consistency.label(),
            stream_state.exclusions.summary_line()
        )
    } else {
        format!(
            "Created verified snapshot '{final_id}' ({} file(s), {} dir(s), {} B).",
            stream_state.files_copied, stream_state.dirs_copied, stream_state.bytes_copied
        )
    };

    BackupRunOutcome {
        status,
        snapshot_id: Some(final_id),
        bundle_path: Some(bundle_path),
        consistency: stream_state.consistency,
        dirs_copied: stream_state.dirs_copied,
        files_copied: stream_state.files_copied,
        bytes_copied: stream_state.bytes_copied,
        exclusions: stream_state.exclusions,
        failed_items: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        summary_message,
        warnings_and_errors: stream_state.warnings_and_errors,
    }
}

fn inspect_bundle_header_for_listing(
    dest_fd: &OwnedDirFd,
    dest_canonical: &Path,
    dest_dev: u64,
    c_name: &CStr,
    env: &BackupEnvConfig,
) -> Option<BackupSnapshotSummary> {
    let name_bytes = c_name.to_bytes();
    if name_bytes.starts_with(b".banyux-staging-") || name_bytes.starts_with(b".banyux-restore-") {
        return None;
    }

    let st = fstatat_nofollow(dest_fd.0, c_name).ok()?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return None;
    }
    let os_name = OsStr::from_bytes(name_bytes);
    let bundle_path = dest_canonical.join(os_name);
    #[allow(clippy::unnecessary_cast)]
    let b_dev = effective_dev(&bundle_path, st.st_dev as u64, &env.dev_overrides);
    if b_dev != dest_dev {
        return None;
    }

    let raw_b_fd = unsafe {
        libc::openat(
            dest_fd.0,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_b_fd < 0 {
        return None;
    }
    let b_fd = OwnedDirFd(raw_b_fd);

    let mf_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"manifest.v1.banyux\0") };
    let mf_tmp_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"manifest.v1.banyux.tmp\0") };
    let has_mf = fstatat_nofollow(b_fd.0, mf_c).is_ok();
    let has_mf_tmp = fstatat_nofollow(b_fd.0, mf_tmp_c).is_ok();
    let starts_with_prefix = name_bytes.starts_with(b"banyux-backup-");

    // Ignore unrelated user folders (e.g. `VacationPhotos/`) in the destination directory!
    if !starts_with_prefix && !has_mf && !has_mf_tmp {
        return None;
    }

    let folder_label = sanitize_display_text(&os_name.to_string_lossy());
    #[allow(clippy::unnecessary_cast)]
    let fallback_secs = st.st_mtime as i64;
    let (_, fallback_display) = format_timestamp_pair(fallback_secs);

    let raw_mf_fd = unsafe {
        libc::openat(
            b_fd.0,
            mf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_mf_fd < 0 {
        let err = std::io::Error::last_os_error();
        let (integrity, note) = if err.raw_os_error() == Some(libc::ENOENT) {
            (
                IntegrityStatus::Incomplete,
                "Incomplete bundle: manifest.v1.banyux is missing.".to_string(),
            )
        } else {
            (
                IntegrityStatus::Failed,
                format!("Cannot open manifest.v1.banyux: {err}"),
            )
        };
        return Some(BackupSnapshotSummary {
            snapshot_id: folder_label,
            bundle_path,
            created_unix_secs: fallback_secs,
            created_display: fallback_display,
            source_name: "Unknown".to_string(),
            source_display: "Unknown".to_string(),
            dir_count: 0,
            file_count: 0,
            total_bytes: 0,
            excluded_count: 0,
            consistency: SnapshotConsistency::Exact,
            integrity,
            status_note: note.clone(),
            issues: vec![note],
        });
    }
    let mf_fd = OwnedFileFd(raw_mf_fd);
    let Ok(mf_st) = fstat_fd(mf_fd.0) else {
        return None;
    };
    if (mf_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || u64::try_from(mf_st.st_size).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES
    {
        let note = "Invalid or oversized manifest.v1.banyux file.".to_string();
        return Some(BackupSnapshotSummary {
            snapshot_id: folder_label,
            bundle_path,
            created_unix_secs: fallback_secs,
            created_display: fallback_display,
            source_name: "Unknown".to_string(),
            source_display: "Unknown".to_string(),
            dir_count: 0,
            file_count: 0,
            total_bytes: 0,
            excluded_count: 0,
            consistency: SnapshotConsistency::Exact,
            integrity: IntegrityStatus::Failed,
            status_note: note.clone(),
            issues: vec![note],
        });
    }

    match parse_and_validate_manifest_reader(&mf_fd) {
        Ok(mf) => {
            if starts_with_prefix && mf.snapshot_id.as_bytes() != name_bytes {
                let note = format!(
                    "Bundle directory name '{}' does not match sealed snapshot_id '{}'.",
                    folder_label, mf.snapshot_id
                );
                return Some(BackupSnapshotSummary {
                    snapshot_id: folder_label,
                    bundle_path,
                    created_unix_secs: mf.created_unix_secs,
                    created_display: mf.created_display,
                    source_name: mf.source_name,
                    source_display: mf.source_display,
                    dir_count: mf.dir_count,
                    file_count: mf.file_count,
                    total_bytes: mf.total_bytes,
                    excluded_count: mf.excluded_count,
                    consistency: mf.consistency,
                    integrity: IntegrityStatus::Failed,
                    status_note: note.clone(),
                    issues: vec![note],
                });
            }
            Some(BackupSnapshotSummary {
                snapshot_id: mf.snapshot_id,
                bundle_path,
                created_unix_secs: mf.created_unix_secs,
                created_display: mf.created_display,
                source_name: mf.source_name,
                source_display: mf.source_display,
                dir_count: mf.dir_count,
                file_count: mf.file_count,
                total_bytes: mf.total_bytes,
                excluded_count: mf.excluded_count,
                consistency: mf.consistency,
                integrity: IntegrityStatus::Unchecked,
                status_note:
                    "Manifest SHA-256 seal valid; click Verify Integrity to check all payload files."
                        .to_string(),
                issues: Vec::new(),
            })
        }
        Err(err) => {
            let integrity = match &err {
                ManifestError::UnsupportedVersion(_) => IntegrityStatus::Unsupported,
                ManifestError::Incomplete(_) => IntegrityStatus::Incomplete,
                _ => IntegrityStatus::Failed,
            };
            let note = err.to_string();
            Some(BackupSnapshotSummary {
                snapshot_id: folder_label,
                bundle_path,
                created_unix_secs: fallback_secs,
                created_display: fallback_display,
                source_name: "Unknown".to_string(),
                source_display: "Unknown".to_string(),
                dir_count: 0,
                file_count: 0,
                total_bytes: 0,
                excluded_count: 0,
                consistency: SnapshotConsistency::Exact,
                integrity,
                status_note: note.clone(),
                issues: vec![note],
            })
        }
    }
}

pub fn list_destination_backups(
    dest_parent: &Path,
    env: &BackupEnvConfig,
) -> Result<(u64, Vec<BackupSnapshotSummary>), String> {
    let dst_root = open_validated_root(dest_parent, RootRole::DestinationRead, env)?;
    let avail = fstatvfs_avail_bytes(dst_root.fd.0, env.avail_bytes_override);
    let entries = read_sorted_dir_entries(dst_root.fd.0).map_err(|e| {
        format!(
            "Failed reading backup destination '{}': {e}",
            env.abbreviate_path(&dst_root.canonical)
        )
    })?;

    let mut snapshots = Vec::new();
    for c_name in entries {
        if let Some(summary) = inspect_bundle_header_for_listing(
            &dst_root.fd,
            &dst_root.canonical,
            dst_root.dev,
            &c_name,
            env,
        ) {
            snapshots.push(summary);
        }
    }

    snapshots.sort_by(|a, b| {
        b.created_unix_secs
            .cmp(&a.created_unix_secs)
            .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
    });

    Ok((avail, snapshots))
}

fn open_rel_parent_nofollow(
    base_fd: &OwnedDirFd,
    base_dev: u64,
    rel_path: &Path,
) -> Result<(Option<OwnedDirFd>, CString), String> {
    let mut comps = rel_path.components().peekable();
    let mut cur_owned: Option<OwnedDirFd> = None;

    while let Some(comp) = comps.next() {
        let Component::Normal(part) = comp else {
            return Err("Non-normal relative path component".to_string());
        };
        let c_part = os_to_cstring(part)?;
        if comps.peek().is_none() {
            return Ok((cur_owned, c_part));
        }
        let parent_raw = cur_owned.as_ref().map(|d| d.0).unwrap_or(base_fd.0);
        let next_raw = unsafe {
            libc::openat(
                parent_raw,
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("Cannot traverse '{}': {err}", rel_path.display()));
        }
        let next_fd = OwnedDirFd(next_raw);
        let st = fstat_fd(next_fd.0).map_err(|e| format!("fstat error: {e}"))?;
        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != base_dev {
            return Err(format!(
                "Directory '{}' crosses a filesystem mount boundary",
                rel_path.display()
            ));
        }
        cur_owned = Some(next_fd);
    }

    Err("Empty relative path".to_string())
}

fn scan_unlisted_payload_entries(
    dir_fd: &OwnedDirFd,
    payload_dev: u64,
    rel_dir: &Path,
    depth: usize,
    declared_paths: &HashSet<PathBuf>,
    cancel: Option<&AtomicBool>,
    issues: &mut Vec<String>,
) {
    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false)
        || issues.len() >= MAX_DIAGNOSTIC_ISSUES
    {
        return;
    }
    if depth > MAX_BACKUP_DEPTH + 1 {
        issues.push(format!(
            "Unexpected deep directory inside payload/: '{}'",
            sanitize_display_text(&rel_dir.display().to_string())
        ));
        return;
    }

    let entries = match read_sorted_dir_entries(dir_fd.0) {
        Ok(e) => e,
        Err(err) => {
            issues.push(format!(
                "Cannot read payload directory '{}': {err}",
                sanitize_display_text(&rel_dir.display().to_string())
            ));
            return;
        }
    };

    for c_name in entries {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false)
            || issues.len() >= MAX_DIAGNOSTIC_ISSUES
        {
            return;
        }
        let os_name = OsStr::from_bytes(c_name.to_bytes());
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(os_name)
        } else {
            rel_dir.join(os_name)
        };

        let st = match fstatat_nofollow(dir_fd.0, &c_name) {
            Ok(s) => s,
            Err(e) => {
                issues.push(format!(
                    "Cannot stat payload entry '{}': {e}",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
        };

        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != payload_dev {
            issues.push(format!(
                "Unexpected mount point inside payload/: '{}'",
                sanitize_display_text(&child_rel.display().to_string())
            ));
            continue;
        }

        let fmt = st.st_mode & libc::S_IFMT;
        if fmt != libc::S_IFREG && fmt != libc::S_IFDIR {
            issues.push(format!(
                "Disallowed symlink or special file inside payload/: '{}'",
                sanitize_display_text(&child_rel.display().to_string())
            ));
            continue;
        }

        if !declared_paths.contains(&child_rel) {
            issues.push(format!(
                "Unmanifested extra entry found inside payload/: '{}'",
                sanitize_display_text(&child_rel.display().to_string())
            ));
            continue;
        }

        if fmt == libc::S_IFDIR {
            let sub_raw = unsafe {
                libc::openat(
                    dir_fd.0,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if sub_raw >= 0 {
                let sub_fd = OwnedDirFd(sub_raw);
                scan_unlisted_payload_entries(
                    &sub_fd,
                    payload_dev,
                    &child_rel,
                    depth + 1,
                    declared_paths,
                    cancel,
                    issues,
                );
            } else {
                issues.push(format!(
                    "Cannot open declared payload directory '{}'",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
            }
        }
    }
}

pub fn verify_backup_bundle(
    bundle_dir: &Path,
    _env: &BackupEnvConfig,
    cancel: Option<&AtomicBool>,
    on_progress: Option<&dyn Fn(BackupProgressInfo)>,
) -> VerificationReport {
    let started = Instant::now();
    let folder_name = bundle_dir
        .file_name()
        .map(|n| sanitize_display_text(&n.to_string_lossy()))
        .unwrap_or_else(|| "snapshot".to_string());

    if let Some(raw_name) = bundle_dir.file_name() {
        if raw_name.as_bytes().starts_with(b".banyux-staging-") {
            let msg = "Snapshot is an unfinished temporary staging directory (.banyux-staging-*)."
                .to_string();
            return VerificationReport {
                snapshot_id: folder_name,
                bundle_path: bundle_dir.to_path_buf(),
                status: IntegrityStatus::Incomplete,
                consistency: None,
                dirs_verified: 0,
                files_verified: 0,
                bytes_verified: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                issues: vec![msg],
            };
        }
    }

    let sym = match fs::symlink_metadata(bundle_dir) {
        Ok(m) => m,
        Err(e) => {
            let msg = format!(
                "Cannot inspect snapshot folder '{}': {e}",
                sanitize_display_text(&bundle_dir.display().to_string())
            );
            return VerificationReport {
                snapshot_id: folder_name,
                bundle_path: bundle_dir.to_path_buf(),
                status: IntegrityStatus::Failed,
                consistency: None,
                dirs_verified: 0,
                files_verified: 0,
                bytes_verified: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                issues: vec![msg],
            };
        }
    };
    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        let msg = "Snapshot path is a symbolic link or not a regular directory.".to_string();
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }

    let Ok(c_bundle) = os_to_cstring(bundle_dir.as_os_str()) else {
        let msg = "Invalid NUL byte in bundle path.".to_string();
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    };

    let raw_b_fd = unsafe {
        libc::open(
            c_bundle.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_b_fd < 0 {
        let err = std::io::Error::last_os_error();
        let msg = format!("Cannot open snapshot directory: {err}");
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }
    let bundle_fd = OwnedDirFd(raw_b_fd);
    let Ok(b_st) = fstat_fd(bundle_fd.0) else {
        let msg = "Cannot stat open snapshot directory.".to_string();
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    };
    #[allow(clippy::unnecessary_cast)]
    let bundle_dev = b_st.st_dev as u64;

    let mf_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"manifest.v1.banyux\0") };
    let raw_mf_fd = unsafe {
        libc::openat(
            bundle_fd.0,
            mf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_mf_fd < 0 {
        let err = std::io::Error::last_os_error();
        let (status, msg) = if err.raw_os_error() == Some(libc::ENOENT) {
            (
                IntegrityStatus::Incomplete,
                "Incomplete backup: manifest.v1.banyux is missing.".to_string(),
            )
        } else {
            (
                IntegrityStatus::Failed,
                format!("Cannot open manifest.v1.banyux: {err}"),
            )
        };
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }
    let mf_fd = OwnedFileFd(raw_mf_fd);
    let Ok(mf_st) = fstat_fd(mf_fd.0) else {
        let msg = "Cannot stat manifest.v1.banyux.".to_string();
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    };
    if (mf_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || u64::try_from(mf_st.st_size).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES
    {
        let msg = "manifest.v1.banyux is not a regular file or exceeds 64 MiB.".to_string();
        return VerificationReport {
            snapshot_id: folder_name,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: None,
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }

    let manifest = match parse_and_validate_manifest_reader(&mf_fd) {
        Ok(m) => m,
        Err(err) => {
            let status = match &err {
                ManifestError::UnsupportedVersion(_) => IntegrityStatus::Unsupported,
                ManifestError::Incomplete(_) => IntegrityStatus::Incomplete,
                _ => IntegrityStatus::Failed,
            };
            let msg = err.to_string();
            return VerificationReport {
                snapshot_id: folder_name,
                bundle_path: bundle_dir.to_path_buf(),
                status,
                consistency: None,
                dirs_verified: 0,
                files_verified: 0,
                bytes_verified: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                issues: vec![msg],
            };
        }
    };
    drop(mf_fd);

    if let Some(raw_name) = bundle_dir.file_name() {
        if raw_name.as_bytes().starts_with(b"banyux-backup-")
            && raw_name.as_bytes() != manifest.snapshot_id.as_bytes()
        {
            let msg = format!(
                "Snapshot folder '{}' does not match sealed manifest snapshot_id '{}'.",
                folder_name, manifest.snapshot_id
            );
            return VerificationReport {
                snapshot_id: manifest.snapshot_id,
                bundle_path: bundle_dir.to_path_buf(),
                status: IntegrityStatus::Failed,
                consistency: Some(manifest.consistency),
                dirs_verified: 0,
                files_verified: 0,
                bytes_verified: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                issues: vec![msg],
            };
        }
    }

    let payload_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"payload\0") };
    let raw_p_fd = unsafe {
        libc::openat(
            bundle_fd.0,
            payload_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_p_fd < 0 {
        let err = std::io::Error::last_os_error();
        let msg = format!("Missing or invalid payload/ directory: {err}");
        return VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: Some(manifest.consistency),
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }
    let payload_fd = OwnedDirFd(raw_p_fd);
    let Ok(p_st) = fstat_fd(payload_fd.0) else {
        let msg = "Cannot stat payload/ directory.".to_string();
        return VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: Some(manifest.consistency),
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    };
    #[allow(clippy::unnecessary_cast)]
    if (p_st.st_dev as u64) != bundle_dev {
        let msg = "payload/ crosses a filesystem mount boundary.".to_string();
        return VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: Some(manifest.consistency),
            dirs_verified: 0,
            files_verified: 0,
            bytes_verified: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            issues: vec![msg],
        };
    }

    let mut declared_paths: HashSet<PathBuf> = HashSet::with_capacity(manifest.entries.len());
    let mut issues: Vec<String> = Vec::new();
    let mut dirs_verified = 0u64;
    let mut files_verified = 0u64;
    let mut bytes_verified = 0u64;
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let mut last_emit = Instant::now();

    for entry in &manifest.entries {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            return VerificationReport {
                snapshot_id: manifest.snapshot_id,
                bundle_path: bundle_dir.to_path_buf(),
                status: IntegrityStatus::Unchecked,
                consistency: Some(manifest.consistency),
                dirs_verified,
                files_verified,
                bytes_verified,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: "Integrity verification cancelled.".to_string(),
                issues,
            };
        }

        declared_paths.insert(entry.rel_path.clone());
        let (parent_holder, leaf_c) =
            match open_rel_parent_nofollow(&payload_fd, bundle_dev, &entry.rel_path) {
                Ok(pair) => pair,
                Err(msg) => {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(msg);
                    }
                    continue;
                }
            };
        let parent_raw = parent_holder.as_ref().map(|d| d.0).unwrap_or(payload_fd.0);

        match &entry.kind {
            ManifestEntryKind::Directory => match fstatat_nofollow(parent_raw, &leaf_c) {
                Ok(st) => {
                    #[allow(clippy::unnecessary_cast)]
                    let dev_ok = (st.st_dev as u64) == bundle_dev;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || !dev_ok {
                        if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                            issues.push(format!(
                                "Declared directory '{}' is not a valid directory in payload/",
                                sanitize_display_text(&entry.rel_path.display().to_string())
                            ));
                        }
                    } else {
                        dirs_verified += 1;
                    }
                }
                Err(e) => {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Missing declared directory '{}': {e}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                }
            },
            ManifestEntryKind::RegularFile { size, sha256, .. } => {
                let Ok(pre_st) = fstatat_nofollow(parent_raw, &leaf_c) else {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Missing declared file '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                };
                if (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Declared file '{}' is not a regular file (symlink or special file)",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                }

                let raw_f = unsafe {
                    libc::openat(
                        parent_raw,
                        leaf_c.as_ptr(),
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw_f < 0 {
                    let err = std::io::Error::last_os_error();
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Cannot open payload file '{}': {err}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                }
                let f_fd = OwnedFileFd(raw_f);
                let Ok(f_st) = fstat_fd(f_fd.0) else {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Cannot stat payload file '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                };
                #[allow(clippy::unnecessary_cast)]
                if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (f_st.st_dev as u64) != bundle_dev
                {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Payload file '{}' failed regular-file or mount verification",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                }
                let cur_fl = unsafe { libc::fcntl(f_fd.0, libc::F_GETFL) };
                if cur_fl >= 0 {
                    let _ =
                        unsafe { libc::fcntl(f_fd.0, libc::F_SETFL, cur_fl & !libc::O_NONBLOCK) };
                }

                let actual_stat_size = u64::try_from(f_st.st_size).unwrap_or(u64::MAX);
                if actual_stat_size != *size {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Size mismatch on '{}': expected {} B, found {} B",
                            sanitize_display_text(&entry.rel_path.display().to_string()),
                            size,
                            actual_stat_size
                        ));
                    }
                    continue;
                }

                let mut hasher = Sha256::new();
                let mut read_total = 0u64;
                let mut read_failed = false;
                loop {
                    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                        return VerificationReport {
                            snapshot_id: manifest.snapshot_id,
                            bundle_path: bundle_dir.to_path_buf(),
                            status: IntegrityStatus::Unchecked,
                            consistency: Some(manifest.consistency),
                            dirs_verified,
                            files_verified,
                            bytes_verified,
                            duration_ms: started.elapsed().as_millis() as u64,
                            summary_message: "Integrity verification cancelled.".to_string(),
                            issues,
                        };
                    }
                    match read_fd_retry(f_fd.0, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            read_total = read_total.saturating_add(n as u64);
                            if let Some(cb) = on_progress {
                                if last_emit.elapsed().as_millis() >= 80 {
                                    last_emit = Instant::now();
                                    cb(BackupProgressInfo {
                                        phase: BackupProgressPhase::Verifying,
                                        files_done: files_verified,
                                        files_total: Some(manifest.file_count),
                                        bytes_done: bytes_verified.saturating_add(read_total),
                                        bytes_total: Some(manifest.total_bytes),
                                        current_item: sanitize_display_text(
                                            &entry.rel_path.display().to_string(),
                                        ),
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            read_failed = true;
                            if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                                issues.push(format!(
                                    "I/O error reading '{}': {e}",
                                    sanitize_display_text(&entry.rel_path.display().to_string())
                                ));
                            }
                            break;
                        }
                    }
                }
                if read_failed {
                    continue;
                }
                if read_total != *size {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "Byte-count mismatch reading '{}': expected {} B, read {} B",
                            sanitize_display_text(&entry.rel_path.display().to_string()),
                            size,
                            read_total
                        ));
                    }
                    continue;
                }
                let digest = hasher.finalize();
                if &digest != sha256 {
                    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
                        issues.push(format!(
                            "SHA-256 checksum mismatch on '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ));
                    }
                    continue;
                }

                files_verified += 1;
                bytes_verified = bytes_verified.saturating_add(read_total);
            }
        }
    }

    scan_unlisted_payload_entries(
        &payload_fd,
        bundle_dev,
        Path::new(""),
        0,
        &declared_paths,
        cancel,
        &mut issues,
    );

    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Unchecked,
            consistency: Some(manifest.consistency),
            dirs_verified,
            files_verified,
            bytes_verified,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: "Integrity verification cancelled.".to_string(),
            issues,
        };
    }

    if issues.is_empty()
        && dirs_verified == manifest.dir_count
        && files_verified == manifest.file_count
        && bytes_verified == manifest.total_bytes
    {
        let summary_message = format!(
            "Verified '{}': all {} file(s), {} dir(s), and {} B match sealed SHA-256 digests ({}).",
            manifest.snapshot_id,
            files_verified,
            dirs_verified,
            bytes_verified,
            manifest.consistency.label()
        );
        VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Verified,
            consistency: Some(manifest.consistency),
            dirs_verified,
            files_verified,
            bytes_verified,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message,
            issues,
        }
    } else {
        let first_issue = issues
            .first()
            .cloned()
            .unwrap_or_else(|| "Payload counts did not match manifest totals.".to_string());
        let summary_message = format!(
            "Verification failed on '{}' ({} issue(s)): {first_issue}",
            manifest.snapshot_id,
            issues.len().max(1)
        );
        VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: Some(manifest.consistency),
            dirs_verified,
            files_verified,
            bytes_verified,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message,
            issues,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glib_sha256_hex(data: &[u8]) -> String {
        let mut cs = gtk4::glib::Checksum::new(gtk4::glib::ChecksumType::Sha256)
            .expect("glib SHA-256 available");
        cs.update(data);
        cs.string().expect("hex digest").to_string()
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors_padding_boundaries_and_glib_checksum() {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for &(msg, expected_hex) in vectors {
            let mut h = Sha256::new();
            h.update(msg);
            assert_eq!(h.finalize_hex(), expected_hex);
            assert_eq!(expected_hex, glib_sha256_hex(msg));
        }

        // Exact padding boundaries: 55, 56, 63, 64, 65, 119, 120, 128 bytes
        for len in [
            0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 4099,
        ] {
            let buf: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            let mut h = Sha256::new();
            for chunk in buf.chunks(7) {
                h.update(chunk);
            }
            assert_eq!(
                h.finalize_hex(),
                glib_sha256_hex(&buf),
                "SHA-256 mismatch at boundary length {len}"
            );
        }

        // NIST 1,000,000 'a' vector streamed in 1,000 chunks of 1,000 bytes
        let mut million = Sha256::new();
        let chunk_a = [b'a'; 1000];
        for _ in 0..1000 {
            million.update(&chunk_a);
        }
        assert_eq!(
            million.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn manifest_rel_path_encoding_is_canonical_lossless_and_rejects_traversal_and_smuggled_slashes()
    {
        let tricky_valid: &[PathBuf] = &[
            PathBuf::from("notes/my report 2026.pdf"),
            PathBuf::from("data/100% legit/tab\there/newline\ninjected\rname.txt"),
            PathBuf::from("unicode/dokumen_penting_日本語.md"),
            PathBuf::from(OsStr::from_bytes(b"raw_bytes/non_utf8_\xff\xfe.bin")),
        ];

        for orig in tricky_valid {
            let enc = encode_manifest_rel_path(orig).expect("must encode tricky relative path");
            assert!(
                !enc.contains('\n') && !enc.contains('\r') && !enc.contains('\t'),
                "encoded path must never contain raw line/column delimiters: {enc:?}"
            );
            let dec = decode_manifest_rel_path(&enc).expect("must decode back cleanly");
            assert_eq!(&dec, orig);
        }

        let invalid_encoded = [
            "",
            "/",
            "/etc/passwd",
            "trailing/",
            "empty//segment",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a/..",
            "back\\slash",
            "smuggled%2Fslash",
            "smuggled%2fslash",
            "%2E%2E/escape",
            "null%00byte",
            "noncanonical_%41",
            ".banyux-staging-123/file",
            "%2Ebanyux-staging-123/file",
            "sub/.banyux-restore-1.tmp",
        ];
        for bad in invalid_encoded {
            assert!(
                decode_manifest_rel_path(bad).is_err(),
                "must reject unsafe or non-canonical encoded path: {bad:?}"
            );
        }
    }

    #[test]
    fn manifest_v1_roundtrips_and_rejects_spoofing_tampering_oom_lines_unsafe_modes_and_collisions()
    {
        let mut h_file = Sha256::new();
        h_file.update(b"hello world");
        let file_sha = h_file.finalize();

        let valid = BackupManifest {
            snapshot_id: "banyux-backup-20261204-043000-0001".to_string(),
            created_unix_secs: 1_796_333_400,
            created_display: "2026-12-04 04:30:00".to_string(),
            app_version: "0.1.0".to_string(),
            source_name: "Documents".to_string(),
            source_display: "~/Documents".to_string(),
            consistency: SnapshotConsistency::Exact,
            dir_count: 1,
            file_count: 1,
            total_bytes: 11,
            excluded_count: 2,
            entries: vec![
                ManifestEntry {
                    rel_path: PathBuf::from("docs"),
                    mode: 0o755,
                    mtime_secs: -86_400,
                    kind: ManifestEntryKind::Directory,
                },
                ManifestEntry {
                    rel_path: PathBuf::from("docs/readme\ninject.txt"),
                    mode: 0o644,
                    mtime_secs: 1_796_333_000,
                    kind: ManifestEntryKind::RegularFile {
                        size: 11,
                        sha256: file_sha,
                        consistency: FileConsistency::Exact,
                    },
                },
            ],
        };

        let raw = serialize_manifest_v1(&valid).expect("serialize valid manifest");
        let parsed = parse_and_validate_manifest_reader(raw.as_slice())
            .expect("parse valid self-sealed manifest");
        assert_eq!(parsed, valid);

        // 1. Tamper 1 byte in body -> ChecksumMismatch
        let mut tampered = raw.clone();
        if let Some(pos) = tampered.windows(4).position(|w| w == b"0644") {
            tampered[pos + 3] = b'0';
        }
        assert_eq!(
            parse_and_validate_manifest_reader(tampered.as_slice()),
            Err(ManifestError::ChecksumMismatch)
        );

        // 2. Unknown schema version V2 -> UnsupportedVersion
        let v2 = b"BANYUX-BACKUP-MANIFEST-V2\nsnapshot_id\tbanyux-backup-20261204-000000-0001\n";
        assert!(matches!(
            parse_and_validate_manifest_reader(&v2[..]),
            Err(ManifestError::UnsupportedVersion(_))
        ));

        // 3. Truncated manifest (missing footer seal) -> Incomplete
        let truncated = &raw[..raw.len() - 30];
        assert!(matches!(
            parse_and_validate_manifest_reader(truncated),
            Err(ManifestError::Incomplete(_))
        ));

        // 4. Single-line OOM attack (> MAX_MANIFEST_LINE_BYTES without '\n') -> Malformed
        let oom_line = vec![b'A'; MAX_MANIFEST_LINE_BYTES + 1024];
        assert!(matches!(
            parse_and_validate_manifest_reader(oom_line.as_slice()),
            Err(ManifestError::Malformed(_))
        ));

        // 5. Unsafe snapshot_id (`x/../../evil`) -> UnsafePath
        let mut bad_id = valid.clone();
        bad_id.snapshot_id = "banyux-backup-../../evil".to_string();
        assert!(serialize_manifest_v1(&bad_id).is_err());

        // 6. Unicode Bidi override in header (`\u{202E}`) -> Malformed
        let mut bidi_hdr = valid.clone();
        bidi_hdr.source_name = "Docs\u{202E}txt.exe".to_string();
        assert!(serialize_manifest_v1(&bidi_hdr).is_err());

        // 7. Unsafe setuid/setgid/sticky mode (`0o4755`) -> UnsafeMode
        let mut bad_mode = valid.clone();
        bad_mode.entries[1].mode = 0o4755;
        assert_eq!(
            serialize_manifest_v1(&bad_mode),
            Err(ManifestError::UnsafeMode(0o4755))
        );

        // 8. Missing parent directory `D docs` before `F docs/readme...` -> rejected!
        let mut missing_parent = valid.clone();
        missing_parent.dir_count = 0;
        missing_parent.entries.remove(0);
        assert!(serialize_manifest_v1(&missing_parent).is_err());

        // 9. Duplicate path -> DuplicatePath
        let mut dup = valid.clone();
        dup.file_count = 2;
        dup.total_bytes = 22;
        dup.entries.push(dup.entries[1].clone());
        assert!(matches!(
            serialize_manifest_v1(&dup),
            Err(ManifestError::DuplicatePath(_))
        ));

        // 10. Header `consistency == Exact` when an entry is `ModifiedDuringRead` -> InconsistentTotals
        let mut inconsistent_mod = valid.clone();
        inconsistent_mod.entries[1].kind = ManifestEntryKind::RegularFile {
            size: 11,
            sha256: file_sha,
            consistency: FileConsistency::ModifiedDuringRead,
        };
        assert!(matches!(
            serialize_manifest_v1(&inconsistent_mod),
            Err(ManifestError::InconsistentTotals(_))
        ));

        // 11. File-vs-directory collision (`F docs` followed by `D docs/sub`) -> Malformed
        let mut file_as_parent = valid.clone();
        file_as_parent.dir_count = 1;
        file_as_parent.file_count = 1;
        file_as_parent.total_bytes = 11;
        file_as_parent.entries = vec![
            ManifestEntry {
                rel_path: PathBuf::from("docs"),
                mode: 0o644,
                mtime_secs: 1_796_333_000,
                kind: ManifestEntryKind::RegularFile {
                    size: 11,
                    sha256: file_sha,
                    consistency: FileConsistency::Exact,
                },
            },
            ManifestEntry {
                rel_path: PathBuf::from("docs/sub"),
                mode: 0o755,
                mtime_secs: 1_796_333_000,
                kind: ManifestEntryKind::Directory,
            },
        ];
        assert!(serialize_manifest_v1(&file_as_parent).is_err());

        // 12. u64::MAX byte sum overflow -> InconsistentTotals
        let mut overflow = valid.clone();
        overflow.file_count = 2;
        overflow.total_bytes = u64::MAX;
        overflow.entries = vec![
            ManifestEntry {
                rel_path: PathBuf::from("a.bin"),
                mode: 0o644,
                mtime_secs: 1_796_333_000,
                kind: ManifestEntryKind::RegularFile {
                    size: u64::MAX,
                    sha256: file_sha,
                    consistency: FileConsistency::Exact,
                },
            },
            ManifestEntry {
                rel_path: PathBuf::from("b.bin"),
                mode: 0o644,
                mtime_secs: 1_796_333_000,
                kind: ManifestEntryKind::RegularFile {
                    size: 1,
                    sha256: file_sha,
                    consistency: FileConsistency::Exact,
                },
            },
        ];
        assert!(matches!(
            serialize_manifest_v1(&overflow),
            Err(ManifestError::InconsistentTotals(_))
        ));
    }

    struct TempSandbox {
        root: PathBuf,
    }

    impl TempSandbox {
        fn new(prefix: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let root = std::env::temp_dir().join(format!("banyux_br_test_{prefix}_{pid}_{n}"));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create temp test sandbox");
            Self { root }
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            // Restore owner permissions on any 0o000/0o555 test directories before cleanup
            fn restore_perms(p: &Path) {
                if let Ok(sym) = std::fs::symlink_metadata(p) {
                    if sym.file_type().is_dir() && !sym.file_type().is_symlink() {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
                        if let Ok(rd) = std::fs::read_dir(p) {
                            for ent in rd.flatten() {
                                restore_perms(&ent.path());
                            }
                        }
                    }
                }
            }
            restore_perms(&self.root);
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn test_env(sandbox_home: &Path) -> BackupEnvConfig {
        let mut env = BackupEnvConfig::live_default();
        env.home_dir = Some(sandbox_home.to_path_buf());
        env.mounts_file = sandbox_home.join("fake_mounts");
        let _ = std::fs::write(&env.mounts_file, "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n");
        env
    }

    #[test]
    fn root_and_overlap_guards_reject_forbidden_roots_parent_symlink_escapes_and_nested_destinations(
    ) {
        let sb = TempSandbox::new("guards");
        let home = sb.root.join("home_user");
        let src = home.join("Documents");
        let dst = sb.root.join("usb_drive/Backups");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();

        let env = test_env(&home);

        // Valid pair succeeds
        assert!(
            validate_source_and_destination(&src, &dst, &env).is_ok(),
            "valid independent source and destination should pass"
        );

        // Forbidden roots
        for bad_src in [
            Path::new("/"),
            Path::new("/etc"),
            Path::new("/proc"),
            Path::new("/usr"),
            Path::new("/var"),
        ] {
            assert!(
                validate_source_and_destination(bad_src, &dst, &env).is_err(),
                "must reject forbidden source {bad_src:?}"
            );
        }
        for bad_dst in [
            Path::new("/"),
            Path::new("/home"),
            Path::new("/media"),
            Path::new("/mnt"),
            Path::new("/etc"),
        ] {
            assert!(
                validate_source_and_destination(&src, bad_dst, &env).is_err(),
                "must reject forbidden destination {bad_dst:?}"
            );
        }

        // Intermediate parent-symlink escape (`sb/p -> /` then `sb/p/etc` as source!)
        let parent_link = sb.root.join("p");
        std::os::unix::fs::symlink("/", &parent_link).unwrap();
        let escaped_etc = parent_link.join("etc");
        assert!(
            validate_source_and_destination(&escaped_etc, &dst, &env).is_err(),
            "must reject intermediate parent-symlink escape to /etc"
        );

        // Symlinked leaf source or destination
        let src_link = sb.root.join("src_link");
        std::os::unix::fs::symlink(&src, &src_link).unwrap();
        assert!(validate_source_and_destination(&src_link, &dst, &env).is_err());

        let dst_link = sb.root.join("dst_link");
        std::os::unix::fs::symlink(&dst, &dst_link).unwrap();
        assert!(validate_source_and_destination(&src, &dst_link, &env).is_err());

        // Identical and nested overlaps (including via intermediate symlink!)
        assert!(validate_source_and_destination(&src, &src, &env).is_err());
        let nested_dst = src.join("sub_backups");
        std::fs::create_dir_all(&nested_dst).unwrap();
        assert!(validate_source_and_destination(&src, &nested_dst, &env).is_err());
        assert!(validate_source_and_destination(&nested_dst, &src, &env).is_err());

        let via_parent_link_dst = sb.root.join("via_src");
        std::os::unix::fs::symlink(&src, &via_parent_link_dst).unwrap();
        assert!(
            validate_source_and_destination(&src, &via_parent_link_dst.join("sub_backups"), &env)
                .is_err(),
            "must reject nested destination reached through parent symlink"
        );
    }

    #[test]
    fn source_preview_counts_entries_and_excludes_symlinks_fifos_mounts_unreadable_dirs_and_fat32_hazards(
    ) {
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt;

        let sb = TempSandbox::new("preview");
        let home = sb.root.join("home_user");
        let src = home.join("Workspace");
        let dst = sb.root.join("Backups");
        let external = sb.root.join("external_secret");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::create_dir_all(&external).unwrap();
        std::fs::write(external.join("secret.txt"), b"top-secret").unwrap();

        std::fs::write(src.join("a.txt"), b"hello").unwrap(); // 5 B
        std::fs::write(src.join("sub/colon:bad.txt"), vec![b'x'; 100]).unwrap(); // 100 B, FAT32-incompatible ':'
                                                                                 // Hardlink to a.txt: preview must count logical st_size per directory entry (no dedup!)
        std::fs::hard_link(src.join("a.txt"), src.join("a_hardlink.txt")).unwrap(); // +5 B = 110 B

        // Symlink to external secret (must be skipped & external file untouched)
        std::os::unix::fs::symlink(external.join("secret.txt"), src.join("ext_link")).unwrap();

        // FIFO named pipe (must be skipped without blocking openat!)
        let fifo_path = src.join("named.fifo");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

        // Simulated cross-device mount subdir
        let mnt_sub = src.join("mounted_drive");
        std::fs::create_dir_all(&mnt_sub).unwrap();
        std::fs::write(mnt_sub.join("ignored.bin"), vec![0u8; 4096]).unwrap();

        // Unreadable 0o000 directory (if running non-root)
        let locked_dir = src.join("locked");
        std::fs::create_dir_all(&locked_dir).unwrap();
        std::fs::write(locked_dir.join("hidden.txt"), b"locked").unwrap();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let mut env = test_env(&home);
        let canonical_mnt = std::fs::canonicalize(&mnt_sub).unwrap();
        env.dev_overrides.insert(canonical_mnt, 999_999_999);
        env.dest_fs_magic_override = Some(MSDOS_SUPER_MAGIC);
        env.avail_bytes_override = Some(512 * 1024 * 1024);

        let preview = preview_backup_source(&src, &dst, &env, None, None)
            .expect("preview should succeed")
            .expect("not cancelled");

        assert_eq!(preview.dir_count, 1, "only 'sub' is included");
        assert_eq!(
            preview.file_count, 3,
            "a.txt + a_hardlink.txt + sub/colon:bad.txt"
        );
        assert_eq!(preview.total_bytes, 110);
        assert_eq!(preview.exclusions.symlinks_skipped, 1);
        assert_eq!(preview.exclusions.special_files_skipped, 1);
        assert_eq!(preview.exclusions.cross_mount_skipped, 1);
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(preview.exclusions.permission_denied, 1);
        }
        assert!(preview.has_sufficient_space);
        assert!(
            preview.has_fs_incompatibility && !preview.compatibility_warnings.is_empty(),
            "FAT32 destination must flag ':' character in sub/colon:bad.txt"
        );

        // Cancellation returns Ok(None) cleanly
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            preview_backup_source(&src, &dst, &env, Some(&cancelled), None).unwrap(),
            None
        );
    }

    #[test]
    fn atomic_staged_backup_streams_readonly_dirs_flags_mid_read_mutation_cleans_staging_and_retries_collisions(
    ) {
        use std::os::unix::fs::PermissionsExt;

        let sb = TempSandbox::new("backup_exec");
        let home = sb.root.join("home_user");
        let src = home.join("Projects");
        let dst = sb.root.join("BackupVault");
        std::fs::create_dir_all(src.join("readonly_dir")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        // Unrelated user folder in destination must be ignored by list_destination_backups!
        std::fs::create_dir_all(dst.join("VacationPhotos")).unwrap();

        std::fs::write(src.join("readonly_dir/pinned.txt"), b"immutable-doc").unwrap();
        std::fs::set_permissions(
            src.join("readonly_dir"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        let growing_path = src.join("growing.log");
        std::fs::write(&growing_path, vec![b'A'; 80_000]).unwrap();

        // 1. Simulated ENOSPC mid-backup must clean up `.banyux-staging-*` and leave 0 backups
        let mut enospc_env = test_env(&home);
        enospc_env.now_unix_secs = Some(1_796_333_400);
        enospc_env.max_write_bytes_for_test = Some(32_768);
        let failed_run = execute_backup(&src, &dst, &enospc_env, None, None);
        assert_eq!(failed_run.status, BackupOpStatus::Failed);
        assert!(failed_run.bundle_path.is_none());
        let (_, listed_after_fail) = list_destination_backups(&dst, &enospc_env).unwrap();
        assert!(
            listed_after_fail.is_empty(),
            "no partial backup may be listed"
        );
        for ent in std::fs::read_dir(&dst).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".banyux-staging-"),
                "staging dir must be cleaned on ENOSPC: {name}"
            );
        }

        // 2. Backup with mid-read mutation hook on `growing.log`:
        //    must record exact `bytes_copied` in manifest, flag UncertainModified & CompletedWithWarnings,
        //    and pass standalone verify_backup_bundle!
        let mut mut_env = test_env(&home);
        mut_env.now_unix_secs = Some(1_796_333_400);
        let gp_clone = growing_path.clone();
        mut_env.mid_read_hook = Some(Arc::new(move |rel| {
            if rel == Path::new("growing.log") {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&gp_clone)
                    .unwrap();
                f.write_all(b"APPENDED_DURING_READ").unwrap();
            }
        }));

        let first_run = execute_backup(&src, &dst, &mut_env, None, None);
        assert_eq!(first_run.status, BackupOpStatus::CompletedWithWarnings);
        assert_eq!(
            first_run.consistency,
            SnapshotConsistency::UncertainModified
        );
        assert_eq!(first_run.files_copied, 2);
        let first_bundle = first_run.bundle_path.clone().expect("bundle path");

        let v_first = verify_backup_bundle(&first_bundle, &mut_env, None, None);
        assert_eq!(
            v_first.status,
            IntegrityStatus::Verified,
            "mid-backup mutated file must still have self-consistent bytes_copied & SHA-256: {:?}",
            v_first.issues
        );
        assert_eq!(
            v_first.consistency,
            Some(SnapshotConsistency::UncertainModified)
        );

        // 3. Second backup at the EXACT same `now_unix_secs` must NOT overwrite `first_bundle`;
        //    it must increment `seq4` (`-0001` -> `-0002`) via RENAME_NOREPLACE!
        let mut clean_env = test_env(&home);
        clean_env.now_unix_secs = Some(1_796_333_400);
        let second_run = execute_backup(&src, &dst, &clean_env, None, None);
        assert_eq!(second_run.status, BackupOpStatus::Completed);
        assert_eq!(second_run.consistency, SnapshotConsistency::Exact);
        let second_bundle = second_run.bundle_path.clone().expect("second bundle");
        assert_ne!(first_bundle, second_bundle);
        assert!(first_bundle.exists() && second_bundle.exists());

        let (_, listed) = list_destination_backups(&dst, &clean_env).unwrap();
        assert_eq!(
            listed.len(),
            2,
            "only the 2 BANYUX bundles should be listed (VacationPhotos ignored)"
        );
    }

    #[test]
    fn verify_backup_bundle_classifies_verified_incomplete_unsupported_corrupt_and_unlisted_payload_entries(
    ) {
        use std::ffi::CString;

        let sb = TempSandbox::new("verify");
        let home = sb.root.join("home_user");
        let src = home.join("Notes");
        let dst = sb.root.join("Vault");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("nested/note.md"), b"integrity check payload").unwrap();

        let env = test_env(&home);
        let run = execute_backup(&src, &dst, &env, None, None);
        assert_eq!(run.status, BackupOpStatus::Completed);
        let bundle = run.bundle_path.unwrap();

        // 1. Intact -> Verified
        let ok_rep = verify_backup_bundle(&bundle, &env, None, None);
        assert_eq!(ok_rep.status, IntegrityStatus::Verified);
        assert_eq!(ok_rep.files_verified, 1);

        // 2. Staging directory -> Incomplete
        let staging_dir = dst.join(".banyux-staging-20261204-043000-999-1");
        std::fs::create_dir_all(staging_dir.join("payload")).unwrap();
        assert_eq!(
            verify_backup_bundle(&staging_dir, &env, None, None).status,
            IntegrityStatus::Incomplete
        );

        // 3. Extra unlisted file injected into `payload/` -> Failed
        let rogue_file = bundle.join("payload/rogue_injected.sh");
        std::fs::write(&rogue_file, b"echo pwn").unwrap();
        let rogue_rep = verify_backup_bundle(&bundle, &env, None, None);
        assert_eq!(rogue_rep.status, IntegrityStatus::Failed);
        std::fs::remove_file(&rogue_file).unwrap();

        // 4. Symlink or FIFO injected into `payload/` -> Failed
        let rogue_fifo = bundle.join("payload/rogue.fifo");
        let fifo_c = CString::new(rogue_fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert_eq!(
            verify_backup_bundle(&bundle, &env, None, None).status,
            IntegrityStatus::Failed
        );
        std::fs::remove_file(&rogue_fifo).unwrap();

        // 5. 1-byte corruption in `payload/nested/note.md` (same size!) -> Failed (SHA-256 mismatch)
        let payload_note = bundle.join("payload/nested/note.md");
        let mut bytes = std::fs::read(&payload_note).unwrap();
        bytes[0] ^= 0x01;
        std::fs::write(&payload_note, &bytes).unwrap();
        assert_eq!(
            verify_backup_bundle(&bundle, &env, None, None).status,
            IntegrityStatus::Failed
        );

        // 6. Unknown V2 manifest -> Unsupported
        let v2_bundle = dst.join("banyux-backup-20261204-050000-0001");
        std::fs::create_dir_all(v2_bundle.join("payload")).unwrap();
        std::fs::write(
            v2_bundle.join(MANIFEST_FILENAME),
            b"BANYUX-BACKUP-MANIFEST-V2\nsnapshot_id\tbanyux-backup-20261204-050000-0001\n",
        )
        .unwrap();
        assert_eq!(
            verify_backup_bundle(&v2_bundle, &env, None, None).status,
            IntegrityStatus::Unsupported
        );

        // 7. Missing manifest -> Incomplete
        let missing_mf = dst.join("banyux-backup-20261204-050100-0001");
        std::fs::create_dir_all(missing_mf.join("payload")).unwrap();
        assert_eq!(
            verify_backup_bundle(&missing_mf, &env, None, None).status,
            IntegrityStatus::Incomplete
        );
    }
}
