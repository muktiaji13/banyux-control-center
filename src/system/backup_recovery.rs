// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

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
}
