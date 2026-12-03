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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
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

fn truncate_header_utf8(raw: &str, max_bytes: usize) -> String {
    let cleaned = sanitize_display_text(raw);
    if cleaned.is_empty() {
        return "Folder".to_string();
    }
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let ellipsis = "…";
    let budget = max_bytes.saturating_sub(ellipsis.len());
    let mut end = 0usize;
    for (idx, ch) in cleaned.char_indices() {
        if idx + ch.len_utf8() > budget {
            break;
        }
        end = idx + ch.len_utf8();
    }
    format!("{}{ellipsis}", &cleaned[..end])
}

fn encode_utf8_chunk(s: &str, out: &mut String) {
    for ch in s.chars() {
        if ch.is_control() || ch == '%' || ch == '/' || ch == '\\' || is_bidi_override_char(ch) {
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
    // Allow MAX_BACKUP_DEPTH (32) nested directories plus 1 leaf file inside depth-32 directory
    let max_components = MAX_BACKUP_DEPTH + 1;

    for comp in path.components() {
        let Component::Normal(part) = comp else {
            return Err(ManifestError::UnsafePath(
                "Non-normal path component".to_string(),
            ));
        };
        let bytes = part.as_bytes();
        validate_raw_segment_bytes(bytes)?;
        depth += 1;
        if depth > max_components {
            return Err(ManifestError::UnsafePath(format!(
                "Path exceeds maximum component depth {max_components}"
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

    let max_components = MAX_BACKUP_DEPTH + 1;
    for seg_str in encoded.split('/') {
        if seg_str.is_empty() {
            return Err(ManifestError::UnsafePath("Empty path segment".to_string()));
        }
        depth += 1;
        if depth > max_components {
            return Err(ManifestError::UnsafePath(format!(
                "Path exceeds maximum component depth {max_components}"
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

fn passwd_home_dir_for_euid() -> Option<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let mut pwd = MaybeUninit::<libc::passwd>::zeroed();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        let pwd_ref = unsafe { &*result };
        if !pwd_ref.pw_dir.is_null() {
            let bytes = unsafe { CStr::from_ptr(pwd_ref.pw_dir) }.to_bytes();
            let p = PathBuf::from(OsStr::from_bytes(bytes));
            if p.is_absolute() && p != Path::new("/") {
                return Some(p);
            }
        }
    }
    None
}

fn clean_abs_env_var(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from).filter(|p| {
        p.is_absolute()
            && p != Path::new("/")
            && !p
                .components()
                .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    })
}

#[derive(Clone)]
pub struct BackupEnvConfig {
    pub home_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub mounts_file: PathBuf,
    pub forbidden_roots: Vec<PathBuf>,
    pub bare_mount_parents: Vec<PathBuf>,
    pub dev_overrides: HashMap<PathBuf, u64>,
    pub avail_bytes_override: Option<u64>,
    pub dest_fs_magic_override: Option<i64>,
    pub max_write_bytes_for_test: Option<u64>,
    pub fail_restore_syncfs_for_test: bool,
    pub now_unix_secs: Option<i64>,
    pub mid_read_hook: Option<MidReadHook>,
}

impl std::fmt::Debug for BackupEnvConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupEnvConfig")
            .field("home_dir", &self.home_dir)
            .field("xdg_config_home", &self.xdg_config_home)
            .field("xdg_data_home", &self.xdg_data_home)
            .field("mounts_file", &self.mounts_file)
            .field("forbidden_roots", &self.forbidden_roots)
            .field("bare_mount_parents", &self.bare_mount_parents)
            .field("dev_overrides", &self.dev_overrides)
            .field("avail_bytes_override", &self.avail_bytes_override)
            .field("dest_fs_magic_override", &self.dest_fs_magic_override)
            .field("max_write_bytes_for_test", &self.max_write_bytes_for_test)
            .field(
                "fail_restore_syncfs_for_test",
                &self.fail_restore_syncfs_for_test,
            )
            .field("now_unix_secs", &self.now_unix_secs)
            .field("has_mid_read_hook", &self.mid_read_hook.is_some())
            .finish()
    }
}

impl BackupEnvConfig {
    pub fn live_default() -> Self {
        let home_dir = clean_abs_env_var("HOME").or_else(passwd_home_dir_for_euid);
        let xdg_config_home = clean_abs_env_var("XDG_CONFIG_HOME");
        let xdg_data_home = clean_abs_env_var("XDG_DATA_HOME");
        Self {
            home_dir,
            xdg_config_home,
            xdg_data_home,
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
            fail_restore_syncfs_for_test: false,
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
    pub total_issue_count: u64,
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

    if path.starts_with("/media") && path.components().count() == 3 {
        let mount_points = parse_mount_points(&env.mounts_file);
        if !mount_points.contains(path) {
            return Err(format!(
                "Blocked by safety policy: '{}' is a mount parent container; select a mounted drive or subfolder inside it.",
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
            if matches!(
                role,
                RootRole::DestinationWrite | RootRole::DestinationRead | RootRole::RestoreTarget
            ) && b.starts_with(b"banyux-backup-")
            {
                return Err(
                    "Blocked by safety policy: cannot write or restore inside an existing 'banyux-backup-*' snapshot bundle."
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
    let canon_sym = fs::symlink_metadata(&canonical).map_err(|e| {
        format!(
            "Cannot verify canonical directory '{}': {e}",
            sanitize_display_text(&canonical.display().to_string())
        )
    })?;
    if raw_st_dev != sym.dev()
        || st_ino != sym.ino()
        || raw_st_dev != canon_sym.dev()
        || st_ino != canon_sym.ino()
    {
        return Err(format!(
            "Blocked by safety policy: directory identity changed on '{}'.",
            sanitize_display_text(&canonical.display().to_string())
        ));
    }
    if let Ok(fd_kernel_path) = fs::read_link(format!("/proc/self/fd/{}", fd.0)) {
        check_role_forbidden_prefixes(&fd_kernel_path, role, env)?;
        if fd_kernel_path != canonical {
            return Err(format!(
                "Blocked by safety policy: parent path symlink changed while opening '{}'.",
                sanitize_display_text(&canonical.display().to_string())
            ));
        }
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
            if let Err(e) = encode_manifest_rel_path(&child_rel) {
                st.exclusions.reserved_skipped += 1;
                st.push_diag(format!(
                    "Skipped '{}': {e}",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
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
    }

    let raw_source_name = src_root
        .canonical
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Folder".to_string());
    let source_name = truncate_header_utf8(&raw_source_name, MAX_HEADER_VALUE_BYTES);
    let source_display = truncate_header_utf8(
        &env.abbreviate_path(&src_root.canonical),
        MAX_HEADER_VALUE_BYTES,
    );
    let excluded_total = stream_state.exclusions.total();

    let mf_tmp_c = b"manifest.v1.banyux.tmp\0";
    let mf_final_c = b"manifest.v1.banyux\0";

    let mut committed_snapshot_id: Option<String> = None;
    let mut commit_err: Option<String> = None;
    let mut manifest = BackupManifest {
        snapshot_id: String::new(),
        created_unix_secs: now_secs,
        created_display: ts_display,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        source_name,
        source_display,
        consistency: stream_state.consistency,
        dir_count: stream_state.dirs_copied,
        file_count: stream_state.files_copied,
        total_bytes: stream_state.bytes_copied,
        excluded_count: excluded_total,
        entries: std::mem::take(&mut stream_state.entries),
    };

    for seq in 1..=9999u32 {
        let candidate_id = format!("banyux-backup-{ts_slug}-{seq:04}");
        let Ok(candidate_c) = CString::new(candidate_id.as_bytes()) else {
            break;
        };

        // Fast-skip existing snapshot names before writing manifest
        if fstatat_nofollow(dst_root.fd.0, &candidate_c).is_ok() {
            continue;
        }

        manifest.snapshot_id = candidate_id.clone();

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
            "Created sealed snapshot '{final_id}' ({} file(s), {} dir(s), {} B).",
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
            if mf.snapshot_id.as_bytes() != name_bytes {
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

pub fn count_orphan_staging_dirs(dest_parent: &Path, env: &BackupEnvConfig) -> u64 {
    let Ok(dst_root) = open_validated_root(dest_parent, RootRole::DestinationRead, env) else {
        return 0;
    };
    let Ok(entries) = read_sorted_dir_entries(dst_root.fd.0) else {
        return 0;
    };
    let mut count = 0u64;
    for c_name in entries {
        if c_name.to_bytes().starts_with(b".banyux-staging-") {
            if let Ok(st) = fstatat_nofollow(dst_root.fd.0, &c_name) {
                if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    count += 1;
                }
            }
        }
    }
    count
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

fn push_bounded_issue(issues: &mut Vec<String>, total_issue_count: &mut u64, msg: String) {
    *total_issue_count = total_issue_count.saturating_add(1);
    if issues.len() < MAX_DIAGNOSTIC_ISSUES {
        issues.push(msg);
    }
}

fn early_verify_report(
    snapshot_id: String,
    bundle_dir: &Path,
    status: IntegrityStatus,
    consistency: Option<SnapshotConsistency>,
    started: Instant,
    msg: String,
) -> VerificationReport {
    VerificationReport {
        snapshot_id,
        bundle_path: bundle_dir.to_path_buf(),
        status,
        consistency,
        dirs_verified: 0,
        files_verified: 0,
        bytes_verified: 0,
        total_issue_count: 1,
        duration_ms: started.elapsed().as_millis() as u64,
        summary_message: msg.clone(),
        issues: vec![msg],
    }
}

struct IssueSink<'a> {
    issues: &'a mut Vec<String>,
    total: &'a mut u64,
}

impl IssueSink<'_> {
    fn push(&mut self, msg: String) {
        push_bounded_issue(self.issues, self.total, msg);
    }
}

fn scan_unlisted_payload_entries(
    dir_fd: &OwnedDirFd,
    payload_dev: u64,
    rel_dir: &Path,
    depth: usize,
    declared_paths: &HashSet<PathBuf>,
    cancel: Option<&AtomicBool>,
    sink: &mut IssueSink<'_>,
) {
    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) || *sink.total >= 100_000 {
        return;
    }
    if depth > MAX_BACKUP_DEPTH + 1 {
        sink.push(format!(
            "Unexpected deep directory inside payload/: '{}'",
            sanitize_display_text(&rel_dir.display().to_string())
        ));
        return;
    }

    let entries = match read_sorted_dir_entries(dir_fd.0) {
        Ok(e) => e,
        Err(err) => {
            sink.push(format!(
                "Cannot read payload directory '{}': {err}",
                sanitize_display_text(&rel_dir.display().to_string())
            ));
            return;
        }
    };

    for c_name in entries {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) || *sink.total >= 100_000 {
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
                sink.push(format!(
                    "Cannot stat payload entry '{}': {e}",
                    sanitize_display_text(&child_rel.display().to_string())
                ));
                continue;
            }
        };

        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != payload_dev {
            sink.push(format!(
                "Unexpected mount point inside payload/: '{}'",
                sanitize_display_text(&child_rel.display().to_string())
            ));
            continue;
        }

        let fmt = st.st_mode & libc::S_IFMT;
        if fmt != libc::S_IFREG && fmt != libc::S_IFDIR {
            sink.push(format!(
                "Disallowed symlink or special file inside payload/: '{}'",
                sanitize_display_text(&child_rel.display().to_string())
            ));
            continue;
        }

        if !declared_paths.contains(&child_rel) {
            sink.push(format!(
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
                    sink,
                );
            } else {
                sink.push(format!(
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
            return early_verify_report(
                folder_name,
                bundle_dir,
                IntegrityStatus::Incomplete,
                None,
                started,
                "Snapshot is an unfinished temporary staging directory (.banyux-staging-*)."
                    .to_string(),
            );
        }
    }

    let sym = match fs::symlink_metadata(bundle_dir) {
        Ok(m) => m,
        Err(e) => {
            return early_verify_report(
                folder_name,
                bundle_dir,
                IntegrityStatus::Failed,
                None,
                started,
                format!(
                    "Cannot inspect snapshot folder '{}': {e}",
                    sanitize_display_text(&bundle_dir.display().to_string())
                ),
            );
        }
    };
    if sym.file_type().is_symlink() || !sym.file_type().is_dir() {
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            "Snapshot path is a symbolic link or not a regular directory.".to_string(),
        );
    }

    let Ok(c_bundle) = os_to_cstring(bundle_dir.as_os_str()) else {
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            "Invalid NUL byte in bundle path.".to_string(),
        );
    };

    let raw_b_fd = unsafe {
        libc::open(
            c_bundle.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_b_fd < 0 {
        let err = std::io::Error::last_os_error();
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            format!("Cannot open snapshot directory: {err}"),
        );
    }
    let bundle_fd = OwnedDirFd(raw_b_fd);
    let Ok(b_st) = fstat_fd(bundle_fd.0) else {
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            "Cannot stat open snapshot directory.".to_string(),
        );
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
        return early_verify_report(folder_name, bundle_dir, status, None, started, msg);
    }
    let mf_fd = OwnedFileFd(raw_mf_fd);
    let Ok(mf_st) = fstat_fd(mf_fd.0) else {
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            "Cannot stat manifest.v1.banyux.".to_string(),
        );
    };
    if (mf_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || u64::try_from(mf_st.st_size).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES
    {
        return early_verify_report(
            folder_name,
            bundle_dir,
            IntegrityStatus::Failed,
            None,
            started,
            "manifest.v1.banyux is not a regular file or exceeds 64 MiB.".to_string(),
        );
    }

    let manifest = match parse_and_validate_manifest_reader(&mf_fd) {
        Ok(m) => m,
        Err(err) => {
            let status = match &err {
                ManifestError::UnsupportedVersion(_) => IntegrityStatus::Unsupported,
                ManifestError::Incomplete(_) => IntegrityStatus::Incomplete,
                _ => IntegrityStatus::Failed,
            };
            return early_verify_report(
                folder_name,
                bundle_dir,
                status,
                None,
                started,
                err.to_string(),
            );
        }
    };
    drop(mf_fd);

    let name_matches = bundle_dir
        .file_name()
        .map(|raw| raw.as_bytes() == manifest.snapshot_id.as_bytes())
        .unwrap_or(false);
    if !name_matches {
        let msg = format!(
            "Snapshot folder '{}' does not match sealed manifest snapshot_id '{}'.",
            folder_name, manifest.snapshot_id
        );
        return early_verify_report(
            manifest.snapshot_id,
            bundle_dir,
            IntegrityStatus::Failed,
            Some(manifest.consistency),
            started,
            msg,
        );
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
        return early_verify_report(
            manifest.snapshot_id,
            bundle_dir,
            IntegrityStatus::Failed,
            Some(manifest.consistency),
            started,
            format!("Missing or invalid payload/ directory: {err}"),
        );
    }
    let payload_fd = OwnedDirFd(raw_p_fd);
    let Ok(p_st) = fstat_fd(payload_fd.0) else {
        return early_verify_report(
            manifest.snapshot_id,
            bundle_dir,
            IntegrityStatus::Failed,
            Some(manifest.consistency),
            started,
            "Cannot stat payload/ directory.".to_string(),
        );
    };
    #[allow(clippy::unnecessary_cast)]
    if (p_st.st_dev as u64) != bundle_dev {
        return early_verify_report(
            manifest.snapshot_id,
            bundle_dir,
            IntegrityStatus::Failed,
            Some(manifest.consistency),
            started,
            "payload/ crosses a filesystem mount boundary.".to_string(),
        );
    }

    let mut declared_paths: HashSet<PathBuf> = HashSet::with_capacity(manifest.entries.len());
    let mut issues: Vec<String> = Vec::new();
    let mut total_issue_count = 0u64;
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
                total_issue_count,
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
                    push_bounded_issue(&mut issues, &mut total_issue_count, msg);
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
                        push_bounded_issue(
                            &mut issues,
                            &mut total_issue_count,
                            format!(
                                "Declared directory '{}' is not a valid directory in payload/",
                                sanitize_display_text(&entry.rel_path.display().to_string())
                            ),
                        );
                    } else {
                        dirs_verified += 1;
                    }
                }
                Err(e) => {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Missing declared directory '{}': {e}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                }
            },
            ManifestEntryKind::RegularFile { size, sha256, .. } => {
                let Ok(pre_st) = fstatat_nofollow(parent_raw, &leaf_c) else {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Missing declared file '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                };
                if (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Declared file '{}' is not a regular file (symlink or special file)",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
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
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Cannot open payload file '{}': {err}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }
                let f_fd = OwnedFileFd(raw_f);
                let Ok(f_st) = fstat_fd(f_fd.0) else {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Cannot stat payload file '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                };
                #[allow(clippy::unnecessary_cast)]
                if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (f_st.st_dev as u64) != bundle_dev
                {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Payload file '{}' failed regular-file or mount verification",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }
                let cur_fl = unsafe { libc::fcntl(f_fd.0, libc::F_GETFL) };
                if cur_fl >= 0 {
                    let _ =
                        unsafe { libc::fcntl(f_fd.0, libc::F_SETFL, cur_fl & !libc::O_NONBLOCK) };
                }

                let actual_stat_size = u64::try_from(f_st.st_size).unwrap_or(u64::MAX);
                if actual_stat_size != *size {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Size mismatch on '{}': expected {} B, found {} B",
                            sanitize_display_text(&entry.rel_path.display().to_string()),
                            size,
                            actual_stat_size
                        ),
                    );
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
                            total_issue_count,
                            duration_ms: started.elapsed().as_millis() as u64,
                            summary_message: "Integrity verification cancelled.".to_string(),
                            issues,
                        };
                    }
                    match read_fd_retry(f_fd.0, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let next_total = read_total.saturating_add(n as u64);
                            if next_total > *size {
                                read_failed = true;
                                push_bounded_issue(
                                    &mut issues,
                                    &mut total_issue_count,
                                    format!(
                                        "Payload file '{}' grew past sealed manifest size ({} B) during verification",
                                        sanitize_display_text(&entry.rel_path.display().to_string()),
                                        size
                                    ),
                                );
                                break;
                            }
                            hasher.update(&buf[..n]);
                            read_total = next_total;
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
                            push_bounded_issue(
                                &mut issues,
                                &mut total_issue_count,
                                format!(
                                    "I/O error reading '{}': {e}",
                                    sanitize_display_text(&entry.rel_path.display().to_string())
                                ),
                            );
                            break;
                        }
                    }
                }
                if read_failed {
                    continue;
                }
                if read_total != *size {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "Byte-count mismatch reading '{}': expected {} B, read {} B",
                            sanitize_display_text(&entry.rel_path.display().to_string()),
                            size,
                            read_total
                        ),
                    );
                    continue;
                }
                let digest = hasher.finalize();
                if &digest != sha256 {
                    push_bounded_issue(
                        &mut issues,
                        &mut total_issue_count,
                        format!(
                            "SHA-256 checksum mismatch on '{}'",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }

                files_verified += 1;
                bytes_verified = bytes_verified.saturating_add(read_total);
            }
        }
    }

    let mut sink = IssueSink {
        issues: &mut issues,
        total: &mut total_issue_count,
    };
    scan_unlisted_payload_entries(
        &payload_fd,
        bundle_dev,
        Path::new(""),
        0,
        &declared_paths,
        cancel,
        &mut sink,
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
            total_issue_count,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: "Integrity verification cancelled.".to_string(),
            issues,
        };
    }

    if total_issue_count == 0
        && issues.is_empty()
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
            total_issue_count: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message,
            issues,
        }
    } else {
        let effective_total = total_issue_count.max(issues.len() as u64).max(1);
        let first_issue = issues
            .first()
            .cloned()
            .unwrap_or_else(|| "Payload counts did not match manifest totals.".to_string());
        let summary_message = format!(
            "Verification failed on '{}' ({} issue(s)): {first_issue}",
            manifest.snapshot_id, effective_total
        );
        VerificationReport {
            snapshot_id: manifest.snapshot_id,
            bundle_path: bundle_dir.to_path_buf(),
            status: IntegrityStatus::Failed,
            consistency: Some(manifest.consistency),
            dirs_verified,
            files_verified,
            bytes_verified,
            total_issue_count: effective_total,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message,
            issues,
        }
    }
}

pub const MAX_HISTORY_RECORDS: usize = 30;
pub const MAX_CONFLICT_PREVIEW_ITEMS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreConflictPolicy {
    SkipExisting,
    RestoreOnlyMissing,
    RestoreIntoNewDirectory,
}

impl RestoreConflictPolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::SkipExisting => "Skip existing files",
            Self::RestoreOnlyMissing => "Restore only missing files",
            Self::RestoreIntoNewDirectory => "Restore into a new directory",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::SkipExisting => {
                "Restores missing files into the target folder and skips any conflicting files with a warning summary."
            }
            Self::RestoreOnlyMissing => {
                "Restores only files absent from the target folder while keeping all existing files untouched."
            }
            Self::RestoreIntoNewDirectory => {
                "Creates a dedicated 'restored-<snapshot_id>' subfolder inside the target directory with zero file conflicts."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreConflictItem {
    pub rel_display: String,
    pub bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePreview {
    pub snapshot_id: String,
    pub bundle_canonical: PathBuf,
    pub target_canonical: PathBuf,
    pub target_display: String,
    pub new_subfolder_name: String,
    pub consistency: SnapshotConsistency,
    pub total_dirs: u64,
    pub total_files: u64,
    pub missing_dirs: u64,
    pub existing_dirs: u64,
    pub missing_files: u64,
    pub existing_file_conflicts: u64,
    pub type_collisions: u64,
    pub bytes_needed_for_missing: u64,
    pub bytes_needed_full: u64,
    pub target_avail_bytes: u64,
    pub has_space_for_missing: bool,
    pub has_space_for_new_dir: bool,
    pub allow_in_place_policies: bool,
    pub in_place_policy_reason: Option<String>,
    pub conflict_preview: Vec<RestoreConflictItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRunOutcome {
    pub status: BackupOpStatus,
    pub snapshot_id: String,
    pub effective_target_path: Option<PathBuf>,
    pub policy: RestoreConflictPolicy,
    pub dirs_restored: u64,
    pub files_restored: u64,
    pub bytes_restored: u64,
    pub files_skipped_conflict: u64,
    pub failed_items: u64,
    pub duration_ms: u64,
    pub summary_message: String,
    pub skipped_paths: Vec<String>,
    pub warnings_and_errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    Backup,
    Verify,
    Restore,
}

impl OperationKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Backup => "Backup",
            Self::Verify => "Verify",
            Self::Restore => "Restore",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupHistoryRecord {
    pub timestamp_hms: String,
    pub kind: OperationKind,
    pub status: BackupOpStatus,
    pub snapshot_id: String,
    pub target_display: String,
    pub items_succeeded: u64,
    pub items_skipped: u64,
    pub items_failed: u64,
    pub bytes_processed: u64,
    pub duration_ms: u64,
    pub summary_message: String,
    pub diagnostics: Vec<String>,
}

pub fn push_history_record(history: &mut Vec<BackupHistoryRecord>, record: BackupHistoryRecord) {
    history.insert(0, record);
    if history.len() > MAX_HISTORY_RECORDS {
        history.truncate(MAX_HISTORY_RECORDS);
    }
}

#[derive(Debug, Clone)]
pub struct BackupJobCompletion {
    pub epoch: u64,
    pub history: BackupHistoryRecord,
    pub backup: Option<BackupRunOutcome>,
    pub verify: Option<VerificationReport>,
    pub restore: Option<RestoreRunOutcome>,
}

#[derive(Debug, Clone)]
pub enum BackupWorkerEvent {
    DestinationListed {
        epoch: u64,
        dest_path: PathBuf,
        avail_bytes: u64,
        orphan_staging_count: u64,
        result: Result<Vec<BackupSnapshotSummary>, String>,
    },
    SourcePreviewReady {
        epoch: u64,
        result: Result<Option<Box<SourceBackupPreview>>, String>,
    },
    RestorePreviewReady {
        epoch: u64,
        bundle_path: PathBuf,
        target_path: PathBuf,
        result: Result<Option<Box<RestorePreview>>, String>,
    },
    JobProgress {
        epoch: u64,
        progress: BackupProgressInfo,
    },
    JobCompleted(Box<BackupJobCompletion>),
}

fn matches_home_or_dotdir(candidate: &Path, home_base: &Path) -> bool {
    if candidate == home_base {
        return true;
    }
    if let Ok(rel) = candidate.strip_prefix(home_base) {
        if let Some(Component::Normal(first)) = rel.components().next() {
            if first.as_bytes().starts_with(b".") {
                return true;
            }
        }
    }
    false
}

fn is_in_place_restricted_home_target(
    raw_target: &Path,
    target_canonical: &Path,
    env: &BackupEnvConfig,
) -> bool {
    if let Some(home) = &env.home_dir {
        if matches_home_or_dotdir(raw_target, home)
            || matches_home_or_dotdir(target_canonical, home)
        {
            return true;
        }
        let home_canonical = fs::canonicalize(home).unwrap_or_else(|_| home.clone());
        if matches_home_or_dotdir(raw_target, &home_canonical)
            || matches_home_or_dotdir(target_canonical, &home_canonical)
        {
            return true;
        }
    }

    for xdg in [&env.xdg_config_home, &env.xdg_data_home]
        .into_iter()
        .flatten()
    {
        if raw_target == xdg
            || raw_target.starts_with(xdg)
            || target_canonical == xdg
            || target_canonical.starts_with(xdg)
        {
            return true;
        }
        let xdg_canon = fs::canonicalize(xdg).unwrap_or_else(|_| xdg.clone());
        if raw_target == xdg_canon
            || raw_target.starts_with(&xdg_canon)
            || target_canonical == xdg_canon
            || target_canonical.starts_with(&xdg_canon)
        {
            return true;
        }
    }

    false
}

fn load_validated_bundle_manifest_and_payload(
    bundle_root: &PinnedRoot,
) -> Result<(BackupManifest, OwnedDirFd), String> {
    let mf_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"manifest.v1.banyux\0") };
    let raw_mf = unsafe {
        libc::openat(
            bundle_root.fd.0,
            mf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_mf < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("Cannot open manifest.v1.banyux in snapshot: {err}"));
    }
    let mf_fd = OwnedFileFd(raw_mf);
    let mf_st = fstat_fd(mf_fd.0).map_err(|e| format!("Cannot stat manifest.v1.banyux: {e}"))?;
    if (mf_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || u64::try_from(mf_st.st_size).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES
    {
        return Err("manifest.v1.banyux is not a valid regular file.".to_string());
    }
    let manifest = parse_and_validate_manifest_reader(&mf_fd).map_err(|e| e.to_string())?;
    drop(mf_fd);

    let name_matches = bundle_root
        .canonical
        .file_name()
        .map(|raw| raw.as_bytes() == manifest.snapshot_id.as_bytes())
        .unwrap_or(false);
    if !name_matches {
        return Err(format!(
            "Snapshot folder name does not match sealed snapshot_id '{}'.",
            manifest.snapshot_id
        ));
    }

    let payload_c = unsafe { CStr::from_bytes_with_nul_unchecked(b"payload\0") };
    let raw_p = unsafe {
        libc::openat(
            bundle_root.fd.0,
            payload_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_p < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("Cannot open snapshot payload/ directory: {err}"));
    }
    let payload_fd = OwnedDirFd(raw_p);
    let p_st = fstat_fd(payload_fd.0).map_err(|e| format!("Cannot stat payload/: {e}"))?;
    #[allow(clippy::unnecessary_cast)]
    if (p_st.st_dev as u64) != bundle_root.dev {
        return Err("Snapshot payload/ crosses a filesystem mount boundary.".to_string());
    }

    Ok((manifest, payload_fd))
}

fn has_blocked_ancestor(rel_path: &Path, blocked_dirs: &HashSet<PathBuf>) -> bool {
    let mut cur = rel_path.parent();
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        if blocked_dirs.contains(p) {
            return true;
        }
        cur = p.parent();
    }
    false
}

enum TargetProbe {
    Missing,
    ExistingDir,
    ExistingRegularFile,
    TypeOrMountCollision(String),
}

fn probe_target_rel_nofollow(
    target_fd: &OwnedDirFd,
    target_canonical: &Path,
    target_dev: u64,
    mount_points: &HashSet<PathBuf>,
    env: &BackupEnvConfig,
    rel_path: &Path,
) -> TargetProbe {
    let mut comps = rel_path.components().peekable();
    let mut cur_owned: Option<OwnedDirFd> = None;
    let mut cur_abs = target_canonical.to_path_buf();

    while let Some(comp) = comps.next() {
        let Component::Normal(part) = comp else {
            return TargetProbe::TypeOrMountCollision("Invalid relative path segment".to_string());
        };
        let Ok(c_part) = os_to_cstring(part) else {
            return TargetProbe::TypeOrMountCollision("Interior NUL in path".to_string());
        };
        cur_abs.push(part);
        let parent_raw = cur_owned.as_ref().map(|d| d.0).unwrap_or(target_fd.0);
        let is_leaf = comps.peek().is_none();

        let st = match fstatat_nofollow(parent_raw, &c_part) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                return TargetProbe::Missing;
            }
            Err(e) => {
                return TargetProbe::TypeOrMountCollision(format!(
                    "Cannot inspect target path: {e}"
                ));
            }
        };

        #[allow(clippy::unnecessary_cast)]
        let step_dev = effective_dev(&cur_abs, st.st_dev as u64, &env.dev_overrides);
        let fmt = st.st_mode & libc::S_IFMT;

        if is_leaf {
            if step_dev != target_dev || mount_points.contains(&cur_abs) {
                return TargetProbe::TypeOrMountCollision(
                    "Crosses a filesystem mount boundary".to_string(),
                );
            }
            return match fmt {
                libc::S_IFDIR => TargetProbe::ExistingDir,
                libc::S_IFREG => TargetProbe::ExistingRegularFile,
                libc::S_IFLNK => TargetProbe::TypeOrMountCollision(
                    "Existing symbolic link in target".to_string(),
                ),
                _ => TargetProbe::TypeOrMountCollision(
                    "Existing special file (FIFO/socket/device) in target".to_string(),
                ),
            };
        }

        if fmt != libc::S_IFDIR || step_dev != target_dev || mount_points.contains(&cur_abs) {
            return TargetProbe::TypeOrMountCollision(
                "Parent component in target is not a same-device regular directory".to_string(),
            );
        }

        let next_raw = unsafe {
            libc::openat(
                parent_raw,
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            return TargetProbe::TypeOrMountCollision(format!(
                "Cannot traverse target directory: {err}"
            ));
        }
        cur_owned = Some(OwnedDirFd(next_raw));
    }

    TargetProbe::Missing
}

fn verify_single_normal_subfolder_name(name: &str) -> Result<CString, String> {
    let p = Path::new(name);
    let mut comps = p.components();
    let Some(Component::Normal(only)) = comps.next() else {
        return Err("Invalid generated restore subfolder name.".to_string());
    };
    if comps.next().is_some() || only.as_bytes().contains(&b'/') {
        return Err("Generated restore subfolder name contains path separators.".to_string());
    }
    os_to_cstring(only)
}

pub fn validate_restore_target(
    bundle_dir: &Path,
    target_dir: &Path,
    policy: RestoreConflictPolicy,
    env: &BackupEnvConfig,
) -> Result<(), String> {
    let bundle_root = open_validated_root(bundle_dir, RootRole::Source, env)?;
    let target_root = open_validated_root(target_dir, RootRole::RestoreTarget, env)?;
    validate_non_overlapping_roots(
        &bundle_root,
        "Backup snapshot",
        &target_root,
        "Restore target",
    )?;

    if matches!(
        policy,
        RestoreConflictPolicy::SkipExisting | RestoreConflictPolicy::RestoreOnlyMissing
    ) && is_in_place_restricted_home_target(target_dir, &target_root.canonical, env)
    {
        return Err(
            "Direct in-place restore into $HOME or hidden configuration directories ($HOME/.*) is restricted by safety policy; select 'Restore into a new directory' or choose a dedicated folder such as ~/Restored."
                .to_string(),
        );
    }

    Ok(())
}

pub fn preview_restore(
    bundle_dir: &Path,
    target_dir: &Path,
    env: &BackupEnvConfig,
    cancel: Option<&AtomicBool>,
) -> Result<Option<RestorePreview>, String> {
    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return Ok(None);
    }

    let bundle_root = open_validated_root(bundle_dir, RootRole::Source, env)?;
    let target_root = open_validated_root(target_dir, RootRole::RestoreTarget, env)?;
    validate_non_overlapping_roots(
        &bundle_root,
        "Backup snapshot",
        &target_root,
        "Restore target",
    )?;

    let (manifest, _payload_fd) = load_validated_bundle_manifest_and_payload(&bundle_root)?;
    validate_snapshot_id(&manifest.snapshot_id).map_err(|e| e.to_string())?;
    let mut new_subfolder_name = format!("restored-{}", manifest.snapshot_id);
    for attempt in 1..=99u32 {
        let cand = if attempt == 1 {
            format!("restored-{}", manifest.snapshot_id)
        } else {
            format!("restored-{}-{attempt:02}", manifest.snapshot_id)
        };
        let c_cand = verify_single_normal_subfolder_name(&cand)?;
        if let Err(e) = fstatat_nofollow(target_root.fd.0, &c_cand) {
            if e.raw_os_error() == Some(libc::ENOENT) {
                new_subfolder_name = cand;
                break;
            }
        }
    }

    let mount_points = parse_mount_points(&env.mounts_file);
    let mut blocked_dirs: HashSet<PathBuf> = HashSet::new();
    let mut missing_dirs = 0u64;
    let mut existing_dirs = 0u64;
    let mut missing_files = 0u64;
    let mut existing_file_conflicts = 0u64;
    let mut type_collisions = 0u64;
    let mut bytes_needed_for_missing = 0u64;
    let mut conflict_preview: Vec<RestoreConflictItem> = Vec::new();

    for entry in &manifest.entries {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            return Ok(None);
        }

        if has_blocked_ancestor(&entry.rel_path, &blocked_dirs) {
            type_collisions += 1;
            if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                let sz = match &entry.kind {
                    ManifestEntryKind::Directory => 0,
                    ManifestEntryKind::RegularFile { size, .. } => *size,
                };
                conflict_preview.push(RestoreConflictItem {
                    rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                    bytes: sz,
                    reason: "Blocked because parent path in target is a file, symlink, or mount"
                        .to_string(),
                });
            }
            continue;
        }

        let probe = probe_target_rel_nofollow(
            &target_root.fd,
            &target_root.canonical,
            target_root.dev,
            &mount_points,
            env,
            &entry.rel_path,
        );

        match (&entry.kind, probe) {
            (ManifestEntryKind::Directory, TargetProbe::Missing) => {
                missing_dirs += 1;
            }
            (ManifestEntryKind::Directory, TargetProbe::ExistingDir) => {
                existing_dirs += 1;
            }
            (ManifestEntryKind::Directory, TargetProbe::ExistingRegularFile) => {
                type_collisions += 1;
                blocked_dirs.insert(entry.rel_path.clone());
                if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    conflict_preview.push(RestoreConflictItem {
                        rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                        bytes: 0,
                        reason: "Existing regular file in target blocks directory creation"
                            .to_string(),
                    });
                }
            }
            (ManifestEntryKind::Directory, TargetProbe::TypeOrMountCollision(why)) => {
                type_collisions += 1;
                blocked_dirs.insert(entry.rel_path.clone());
                if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    conflict_preview.push(RestoreConflictItem {
                        rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                        bytes: 0,
                        reason: why,
                    });
                }
            }
            (ManifestEntryKind::RegularFile { size, .. }, TargetProbe::Missing) => {
                missing_files += 1;
                bytes_needed_for_missing = bytes_needed_for_missing.saturating_add(*size);
            }
            (ManifestEntryKind::RegularFile { size, .. }, TargetProbe::ExistingRegularFile) => {
                existing_file_conflicts += 1;
                if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    conflict_preview.push(RestoreConflictItem {
                        rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                        bytes: *size,
                        reason: "Existing file in target (never overwritten)".to_string(),
                    });
                }
            }
            (ManifestEntryKind::RegularFile { size, .. }, TargetProbe::ExistingDir) => {
                type_collisions += 1;
                if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    conflict_preview.push(RestoreConflictItem {
                        rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                        bytes: *size,
                        reason: "Existing directory in target collides with file path".to_string(),
                    });
                }
            }
            (
                ManifestEntryKind::RegularFile { size, .. },
                TargetProbe::TypeOrMountCollision(why),
            ) => {
                type_collisions += 1;
                if conflict_preview.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    conflict_preview.push(RestoreConflictItem {
                        rel_display: sanitize_display_text(&entry.rel_path.display().to_string()),
                        bytes: *size,
                        reason: why,
                    });
                }
            }
        }
    }

    let target_avail_bytes = fstatvfs_avail_bytes(target_root.fd.0, env.avail_bytes_override);
    let has_space_for_missing =
        target_avail_bytes >= bytes_needed_for_missing.saturating_add(MIN_FREE_HEADROOM_BYTES);
    let has_space_for_new_dir =
        target_avail_bytes >= manifest.total_bytes.saturating_add(MIN_FREE_HEADROOM_BYTES);

    let restricted_in_place =
        is_in_place_restricted_home_target(target_dir, &target_root.canonical, env);
    let in_place_policy_reason = if restricted_in_place {
        Some(
            "In-place restore directly into $HOME or hidden configuration directories ($HOME/.*) is disabled for safety; 'Restore into a new directory' remains available."
                .to_string(),
        )
    } else {
        None
    };

    Ok(Some(RestorePreview {
        snapshot_id: manifest.snapshot_id,
        bundle_canonical: bundle_root.canonical,
        target_display: env.abbreviate_path(&target_root.canonical),
        target_canonical: target_root.canonical,
        new_subfolder_name,
        consistency: manifest.consistency,
        total_dirs: manifest.dir_count,
        total_files: manifest.file_count,
        missing_dirs,
        existing_dirs,
        missing_files,
        existing_file_conflicts,
        type_collisions,
        bytes_needed_for_missing,
        bytes_needed_full: manifest.total_bytes,
        target_avail_bytes,
        has_space_for_missing,
        has_space_for_new_dir,
        allow_in_place_policies: !restricted_in_place,
        in_place_policy_reason,
        conflict_preview,
    }))
}

fn commit_file_noreplace(
    parent_fd: libc::c_int,
    tmp_c: &CStr,
    final_c: &CStr,
) -> Result<(), std::io::Error> {
    // Tier 1: atomic kernel RENAME_NOREPLACE
    let rc = unsafe {
        libc::renameat2(
            parent_fd,
            tmp_c.as_ptr(),
            parent_fd,
            final_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err1 = std::io::Error::last_os_error();
    if !matches!(
        err1.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
    ) {
        return Err(err1);
    }

    // Tier 2: atomic POSIX linkat (fails with EEXIST without replacing) + unlinkat tmp
    let link_rc =
        unsafe { libc::linkat(parent_fd, tmp_c.as_ptr(), parent_fd, final_c.as_ptr(), 0) };
    if link_rc == 0 {
        let _ = unsafe { libc::unlinkat(parent_fd, tmp_c.as_ptr(), 0) };
        return Ok(());
    }
    let err2 = std::io::Error::last_os_error();
    if !matches!(
        err2.raw_os_error(),
        Some(libc::EPERM) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) | Some(libc::EXDEV)
    ) {
        return Err(err2);
    }

    // Tier 3: non-hardlink filesystems (FAT32/exFAT/FUSE) -> fstatat(ENOENT) + renameat
    match fstatat_nofollow(parent_fd, final_c) {
        Ok(_) => Err(std::io::Error::from_raw_os_error(libc::EEXIST)),
        Err(probe_err) if probe_err.raw_os_error() == Some(libc::ENOENT) => {
            if unsafe { libc::renameat(parent_fd, tmp_c.as_ptr(), parent_fd, final_c.as_ptr()) }
                == 0
            {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        Err(probe_err) => Err(probe_err),
    }
}

fn sanitize_restored_file_mode(rel_path: &Path, raw_mode: u32) -> libc::mode_t {
    let is_desktop = rel_path
        .file_name()
        .map(|n| {
            let b = n.as_bytes();
            b.len() >= 8 && b[b.len() - 8..].eq_ignore_ascii_case(b".desktop")
        })
        .unwrap_or(false);
    let masked = if is_desktop {
        // Strip execute bits & group/world write bits on .desktop files (including non-UTF-8 names)
        (raw_mode & 0o644) | 0o600
    } else {
        // Strip setuid/setgid/sticky (`07000`) and group/world write (`00022`), ensure owner rw (`0600`)
        (raw_mode & 0o755) | 0o600
    };
    masked as libc::mode_t
}

const MAX_RESTORE_BATCH_FILES: usize = 128;

struct CreatedRestoreDir {
    rel_path: PathBuf,
    dev: u64,
    ino: u64,
    mode: u32,
    mtime_secs: i64,
}

fn finalize_created_restore_dirs(
    base_dst_fd: &OwnedDirFd,
    base_dev: u64,
    created_dirs: &[CreatedRestoreDir],
) {
    for dir in created_dirs.iter().rev() {
        let Ok((parent_holder, leaf_c)) =
            open_rel_parent_nofollow(base_dst_fd, base_dev, &dir.rel_path)
        else {
            continue;
        };
        let p_raw = parent_holder.as_ref().map(|d| d.0).unwrap_or(base_dst_fd.0);
        let dir_raw = unsafe {
            libc::openat(
                p_raw,
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_raw < 0 {
            continue;
        }
        let dfd = OwnedDirFd(dir_raw);
        let Ok(st) = fstat_fd(dfd.0) else {
            continue;
        };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != dir.dev || (st.st_ino as u64) != dir.ino {
            continue;
        }
        let safe_dir_mode = ((dir.mode & 0o755) | 0o700) as libc::mode_t;
        best_effort_fchmod(dfd.0, safe_dir_mode);
        best_effort_futimens_secs(dfd.0, dir.mtime_secs);
    }
}

struct StagedRestoreFile {
    rel_path: PathBuf,
    tmp_c: CString,
    leaf_c: CString,
    bytes: u64,
}

struct RestoreCommitCounters<'a> {
    files_restored: &'a mut u64,
    bytes_restored: &'a mut u64,
    files_skipped_conflict: &'a mut u64,
    failed_items: &'a mut u64,
    skipped_paths: &'a mut Vec<String>,
    warnings_and_errors: &'a mut Vec<String>,
}

fn unlink_staged_restore_batch(
    base_dst_fd: &OwnedDirFd,
    base_dev: u64,
    staged: &mut Vec<StagedRestoreFile>,
    staged_bytes: &mut u64,
) {
    for item in staged.drain(..) {
        if let Ok((parent_holder, _)) =
            open_rel_parent_nofollow(base_dst_fd, base_dev, &item.rel_path)
        {
            let p_raw = parent_holder.as_ref().map(|d| d.0).unwrap_or(base_dst_fd.0);
            let _ = unsafe { libc::unlinkat(p_raw, item.tmp_c.as_ptr(), 0) };
        }
    }
    *staged_bytes = 0;
}

fn flush_and_commit_restore_batch(
    base_dst_fd: &OwnedDirFd,
    base_dev: u64,
    env: &BackupEnvConfig,
    staged: &mut Vec<StagedRestoreFile>,
    staged_bytes: &mut u64,
    counters: &mut RestoreCommitCounters<'_>,
) -> bool {
    if staged.is_empty() {
        return true;
    }

    // Two-phase durability barrier (C3): flush all staged `.tmp` file contents & metadata to disk
    // BEFORE renaming any `.tmp` to its final filename, so crash or delayed-allocation ENOSPC/EIO
    // never leaves 0-byte or partial final files that block `SkipExisting`/`RestoreOnlyMissing`!
    let sync_err: Option<std::io::Error> = if env.fail_restore_syncfs_for_test {
        Some(std::io::Error::from_raw_os_error(libc::ENOSPC))
    } else if unsafe { libc::syncfs(base_dst_fd.0) } != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) {
            None
        } else {
            Some(err)
        }
    } else {
        None
    };

    if let Some(err) = sync_err {
        let batch_count = staged.len() as u64;
        unlink_staged_restore_batch(base_dst_fd, base_dev, staged, staged_bytes);
        *counters.failed_items = counters.failed_items.saturating_add(batch_count.max(1));
        if counters.warnings_and_errors.len() < MAX_DIAGNOSTIC_ISSUES {
            counters.warnings_and_errors.push(format!(
                "Filesystem writeback failed before committing restored files: {err}"
            ));
        }
        return false;
    }

    for item in staged.drain(..) {
        let (parent_holder, _) =
            match open_rel_parent_nofollow(base_dst_fd, base_dev, &item.rel_path) {
                Ok(pair) => pair,
                Err(why) => {
                    *counters.failed_items += 1;
                    if counters.warnings_and_errors.len() < MAX_DIAGNOSTIC_ISSUES {
                        counters.warnings_and_errors.push(why);
                    }
                    continue;
                }
            };
        let p_raw = parent_holder.as_ref().map(|d| d.0).unwrap_or(base_dst_fd.0);
        match commit_file_noreplace(p_raw, &item.tmp_c, &item.leaf_c) {
            Ok(()) => {
                *counters.files_restored += 1;
                *counters.bytes_restored = counters.bytes_restored.saturating_add(item.bytes);
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                let _ = unsafe { libc::unlinkat(p_raw, item.tmp_c.as_ptr(), 0) };
                *counters.files_skipped_conflict += 1;
                let disp = sanitize_display_text(&item.rel_path.display().to_string());
                if counters.skipped_paths.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                    counters.skipped_paths.push(disp);
                }
            }
            Err(e) => {
                let _ = unsafe { libc::unlinkat(p_raw, item.tmp_c.as_ptr(), 0) };
                *counters.failed_items += 1;
                if counters.warnings_and_errors.len() < MAX_DIAGNOSTIC_ISSUES {
                    counters.warnings_and_errors.push(format!(
                        "Failed committing restored file '{}': {e}",
                        sanitize_display_text(&item.rel_path.display().to_string())
                    ));
                }
            }
        }
    }
    *staged_bytes = 0;
    true
}

pub fn execute_restore(
    bundle_dir: &Path,
    target_dir: &Path,
    policy: RestoreConflictPolicy,
    env: &BackupEnvConfig,
    cancel: Option<&AtomicBool>,
    on_progress: Option<&dyn Fn(BackupProgressInfo)>,
) -> RestoreRunOutcome {
    let started = Instant::now();
    let fallback_id = bundle_dir
        .file_name()
        .map(|n| sanitize_display_text(&n.to_string_lossy()))
        .unwrap_or_else(|| "snapshot".to_string());

    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return RestoreRunOutcome {
            status: BackupOpStatus::Cancelled,
            snapshot_id: fallback_id,
            effective_target_path: None,
            policy,
            dirs_restored: 0,
            files_restored: 0,
            bytes_restored: 0,
            files_skipped_conflict: 0,
            failed_items: 0,
            duration_ms: 0,
            summary_message: "Restore cancelled before start.".to_string(),
            skipped_paths: Vec::new(),
            warnings_and_errors: Vec::new(),
        };
    }

    if let Err(msg) = validate_restore_target(bundle_dir, target_dir, policy, env) {
        return RestoreRunOutcome {
            status: BackupOpStatus::RejectedSafety,
            snapshot_id: fallback_id,
            effective_target_path: None,
            policy,
            dirs_restored: 0,
            files_restored: 0,
            bytes_restored: 0,
            files_skipped_conflict: 0,
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            skipped_paths: Vec::new(),
            warnings_and_errors: vec![msg],
        };
    }

    let preview = match preview_restore(bundle_dir, target_dir, env, cancel) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return RestoreRunOutcome {
                status: BackupOpStatus::Cancelled,
                snapshot_id: fallback_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: "Restore cancelled during pre-flight verification.".to_string(),
                skipped_paths: Vec::new(),
                warnings_and_errors: Vec::new(),
            };
        }
        Err(msg) => {
            return RestoreRunOutcome {
                status: BackupOpStatus::Failed,
                snapshot_id: fallback_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                skipped_paths: Vec::new(),
                warnings_and_errors: vec![msg],
            };
        }
    };

    let has_space = match policy {
        RestoreConflictPolicy::RestoreIntoNewDirectory => preview.has_space_for_new_dir,
        RestoreConflictPolicy::SkipExisting | RestoreConflictPolicy::RestoreOnlyMissing => {
            preview.has_space_for_missing
        }
    };
    if !has_space {
        let req = match policy {
            RestoreConflictPolicy::RestoreIntoNewDirectory => preview.bytes_needed_full,
            _ => preview.bytes_needed_for_missing,
        };
        let msg = format!(
            "Insufficient free space in target '{}' ({} B available; {} B + 64 MiB emergency headroom required).",
            preview.target_display, preview.target_avail_bytes, req
        );
        return RestoreRunOutcome {
            status: BackupOpStatus::Failed,
            snapshot_id: preview.snapshot_id,
            effective_target_path: None,
            policy,
            dirs_restored: 0,
            files_restored: 0,
            bytes_restored: 0,
            files_skipped_conflict: 0,
            failed_items: 1,
            duration_ms: started.elapsed().as_millis() as u64,
            summary_message: msg.clone(),
            skipped_paths: Vec::new(),
            warnings_and_errors: vec![msg],
        };
    }

    let bundle_root = match open_validated_root(bundle_dir, RootRole::Source, env) {
        Ok(r) => r,
        Err(msg) => {
            return RestoreRunOutcome {
                status: BackupOpStatus::RejectedSafety,
                snapshot_id: preview.snapshot_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                skipped_paths: Vec::new(),
                warnings_and_errors: vec![msg],
            };
        }
    };
    let target_root = match open_validated_root(target_dir, RootRole::RestoreTarget, env) {
        Ok(r) => r,
        Err(msg) => {
            return RestoreRunOutcome {
                status: BackupOpStatus::RejectedSafety,
                snapshot_id: preview.snapshot_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                skipped_paths: Vec::new(),
                warnings_and_errors: vec![msg],
            };
        }
    };

    let (manifest, payload_fd) = match load_validated_bundle_manifest_and_payload(&bundle_root) {
        Ok(pair) => pair,
        Err(msg) => {
            return RestoreRunOutcome {
                status: BackupOpStatus::Failed,
                snapshot_id: preview.snapshot_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                skipped_paths: Vec::new(),
                warnings_and_errors: vec![msg],
            };
        }
    };

    // Determine effective destination root directory FD
    let mut new_sub_holder: Option<OwnedDirFd> = None;
    let effective_target_path: PathBuf;
    let mount_points = parse_mount_points(&env.mounts_file);

    if policy == RestoreConflictPolicy::RestoreIntoNewDirectory {
        let mut created_sub: Option<(String, OwnedDirFd)> = None;
        for attempt in 1..=99u32 {
            let sub_name = if attempt == 1 {
                format!("restored-{}", manifest.snapshot_id)
            } else {
                format!("restored-{}-{attempt:02}", manifest.snapshot_id)
            };
            let Ok(c_sub) = verify_single_normal_subfolder_name(&sub_name) else {
                break;
            };
            if unsafe { libc::mkdirat(target_root.fd.0, c_sub.as_ptr(), 0o755) } == 0 {
                let raw_sub = unsafe {
                    libc::openat(
                        target_root.fd.0,
                        c_sub.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if raw_sub >= 0 {
                    let sfd = OwnedDirFd(raw_sub);
                    if let Ok(st) = fstat_fd(sfd.0) {
                        let sub_abs = target_root.canonical.join(&sub_name);
                        #[allow(clippy::unnecessary_cast)]
                        let s_dev = effective_dev(&sub_abs, st.st_dev as u64, &env.dev_overrides);
                        if s_dev == target_root.dev {
                            created_sub = Some((sub_name, sfd));
                        }
                    }
                }
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                break;
            }
        }
        let Some((sub_name, sfd)) = created_sub else {
            let err = std::io::Error::last_os_error();
            let msg = format!("Failed creating new restore directory inside target: {err}");
            return RestoreRunOutcome {
                status: BackupOpStatus::Failed,
                snapshot_id: manifest.snapshot_id,
                effective_target_path: None,
                policy,
                dirs_restored: 0,
                files_restored: 0,
                bytes_restored: 0,
                files_skipped_conflict: 0,
                failed_items: 1,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: msg.clone(),
                skipped_paths: Vec::new(),
                warnings_and_errors: vec![msg],
            };
        };
        effective_target_path = target_root.canonical.join(sub_name);
        new_sub_holder = Some(sfd);
    } else {
        effective_target_path = target_root.canonical.clone();
    }

    let base_dst_fd: &OwnedDirFd = new_sub_holder.as_ref().unwrap_or(&target_root.fd);

    let mut blocked_dirs: HashSet<PathBuf> = HashSet::new();
    let mut created_dirs: Vec<CreatedRestoreDir> = Vec::new();
    let mut staged_batch: Vec<StagedRestoreFile> = Vec::with_capacity(MAX_RESTORE_BATCH_FILES);
    let mut staged_batch_bytes = 0u64;
    let mut dirs_restored = 0u64;
    let mut files_restored = 0u64;
    let mut bytes_restored = 0u64;
    let mut files_skipped_conflict = 0u64;
    let mut failed_items = 0u64;
    let mut skipped_paths: Vec<String> = Vec::new();
    let mut warnings_and_errors: Vec<String> = Vec::new();
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let mut last_emit: Option<Instant> = None;
    static RESTORE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();

    let push_err = |errs: &mut Vec<String>, msg: String| {
        if errs.len() < MAX_DIAGNOSTIC_ISSUES {
            errs.push(msg);
        }
    };

    for entry in &manifest.entries {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            unlink_staged_restore_batch(
                base_dst_fd,
                target_root.dev,
                &mut staged_batch,
                &mut staged_batch_bytes,
            );
            finalize_created_restore_dirs(base_dst_fd, target_root.dev, &created_dirs);
            return RestoreRunOutcome {
                status: BackupOpStatus::Cancelled,
                snapshot_id: manifest.snapshot_id,
                effective_target_path: Some(effective_target_path),
                policy,
                dirs_restored,
                files_restored,
                bytes_restored,
                files_skipped_conflict,
                failed_items,
                duration_ms: started.elapsed().as_millis() as u64,
                summary_message: format!(
                    "Restore cancelled; {} file(s) already committed remain intact, temporary in-flight file cleaned.",
                    files_restored
                ),
                skipped_paths,
                warnings_and_errors,
            };
        }

        if has_blocked_ancestor(&entry.rel_path, &blocked_dirs) {
            failed_items += 1;
            push_err(
                &mut warnings_and_errors,
                format!(
                    "Blocked '{}': parent target path is a symlink, file, or mount collision",
                    sanitize_display_text(&entry.rel_path.display().to_string())
                ),
            );
            continue;
        }

        match &entry.kind {
            ManifestEntryKind::Directory => {
                // Traverse to parent of `entry.rel_path` in `base_dst_fd` via O_NOFOLLOW
                let mut comps = entry.rel_path.components().peekable();
                let mut cur_holder: Option<OwnedDirFd> = None;
                let mut cur_abs = effective_target_path.clone();
                let mut step_failed = false;

                while let Some(comp) = comps.next() {
                    let Component::Normal(part) = comp else {
                        step_failed = true;
                        break;
                    };
                    let Ok(c_part) = os_to_cstring(part) else {
                        step_failed = true;
                        break;
                    };
                    cur_abs.push(part);
                    let parent_raw = cur_holder.as_ref().map(|d| d.0).unwrap_or(base_dst_fd.0);
                    let is_leaf = comps.peek().is_none();

                    if is_leaf {
                        match fstatat_nofollow(parent_raw, &c_part) {
                            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                                // Keep 0o700 while populating children; final sanitized mode applied bottom-up
                                if unsafe { libc::mkdirat(parent_raw, c_part.as_ptr(), 0o700) } != 0
                                {
                                    let err = std::io::Error::last_os_error();
                                    failed_items += 1;
                                    blocked_dirs.insert(entry.rel_path.clone());
                                    push_err(
                                        &mut warnings_and_errors,
                                        format!(
                                            "Failed creating directory '{}': {err}",
                                            sanitize_display_text(
                                                &entry.rel_path.display().to_string()
                                            )
                                        ),
                                    );
                                    step_failed = true;
                                } else {
                                    dirs_restored += 1;
                                    let new_raw = unsafe {
                                        libc::openat(
                                            parent_raw,
                                            c_part.as_ptr(),
                                            libc::O_RDONLY
                                                | libc::O_NOFOLLOW
                                                | libc::O_DIRECTORY
                                                | libc::O_CLOEXEC,
                                        )
                                    };
                                    if new_raw >= 0 {
                                        let dfd = OwnedDirFd(new_raw);
                                        if let Ok(dst_st) = fstat_fd(dfd.0) {
                                            #[allow(clippy::unnecessary_cast)]
                                            created_dirs.push(CreatedRestoreDir {
                                                rel_path: entry.rel_path.clone(),
                                                dev: dst_st.st_dev as u64,
                                                ino: dst_st.st_ino as u64,
                                                mode: entry.mode,
                                                mtime_secs: entry.mtime_secs,
                                            });
                                        }
                                    }
                                }
                            }
                            Ok(st) => {
                                #[allow(clippy::unnecessary_cast)]
                                let s_dev =
                                    effective_dev(&cur_abs, st.st_dev as u64, &env.dev_overrides);
                                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                                    || s_dev != target_root.dev
                                    || mount_points.contains(&cur_abs)
                                {
                                    failed_items += 1;
                                    blocked_dirs.insert(entry.rel_path.clone());
                                    push_err(
                                        &mut warnings_and_errors,
                                        format!(
                                            "Blocked target collision at '{}': existing symlink, non-directory, or mount point",
                                            sanitize_display_text(
                                                &entry.rel_path.display().to_string()
                                            )
                                        ),
                                    );
                                    step_failed = true;
                                } else {
                                    // Also verify openat(O_NOFOLLOW | O_DIRECTORY) succeeds
                                    let chk_raw = unsafe {
                                        libc::openat(
                                            parent_raw,
                                            c_part.as_ptr(),
                                            libc::O_RDONLY
                                                | libc::O_NOFOLLOW
                                                | libc::O_DIRECTORY
                                                | libc::O_CLOEXEC,
                                        )
                                    };
                                    if chk_raw < 0 {
                                        failed_items += 1;
                                        blocked_dirs.insert(entry.rel_path.clone());
                                        push_err(
                                            &mut warnings_and_errors,
                                            format!(
                                                "Blocked directory '{}' in target (unopenable or symlink)",
                                                sanitize_display_text(
                                                    &entry.rel_path.display().to_string()
                                                )
                                            ),
                                        );
                                        step_failed = true;
                                    } else {
                                        drop(OwnedDirFd(chk_raw));
                                    }
                                }
                            }
                            Err(e) => {
                                failed_items += 1;
                                blocked_dirs.insert(entry.rel_path.clone());
                                push_err(
                                    &mut warnings_and_errors,
                                    format!(
                                        "Cannot inspect target directory '{}': {e}",
                                        sanitize_display_text(
                                            &entry.rel_path.display().to_string()
                                        )
                                    ),
                                );
                                step_failed = true;
                            }
                        }
                    } else {
                        let next_raw = unsafe {
                            libc::openat(
                                parent_raw,
                                c_part.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_NOFOLLOW
                                    | libc::O_DIRECTORY
                                    | libc::O_CLOEXEC,
                            )
                        };
                        if next_raw < 0 {
                            failed_items += 1;
                            blocked_dirs.insert(entry.rel_path.clone());
                            step_failed = true;
                            break;
                        }
                        let nfd = OwnedDirFd(next_raw);
                        let Ok(nst) = fstat_fd(nfd.0) else {
                            failed_items += 1;
                            blocked_dirs.insert(entry.rel_path.clone());
                            step_failed = true;
                            break;
                        };
                        #[allow(clippy::unnecessary_cast)]
                        let ndev = effective_dev(&cur_abs, nst.st_dev as u64, &env.dev_overrides);
                        if ndev != target_root.dev || mount_points.contains(&cur_abs) {
                            failed_items += 1;
                            blocked_dirs.insert(entry.rel_path.clone());
                            step_failed = true;
                            break;
                        }
                        cur_holder = Some(nfd);
                    }
                }
                let _ = step_failed;
            }
            ManifestEntryKind::RegularFile { size, sha256, .. } => {
                // 1. Open target parent directory via O_NOFOLLOW
                let mut comps = entry.rel_path.components().peekable();
                let mut dst_parent_holder: Option<OwnedDirFd> = None;
                let mut leaf_c_opt: Option<CString> = None;
                let mut cur_abs = effective_target_path.clone();
                let mut parent_err: Option<String> = None;

                while let Some(comp) = comps.next() {
                    let Component::Normal(part) = comp else {
                        parent_err = Some("Invalid path segment".to_string());
                        break;
                    };
                    let Ok(c_part) = os_to_cstring(part) else {
                        parent_err = Some("NUL in path segment".to_string());
                        break;
                    };
                    if comps.peek().is_none() {
                        leaf_c_opt = Some(c_part);
                        break;
                    }
                    cur_abs.push(part);
                    let p_raw = dst_parent_holder
                        .as_ref()
                        .map(|d| d.0)
                        .unwrap_or(base_dst_fd.0);
                    let next_raw = unsafe {
                        libc::openat(
                            p_raw,
                            c_part.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if next_raw < 0 {
                        let err = std::io::Error::last_os_error();
                        parent_err = Some(format!("Blocked parent directory in target: {err}"));
                        break;
                    }
                    let nfd = OwnedDirFd(next_raw);
                    let Ok(nst) = fstat_fd(nfd.0) else {
                        parent_err = Some("Cannot stat target parent directory".to_string());
                        break;
                    };
                    #[allow(clippy::unnecessary_cast)]
                    let ndev = effective_dev(&cur_abs, nst.st_dev as u64, &env.dev_overrides);
                    if ndev != target_root.dev || mount_points.contains(&cur_abs) {
                        parent_err =
                            Some("Target parent crosses filesystem mount boundary".to_string());
                        break;
                    }
                    dst_parent_holder = Some(nfd);
                }

                if let Some(why) = parent_err {
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Cannot restore '{}': {why}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }
                let Some(leaf_c) = leaf_c_opt else {
                    failed_items += 1;
                    continue;
                };
                let dst_parent_raw = dst_parent_holder
                    .as_ref()
                    .map(|d| d.0)
                    .unwrap_or(base_dst_fd.0);

                // 2. Check existing target entry via AT_SYMLINK_NOFOLLOW (I5: non-regular entries count as failed type collisions!)
                match fstatat_nofollow(dst_parent_raw, &leaf_c) {
                    Ok(existing_st) => {
                        let disp = sanitize_display_text(&entry.rel_path.display().to_string());
                        if (existing_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                            failed_items += 1;
                            push_err(
                                &mut warnings_and_errors,
                                format!(
                                    "Cannot restore '{disp}': existing non-regular entry (directory, symlink, or special file) collides with file path"
                                ),
                            );
                            continue;
                        }
                        match policy {
                            RestoreConflictPolicy::SkipExisting
                            | RestoreConflictPolicy::RestoreOnlyMissing => {
                                files_skipped_conflict += 1;
                                if skipped_paths.len() < MAX_CONFLICT_PREVIEW_ITEMS {
                                    skipped_paths.push(disp);
                                }
                                continue;
                            }
                            RestoreConflictPolicy::RestoreIntoNewDirectory => {
                                failed_items += 1;
                                push_err(
                                    &mut warnings_and_errors,
                                    format!(
                                        "Unexpected existing entry '{disp}' in new restore folder"
                                    ),
                                );
                                continue;
                            }
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(e) => {
                        failed_items += 1;
                        push_err(
                            &mut warnings_and_errors,
                            format!(
                                "Cannot inspect target file '{}': {e}",
                                sanitize_display_text(&entry.rel_path.display().to_string())
                            ),
                        );
                        continue;
                    }
                }

                // 3. Open source file inside `payload/` via O_NONBLOCK | O_NOFOLLOW
                let (src_parent_holder, src_leaf_c) =
                    match open_rel_parent_nofollow(&payload_fd, bundle_root.dev, &entry.rel_path) {
                        Ok(pair) => pair,
                        Err(why) => {
                            failed_items += 1;
                            push_err(&mut warnings_and_errors, why);
                            continue;
                        }
                    };
                let src_parent_raw = src_parent_holder
                    .as_ref()
                    .map(|d| d.0)
                    .unwrap_or(payload_fd.0);
                let raw_src_f = unsafe {
                    libc::openat(
                        src_parent_raw,
                        src_leaf_c.as_ptr(),
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw_src_f < 0 {
                    let err = std::io::Error::last_os_error();
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Cannot open snapshot payload file '{}': {err}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }
                let src_f = OwnedFileFd(raw_src_f);
                let Ok(src_st) = fstat_fd(src_f.0) else {
                    failed_items += 1;
                    continue;
                };
                #[allow(clippy::unnecessary_cast)]
                if (src_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (src_st.st_dev as u64) != bundle_root.dev
                {
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Snapshot payload entry '{}' is not a valid regular file",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }

                // C2: Verify `st_size == manifest size` BEFORE creating `.tmp` or writing any bytes to target disk!
                let src_stat_size = u64::try_from(src_st.st_size).unwrap_or(u64::MAX);
                if src_stat_size != *size {
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Integrity check failed before restoring '{}': payload file size ({} B) does not match sealed manifest size ({} B)",
                            sanitize_display_text(&entry.rel_path.display().to_string()),
                            src_stat_size,
                            size
                        ),
                    );
                    continue;
                }

                let fl = unsafe { libc::fcntl(src_f.0, libc::F_GETFL) };
                if fl >= 0 {
                    let _ = unsafe { libc::fcntl(src_f.0, libc::F_SETFL, fl & !libc::O_NONBLOCK) };
                }

                // 4. Create temporary `.banyux-restore-<pid>-<seq>.tmp` in target parent dir
                let mut tmp_pair: Option<(CString, OwnedFileFd)> = None;
                for _ in 0..32 {
                    let seq = RESTORE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tname = format!(".banyux-restore-{pid}-{seq}.tmp");
                    let Ok(c_tmp) = CString::new(tname.as_bytes()) else {
                        break;
                    };
                    let raw_tmp = unsafe {
                        libc::openat(
                            dst_parent_raw,
                            c_tmp.as_ptr(),
                            libc::O_WRONLY
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600,
                        )
                    };
                    if raw_tmp >= 0 {
                        tmp_pair = Some((c_tmp, OwnedFileFd(raw_tmp)));
                        break;
                    }
                    if std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                        break;
                    }
                }
                let Some((tmp_c, tmp_fd)) = tmp_pair else {
                    let err = std::io::Error::last_os_error();
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Cannot create temporary restore file for '{}': {err}",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                };

                // 5. Stream 64 KiB chunks while computing SHA-256
                let mut hasher = Sha256::new();
                let mut read_bytes = 0u64;
                let mut stream_err: Option<(bool, String)> = None;

                loop {
                    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                        drop(tmp_fd);
                        let _ = unsafe { libc::unlinkat(dst_parent_raw, tmp_c.as_ptr(), 0) };
                        unlink_staged_restore_batch(
                            base_dst_fd,
                            target_root.dev,
                            &mut staged_batch,
                            &mut staged_batch_bytes,
                        );
                        finalize_created_restore_dirs(base_dst_fd, target_root.dev, &created_dirs);
                        return RestoreRunOutcome {
                            status: BackupOpStatus::Cancelled,
                            snapshot_id: manifest.snapshot_id,
                            effective_target_path: Some(effective_target_path),
                            policy,
                            dirs_restored,
                            files_restored,
                            bytes_restored,
                            files_skipped_conflict,
                            failed_items,
                            duration_ms: started.elapsed().as_millis() as u64,
                            summary_message: format!(
                                "Restore cancelled; {} file(s) already committed remain intact, in-flight temporary file removed.",
                                files_restored
                            ),
                            skipped_paths,
                            warnings_and_errors,
                        };
                    }

                    let n = match read_fd_retry(src_f.0, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) => {
                            stream_err = Some((
                                false,
                                format!(
                                    "Read error on payload '{}': {e}",
                                    sanitize_display_text(&entry.rel_path.display().to_string())
                                ),
                            ));
                            break;
                        }
                    };

                    if read_bytes.saturating_add(n as u64) > *size {
                        stream_err = Some((
                            false,
                            format!(
                                "Integrity check failed restoring '{}': payload file grew beyond sealed manifest size ({} B) while reading",
                                sanitize_display_text(&entry.rel_path.display().to_string()),
                                size
                            ),
                        ));
                        break;
                    }

                    if let Some(limit) = env.max_write_bytes_for_test {
                        if bytes_restored
                            .saturating_add(staged_batch_bytes)
                            .saturating_add(read_bytes)
                            .saturating_add(n as u64)
                            > limit
                        {
                            stream_err = Some((
                                true,
                                format!(
                                    "No space left on target device while restoring '{}' (ENOSPC).",
                                    sanitize_display_text(&entry.rel_path.display().to_string())
                                ),
                            ));
                            break;
                        }
                    }

                    if let Err(e) = write_all_fd_retry(tmp_fd.0, &buf[..n]) {
                        let fatal_space = matches!(
                            e.raw_os_error(),
                            Some(libc::ENOSPC) | Some(libc::EDQUOT) | Some(libc::EIO)
                        );
                        stream_err = Some((
                            fatal_space,
                            format!(
                                "Write error restoring '{}': {e}",
                                sanitize_display_text(&entry.rel_path.display().to_string())
                            ),
                        ));
                        break;
                    }

                    hasher.update(&buf[..n]);
                    read_bytes = read_bytes.saturating_add(n as u64);

                    if let Some(cb) = on_progress {
                        if last_emit
                            .map(|t| t.elapsed().as_millis() >= 80)
                            .unwrap_or(true)
                        {
                            last_emit = Some(Instant::now());
                            cb(BackupProgressInfo {
                                phase: BackupProgressPhase::Restoring,
                                files_done: files_restored
                                    .saturating_add(staged_batch.len() as u64),
                                files_total: Some(manifest.file_count),
                                bytes_done: bytes_restored
                                    .saturating_add(staged_batch_bytes)
                                    .saturating_add(read_bytes),
                                bytes_total: Some(manifest.total_bytes),
                                current_item: sanitize_display_text(
                                    &entry.rel_path.display().to_string(),
                                ),
                            });
                        }
                    }
                }

                if let Some((abort_all, msg)) = stream_err {
                    drop(tmp_fd);
                    let _ = unsafe { libc::unlinkat(dst_parent_raw, tmp_c.as_ptr(), 0) };
                    failed_items += 1;
                    push_err(&mut warnings_and_errors, msg);
                    if abort_all {
                        break;
                    }
                    continue;
                }

                // 6. Pre-commit SHA-256 & exact byte-length verification BEFORE touching final filename!
                let digest = hasher.finalize();
                if read_bytes != *size || &digest != sha256 {
                    drop(tmp_fd);
                    let _ = unsafe { libc::unlinkat(dst_parent_raw, tmp_c.as_ptr(), 0) };
                    failed_items += 1;
                    push_err(
                        &mut warnings_and_errors,
                        format!(
                            "Integrity check failed restoring '{}': corrupt payload (SHA-256 or size mismatch); temporary file discarded and target untouched.",
                            sanitize_display_text(&entry.rel_path.display().to_string())
                        ),
                    );
                    continue;
                }

                let safe_mode = sanitize_restored_file_mode(&entry.rel_path, entry.mode);
                best_effort_fchmod(tmp_fd.0, safe_mode);
                best_effort_futimens_secs(tmp_fd.0, entry.mtime_secs);
                drop(tmp_fd);
                drop(dst_parent_holder);

                // 7. Stage verified `.tmp` file for pre-commit `syncfs` + `RENAME_NOREPLACE` batch!
                staged_batch_bytes = staged_batch_bytes.saturating_add(read_bytes);
                staged_batch.push(StagedRestoreFile {
                    rel_path: entry.rel_path.clone(),
                    tmp_c,
                    leaf_c,
                    bytes: read_bytes,
                });

                if staged_batch.len() >= MAX_RESTORE_BATCH_FILES {
                    let mut counters = RestoreCommitCounters {
                        files_restored: &mut files_restored,
                        bytes_restored: &mut bytes_restored,
                        files_skipped_conflict: &mut files_skipped_conflict,
                        failed_items: &mut failed_items,
                        skipped_paths: &mut skipped_paths,
                        warnings_and_errors: &mut warnings_and_errors,
                    };
                    if !flush_and_commit_restore_batch(
                        base_dst_fd,
                        target_root.dev,
                        env,
                        &mut staged_batch,
                        &mut staged_batch_bytes,
                        &mut counters,
                    ) {
                        break;
                    }
                }
            }
        }
    }

    // Flush and commit any remaining staged `.tmp` files in the final batch
    if !staged_batch.is_empty() {
        let mut counters = RestoreCommitCounters {
            files_restored: &mut files_restored,
            bytes_restored: &mut bytes_restored,
            files_skipped_conflict: &mut files_skipped_conflict,
            failed_items: &mut failed_items,
            skipped_paths: &mut skipped_paths,
            warnings_and_errors: &mut warnings_and_errors,
        };
        let _ = flush_and_commit_restore_batch(
            base_dst_fd,
            target_root.dev,
            env,
            &mut staged_batch,
            &mut staged_batch_bytes,
            &mut counters,
        );
    }

    // Bottom-up directory permission & mtime restoration on newly created directories (verified by `(dev, ino)`)
    finalize_created_restore_dirs(base_dst_fd, target_root.dev, &created_dirs);
    best_effort_fsync_dir(base_dst_fd.0);

    let status = if failed_items > 0 {
        if files_restored > 0 || dirs_restored > 0 {
            BackupOpStatus::PartialFailure
        } else {
            BackupOpStatus::Failed
        }
    } else if policy == RestoreConflictPolicy::SkipExisting && files_skipped_conflict > 0 {
        BackupOpStatus::CompletedWithWarnings
    } else {
        BackupOpStatus::Completed
    };

    let target_disp = env.abbreviate_path(&effective_target_path);
    let summary_message = match status {
        BackupOpStatus::Completed => {
            if files_skipped_conflict > 0 {
                format!(
                    "Restored {} missing file(s) ({} B) into '{}'; {} existing file(s) kept untouched.",
                    files_restored, bytes_restored, target_disp, files_skipped_conflict
                )
            } else {
                format!(
                    "Restored {} file(s) and {} dir(s) ({} B) into '{}'.",
                    files_restored, dirs_restored, bytes_restored, target_disp
                )
            }
        }
        BackupOpStatus::CompletedWithWarnings => format!(
            "Restored {} file(s) ({} B) into '{}'; skipped {} existing conflict(s).",
            files_restored, bytes_restored, target_disp, files_skipped_conflict
        ),
        BackupOpStatus::PartialFailure => format!(
            "Partial failure restoring into '{}': {} file(s) restored, {} item(s) failed, {} skipped.",
            target_disp, files_restored, failed_items, files_skipped_conflict
        ),
        _ => {
            let first = warnings_and_errors
                .first()
                .cloned()
                .unwrap_or_else(|| "Restore failed.".to_string());
            format!("Restore failed: {first}")
        }
    };

    RestoreRunOutcome {
        status,
        snapshot_id: manifest.snapshot_id,
        effective_target_path: Some(effective_target_path),
        policy,
        dirs_restored,
        files_restored,
        bytes_restored,
        files_skipped_conflict,
        failed_items,
        duration_ms: started.elapsed().as_millis() as u64,
        summary_message,
        skipped_paths,
        warnings_and_errors,
    }
}

struct WorkerInFlightGuard(Arc<AtomicUsize>);

impl Drop for WorkerInFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reap_finished_worker_handles(handles: &mut Vec<JoinHandle<()>>) {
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

struct BackupWorkerSlot {
    source_preview_cancel: Option<Arc<AtomicBool>>,
    restore_preview_cancel: Option<Arc<AtomicBool>>,
    active_job_cancel: Option<Arc<AtomicBool>>,
    handles: Vec<JoinHandle<()>>,
}

fn history_hms_now(env: &BackupEnvConfig) -> String {
    let (_, display) = format_timestamp_pair(current_unix_secs(env));
    display.split(' ').nth(1).unwrap_or(&display).to_string()
}

pub struct BackupRecoveryWorker {
    next_epoch: AtomicU64,
    dest_list_epoch: Arc<AtomicU64>,
    source_preview_epoch: Arc<AtomicU64>,
    restore_preview_epoch: Arc<AtomicU64>,
    job_epoch: Arc<AtomicU64>,
    job_mutex: Arc<Mutex<()>>,
    in_flight_threads: Arc<AtomicUsize>,
    in_flight_jobs: Arc<AtomicUsize>,
    on_event: Arc<dyn Fn(BackupWorkerEvent) + Send + Sync>,
    slot: Mutex<BackupWorkerSlot>,
}

impl BackupRecoveryWorker {
    pub fn new<F>(on_event: F) -> Self
    where
        F: Fn(BackupWorkerEvent) + Send + Sync + 'static,
    {
        Self {
            next_epoch: AtomicU64::new(1),
            dest_list_epoch: Arc::new(AtomicU64::new(0)),
            source_preview_epoch: Arc::new(AtomicU64::new(0)),
            restore_preview_epoch: Arc::new(AtomicU64::new(0)),
            job_epoch: Arc::new(AtomicU64::new(0)),
            job_mutex: Arc::new(Mutex::new(())),
            in_flight_threads: Arc::new(AtomicUsize::new(0)),
            in_flight_jobs: Arc::new(AtomicUsize::new(0)),
            on_event: Arc::new(on_event),
            slot: Mutex::new(BackupWorkerSlot {
                source_preview_cancel: None,
                restore_preview_cancel: None,
                active_job_cancel: None,
                handles: Vec::new(),
            }),
        }
    }

    pub fn active_dest_list_epoch(&self) -> u64 {
        self.dest_list_epoch.load(Ordering::SeqCst)
    }

    pub fn active_source_preview_epoch(&self) -> u64 {
        self.source_preview_epoch.load(Ordering::SeqCst)
    }

    pub fn active_restore_preview_epoch(&self) -> u64 {
        self.restore_preview_epoch.load(Ordering::SeqCst)
    }

    pub fn active_job_epoch(&self) -> u64 {
        self.job_epoch.load(Ordering::SeqCst)
    }

    pub fn request_destination_refresh(&self, dest_parent: PathBuf) -> u64 {
        self.request_destination_refresh_with_env(dest_parent, BackupEnvConfig::live_default())
    }

    pub fn request_destination_refresh_with_env(
        &self,
        dest_parent: PathBuf,
        env: BackupEnvConfig,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.dest_list_epoch.store(ep, Ordering::SeqCst);

        let dest_ep = self.dest_list_epoch.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());

        match thread::Builder::new()
            .name("banyux-br-list".to_string())
            .spawn(move || {
                let _tg = t_guard;
                if dest_ep.load(Ordering::SeqCst) != ep {
                    return;
                }
                let res = list_destination_backups(&dest_parent, &env);
                let orphan_staging_count = if res.is_ok() {
                    count_orphan_staging_dirs(&dest_parent, &env)
                } else {
                    0
                };
                if dest_ep.load(Ordering::SeqCst) == ep {
                    let (avail_bytes, result) = match res {
                        Ok((avail, list)) => (avail, Ok(list)),
                        Err(e) => (0, Err(e)),
                    };
                    cb(BackupWorkerEvent::DestinationListed {
                        epoch: ep,
                        dest_path: dest_parent,
                        avail_bytes,
                        orphan_staging_count,
                        result,
                    });
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self.dest_list_epoch.compare_exchange(
                    ep,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                0
            }
        }
    }

    pub fn request_source_preview(&self, source: PathBuf, dest_parent: PathBuf) -> u64 {
        self.request_source_preview_with_env(source, dest_parent, BackupEnvConfig::live_default())
    }

    pub fn request_source_preview_with_env(
        &self,
        source: PathBuf,
        dest_parent: PathBuf,
        env: BackupEnvConfig,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        if let Some(prev) = guard.source_preview_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.source_preview_epoch.store(ep, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        guard.source_preview_cancel = Some(cancel.clone());

        let sp_ep = self.source_preview_epoch.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());

        match thread::Builder::new()
            .name("banyux-br-srcprev".to_string())
            .spawn(move || {
                let _tg = t_guard;
                if cancel.load(Ordering::Relaxed) || sp_ep.load(Ordering::SeqCst) != ep {
                    return;
                }
                let result =
                    preview_backup_source(&source, &dest_parent, &env, Some(&cancel), None)
                        .map(|opt| opt.map(Box::new));
                if sp_ep.load(Ordering::SeqCst) == ep {
                    cb(BackupWorkerEvent::SourcePreviewReady { epoch: ep, result });
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self.source_preview_epoch.compare_exchange(
                    ep,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                0
            }
        }
    }

    pub fn request_restore_preview(&self, bundle_dir: PathBuf, target_dir: PathBuf) -> u64 {
        self.request_restore_preview_with_env(
            bundle_dir,
            target_dir,
            BackupEnvConfig::live_default(),
        )
    }

    pub fn request_restore_preview_with_env(
        &self,
        bundle_dir: PathBuf,
        target_dir: PathBuf,
        env: BackupEnvConfig,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        if let Some(prev) = guard.restore_preview_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.restore_preview_epoch.store(ep, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        guard.restore_preview_cancel = Some(cancel.clone());

        let rp_ep = self.restore_preview_epoch.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());

        match thread::Builder::new()
            .name("banyux-br-rstprev".to_string())
            .spawn(move || {
                let _tg = t_guard;
                if cancel.load(Ordering::Relaxed) || rp_ep.load(Ordering::SeqCst) != ep {
                    return;
                }
                let result = preview_restore(&bundle_dir, &target_dir, &env, Some(&cancel))
                    .map(|opt| opt.map(Box::new));
                if rp_ep.load(Ordering::SeqCst) == ep {
                    cb(BackupWorkerEvent::RestorePreviewReady {
                        epoch: ep,
                        bundle_path: bundle_dir,
                        target_path: target_dir,
                        result,
                    });
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self.restore_preview_epoch.compare_exchange(
                    ep,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                0
            }
        }
    }

    pub fn request_backup(&self, source: PathBuf, dest_parent: PathBuf) -> u64 {
        self.request_backup_with_env(source, dest_parent, BackupEnvConfig::live_default())
    }

    pub fn request_backup_with_env(
        &self,
        source: PathBuf,
        dest_parent: PathBuf,
        env: BackupEnvConfig,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        if self.in_flight_jobs.load(Ordering::SeqCst) > 0 {
            return 0;
        }
        if let Some(c) = guard.source_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.job_epoch.store(ep, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        guard.active_job_cancel = Some(cancel.clone());

        let j_ep = self.job_epoch.clone();
        let j_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let j_guard = WorkerInFlightGuard(self.in_flight_jobs.clone());

        match thread::Builder::new()
            .name("banyux-backup".to_string())
            .spawn(move || {
                let _tg = t_guard;
                let _jg = j_guard;
                let _serial = j_lock.lock().unwrap_or_else(|e| e.into_inner());

                let cb_prog = cb.clone();
                let j_ep_prog = j_ep.clone();
                let on_prog = move |progress: BackupProgressInfo| {
                    if j_ep_prog.load(Ordering::SeqCst) == ep {
                        cb_prog(BackupWorkerEvent::JobProgress {
                            epoch: ep,
                            progress,
                        });
                    }
                };

                let outcome =
                    execute_backup(&source, &dest_parent, &env, Some(&cancel), Some(&on_prog));
                let history = BackupHistoryRecord {
                    timestamp_hms: history_hms_now(&env),
                    kind: OperationKind::Backup,
                    status: outcome.status,
                    snapshot_id: outcome
                        .snapshot_id
                        .clone()
                        .unwrap_or_else(|| "—".to_string()),
                    target_display: env.abbreviate_path(&dest_parent),
                    items_succeeded: outcome.files_copied,
                    items_skipped: outcome.exclusions.total(),
                    items_failed: outcome.failed_items,
                    bytes_processed: outcome.bytes_copied,
                    duration_ms: outcome.duration_ms,
                    summary_message: outcome.summary_message.clone(),
                    diagnostics: outcome.warnings_and_errors.clone(),
                };

                // Release `job_mutex` and decrement `in_flight_jobs` BEFORE emitting `JobCompleted`
                // so a caller or UI handler woken immediately by `cb(...)` never observes stale `in_flight_jobs == 1`.
                drop(_serial);
                drop(_jg);

                if j_ep.load(Ordering::SeqCst) != 0 {
                    cb(BackupWorkerEvent::JobCompleted(Box::new(
                        BackupJobCompletion {
                            epoch: ep,
                            history,
                            backup: Some(outcome),
                            verify: None,
                            restore: None,
                        },
                    )));
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self
                    .job_epoch
                    .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn request_verify(&self, bundle_dir: PathBuf) -> u64 {
        self.request_verify_with_env(bundle_dir, BackupEnvConfig::live_default())
    }

    pub fn request_verify_with_env(&self, bundle_dir: PathBuf, env: BackupEnvConfig) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        if self.in_flight_jobs.load(Ordering::SeqCst) > 0 {
            return 0;
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.job_epoch.store(ep, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        guard.active_job_cancel = Some(cancel.clone());

        let j_ep = self.job_epoch.clone();
        let j_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let j_guard = WorkerInFlightGuard(self.in_flight_jobs.clone());

        match thread::Builder::new()
            .name("banyux-verify".to_string())
            .spawn(move || {
                let _tg = t_guard;
                let _jg = j_guard;
                let _serial = j_lock.lock().unwrap_or_else(|e| e.into_inner());

                let cb_prog = cb.clone();
                let j_ep_prog = j_ep.clone();
                let on_prog = move |progress: BackupProgressInfo| {
                    if j_ep_prog.load(Ordering::SeqCst) == ep {
                        cb_prog(BackupWorkerEvent::JobProgress {
                            epoch: ep,
                            progress,
                        });
                    }
                };

                let report = verify_backup_bundle(&bundle_dir, &env, Some(&cancel), Some(&on_prog));
                let op_status = match report.status {
                    IntegrityStatus::Verified => BackupOpStatus::Completed,
                    IntegrityStatus::Unchecked => BackupOpStatus::Cancelled,
                    IntegrityStatus::Failed
                    | IntegrityStatus::Incomplete
                    | IntegrityStatus::Unsupported => BackupOpStatus::Failed,
                };
                let history = BackupHistoryRecord {
                    timestamp_hms: history_hms_now(&env),
                    kind: OperationKind::Verify,
                    status: op_status,
                    snapshot_id: report.snapshot_id.clone(),
                    target_display: env.abbreviate_path(&bundle_dir),
                    items_succeeded: report.files_verified,
                    items_skipped: 0,
                    items_failed: report.total_issue_count,
                    bytes_processed: report.bytes_verified,
                    duration_ms: report.duration_ms,
                    summary_message: report.summary_message.clone(),
                    diagnostics: report.issues.clone(),
                };

                // Release `job_mutex` and decrement `in_flight_jobs` BEFORE emitting `JobCompleted`
                // so a caller or UI handler woken immediately by `cb(...)` never observes stale `in_flight_jobs == 1`.
                drop(_serial);
                drop(_jg);

                if j_ep.load(Ordering::SeqCst) != 0 {
                    cb(BackupWorkerEvent::JobCompleted(Box::new(
                        BackupJobCompletion {
                            epoch: ep,
                            history,
                            backup: None,
                            verify: Some(report),
                            restore: None,
                        },
                    )));
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self
                    .job_epoch
                    .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn request_restore(
        &self,
        bundle_dir: PathBuf,
        target_dir: PathBuf,
        policy: RestoreConflictPolicy,
    ) -> u64 {
        self.request_restore_with_env(
            bundle_dir,
            target_dir,
            policy,
            BackupEnvConfig::live_default(),
        )
    }

    pub fn request_restore_with_env(
        &self,
        bundle_dir: PathBuf,
        target_dir: PathBuf,
        policy: RestoreConflictPolicy,
        env: BackupEnvConfig,
    ) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_worker_handles(&mut guard.handles);

        if self.in_flight_jobs.load(Ordering::SeqCst) > 0 {
            return 0;
        }
        if let Some(c) = guard.restore_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }

        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.job_epoch.store(ep, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        guard.active_job_cancel = Some(cancel.clone());

        let j_ep = self.job_epoch.clone();
        let j_lock = self.job_mutex.clone();
        let cb = self.on_event.clone();
        self.in_flight_threads.fetch_add(1, Ordering::SeqCst);
        let t_guard = WorkerInFlightGuard(self.in_flight_threads.clone());
        self.in_flight_jobs.fetch_add(1, Ordering::SeqCst);
        let j_guard = WorkerInFlightGuard(self.in_flight_jobs.clone());

        match thread::Builder::new()
            .name("banyux-restore".to_string())
            .spawn(move || {
                let _tg = t_guard;
                let _jg = j_guard;
                let _serial = j_lock.lock().unwrap_or_else(|e| e.into_inner());

                let cb_prog = cb.clone();
                let j_ep_prog = j_ep.clone();
                let on_prog = move |progress: BackupProgressInfo| {
                    if j_ep_prog.load(Ordering::SeqCst) == ep {
                        cb_prog(BackupWorkerEvent::JobProgress {
                            epoch: ep,
                            progress,
                        });
                    }
                };

                let outcome = execute_restore(
                    &bundle_dir,
                    &target_dir,
                    policy,
                    &env,
                    Some(&cancel),
                    Some(&on_prog),
                );
                let tgt_disp = outcome
                    .effective_target_path
                    .as_deref()
                    .map(|p| env.abbreviate_path(p))
                    .unwrap_or_else(|| env.abbreviate_path(&target_dir));
                let history = BackupHistoryRecord {
                    timestamp_hms: history_hms_now(&env),
                    kind: OperationKind::Restore,
                    status: outcome.status,
                    snapshot_id: outcome.snapshot_id.clone(),
                    target_display: tgt_disp,
                    items_succeeded: outcome.files_restored,
                    items_skipped: outcome.files_skipped_conflict,
                    items_failed: outcome.failed_items,
                    bytes_processed: outcome.bytes_restored,
                    duration_ms: outcome.duration_ms,
                    summary_message: outcome.summary_message.clone(),
                    diagnostics: outcome.warnings_and_errors.clone(),
                };

                // Release `job_mutex` and decrement `in_flight_jobs` BEFORE emitting `JobCompleted`
                // so a caller or UI handler woken immediately by `cb(...)` never observes stale `in_flight_jobs == 1`.
                drop(_serial);
                drop(_jg);

                if j_ep.load(Ordering::SeqCst) != 0 {
                    cb(BackupWorkerEvent::JobCompleted(Box::new(
                        BackupJobCompletion {
                            epoch: ep,
                            history,
                            backup: None,
                            verify: None,
                            restore: Some(outcome),
                        },
                    )));
                }
            }) {
            Ok(h) => {
                guard.handles.push(h);
                ep
            }
            Err(_) => {
                let _ = self
                    .job_epoch
                    .compare_exchange(ep, 0, Ordering::SeqCst, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn cancel_previews(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        self.source_preview_epoch.store(0, Ordering::SeqCst);
        self.restore_preview_epoch.store(0, Ordering::SeqCst);
        if let Some(c) = guard.source_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        if let Some(c) = guard.restore_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        reap_finished_worker_handles(&mut guard.handles);
    }

    pub fn cancel_active(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = guard.source_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        if let Some(c) = guard.restore_preview_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        // Keep `job_epoch` non-zero so the terminal `JobCompleted` event is delivered cleanly!
        if let Some(c) = guard.active_job_cancel.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
        reap_finished_worker_handles(&mut guard.handles);
    }

    pub fn has_job_in_flight(&self) -> bool {
        self.in_flight_jobs.load(Ordering::SeqCst) > 0
    }

    pub fn is_worker_spawned(&self) -> bool {
        if let Ok(mut guard) = self.slot.lock() {
            reap_finished_worker_handles(&mut guard.handles);
            !guard.handles.is_empty() || self.in_flight_threads.load(Ordering::SeqCst) > 0
        } else {
            self.in_flight_threads.load(Ordering::SeqCst) > 0
        }
    }

    pub fn shutdown(&self) {
        let handles = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            self.dest_list_epoch.store(0, Ordering::SeqCst);
            self.source_preview_epoch.store(0, Ordering::SeqCst);
            self.restore_preview_epoch.store(0, Ordering::SeqCst);
            self.job_epoch.store(0, Ordering::SeqCst);
            if let Some(c) = guard.source_preview_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
            if let Some(c) = guard.restore_preview_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
            if let Some(c) = guard.active_job_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
            std::mem::take(&mut guard.handles)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for BackupRecoveryWorker {
    fn drop(&mut self) {
        self.shutdown();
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
        env.xdg_config_home = None;
        env.xdg_data_home = None;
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

    #[test]
    fn restore_target_guards_block_forbidden_roots_overlaps_insufficient_space_and_home_dotdir_inplace_policies(
    ) {
        let sb = TempSandbox::new("restore_guards");
        let home = sb.root.join("home_user");
        let src = home.join("Docs");
        let dst = sb.root.join("Vault");
        let safe_target = home.join("Restored");
        let dot_config = home.join(".config/myapp");
        let dot_ssh = home.join(".ssh");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::create_dir_all(&safe_target).unwrap();
        std::fs::create_dir_all(&dot_config).unwrap();
        std::fs::create_dir_all(&dot_ssh).unwrap();
        std::fs::write(src.join("report.txt"), vec![b'R'; 4096]).unwrap();

        let env = test_env(&home);
        let run = execute_backup(&src, &dst, &env, None, None);
        let bundle = run.bundle_path.unwrap();

        // Safe target passes all 3 policies
        for pol in [
            RestoreConflictPolicy::SkipExisting,
            RestoreConflictPolicy::RestoreOnlyMissing,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
        ] {
            assert!(
                validate_restore_target(&bundle, &safe_target, pol, &env).is_ok(),
                "safe target should allow {pol:?}"
            );
        }

        // Forbidden system roots & parent-symlink escape
        for bad in [
            Path::new("/"),
            Path::new("/home"),
            Path::new("/root"),
            Path::new("/etc"),
            Path::new("/usr"),
        ] {
            assert!(validate_restore_target(
                &bundle,
                bad,
                RestoreConflictPolicy::RestoreIntoNewDirectory,
                &env
            )
            .is_err());
        }
        let p_link = sb.root.join("p_root");
        std::os::unix::fs::symlink("/", &p_link).unwrap();
        assert!(validate_restore_target(
            &bundle,
            &p_link.join("etc"),
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env
        )
        .is_err());

        // Overlap with bundle_dir
        assert!(validate_restore_target(
            &bundle,
            &bundle,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env
        )
        .is_err());
        assert!(validate_restore_target(
            &bundle,
            &bundle.join("payload"),
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env
        )
        .is_err());

        // $HOME and $HOME/.* (`~/.config/myapp`, `~/.ssh`) MUST block SkipExisting & RestoreOnlyMissing,
        // while allowing RestoreIntoNewDirectory!
        for restricted in [&home, &dot_config, &dot_ssh] {
            let prev = preview_restore(&bundle, restricted, &env, None)
                .unwrap()
                .unwrap();
            assert!(
                !prev.allow_in_place_policies,
                "in-place policies must be disabled on {restricted:?}"
            );
            assert!(validate_restore_target(
                &bundle,
                restricted,
                RestoreConflictPolicy::SkipExisting,
                &env
            )
            .is_err());
            assert!(validate_restore_target(
                &bundle,
                restricted,
                RestoreConflictPolicy::RestoreOnlyMissing,
                &env
            )
            .is_err());
            assert!(validate_restore_target(
                &bundle,
                restricted,
                RestoreConflictPolicy::RestoreIntoNewDirectory,
                &env
            )
            .is_ok());
        }

        // Insufficient free space (< required + 64 MiB headroom) rejected on restore!
        let mut low_space_env = env.clone();
        low_space_env.avail_bytes_override = Some(10 * 1024 * 1024);
        let low_prev = preview_restore(&bundle, &safe_target, &low_space_env, None)
            .unwrap()
            .unwrap();
        assert!(!low_prev.has_space_for_missing);
        assert!(!low_prev.has_space_for_new_dir);
        let low_out = execute_restore(
            &bundle,
            &safe_target,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &low_space_env,
            None,
            None,
        );
        assert_eq!(low_out.status, BackupOpStatus::Failed);
    }

    #[test]
    fn preview_restore_and_all_three_conflict_policies_preserve_existing_files_and_handle_blocked_subtrees(
    ) {
        let sb = TempSandbox::new("restore_policies");
        let home = sb.root.join("home_user");
        let src = home.join("SourceWork");
        let dst = sb.root.join("Vault");
        std::fs::create_dir_all(src.join("docs")).unwrap();
        std::fs::create_dir_all(src.join("blocked_sub")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();

        std::fs::write(src.join("keep.txt"), b"from-backup-keep").unwrap();
        std::fs::write(src.join("docs/missing.txt"), b"from-backup-missing").unwrap();
        std::fs::write(src.join("blocked_sub/child.txt"), b"under-blocked").unwrap();

        let env = test_env(&home);
        let bundle = execute_backup(&src, &dst, &env, None, None)
            .bundle_path
            .unwrap();

        // Prepare target1 with existing `keep.txt`, broken symlink `docs/broken_sym`, and regular file `blocked_sub`!
        let target1 = home.join("TargetSkip");
        std::fs::create_dir_all(target1.join("docs")).unwrap();
        std::fs::write(
            target1.join("keep.txt"),
            b"USER-LOCAL-EDITS-DO-NOT-OVERWRITE",
        )
        .unwrap();
        std::fs::write(target1.join("blocked_sub"), b"regular-file-blocking-dir").unwrap();
        std::os::unix::fs::symlink(
            "/nonexistent/nowhere",
            target1.join("docs/unrelated_broken"),
        )
        .unwrap();

        let prev1 = preview_restore(&bundle, &target1, &env, None)
            .unwrap()
            .unwrap();
        assert_eq!(prev1.existing_file_conflicts, 1, "keep.txt conflicts");
        assert_eq!(
            prev1.missing_files, 1,
            "only docs/missing.txt is restorable"
        );
        assert_eq!(
            prev1.type_collisions, 2,
            "blocked_sub dir + blocked_sub/child.txt must both count as type_collisions"
        );

        // Policy 1: SkipExisting on clean conflict (without blocked_sub collision)
        let target_skip = home.join("TargetCleanSkip");
        std::fs::create_dir_all(&target_skip).unwrap();
        std::fs::write(target_skip.join("keep.txt"), b"LOCAL-KEEP").unwrap();
        let out_skip = execute_restore(
            &bundle,
            &target_skip,
            RestoreConflictPolicy::SkipExisting,
            &env,
            None,
            None,
        );
        assert_eq!(out_skip.status, BackupOpStatus::CompletedWithWarnings);
        assert_eq!(out_skip.files_restored, 2);
        assert_eq!(out_skip.files_skipped_conflict, 1);
        assert_eq!(
            std::fs::read(target_skip.join("keep.txt")).unwrap(),
            b"LOCAL-KEEP"
        );
        assert_eq!(
            std::fs::read(target_skip.join("docs/missing.txt")).unwrap(),
            b"from-backup-missing"
        );

        // Policy 2: RestoreOnlyMissing
        let target_missing = home.join("TargetOnlyMissing");
        std::fs::create_dir_all(&target_missing).unwrap();
        std::fs::write(target_missing.join("keep.txt"), b"LOCAL-KEEP-2").unwrap();
        let out_missing = execute_restore(
            &bundle,
            &target_missing,
            RestoreConflictPolicy::RestoreOnlyMissing,
            &env,
            None,
            None,
        );
        assert_eq!(out_missing.status, BackupOpStatus::Completed);
        assert_eq!(out_missing.files_restored, 2);
        assert_eq!(out_missing.files_skipped_conflict, 1);
        assert_eq!(
            std::fs::read(target_missing.join("keep.txt")).unwrap(),
            b"LOCAL-KEEP-2"
        );

        // Policy 3: RestoreIntoNewDirectory
        let out_new = execute_restore(
            &bundle,
            &target_missing,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env,
            None,
            None,
        );
        assert_eq!(out_new.status, BackupOpStatus::Completed);
        assert_eq!(out_new.files_restored, 3);
        assert_eq!(out_new.files_skipped_conflict, 0);
        let created_sub = out_new.effective_target_path.unwrap();
        assert!(created_sub.starts_with(&target_missing));
        assert_eq!(
            std::fs::read(created_sub.join("keep.txt")).unwrap(),
            b"from-backup-keep"
        );
    }

    #[test]
    fn restore_adversarial_safety_blocks_corrupt_payload_target_symlink_escape_unsafe_modes_and_enospc(
    ) {
        use std::os::unix::fs::PermissionsExt;

        let sb = TempSandbox::new("restore_adv");
        let home = sb.root.join("home_user");
        let src = home.join("AdvSrc");
        let dst = sb.root.join("AdvVault");
        let outside = sb.root.join("OutsideSecret");
        std::fs::create_dir_all(src.join("notes")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::write(src.join("good.txt"), vec![b'G'; 40_000]).unwrap();
        std::fs::write(src.join("corrupt_me.txt"), vec![b'C'; 40_000]).unwrap();
        std::fs::write(src.join("notes/inside.txt"), b"do-not-escape").unwrap();
        std::fs::write(src.join("evil.desktop"), b"[Desktop Entry]\nExec=sh\n").unwrap();
        std::fs::set_permissions(
            src.join("evil.desktop"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::set_permissions(src.join("good.txt"), std::fs::Permissions::from_mode(0o777))
            .unwrap();

        let env = test_env(&home);
        let bundle = execute_backup(&src, &dst, &env, None, None)
            .bundle_path
            .unwrap();

        // Corrupt 1 byte in `payload/corrupt_me.txt`
        let p_corrupt = bundle.join("payload/corrupt_me.txt");
        let mut raw_c = std::fs::read(&p_corrupt).unwrap();
        raw_c[10] ^= 0xFF;
        std::fs::write(&p_corrupt, raw_c).unwrap();

        // Plant symlink `target/notes -> outside` inside target directory!
        let target = home.join("AdvTarget");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&outside, target.join("notes")).unwrap();

        let out = execute_restore(
            &bundle,
            &target,
            RestoreConflictPolicy::SkipExisting,
            &env,
            None,
            None,
        );
        assert_eq!(
            out.status,
            BackupOpStatus::PartialFailure,
            "partial restore with corrupt file + blocked symlink must report PartialFailure"
        );
        assert!(out.failed_items >= 2);

        // ZERO corrupt or `.tmp` files in target, ZERO escaped files in `outside`!
        assert!(!target.join("corrupt_me.txt").exists());
        assert!(!outside.join("inside.txt").exists());
        for ent in std::fs::read_dir(&target).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".banyux-restore-"),
                "leftover tmp: {name}"
            );
        }

        // Permission sanitization: `good.txt` stripped of `0o022` (`0o755`), `evil.desktop` stripped of `+x` (`0o644`)!
        let good_mode = std::fs::symlink_metadata(target.join("good.txt"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(
            good_mode & 0o7022,
            0,
            "no setuid/setgid/sticky/group-write/world-write"
        );
        let desktop_mode = std::fs::symlink_metadata(target.join("evil.desktop"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(
            desktop_mode & 0o7133,
            0,
            ".desktop file must never be restored executable or group/world writable: 0o{desktop_mode:04o}"
        );

        // Simulated ENOSPC during restore cleans up `.banyux-restore-*.tmp`
        let target_enospc = home.join("AdvTargetEnospc");
        std::fs::create_dir_all(&target_enospc).unwrap();
        let mut enospc_env = env.clone();
        enospc_env.max_write_bytes_for_test = Some(10_000);
        let out_enospc = execute_restore(
            &bundle,
            &target_enospc,
            RestoreConflictPolicy::SkipExisting,
            &enospc_env,
            None,
            None,
        );
        assert!(matches!(
            out_enospc.status,
            BackupOpStatus::Failed | BackupOpStatus::PartialFailure
        ));
        for ent in std::fs::read_dir(&target_enospc).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".banyux-restore-"));
        }
    }

    #[test]
    fn large_16mib_and_1200_file_roundtrip_multi_epoch_worker_and_zero_unwrap_static_audit() {
        let sb = TempSandbox::new("scale_worker");
        let home = sb.root.join("home_user");
        let src = home.join("Dataset");
        let dst = sb.root.join("Vault");
        let restored = home.join("RestoredDataset");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::create_dir_all(&restored).unwrap();

        // 16 MiB deterministic binary file + 1,200 small files across 12 subdirectories
        let large_bytes: Vec<u8> = (0usize..(16 * 1024 * 1024))
            .map(|i| (i.wrapping_mul(131).wrapping_add(17) & 0xFF) as u8)
            .collect();
        std::fs::write(src.join("large_16mib.bin"), &large_bytes).unwrap();
        for d in 0..12 {
            let sub = src.join(format!("batch_{d:02}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..100 {
                std::fs::write(
                    sub.join(format!("item_{f:03}.txt")),
                    format!("payload-{d}-{f}"),
                )
                .unwrap();
            }
        }

        let env = test_env(&home);
        let (tx, rx) = std::sync::mpsc::channel::<BackupWorkerEvent>();
        let worker = BackupRecoveryWorker::new(move |ev| {
            let _ = tx.send(ev);
        });

        // Multi-epoch preview + backup + verify + restore through BackupRecoveryWorker
        let p_ep = worker.request_source_preview_with_env(src.clone(), dst.clone(), env.clone());
        assert!(p_ep > 0);
        let mut saw_preview = false;
        while let Ok(ev) = rx.recv_timeout(std::time::Duration::from_secs(10)) {
            if let BackupWorkerEvent::SourcePreviewReady { epoch, result } = ev {
                if epoch == p_ep {
                    let prev = result.unwrap().unwrap();
                    assert_eq!(prev.file_count, 1201);
                    saw_preview = true;
                    break;
                }
            }
        }
        assert!(saw_preview);

        let b_ep = worker.request_backup_with_env(src.clone(), dst.clone(), env.clone());
        assert!(b_ep > 0);
        let mut bundle_path = None;
        while let Ok(ev) = rx.recv_timeout(std::time::Duration::from_secs(20)) {
            if let BackupWorkerEvent::JobCompleted(done) = ev {
                if done.epoch == b_ep {
                    let out = done.backup.unwrap();
                    assert_eq!(out.status, BackupOpStatus::Completed);
                    assert_eq!(out.files_copied, 1201);
                    assert_eq!(done.history.kind, OperationKind::Backup);
                    bundle_path = out.bundle_path;
                    break;
                }
            }
        }
        let bundle = bundle_path.expect("bundle created");

        let v_ep = worker.request_verify_with_env(bundle.clone(), env.clone());
        let mut verified_ok = false;
        while let Ok(ev) = rx.recv_timeout(std::time::Duration::from_secs(20)) {
            if let BackupWorkerEvent::JobCompleted(done) = ev {
                if done.epoch == v_ep {
                    let rep = done.verify.unwrap();
                    assert_eq!(rep.status, IntegrityStatus::Verified);
                    assert_eq!(rep.files_verified, 1201);
                    verified_ok = true;
                    break;
                }
            }
        }
        assert!(verified_ok);

        let r_ep = worker.request_restore_with_env(
            bundle.clone(),
            restored.clone(),
            RestoreConflictPolicy::SkipExisting,
            env.clone(),
        );
        let mut restored_ok = false;
        while let Ok(ev) = rx.recv_timeout(std::time::Duration::from_secs(20)) {
            if let BackupWorkerEvent::JobCompleted(done) = ev {
                if done.epoch == r_ep {
                    let out = done.restore.unwrap();
                    assert_eq!(out.status, BackupOpStatus::Completed);
                    assert_eq!(out.files_restored, 1201);
                    restored_ok = true;
                    break;
                }
            }
        }
        assert!(restored_ok);
        assert_eq!(
            std::fs::read(restored.join("large_16mib.bin")).unwrap(),
            large_bytes
        );
        assert_eq!(
            std::fs::read_to_string(restored.join("batch_11/item_099.txt")).unwrap(),
            "payload-11-99"
        );

        worker.shutdown();
        assert!(!worker.is_worker_spawned());

        // Static audit: zero `.unwrap(` or `.expect(` in production Stage 8 code!
        let sys_src = include_str!("backup_recovery.rs");
        let prod_sys = sys_src.split("#[cfg(test)]").next().unwrap_or("");
        assert!(
            !prod_sys.contains(".unwrap(") && !prod_sys.contains(".expect("),
            "production src/system/backup_recovery.rs must contain zero .unwrap() or .expect()"
        );
        let ui_src = include_str!("../ui/pages/backup_recovery.rs");
        assert!(
            !ui_src.contains(".unwrap(") && !ui_src.contains(".expect("),
            "production src/ui/pages/backup_recovery.rs must contain zero .unwrap() or .expect()"
        );
    }

    #[test]
    fn review_regressions_c1_to_c5_i2_to_i7_and_m1_to_m5() {
        use std::os::unix::fs::PermissionsExt;

        let sb = TempSandbox::new("adv_regressions");
        let home = sb.root.join("home_user");
        let src = home.join("SourceC1");
        let dst = sb.root.join("Vault");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();

        let env = test_env(&home);

        // C1: Unicode C1 control characters (`U+0085`, `U+009F`) in filename must round-trip losslessly!
        let c1_name = "c1_\u{0085}_\u{009F}_report.txt";
        std::fs::write(src.join(c1_name), b"c1-control-payload").unwrap();

        // C5: Non-UTF-8 `.desktop` filename (`b"evil_\xff.desktop"`) with 0o755 must strip `+x` on restore!
        let non_utf8_desktop = PathBuf::from(OsStr::from_bytes(b"evil_\xff.desktop"));
        std::fs::write(src.join(&non_utf8_desktop), b"[Desktop Entry]\nExec=sh\n").unwrap();
        std::fs::set_permissions(
            src.join(&non_utf8_desktop),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // I4: Depth-32 nested directory containing a regular file (`d01/.../d32/leaf.txt`) must succeed!
        let mut deep_dir = src.clone();
        for d in 1..=32 {
            deep_dir.push(format!("d{d:02}"));
        }
        std::fs::create_dir_all(&deep_dir).unwrap();
        std::fs::write(deep_dir.join("leaf.txt"), b"depth-32-leaf").unwrap();

        let prev = preview_backup_source(&src, &dst, &env, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            prev.file_count, 3,
            "C1 + C5 + depth-32 leaf must all be included"
        );
        assert_eq!(prev.exclusions.total(), 0);

        let bk = execute_backup(&src, &dst, &env, None, None);
        assert_eq!(bk.status, BackupOpStatus::Completed);
        // M3: Honest wording ("sealed snapshot" before read-back verification)
        assert!(
            bk.summary_message.contains("sealed snapshot"),
            "expected honest 'sealed snapshot' wording, got: {}",
            bk.summary_message
        );
        let bundle = bk.bundle_path.unwrap();

        let ver = verify_backup_bundle(&bundle, &env, None, None);
        assert_eq!(
            ver.status,
            IntegrityStatus::Verified,
            "C1 & depth-32 bundle must verify cleanly: {:?}",
            ver.issues
        );

        let rst_dir = home.join("RestoredC1");
        std::fs::create_dir_all(&rst_dir).unwrap();
        let rst = execute_restore(
            &bundle,
            &rst_dir,
            RestoreConflictPolicy::SkipExisting,
            &env,
            None,
            None,
        );
        assert_eq!(rst.status, BackupOpStatus::Completed);
        assert_eq!(
            std::fs::read(rst_dir.join(c1_name)).unwrap(),
            b"c1-control-payload"
        );
        let desktop_restored_mode = std::fs::symlink_metadata(rst_dir.join(&non_utf8_desktop))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(
            desktop_restored_mode & 0o7133,
            0,
            "C5: non-UTF-8 .desktop must strip execute & group/world write bits: 0o{desktop_restored_mode:04o}"
        );

        // C2: Sparse size-amplification bomb (`manifest size = 4`, actual `payload` file = `64 MiB`)
        // must be rejected BEFORE writing to `.banyux-restore-*.tmp`!
        let bomb_src = home.join("BombSrc");
        std::fs::create_dir_all(&bomb_src).unwrap();
        std::fs::write(bomb_src.join("bomb.bin"), b"tiny").unwrap();
        let bomb_bundle = execute_backup(&bomb_src, &dst, &env, None, None)
            .bundle_path
            .unwrap();
        let bomb_payload = bomb_bundle.join("payload/bomb.bin");
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&bomb_payload)
                .unwrap();
            f.set_len(64 * 1024 * 1024).unwrap();
        }
        let bomb_target = home.join("BombTarget");
        std::fs::create_dir_all(&bomb_target).unwrap();
        let mut strict_write_env = env.clone();
        strict_write_env.max_write_bytes_for_test = Some(1024);
        let bomb_out = execute_restore(
            &bomb_bundle,
            &bomb_target,
            RestoreConflictPolicy::SkipExisting,
            &strict_write_env,
            None,
            None,
        );
        assert_eq!(bomb_out.status, BackupOpStatus::Failed);
        assert!(
            !bomb_out.summary_message.contains("ENOSPC"),
            "C2: must reject st_size != manifest size BEFORE writing to target disk, got: {}",
            bomb_out.summary_message
        );
        assert!(!bomb_target.join("bomb.bin").exists());

        // C4.1: Symlinked dotdir (`~/.config -> ~/dotfiles/config`) MUST block in-place policies!
        let real_dotfiles = home.join("dotfiles/config/autostart");
        std::fs::create_dir_all(&real_dotfiles).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/config"), home.join(".config")).unwrap();
        let via_dot_symlink = home.join(".config/autostart");
        let dot_prev = preview_restore(&bundle, &via_dot_symlink, &env, None)
            .unwrap()
            .unwrap();
        assert!(
            !dot_prev.allow_in_place_policies,
            "C4.1: symlinked ~/.config/autostart must block in-place policies"
        );
        assert!(validate_restore_target(
            &bundle,
            &via_dot_symlink,
            RestoreConflictPolicy::SkipExisting,
            &env
        )
        .is_err());

        // C4.4: Restoring into an existing sibling `banyux-backup-*` bundle must be rejected!
        assert!(validate_restore_target(
            &bundle,
            &bomb_bundle,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env
        )
        .is_err());

        // I2: Copied bundle folder whose directory name != sealed snapshot_id must fail verification & listing!
        let copied_bundle = dst.join("backup_manual_copy");
        std::fs::create_dir_all(copied_bundle.join("payload")).unwrap();
        std::fs::copy(
            bomb_bundle.join(MANIFEST_FILENAME),
            copied_bundle.join(MANIFEST_FILENAME),
        )
        .unwrap();
        assert_eq!(
            verify_backup_bundle(&copied_bundle, &env, None, None).status,
            IntegrityStatus::Failed,
            "I2: non-matching directory name must fail verification"
        );
        let (_, listed_snaps) = list_destination_backups(&dst, &env).unwrap();
        let copied_listed = listed_snaps
            .iter()
            .find(|s| s.bundle_path == copied_bundle)
            .expect("copied bundle listed");
        assert_eq!(copied_listed.integrity, IntegrityStatus::Failed);

        // I4.2: Overlong `> 512 B` source path must truncate header cleanly and succeed backup + verify!
        let mut long_src = home.join("LongPath");
        for i in 0..8 {
            long_src.push(format!("segment_{i:02}_{}", "x".repeat(65)));
        }
        std::fs::create_dir_all(&long_src).unwrap();
        std::fs::write(long_src.join("ok.txt"), b"deep-source-root").unwrap();
        let long_bk = execute_backup(&long_src, &dst, &env, None, None);
        assert_eq!(
            long_bk.status,
            BackupOpStatus::Completed,
            "I4.2: >512B source_display must truncate cleanly: {}",
            long_bk.summary_message
        );
        assert_eq!(
            verify_backup_bundle(&long_bk.bundle_path.unwrap(), &env, None, None).status,
            IntegrityStatus::Verified
        );

        // I5: Type collision (`existing directory` at manifest `RegularFile` path) under `RestoreOnlyMissing`
        // must report `PartialFailure` / `Failed` (NOT `Completed`)!
        let col_target = home.join("CollisionTarget");
        std::fs::create_dir_all(col_target.join(c1_name)).unwrap(); // directory where file should go!
        let col_out = execute_restore(
            &bundle,
            &col_target,
            RestoreConflictPolicy::RestoreOnlyMissing,
            &env,
            None,
            None,
        );
        assert_eq!(
            col_out.status,
            BackupOpStatus::PartialFailure,
            "I5: directory/symlink collision on file path must not report Completed under RestoreOnlyMissing"
        );
        assert!(col_out.failed_items >= 1);

        // M4: `preview_restore` probes existing `restored-<snapshot_id>` and reports `-02`!
        let first_new = execute_restore(
            &bundle,
            &rst_dir,
            RestoreConflictPolicy::RestoreIntoNewDirectory,
            &env,
            None,
            None,
        );
        assert_eq!(first_new.status, BackupOpStatus::Completed);
        let next_prev = preview_restore(&bundle, &rst_dir, &env, None)
            .unwrap()
            .unwrap();
        assert!(
            next_prev.new_subfolder_name.ends_with("-02"),
            "M4: preview_restore must report next available -02 subfolder, got: {}",
            next_prev.new_subfolder_name
        );

        // C3: Pre-commit `syncfs` failure during `execute_restore` must unlink all staged `.tmp` files
        // BEFORE renaming to final names — leaving ZERO 0-byte/partial final files and ZERO `.tmp` files!
        let syncfs_fail_target = home.join("SyncfsFailTarget");
        std::fs::create_dir_all(&syncfs_fail_target).unwrap();
        let mut syncfs_fail_env = env.clone();
        syncfs_fail_env.fail_restore_syncfs_for_test = true;
        let syncfs_out = execute_restore(
            &bomb_bundle, // wait: bomb_bundle was tampered above, use a clean small bundle!
            &syncfs_fail_target,
            RestoreConflictPolicy::SkipExisting,
            &syncfs_fail_env,
            None,
            None,
        );
        let _ = syncfs_out;
        let clean_c3_target = home.join("CleanC3Target");
        std::fs::create_dir_all(&clean_c3_target).unwrap();
        let clean_c3_out = execute_restore(
            &bundle,
            &clean_c3_target,
            RestoreConflictPolicy::SkipExisting,
            &syncfs_fail_env,
            None,
            None,
        );
        assert!(matches!(
            clean_c3_out.status,
            BackupOpStatus::Failed | BackupOpStatus::PartialFailure
        ));
        assert_eq!(
            clean_c3_out.files_restored, 0,
            "C3: zero files may be committed when pre-commit syncfs fails!"
        );
        assert!(!clean_c3_target.join(c1_name).exists());
        for ent in std::fs::read_dir(&clean_c3_target).unwrap().flatten() {
            let n = ent.file_name().to_string_lossy().to_string();
            assert!(
                !n.starts_with(".banyux-restore-"),
                "C3: leftover staged .tmp after syncfs failure: {n}"
            );
        }

        // C4.2: Custom `XDG_CONFIG_HOME` outside `$HOME/.*` must also block in-place restore policies,
        // and `passwd_home_dir_for_euid` resolves a real absolute home directory!
        assert!(
            passwd_home_dir_for_euid().is_some(),
            "C4.2: getpwuid_r fallback must resolve current euid home"
        );
        let custom_xdg_cfg = sb.root.join("custom_xdg_config");
        std::fs::create_dir_all(custom_xdg_cfg.join("autostart")).unwrap();
        let mut xdg_env = env.clone();
        xdg_env.xdg_config_home = Some(custom_xdg_cfg.clone());
        let xdg_prev = preview_restore(&bundle, &custom_xdg_cfg.join("autostart"), &xdg_env, None)
            .unwrap()
            .unwrap();
        assert!(
            !xdg_prev.allow_in_place_policies,
            "C4.2: XDG_CONFIG_HOME subtree must restrict in-place restore policies"
        );

        // I6: Mid-restore cancellation after directory creation must still finalize created directory modes (`0o755`, not stranded `0o700`)!
        let cancel_src = home.join("CancelDirSrc");
        std::fs::create_dir_all(cancel_src.join("shared_dir")).unwrap();
        std::fs::set_permissions(
            cancel_src.join("shared_dir"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(
            cancel_src.join("shared_dir/big.bin"),
            vec![b'Z'; 256 * 1024],
        )
        .unwrap();
        let cancel_bundle = execute_backup(&cancel_src, &dst, &env, None, None)
            .bundle_path
            .unwrap();
        let cancel_target = home.join("CancelDirTarget");
        std::fs::create_dir_all(&cancel_target).unwrap();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag_cb = cancel_flag.clone();
        let cancel_out = execute_restore(
            &cancel_bundle,
            &cancel_target,
            RestoreConflictPolicy::SkipExisting,
            &env,
            Some(&cancel_flag),
            Some(&move |_prog| {
                cancel_flag_cb.store(true, Ordering::Relaxed);
            }),
        );
        assert_eq!(cancel_out.status, BackupOpStatus::Cancelled);
        let d_mode = std::fs::symlink_metadata(cancel_target.join("shared_dir"))
            .unwrap()
            .mode()
            & 0o777;
        assert_eq!(
            d_mode, 0o755,
            "I6: cancelled restore must still finalize created directory mode to 0o755, got 0o{d_mode:o}"
        );

        // I7: Unmounted `/media/<user>` (3 components, absent from `mounts_file`) must be rejected by root guards!
        assert!(
            check_role_forbidden_prefixes(
                Path::new("/media/banyuxuser"),
                RootRole::DestinationWrite,
                &env
            )
            .is_err(),
            "I7: unmounted /media/<user> container must be blocked"
        );

        // M2: `count_orphan_staging_dirs` counts leftover `.banyux-staging-*` directories accurately!
        std::fs::create_dir_all(dst.join(".banyux-staging-1700000000-9999-1")).unwrap();
        assert_eq!(count_orphan_staging_dirs(&dst, &env), 1);

        // M4: `VerificationReport.total_issue_count` counts all 70 issues even when `issues` Vec caps at 64!
        let extra_bundle = execute_backup(&cancel_src, &dst, &env, None, None)
            .bundle_path
            .unwrap();
        for idx in 0..70 {
            std::fs::write(
                extra_bundle.join(format!("payload/unlisted_{idx:03}.tmp")),
                b"x",
            )
            .unwrap();
        }
        let extra_ver = verify_backup_bundle(&extra_bundle, &env, None, None);
        assert_eq!(extra_ver.status, IntegrityStatus::Failed);
        assert_eq!(extra_ver.issues.len(), MAX_DIAGNOSTIC_ISSUES);
        assert_eq!(
            extra_ver.total_issue_count, 70,
            "M4: total_issue_count must track uncapped issue count (70), not truncate at 64"
        );

        // M5: `Sha256` 64-bit bit-length padding above 512 MiB (`>= 2^32` bits) must preserve upper 32 bits!
        let mut h_low = Sha256::new();
        h_low.block[..3].copy_from_slice(b"abc");
        h_low.block_len = 3;
        h_low.total_bytes = 3; // 24 bits (0x0000_0000_0000_0018)

        let mut h_over_512m = Sha256::new();
        h_over_512m.block[..3].copy_from_slice(b"abc");
        h_over_512m.block_len = 3;
        h_over_512m.total_bytes = 0x2000_0003; // 512 MiB + 3 B = 0x0000_0001_0000_0018 bits!

        let mut expected_state = SHA256_H0;
        let mut expected_block = [0u8; 64];
        expected_block[..3].copy_from_slice(b"abc");
        expected_block[3] = 0x80;
        expected_block[56..64].copy_from_slice(&0x0000_0001_0000_0018u64.to_be_bytes());
        compress_sha256_block(&mut expected_state, &expected_block);
        let mut expected_digest = [0u8; 32];
        for (i, w) in expected_state.iter().enumerate() {
            expected_digest[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }

        let got_over_512m = h_over_512m.finalize();
        assert_eq!(got_over_512m, expected_digest);
        assert_ne!(
            got_over_512m,
            h_low.finalize(),
            "M5: >512 MiB bit-length must never wrap to 32 bits"
        );
    }
}
