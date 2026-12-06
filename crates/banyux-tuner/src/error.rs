// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunerError {
    Io(String),
    Parse(String),
    Validation(String),
    Unsupported(String),
    SafetyViolation(String),
    PermissionDenied(String),
    ConflictDetected(String),
    VerificationFailed(String),
    HelperFailed(String),
    ConfirmationRequired(String),
    NotFound(String),
}

impl TunerError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Validation(_) | Self::Parse(_) => 2,
            Self::Unsupported(_) => 3,
            Self::PermissionDenied(_) | Self::ConfirmationRequired(_) => 4,
            Self::SafetyViolation(_) | Self::ConflictDetected(_) => 5,
            Self::VerificationFailed(_) | Self::HelperFailed(_) => 6,
            Self::NotFound(_) => 7,
            Self::Io(_) => 1,
        }
    }
}

impl fmt::Display for TunerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Parse(msg) => write!(f, "Parse error: {msg}"),
            Self::Validation(msg) => write!(f, "Validation error: {msg}"),
            Self::Unsupported(msg) => write!(f, "Unsupported capability: {msg}"),
            Self::SafetyViolation(msg) => write!(f, "Safety policy violation: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "Permission denied: {msg}"),
            Self::ConflictDetected(msg) => write!(f, "External configuration conflict: {msg}"),
            Self::VerificationFailed(msg) => write!(f, "Post-apply verification failed: {msg}"),
            Self::HelperFailed(msg) => write!(f, "Privileged helper failed: {msg}"),
            Self::ConfirmationRequired(msg) => write!(f, "Confirmation required: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
        }
    }
}

impl std::error::Error for TunerError {}
