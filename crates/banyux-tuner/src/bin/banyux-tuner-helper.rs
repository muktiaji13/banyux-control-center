// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::helper_proto::{execute_helper_request_str, MAX_HELPER_REQ_BYTES};
use banyux_tuner::paths::TunerPaths;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    // Normalize umask so root-created /etc/sysctl.d/90-banyux-tuner.conf is readable (0644)
    // SAFETY: `umask` is async-signal-safe and always succeeds.
    unsafe {
        libc::umask(0o022);
    }

    let mut raw = Vec::new();
    if let Err(e) = io::stdin()
        .take((MAX_HELPER_REQ_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
    {
        eprintln!("Helper stdin read error: {e}");
        return ExitCode::from(2);
    }
    if raw.len() > MAX_HELPER_REQ_BYTES {
        eprintln!("Helper request exceeds maximum allowed size");
        return ExitCode::from(5);
    }
    let Ok(req_str) = std::str::from_utf8(&raw) else {
        eprintln!("Helper request must be valid UTF-8");
        return ExitCode::from(5);
    };

    let paths = TunerPaths::real_system();
    match execute_helper_request_str(&paths, req_str) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(1))
        }
    }
}
