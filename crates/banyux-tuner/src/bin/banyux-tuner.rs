// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::paths::TunerPaths;
use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let paths = TunerPaths::real_system();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = run_cli_with_paths(&args, &paths, &mut stdout, &mut stderr);
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    }
}
