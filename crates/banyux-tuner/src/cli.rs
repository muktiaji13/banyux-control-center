// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::error::TunerError;
use crate::inspector::{format_system_profile, inspect_system, system_profile_to_json};
use crate::paths::TunerPaths;
use std::io::Write;

pub fn run_cli_with_paths<W1: Write, W2: Write>(
    args: &[String],
    paths: &TunerPaths,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    match dispatch_cli(args, paths, stdout) {
        Ok(()) => 0,
        Err(err) => {
            let _ = writeln!(stderr, "Error: {err}");
            err.exit_code()
        }
    }
}

fn dispatch_cli<W: Write>(
    args: &[String],
    paths: &TunerPaths,
    stdout: &mut W,
) -> Result<(), TunerError> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("--help");
    let json = args.iter().skip(2).any(|a| a == "--json");

    match sub {
        "-h" | "--help" | "help" => {
            write_help(stdout)?;
            Ok(())
        }
        "-V" | "--version" | "version" => {
            writeln!(stdout, "banyux-tuner {}", env!("CARGO_PKG_VERSION"))
                .map_err(|e| TunerError::Io(e.to_string()))?;
            Ok(())
        }
        "inspect" => {
            let profile = inspect_system(paths)?;
            if json {
                writeln!(stdout, "{}", system_profile_to_json(&profile))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_system_profile(&profile))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        other => Err(TunerError::Validation(format!(
            "Unknown command '{other}'. Run 'banyux-tuner --help' for usage."
        ))),
    }
}

fn write_help<W: Write>(stdout: &mut W) -> Result<(), TunerError> {
    let text = "\
BANYUX System Tuner (banyux-tuner)
Hardware-aware Linux system analysis and safe configuration tuning for BANYUX OS.

USAGE:
  banyux-tuner <COMMAND> [OPTIONS]

COMMANDS:
  inspect                        Inspect hardware, OS, memory/PSI, ZRAM, storage, GPU & power
  analyze [--samples N]          Collect bounded metrics & run deterministic diagnostics
  recommend                      Generate evidence-based safe optimization recommendations
  profiles                       List optimization profiles & hardware compatibility
  plan <profile-or-rec-id>       Preview & save a validated tuning plan (dry-run)
  apply <plan-id> [--yes]        Back up, apply, and verify a saved tuning plan
  status                         Show active tuning status and system summary
  history                        List recorded tuning transactions
  rollback <tx-id> [--yes]       Safely roll back a recorded transaction
  benchmark [--save|--compare]   Capture or compare honest before/after metrics

OPTIONS:
  --json                         Emit structured JSON output
  -h, --help                     Print help information
  -V, --version                  Print version information
";
    write!(stdout, "{text}").map_err(|e| TunerError::Io(e.to_string()))
}
