// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::analyzer::{analysis_report_to_json, analyze_system, format_analysis_report};
use crate::benchmark::{
    compare_benchmarks, comparison_to_json, format_benchmark_comparison, format_benchmark_snapshot,
    load_benchmark_snapshot, run_benchmark, save_benchmark_snapshot, snapshot_to_json,
};
use crate::error::TunerError;
use crate::fs_safe::json_escape;
use crate::inspector::{format_system_profile, inspect_system, system_profile_to_json};
use crate::metrics::collect_metrics_window;
use crate::paths::TunerPaths;
use crate::planner::{create_plan_from_selector, format_plan, plan_to_json};
use crate::profiles::{evaluate_all_profiles, format_profiles_report, profiles_to_json};
use crate::recommender::{
    format_recommendation_report, generate_recommendations, recommendation_report_to_json,
};
use crate::rollback::{rollback_report_to_json, rollback_transaction};
use crate::transaction::{apply_plan, list_transactions, transaction_to_json, ApplyOptions};
use std::io::Write;
use std::path::Path;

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

fn parse_flag_u64(args: &[String], flag: &str, default_val: u64) -> Result<u64, TunerError> {
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == flag {
            let Some(val_str) = args.get(i + 1) else {
                return Err(TunerError::Validation(format!(
                    "Flag '{flag}' requires an integer value."
                )));
            };
            return val_str.parse::<u64>().map_err(|_| {
                TunerError::Validation(format!("Invalid numeric value '{val_str}' for '{flag}'."))
            });
        }
        i += 1;
    }
    Ok(default_val)
}

fn parse_flag_str<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, TunerError> {
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == flag {
            let Some(val) = args.get(i + 1) else {
                return Err(TunerError::Validation(format!(
                    "Flag '{flag}' requires a value."
                )));
            };
            return Ok(Some(val.as_str()));
        }
        i += 1;
    }
    Ok(None)
}

fn first_positional(args: &[String]) -> Option<&str> {
    let mut i = 2usize;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "--samples" | "--interval-ms" | "--save" | "--compare" | "--baseline"
        ) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return Some(a);
        }
        i += 1;
    }
    None
}

fn dispatch_cli<W: Write>(
    args: &[String],
    paths: &TunerPaths,
    stdout: &mut W,
) -> Result<(), TunerError> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("--help");
    let json = args.iter().skip(2).any(|a| a == "--json");
    let yes = args.iter().skip(2).any(|a| a == "--yes" || a == "-y");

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
        "analyze" => {
            let samples = parse_flag_u64(args, "--samples", 3)? as usize;
            let interval_ms = parse_flag_u64(args, "--interval-ms", 200)?;
            let profile = inspect_system(paths)?;
            let window = collect_metrics_window(paths, samples, interval_ms)?;
            let report = analyze_system(&profile, &window);
            if json {
                writeln!(stdout, "{}", analysis_report_to_json(&report))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_analysis_report(&report))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "recommend" => {
            let samples = parse_flag_u64(args, "--samples", 3)? as usize;
            let interval_ms = parse_flag_u64(args, "--interval-ms", 150)?;
            let profile = inspect_system(paths)?;
            let window = collect_metrics_window(paths, samples, interval_ms)?;
            let analysis = analyze_system(&profile, &window);
            let recs = generate_recommendations(paths, &profile, &analysis);
            if json {
                writeln!(stdout, "{}", recommendation_report_to_json(&recs))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_recommendation_report(&recs))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "profiles" => {
            let profile = inspect_system(paths)?;
            let evals = evaluate_all_profiles(paths, &profile);
            if json {
                writeln!(stdout, "{}", profiles_to_json(&evals))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_profiles_report(&evals))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "plan" => {
            let selector = first_positional(args).ok_or_else(|| {
                TunerError::Validation(
                    "Missing target, recommendation ID, or profile name for 'plan'.".to_string(),
                )
            })?;
            let plan = create_plan_from_selector(paths, selector)?;
            if json {
                writeln!(stdout, "{}", plan_to_json(&plan))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_plan(&plan))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "apply" => {
            let plan_id = first_positional(args).ok_or_else(|| {
                TunerError::Validation("Missing <plan-id> for 'apply'.".to_string())
            })?;
            let tx = apply_plan(paths, plan_id, ApplyOptions { confirmed: yes })?;
            if json {
                writeln!(stdout, "{}", transaction_to_json(&tx))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                writeln!(
                    stdout,
                    "Applied transaction {} (state: {}, {} verified change(s)).",
                    tx.tx_id,
                    tx.state.as_str(),
                    tx.entries.len()
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "status" => {
            let profile = inspect_system(paths)?;
            let history = list_transactions(paths)?;
            let latest = history.first();
            if json {
                let latest_str = latest
                    .map(transaction_to_json)
                    .unwrap_or_else(|| "null".to_string());
                writeln!(
                    stdout,
                    "{{\"governor\":{},\"swappiness\":{},\"active_power_profile\":{},\"transaction_count\":{},\"latest_transaction\":{}}}",
                    profile
                        .cpu
                        .scaling_governor
                        .as_ref()
                        .map(|g| format!("\"{}\"", json_escape(g)))
                        .unwrap_or_else(|| "null".to_string()),
                    profile
                        .memory
                        .swappiness
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".to_string()),
                    profile
                        .power
                        .active_profile
                        .as_ref()
                        .map(|p| format!("\"{}\"", json_escape(p)))
                        .unwrap_or_else(|| "null".to_string()),
                    history.len(),
                    latest_str
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                writeln!(stdout, "=== BANYUX System Tuner — Active Status ===")
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                writeln!(
                    stdout,
                    "CPU Governor    : {}",
                    profile.cpu.scaling_governor.as_deref().unwrap_or("n/a")
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
                writeln!(
                    stdout,
                    "VM Swappiness   : {}",
                    profile
                        .memory
                        .swappiness
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "n/a".to_string())
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
                writeln!(
                    stdout,
                    "Power Profile   : {}",
                    profile.power.active_profile.as_deref().unwrap_or("n/a")
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
                writeln!(stdout, "Transactions    : {}", history.len())
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                if let Some(tx) = latest {
                    writeln!(
                        stdout,
                        "Last Transaction: {} ({}, source={})",
                        tx.tx_id,
                        tx.state.as_str(),
                        tx.source_label
                    )
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                }
            }
            Ok(())
        }
        "history" => {
            let history = list_transactions(paths)?;
            if json {
                let items: Vec<String> = history.iter().map(transaction_to_json).collect();
                writeln!(stdout, "{{\"transactions\":[{}]}}", items.join(","))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else if history.is_empty() {
                writeln!(stdout, "No tuning transactions recorded.")
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                writeln!(stdout, "=== BANYUX System Tuner — Transaction History ===")
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                for tx in &history {
                    writeln!(
                        stdout,
                        "- {} | state={} | source={} | changes={}",
                        tx.tx_id,
                        tx.state.as_str(),
                        tx.source_label,
                        tx.entries.len()
                    )
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                }
            }
            Ok(())
        }
        "rollback" => {
            let tx_id = first_positional(args).ok_or_else(|| {
                TunerError::Validation("Missing <transaction-id> for 'rollback'.".to_string())
            })?;
            let report = rollback_transaction(paths, tx_id, yes)?;
            if json {
                writeln!(stdout, "{}", rollback_report_to_json(&report))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                writeln!(
                    stdout,
                    "Rollback {} finished with status: {}",
                    report.tx_id,
                    report.status.as_str()
                )
                .map_err(|e| TunerError::Io(e.to_string()))?;
                for o in &report.outcomes {
                    writeln!(
                        stdout,
                        "  - {} : {} (restored={}, conflict={})",
                        o.target, o.detail, o.restored, o.conflict_detected
                    )
                    .map_err(|e| TunerError::Io(e.to_string()))?;
                }
            }
            Ok(())
        }
        "benchmark" => {
            let samples = parse_flag_u64(args, "--samples", 3)? as usize;
            let interval_ms = parse_flag_u64(args, "--interval-ms", 150)?;
            let save_path = parse_flag_str(args, "--save")?;
            let compare_path =
                parse_flag_str(args, "--compare")?.or(parse_flag_str(args, "--baseline")?);

            let current = run_benchmark(paths, samples, interval_ms, true)?;
            if let Some(sp) = save_path {
                save_benchmark_snapshot(Path::new(sp), &current)?;
            }

            if let Some(cp) = compare_path {
                let baseline = load_benchmark_snapshot(Path::new(cp))?;
                let cmp = compare_benchmarks(&baseline, &current);
                if json {
                    writeln!(stdout, "{}", comparison_to_json(&cmp))
                        .map_err(|e| TunerError::Io(e.to_string()))?;
                } else {
                    write!(stdout, "{}", format_benchmark_comparison(&cmp))
                        .map_err(|e| TunerError::Io(e.to_string()))?;
                }
            } else if json {
                writeln!(stdout, "{}", snapshot_to_json(&current))
                    .map_err(|e| TunerError::Io(e.to_string()))?;
            } else {
                write!(stdout, "{}", format_benchmark_snapshot(&current))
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
  apply <plan-id> --yes          Back up, apply, and verify a saved tuning plan
  status                         Show active tuning status and system summary
  history                        List recorded tuning transactions
  rollback <tx-id> --yes         Safely roll back a recorded transaction
  benchmark [--save|--compare]   Capture or compare honest before/after metrics

OPTIONS:
  --yes, -y                      Explicitly confirm apply or rollback modification
  --json                         Emit structured JSON output
  -h, --help                     Print help information
  -V, --version                  Print version information
";
    write!(stdout, "{text}").map_err(|e| TunerError::Io(e.to_string()))
}
