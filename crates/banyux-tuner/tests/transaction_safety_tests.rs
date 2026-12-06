// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_tuner::cli::run_cli_with_paths;
use banyux_tuner::compatibility::TuningTarget;
use banyux_tuner::error::TunerError;
use banyux_tuner::helper_proto::{execute_helper_request_str, parse_helper_request};
use banyux_tuner::paths::TunerPaths;
use banyux_tuner::planner::create_plan_from_targets;
use banyux_tuner::rollback::{rollback_transaction, RollbackStatus};
use banyux_tuner::transaction::{
    apply_plan_with_hook, list_transactions, ApplyOptions, TransactionState,
};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempSysroot(PathBuf);

impl TempSysroot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "banyux_tuner_tx_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(base: &Path, rel: &str, content: &str) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

fn seed_tunable_sysroot(base: &Path) {
    write_file(
        base,
        "etc/os-release",
        "PRETTY_NAME=\"BANYUX OS 24.04\"\nID=banyux\n",
    );
    write_file(
        base,
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Intel Celeron N4020\n",
    );
    write_file(base, "proc/stat", "cpu  1000 0 200 8800 50 0 0 0 0 0\n");
    write_file(base, "proc/loadavg", "0.40 0.35 0.30 1/200 1234\n");
    write_file(
        base,
        "proc/meminfo",
        "MemTotal: 8000000 kB\nMemFree: 2000000 kB\nMemAvailable: 5000000 kB\nSwapTotal: 2097152 kB\nSwapFree: 2097152 kB\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "60\n");
    write_file(base, "proc/sys/vm/vfs_cache_pressure", "100\n");
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_cpufreq\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    write_file(
        base,
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "powersave performance schedutil\n",
    );
    write_file(
        base,
        "etc/xdg/autostart/discord.desktop",
        "[Desktop Entry]\nType=Application\nName=Discord\nExec=/usr/bin/discord\nX-Custom-Delay=3\n",
    );
}

#[test]
fn full_plan_backup_apply_verify_history_and_entry_level_rollback_cycle() {
    let root = TempSysroot::new("full_cycle");
    let base = root.path();
    seed_tunable_sysroot(base);

    // Pre-populate unrelated key in 90-banyux-tuner.conf to prove entry-level preservation!
    write_file(
        base,
        "etc/sysctl.d/90-banyux-tuner.conf",
        "# Pre-existing setting\nvm.vfs_cache_pressure = 95\n",
    );

    let paths = TunerPaths::from_sysroot(base);
    let plan = create_plan_from_targets(
        &paths,
        "manual-test",
        vec![
            TuningTarget::SysctlVmSwappiness { value: 85 },
            TuningTarget::CpuScalingGovernor {
                governor: "schedutil".to_string(),
            },
            TuningTarget::UserAutostartDisable {
                desktop_id: "discord.desktop".to_string(),
            },
        ],
    )
    .expect("create plan");

    assert_eq!(plan.planned_changes.len(), 3);
    assert!(plan.skipped_changes.is_empty());

    // Unconfirmed apply MUST be rejected!
    let unconfirmed = apply_plan_with_hook(
        &paths,
        &plan.plan_id,
        ApplyOptions { confirmed: false },
        |_, _| Ok(()),
    );
    assert!(matches!(
        unconfirmed,
        Err(TunerError::ConfirmationRequired(_))
    ));

    // Confirmed apply succeeds, backs up originals, updates targets, and verifies live state
    let tx = apply_plan_with_hook(
        &paths,
        &plan.plan_id,
        ApplyOptions { confirmed: true },
        |_, _| Ok(()),
    )
    .expect("confirmed apply");

    assert_eq!(tx.state, TransactionState::AppliedVerified);
    assert_eq!(tx.entries.len(), 3);

    // Check live mutated targets
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "85"
    );
    let dropin = fs::read_to_string(base.join("etc/sysctl.d/90-banyux-tuner.conf")).unwrap();
    assert!(dropin.contains("vm.swappiness = 85"));
    assert!(
        dropin.contains("vm.vfs_cache_pressure = 95"),
        "unrelated key in sysctl drop-in must be preserved: {dropin}"
    );
    assert_eq!(
        fs::read_to_string(base.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor"))
            .unwrap()
            .trim(),
        "schedutil"
    );
    let user_desktop =
        fs::read_to_string(base.join("home/.config/autostart/discord.desktop")).unwrap();
    assert!(user_desktop.contains("Hidden=true"));
    assert!(user_desktop.contains("X-Custom-Delay=3"));

    // Transaction history persisted cleanly
    let history = list_transactions(&paths).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].tx_id, tx.tx_id);

    // Rollback restores exact prior state while keeping unrelated vm.vfs_cache_pressure=95!
    let rb = rollback_transaction(&paths, &tx.tx_id, true).expect("rollback transaction");
    assert_eq!(rb.status, RollbackStatus::CompletedClean);

    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "60"
    );
    let dropin_after = fs::read_to_string(base.join("etc/sysctl.d/90-banyux-tuner.conf")).unwrap();
    assert!(!dropin_after.contains("vm.swappiness"));
    assert!(dropin_after.contains("vm.vfs_cache_pressure = 95"));
    assert_eq!(
        fs::read_to_string(base.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor"))
            .unwrap()
            .trim(),
        "powersave"
    );
    assert!(
        !base.join("home/.config/autostart/discord.desktop").exists(),
        "user override created by tuner must be removed on rollback when absent originally"
    );
}

#[test]
fn partial_verification_failure_triggers_automatic_rollback_and_never_claims_success() {
    let root = TempSysroot::new("auto_rollback_on_verify_fail");
    let base = root.path();
    seed_tunable_sysroot(base);

    let paths = TunerPaths::from_sysroot(base);
    let plan = create_plan_from_targets(
        &paths,
        "verify-fail-test",
        vec![
            TuningTarget::SysctlVmSwappiness { value: 80 },
            TuningTarget::CpuScalingGovernor {
                governor: "schedutil".to_string(),
            },
        ],
    )
    .expect("create plan");

    // Simulate driver/firmware rejecting or clamping the 2nd change right before verification!
    let res = apply_plan_with_hook(
        &paths,
        &plan.plan_id,
        ApplyOptions { confirmed: true },
        |idx, p| {
            if idx == 1 {
                fs::write(
                    p.sys_dir
                        .join("devices/system/cpu/cpufreq/policy0/scaling_governor"),
                    "powersave\n",
                )
                .unwrap();
            }
            Ok(())
        },
    );

    assert!(
        matches!(res, Err(TunerError::VerificationFailed(_))),
        "expected VerificationFailed error, got {res:?}"
    );

    // Change #0 (swappiness=80) MUST have been automatically rolled back to 60!
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "60",
        "Change #0 must be rolled back automatically when Change #1 fails verification"
    );
    assert!(
        !base.join("etc/sysctl.d/90-banyux-tuner.conf").exists(),
        "Newly created drop-in must be removed on automatic rollback"
    );

    // Failed transaction MUST still be recorded honestly in history as RolledBackAfterFailure!
    let history = list_transactions(&paths).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].state,
        TransactionState::RolledBackAfterVerificationFailure
    );
}

#[test]
fn rollback_detects_concurrent_external_modifications_and_refuses_to_clobber_them() {
    let root = TempSysroot::new("external_conflict");
    let base = root.path();
    seed_tunable_sysroot(base);

    let paths = TunerPaths::from_sysroot(base);
    let plan = create_plan_from_targets(
        &paths,
        "conflict-test",
        vec![
            TuningTarget::SysctlVmSwappiness { value: 90 },
            TuningTarget::UserAutostartDisable {
                desktop_id: "discord.desktop".to_string(),
            },
        ],
    )
    .expect("create plan");

    let tx = apply_plan_with_hook(
        &paths,
        &plan.plan_id,
        ApplyOptions { confirmed: true },
        |_, _| Ok(()),
    )
    .expect("apply");

    // External user manually edits 90-banyux-tuner.conf to vm.swappiness = 35!
    write_file(
        base,
        "etc/sysctl.d/90-banyux-tuner.conf",
        "vm.swappiness = 35\n",
    );
    write_file(base, "proc/sys/vm/swappiness", "35\n");

    let rb = rollback_transaction(&paths, &tx.tx_id, true).expect("rollback runs conflict-safely");
    assert_eq!(rb.status, RollbackStatus::PartialConflictBlocked);

    // User's external edit (35) MUST remain intact — NOT overwritten with 60!
    assert_eq!(
        fs::read_to_string(base.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "35"
    );
    // Meanwhile, non-conflicting entry (discord.desktop) WAS cleanly rolled back!
    assert!(!base.join("home/.config/autostart/discord.desktop").exists());
}

#[test]
fn adversarial_security_tests_reject_symlinks_traversal_command_injection_and_forbidden_keys() {
    let root = TempSysroot::new("adversarial_sec");
    let base = root.path();
    seed_tunable_sysroot(base);
    let paths = TunerPaths::from_sysroot(base);

    // 1. Command injection & unknown sysctl keys rejected by helper protocol
    assert!(parse_helper_request(
        "schema = BANYUX-TUNER-HELPER-V1\nop = set_sysctl\nkey = kernel.randomize_va_space\nvalue = 0\n"
    )
    .is_err());
    assert!(parse_helper_request(
        "schema = BANYUX-TUNER-HELPER-V1\nop = set_governor\nvalue = performance; rm -rf /\n"
    )
    .is_err());
    assert!(parse_helper_request(
        "schema = BANYUX-TUNER-HELPER-V1\nop = set_sysctl\nkey = vm.swappiness\nvalue = 999\n"
    )
    .is_err());
    assert!(parse_helper_request(
        "schema = BANYUX-TUNER-HELPER-V1\nop = arbitrary_exec\ncmd = /bin/sh\n"
    )
    .is_err());

    // 2. Path traversal in autostart desktop_id rejected
    let trav = create_plan_from_targets(
        &paths,
        "traversal-attempt",
        vec![TuningTarget::UserAutostartDisable {
            desktop_id: "../../etc/passwd.desktop".to_string(),
        }],
    )
    .unwrap();
    assert!(trav.planned_changes.is_empty());
    assert_eq!(trav.skipped_changes.len(), 1);

    // 3. Symlink attack on /etc/sysctl.d/90-banyux-tuner.conf rejected!
    let secret_file = base.join("secret_victim.txt");
    fs::write(&secret_file, "DO_NOT_OVERWRITE").unwrap();
    fs::create_dir_all(base.join("etc/sysctl.d")).unwrap();
    symlink(&secret_file, base.join("etc/sysctl.d/90-banyux-tuner.conf")).unwrap();

    let helper_res = execute_helper_request_str(
        &paths,
        "schema = BANYUX-TUNER-HELPER-V1\nop = set_sysctl\nkey = vm.swappiness\nvalue = 80\n",
    );
    assert!(
        matches!(helper_res, Err(TunerError::SafetyViolation(_))),
        "symlinked sysctl drop-in must be rejected with SafetyViolation, got {helper_res:?}"
    );
    assert_eq!(
        fs::read_to_string(&secret_file).unwrap(),
        "DO_NOT_OVERWRITE"
    );

    // 4. Symlinked ~/.config/autostart directory rejected!
    let victim_dir = base.join("victim_dir");
    fs::create_dir_all(&victim_dir).unwrap();
    fs::create_dir_all(base.join("home/.config")).unwrap();
    symlink(&victim_dir, base.join("home/.config/autostart")).unwrap();

    // Remove sysctl symlink first so we isolate the autostart symlink check
    fs::remove_file(base.join("etc/sysctl.d/90-banyux-tuner.conf")).unwrap();
    let plan_sym = create_plan_from_targets(
        &paths,
        "autostart-sym",
        vec![TuningTarget::UserAutostartDisable {
            desktop_id: "discord.desktop".to_string(),
        }],
    )
    .unwrap();
    let apply_sym = apply_plan_with_hook(
        &paths,
        &plan_sym.plan_id,
        ApplyOptions { confirmed: true },
        |_, _| Ok(()),
    );
    assert!(matches!(apply_sym, Err(TunerError::SafetyViolation(_))));
}

#[test]
fn cli_plan_apply_confirmation_guard_status_history_and_rollback_work_cleanly() {
    let root = TempSysroot::new("cli_tx");
    let base = root.path();
    seed_tunable_sysroot(base);
    let paths = TunerPaths::from_sysroot(base);

    // 1. CLI plan on recommendation / target spec
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_paths(
        &[
            "banyux-tuner".to_string(),
            "plan".to_string(),
            "xdg.autostart.disable:discord.desktop".to_string(),
            "--json".to_string(),
        ],
        &paths,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let plan_json = String::from_utf8(out).unwrap();
    let id_pos = plan_json.find("\"plan_id\":\"").unwrap() + "\"plan_id\":\"".len();
    let id_end = plan_json[id_pos..].find('"').unwrap() + id_pos;
    let plan_id = plan_json[id_pos..id_end].to_string();

    // 2. CLI apply WITHOUT --yes MUST fail with non-zero confirmation error!
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code_no_yes = run_cli_with_paths(
        &[
            "banyux-tuner".to_string(),
            "apply".to_string(),
            plan_id.clone(),
        ],
        &paths,
        &mut out2,
        &mut err2,
    );
    assert_ne!(code_no_yes, 0);
    assert!(!base.join("home/.config/autostart/discord.desktop").exists());

    // 3. CLI apply WITH --yes succeeds
    let mut out3 = Vec::new();
    let mut err3 = Vec::new();
    let code_yes = run_cli_with_paths(
        &[
            "banyux-tuner".to_string(),
            "apply".to_string(),
            plan_id,
            "--yes".to_string(),
            "--json".to_string(),
        ],
        &paths,
        &mut out3,
        &mut err3,
    );
    assert_eq!(code_yes, 0, "stderr: {}", String::from_utf8_lossy(&err3));
    assert!(base
        .join("home/.config/autostart/discord.desktop")
        .is_file());

    let tx_json = String::from_utf8(out3).unwrap();
    let tx_pos = tx_json.find("\"tx_id\":\"").unwrap() + "\"tx_id\":\"".len();
    let tx_end = tx_json[tx_pos..].find('"').unwrap() + tx_pos;
    let tx_id = tx_json[tx_pos..tx_end].to_string();

    // 4. CLI status & history
    let mut st_out = Vec::new();
    let mut st_err = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &["banyux-tuner".to_string(), "status".to_string()],
            &paths,
            &mut st_out,
            &mut st_err
        ),
        0
    );
    let mut hist_out = Vec::new();
    let mut hist_err = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &["banyux-tuner".to_string(), "history".to_string()],
            &paths,
            &mut hist_out,
            &mut hist_err
        ),
        0
    );
    assert!(String::from_utf8(hist_out).unwrap().contains(&tx_id));

    // 5. CLI rollback WITH --yes restores state
    let mut rb_out = Vec::new();
    let mut rb_err = Vec::new();
    assert_eq!(
        run_cli_with_paths(
            &[
                "banyux-tuner".to_string(),
                "rollback".to_string(),
                tx_id,
                "--yes".to_string()
            ],
            &paths,
            &mut rb_out,
            &mut rb_err
        ),
        0
    );
    assert!(!base.join("home/.config/autostart/discord.desktop").exists());
}
