# BANYUX System Tuner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task using strict RED -> GREEN -> REFACTOR TDD. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and integrate **BANYUX System Tuner** (`crates/banyux-tuner` library, `banyux-tuner` CLI, `banyux-tuner-helper` privileged helper, and non-blocking GTK4 `SystemTunerPage` inside `BANYUX Control Center`) across Milestones 1-6.

**Architecture:** Workspace crate `crates/banyux-tuner` (`libc = "0.2"` only, zero GTK4 dependency) implements hardware/OS inspection, bounded multi-sample metrics collection, deterministic bottleneck & rule diagnostics, evidence-based recommendations, 4 hardware-checked optimization profiles, descriptor-pinned `O_NOFOLLOW` entry-level backup/transaction/rollback, a strict allowlist helper binary, and a measured before/after benchmark engine. `banyux-control-center` integrates `banyux-tuner` via an off-thread `SystemTunerWorker` and responsive GTK4 page with `0` idle background timers.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `libc = "0.2"`, `gtk4 = "0.9"` (`v4_10`), Linux `/proc` & `/sys` APIs, Polkit policy XML.

**Spec:** `docs/superpowers/specs/2026-12-06-banyux-system-tuner-architecture-design.md`

## Global Constraints

- License header `// SPDX-License-Identifier: GPL-3.0-or-later` and `// Copyright (C) 2026 Mukutist` on all new `.rs` and `.sh` files.
- Zero `.unwrap(` and zero `.expect(` in all production code across `src/**/*.rs` and `crates/banyux-tuner/src/**/*.rs`.
- Zero Rust 1.77+ `c"..."` literals (`rust-version = "1.75"`).
- Zero hardcoded `/home/` paths in compiled binaries.
- Keep `[package]` (`name = "banyux-control-center"`, `version = "0.1.0"`) at the top of root `Cargo.toml` before `[workspace]` so existing `scripts/build-deb.sh` and `tests/release_packaging.rs` pass unchanged.
- Never run destructive tuning tests against the developer's host; all mutating tests must use isolated `TunerPaths` under `std::env::temp_dir()`.
- Zero permanent background daemons and `0` active GLib timers when `SystemTunerPage` is idle or inactive.

## Review Focus

1. **Passive `intel_cpufreq` vs Active `intel_pstate` CPUs (e.g. Celeron N4020):** `energy_performance_preference` sysfs file is absent on `intel_cpufreq`; Inspector, Profiles, and Helper must detect absence cleanly and skip EPP without failing governor checks.
2. **High Linux Page Cache vs Real Memory Pressure:** `MemFree` being small while `MemAvailable` is healthy and `memory` PSI / `pswpin+pswpout` are `0` must be classified as `NormalUtilization`, never triggering false memory-pressure alarms.
3. **Symlink & Trailing-Slash Attacks on Config Targets:** Symlinked `~/.config/autostart/*.desktop`, `/etc/sysctl.d/90-banyux-tuner.conf`, or state directories with trailing `/` must be rejected via stripped-slash `O_NOFOLLOW` + `openat`/`fstat` regular-file checks.
4. **Concurrent External Modification Before Rollback:** If a user or another tool edits a tuned file after `apply`, `rollback` must detect the SHA-256 / value mismatch and refuse to overwrite the external edit silently.
5. **Partial Transaction / Verification Failure:** If applying or verifying change #2 fails after change #1 succeeded, Transaction Manager must automatically roll back change #1 and record `RolledBackAfterVerificationFailure` rather than reporting partial state as success.

---

### Task 1 (Milestone 1): Workspace Setup, Safe Primitives, System Inspector & `inspect` CLI

**Files:**
- Modify: `Cargo.toml`
- Create: `crates/banyux-tuner/Cargo.toml`
- Create: `crates/banyux-tuner/src/lib.rs`
- Create: `crates/banyux-tuner/src/error.rs`
- Create: `crates/banyux-tuner/src/paths.rs`
- Create: `crates/banyux-tuner/src/hash.rs`
- Create: `crates/banyux-tuner/src/fs_safe.rs`
- Create: `crates/banyux-tuner/src/inspector.rs`
- Create: `crates/banyux-tuner/src/cli.rs`
- Create: `crates/banyux-tuner/src/bin/banyux-tuner.rs`
- Test: `crates/banyux-tuner/tests/inspector_tests.rs`

**Interfaces:**
- Produces: `TunerPaths`, `TunerError`, `SystemProfile`, `inspect_system(&TunerPaths) -> Result<SystemProfile, TunerError>`, `format_system_profile(&SystemProfile) -> String`, `system_profile_to_json(&SystemProfile) -> String`, `run_cli_with_paths(&[String], &TunerPaths)`.

- [ ] **Step 1: Write failing tests in `crates/banyux-tuner/tests/inspector_tests.rs`** covering synthetic Celeron N4020 sysroot (`intel_cpufreq`, missing EPP, `nvme0n1` rotational=0 + `sda` rotational=1, `zram0` + empty swap, `i915` GPU filter skipping `card1-eDP-1`, AC+Battery, `os-release`), missing interfaces (VM without cpufreq/PSI/battery), and live Linux host read-only `inspect_system(&TunerPaths::real_system())` + CLI `banyux-tuner inspect --json`.
- [ ] **Step 2: Run `cargo test -p banyux-tuner --test inspector_tests`** and verify compilation/test failure (`RED`).
- [ ] **Step 3: Implement `paths.rs`, `error.rs`, `hash.rs`, `fs_safe.rs`, `inspector.rs`, and `inspect` subcommand in `cli.rs` / `bin/banyux-tuner.rs`.**
- [ ] **Step 4: Run `cargo test -p banyux-tuner` and `cargo clippy -p banyux-tuner --all-targets -- -D warnings`** and verify `GREEN`.
- [ ] **Step 5: Commit Milestone 1.**

---

### Task 2 (Milestone 2): On-Demand Metrics Collector, Performance Analyzer, Diagnostic Rules & `analyze` CLI

**Files:**
- Create: `crates/banyux-tuner/src/metrics.rs`
- Create: `crates/banyux-tuner/src/rules.rs`
- Create: `crates/banyux-tuner/src/analyzer.rs`
- Modify: `crates/banyux-tuner/src/lib.rs`
- Modify: `crates/banyux-tuner/src/cli.rs`
- Test: `crates/banyux-tuner/tests/analyzer_tests.rs`

**Interfaces:**
- Consumes: `TunerPaths`, `SystemProfile`, `inspect_system`.
- Produces: `MetricSample`, `MetricsWindow`, `collect_metrics_window(&TunerPaths, usize, u64) -> Result<MetricsWindow, TunerError>`, `BottleneckClass`, `DiagnosticSeverity`, `DiagnosticFinding`, `AnalysisReport`, `analyze_system(&SystemProfile, &MetricsWindow) -> AnalysisReport`.

- [ ] **Step 1: Write failing tests in `crates/banyux-tuner/tests/analyzer_tests.rs`** verifying:
  - High page cache (`MemFree` 300 MiB, `MemAvailable` 4.2 GiB of 8 GiB, PSI 0, swap activity 0) produces `BottleneckClass::NormalUtilization` and `0` memory-pressure diagnostics.
  - Single-sample transient CPU spike vs sustained 3-sample CPU/memory/swap/IO pressure (`MEM-001`, `MEM-002`, `MEM-003`, `CPU-001`, `CPU-002`, `IO-001`, `DISK-001`, `BOOT-001`).
  - Single-sample window marks dynamic rate rules as `InsufficientEvidence` where delta rates are required.
  - Real host `collect_metrics_window` (2 samples, 200ms) + CLI `banyux-tuner analyze`.
- [ ] **Step 2: Run `cargo test -p banyux-tuner --test analyzer_tests`** and verify `RED`.
- [ ] **Step 3: Implement `metrics.rs`, `rules.rs`, `analyzer.rs`, and `banyux-tuner analyze`.**
- [ ] **Step 4: Run `cargo test -p banyux-tuner` and `cargo clippy -p banyux-tuner --all-targets -- -D warnings`** and verify `GREEN`.
- [ ] **Step 5: Commit Milestone 2.**

---

### Task 3 (Milestone 3): Compatibility Checker, Recommendation Engine & `recommend` CLI

**Files:**
- Create: `crates/banyux-tuner/src/compatibility.rs`
- Create: `crates/banyux-tuner/src/recommender.rs`
- Modify: `crates/banyux-tuner/src/lib.rs`
- Modify: `crates/banyux-tuner/src/cli.rs`
- Test: `crates/banyux-tuner/tests/recommender_tests.rs`

**Interfaces:**
- Consumes: `SystemProfile`, `AnalysisReport`.
- Produces: `TuningTarget`, `ProposedChange`, `CompatibilityStatus`, `RiskLevel`, `RequiredPrivilege`, `Reversibility`, `Recommendation`, `RecommendationReport`, `generate_recommendations(&TunerPaths, &SystemProfile, &AnalysisReport) -> RecommendationReport`.

- [ ] **Step 1: Write failing tests in `crates/banyux-tuner/tests/recommender_tests.rs`** verifying hardware compatibility gating (skipping EPP on `intel_cpufreq`, skipping `powerprofilesctl` when binary absent, skipping governor changes on VMs without cpufreq, recommending user XDG autostart disable without root, classifying privileges, reversibility, risk, and reboot requirements accurately) + CLI `banyux-tuner recommend`.
- [ ] **Step 2: Run `cargo test -p banyux-tuner --test recommender_tests`** and verify `RED`.
- [ ] **Step 3: Implement `compatibility.rs`, `recommender.rs`, and `banyux-tuner recommend`.**
- [ ] **Step 4: Run `cargo test -p banyux-tuner` and `cargo clippy -p banyux-tuner --all-targets -- -D warnings`** and verify `GREEN`.
- [ ] **Step 5: Commit Milestone 3.**

---

### Task 4 (Milestone 4): Safe Tuning Transactions, Entry Backup, Conflict-Aware Rollback & Narrow Privileged Helper

**Files:**
- Create: `crates/banyux-tuner/src/planner.rs`
- Create: `crates/banyux-tuner/src/backup.rs`
- Create: `crates/banyux-tuner/src/transaction.rs`
- Create: `crates/banyux-tuner/src/rollback.rs`
- Create: `crates/banyux-tuner/src/helper_proto.rs`
- Create: `crates/banyux-tuner/src/bin/banyux-tuner-helper.rs`
- Create: `packaging/polkit/org.banyux.SystemTuner.policy`
- Modify: `crates/banyux-tuner/src/lib.rs`
- Modify: `crates/banyux-tuner/src/cli.rs`
- Test: `crates/banyux-tuner/tests/transaction_safety_tests.rs`

**Interfaces:**
- Consumes: `TunerPaths`, `SystemProfile`, `ProposedChange`, `CompatibilityStatus`.
- Produces: `TuningPlan`, `TransactionRecord`, `TransactionState`, `RollbackOutcome`, `create_plan`, `apply_plan`, `list_transactions`, `rollback_transaction`, `execute_helper_request`.

- [ ] **Step 1: Write failing unit, integration, and adversarial security tests in `crates/banyux-tuner/tests/transaction_safety_tests.rs`** (all inside isolated `/tmp` sysroots):
  - Full plan -> backup -> apply -> verify -> history -> rollback cycle for user XDG autostart override, sysctl drop-in (`90-banyux-tuner.conf` + `/proc/sys/vm/swappiness`), and cpufreq governor.
  - Refusal of unconfirmed CLI `apply` (never silently modifies).
  - Verification failure mid-transaction triggers automatic reverse rollback and records `RolledBackAfterVerificationFailure`.
  - Concurrent external edit after `apply` is detected by `rollback_transaction` and never overwritten (`ConflictBlocked` / `PartiallyRolledBack`).
  - Adversarial helper/FS attacks: symlinked target file, symlinked parent directory with trailing `/`, `..` path traversal, out-of-range `vm.swappiness=200`, forbidden sysctl key `kernel.randomize_va_space=0`, invalid governor `; rm -rf /`, NUL/control bytes.
- [ ] **Step 2: Run `cargo test -p banyux-tuner --test transaction_safety_tests`** and verify `RED`.
- [ ] **Step 3: Implement `planner.rs`, `backup.rs`, `transaction.rs`, `rollback.rs`, `helper_proto.rs`, `bin/banyux-tuner-helper.rs`, Polkit policy, and CLI `plan`, `apply`, `status`, `history`, `rollback`.**
- [ ] **Step 4: Run `cargo test -p banyux-tuner` and `cargo clippy -p banyux-tuner --all-targets -- -D warnings`** and verify `GREEN`.
- [ ] **Step 5: Commit Milestone 4.**

---

### Task 5 (Milestone 5): Optimization Profiles (`Balanced`, `LowMemory`, `PowerSaving`, `Performance`) & Benchmark Engine

**Files:**
- Create: `crates/banyux-tuner/src/profiles.rs`
- Create: `crates/banyux-tuner/src/benchmark.rs`
- Modify: `crates/banyux-tuner/src/lib.rs`
- Modify: `crates/banyux-tuner/src/planner.rs`
- Modify: `crates/banyux-tuner/src/cli.rs`
- Test: `crates/banyux-tuner/tests/profiles_and_benchmark_tests.rs`

**Interfaces:**
- Consumes: `TunerPaths`, `SystemProfile`, `MetricsWindow`.
- Produces: `ProfileId`, `ProfileEvaluation`, `evaluate_all_profiles`, `evaluate_profile`, `BenchmarkSnapshot`, `BenchmarkComparison`, `run_benchmark`, `compare_benchmarks`.

- [ ] **Step 1: Write failing tests in `crates/banyux-tuner/tests/profiles_and_benchmark_tests.rs`** verifying:
  - All 4 profiles (`Balanced`, `LowMemory`, `PowerSaving`, `Performance`) accurately partition supported changes vs skipped unsupported items across desktop (no battery), Celeron N4020 laptop (`intel_cpufreq`), and ZRAM-equipped systems.
  - Profiles never clear caches, never kill apps, never force max CPU frequency, and can be planned -> applied -> rolled back cleanly.
  - Benchmark Engine records real host baseline & post snapshots, flags workload or power-source mismatches explicitly, never fabricates composite scores, and completes inspection + analyzer within Celeron N4020 overhead budgets (`inspect < 50 ms`, `analyzer < 15 ms`, `0` `.unwrap()`/`.expect()` across all `crates/banyux-tuner/src/**/*.rs`).
- [ ] **Step 2: Run `cargo test -p banyux-tuner --test profiles_and_benchmark_tests`** and verify `RED`.
- [ ] **Step 3: Implement `profiles.rs`, `benchmark.rs`, and CLI `profiles` & `benchmark` commands.**
- [ ] **Step 4: Run `cargo test -p banyux-tuner` and `cargo clippy -p banyux-tuner --all-targets -- -D warnings`** and verify `GREEN`.
- [ ] **Step 5: Commit Milestone 5.**

---

### Task 6 (Milestone 6): BANYUX Control Center GTK4 Integration, Documentation, Installer & Full Verification

**Files:**
- Modify: `Cargo.toml`
- Create: `src/system/tuner_worker.rs`
- Modify: `src/system/mod.rs`
- Create: `src/ui/pages/system_tuner.rs`
- Modify: `src/ui/pages/mod.rs`
- Modify: `src/ui/mod.rs`
- Modify: `src/ui/window.rs`
- Modify: `resources/style.css`
- Modify: `resources/style_light.css`
- Modify: `tests/gtk_lifecycle.rs`
- Create: `scripts/install-tuner.sh`
- Create: `docs/SYSTEM_TUNER.md`
- Create: `docs/SYSTEM_TUNER_DEV.md`
- Modify: `README.md`
- Create: `docs/superpowers/reports/2026-12-06-banyux-system-tuner-final-report.md`

**Interfaces:**
- Consumes: `banyux_tuner::*`, `PageHeader`, `ProgressMetricCard`, `StatusBadge`, `IconName::DeveloperBoard`.
- Produces: `PageId::SystemTuner`, `SystemTunerWorker`, `SystemTunerPage`.

- [ ] **Step 1: Write failing GTK4 UI & lifecycle tests in `tests/gtk_lifecycle.rs`** verifying `PageId::SystemTuner` navigation, non-blocking off-thread analysis/profile-preview/apply-confirmation/rollback/benchmark UI state transitions, Dark & Light theme CSS validity, `0` leaked timers across 30 full navigation cycles, and `0` `.unwrap()`/`.expect()` across all `src/**/*.rs`.
- [ ] **Step 2: Run `xvfb-run -a cargo test --test gtk_lifecycle`** and verify `RED`.
- [ ] **Step 3: Implement `src/system/tuner_worker.rs`, `src/ui/pages/system_tuner.rs`, wire `PageId::SystemTuner` into `src/ui/mod.rs` and `src/ui/window.rs`, add Dark/Light CSS rules, and write user/developer/installer documentation (`docs/SYSTEM_TUNER.md`, `docs/SYSTEM_TUNER_DEV.md`, `scripts/install-tuner.sh`).**
- [ ] **Step 4: Run full workspace verification (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `xvfb-run -a cargo test --test gtk_lifecycle`, `cargo build --workspace --release`)** and record measured RSS/CPU/latency metrics in the final engineering report.
- [ ] **Step 5: Commit Milestone 6.**
