# BANYUX System Tuner — Technical Architecture Specification, Security Threat Model & MVP Scope

- **Component:** `banyux-tuner` (`crates/banyux-tuner`) + `BANYUX Control Center` Integration (`src/ui/pages/system_tuner.rs`)
- **License:** `GPL-3.0-or-later` (`Copyright (C) 2026 Mukutist`)
- **Target Hardware Baseline:** Intel Celeron N4020 (2C/2T, 1.1–2.8 GHz), Intel UHD Graphics 600, 8 GiB RAM, Ubuntu 24.04 LTS / BANYUX OS
- **Date:** 2026-12-06

---

## 1. Purpose, Goals, Non-Goals & Anti-Goals

### 1.1 Purpose & Goals
BANYUX System Tuner is a lightweight, deterministic, hardware-aware Linux system analysis and safe configuration tuning engine for BANYUX OS. It inspects real kernel/OS state without root privileges, collects bounded on-demand performance samples, diagnoses sustained bottlenecks using explainable rules, generates evidence-backed recommendations and hardware-checked optimization profiles, applies reversible changes through an atomic backup-and-verification transaction pipeline, and measures before/after metrics honestly.

### 1.2 Non-Goals
- Replacing existing `BANYUX Control Center` modules (`Dashboard`, `Device Health`, `Task Manager`, `Storage Analyzer`, `Network Monitor`, `Startup Manager`, `System Care`, `Backup & Recovery`).
- Running a permanent background daemon or periodic telemetry service.
- Kernel recompilation, bootloader (`GRUB`) command-line rewriting, or raw disk partitioning.

### 1.3 Anti-Goals (Explicitly Forbidden)
- Fake "1-Click Speed Booster" percentage claims or fabricated composite performance scores.
- Writing to `/proc/sys/vm/drop_caches` to manufacture illusory free RAM.
- Automatically terminating user processes.
- Disabling CPU thermal throttling, security mitigations, AppArmor, or ASLR.
- Generic root command execution (`sudo sh -c ...`) or arbitrary path writes.

---

## 2. Architectural Approaches Considered

1. **Approach A — Monolithic Module Inside `banyux-control-center` Only:**
   - *Trade-off:* Simple single binary, but couples Tuner core to `gtk4` compilation, prevents standalone headless CLI usage on minimal installations, and forces any privileged helper to link `libgtk-4` (unacceptable attack surface for a root helper). **Rejected.**
2. **Approach B — Permanently Running Root D-Bus Daemon (`banyux-tunerd`) + GTK Client:**
   - *Trade-off:* Seamless IPC, but keeps a permanent root process resident in RAM on Celeron N4020 systems even when never used, violating the zero-daemon resource requirement. **Rejected.**
3. **Approach C (Selected) — Workspace Crate (`crates/banyux-tuner`) + Standalone CLI (`banyux-tuner`) + One-Shot Narrow Helper (`banyux-tuner-helper`) + Async GTK4 Page Integration:**
   - *Why Selected:* Keeps Tuner Core 100% independent of GTK4 (`libc` only); provides a fast native CLI (`banyux-tuner`) for headless testing and power users; isolates privileged mutations to a tiny, stateless, one-shot helper (`banyux-tuner-helper` invoked via `pkexec` only during explicit `apply`/`rollback` of system-level targets); consumes `0 B` RAM and `0%` CPU when closed; and integrates cleanly into `BANYUX Control Center` via an off-thread worker.

---

## 3. System Architecture & Module Responsibilities

```mermaid
flowchart TD
    subgraph UI["Presentation Layer (Unprivileged EUID != 0)"]
        CLI["banyux-tuner CLI"]
        GTK["BANYUX Control Center GTK4 Page\n(src/ui/pages/system_tuner.rs + off-thread Worker)"]
    end

    subgraph Core["Tuner Core Library (crates/banyux-tuner — GTK4-Free)"]
        INSP["inspector.rs\nSystem Inspector (/proc, /sys, os-release, DRM, ZRAM, Power)"]
        MET["metrics.rs\nOn-Demand Multi-Sample Metrics Collector"]
        ANA["analyzer.rs + rules.rs\nPerformance Analyzer & Deterministic Diagnostic Engine"]
        COMPAT["compatibility.rs\nHardware/Kernel/Distro Capability Evaluator"]
        REC["recommender.rs\nEvidence-Based Recommendation Engine"]
        PROF["profiles.rs\nOptimization Profiles (Balanced, LowMemory, PowerSaving, Performance)"]
        PLAN["planner.rs\nTuning Planner & Safety Policy Validator"]
        TX["transaction.rs + backup.rs + rollback.rs\nTransaction Manager, Entry Backup & Conflict-Aware Rollback"]
        BENCH["benchmark.rs\nBefore/After Condition & Micro-Workload Benchmark Engine"]
    end

    subgraph Priv["Privilege Boundary (Invoked Only for System Targets)"]
        HELP["banyux-tuner-helper\nStrict Allowlist Validator + O_NOFOLLOW Atomic Writer"]
    end

    CLI --> Core
    GTK --> Core
    TX -->|"Unprivileged User Targets (~/.config/autostart)"| FS_USER["User XDG Config & Tuner State Store"]
    TX -->|"System Targets via pkexec stdin frame"| HELP
    HELP --> FS_SYS["/etc/sysctl.d/90-banyux-tuner.conf\n/sys/devices/system/cpu/cpufreq/*\n/usr/bin/powerprofilesctl"]
```

### Module Breakdown (`crates/banyux-tuner/src/`)
1. `paths.rs`: `TunerPaths` dependency-injected filesystem root abstraction (`proc_root`, `sys_root`, `etc_root`, `usr_bin_root`, `user_config_dir`, `state_dir`). Defaults to real Linux paths in production; points to isolated `/tmp` sandboxes in tests.
2. `error.rs`: Structured `TunerError` enum (`Io`, `Parse`, `Validation`, `Unsupported`, `SafetyViolation`, `PermissionDenied`, `ConflictDetected`, `VerificationFailed`, `HelperFailed`) with clean `Display` and exit-code mapping. Zero `.unwrap()` / `.expect()`.
3. `hash.rs` & `fs_safe.rs`: Pure-Rust FIPS 180-4 SHA-256 and descriptor-pinned `O_NOFOLLOW` + `openat` + `fdatasync` + `renameat` + directory `fsync` primitives, symlink/traversal rejection, and control-character sanitization.
4. `inspector.rs`: Read-only `SystemProfile` inspection:
   - `CpuInfo`: model, vendor, physical cores, logical threads, SMT state, scaling driver, active governor, available governors, min/cur/max kHz, EPP & available preferences, package temperature.
   - `MemoryInfo`: total/available/free/cached/anon bytes, `vm.swappiness`, `vm.vfs_cache_pressure`, PSI memory (`some`/`full` avg10/60/300).
   - `SwapAndZramInfo`: swap devices (`/proc/swaps`), total/used swap, ZRAM devices (`zram*` disksize, comp_algorithm, orig/compr bytes), `zswap` enabled status, `/etc/default/zramswap` presence.
   - `StorageDeviceInfo`: mounted filesystems (`statvfs`) mapped to block devices (`rotational` SSD/NVMe vs HDD, active I/O scheduler, available schedulers).
   - `OsKernelInfo`: distro name/ID/version, kernel release, architecture, desktop environment, session type (`wayland`/`x11`), uptime.
   - `GpuInfo`: DRM cards (`vendor`, `device`, kernel `driver`, human-friendly vendor label).
   - `PowerInfo`: AC online state, battery presence & capacity/status, active power profile (`power-profiles-daemon` or ACPI `platform_profile`), available profiles.
   - `StartupSummary`: user/system XDG autostart counts, active user overrides, optional `systemd` userspace/kernel boot timing when readable without blocking.
5. `metrics.rs`: `MetricsCollector` performing bounded on-demand sampling (`N` samples, default `3` samples at `250 ms` intervals = `500 ms` total window, zero subprocesses):
   - Delta CPU utilization (`user`, `system`, `iowait`, `idle` from `/proc/stat`), load averages (`1m`, `5m`, `15m`).
   - Memory availability & PSI deltas (`some`/`full` stall microseconds delta).
   - Swap activity deltas (`pswpin`, `pswpout`, `pgmajfault`, `pgscan_direct` from `/proc/vmstat`).
   - Disk I/O throughput & busy-time deltas (`sectors_read`, `sectors_written`, `io_ticks` from `/proc/diskstats`) + IO PSI.
6. `rules.rs` & `analyzer.rs`: Deterministic `PerformanceAnalyzer` classifying system conditions into `BottleneckClass` (`NormalUtilization`, `TransientSpike`, `SustainedPressure`, `ConfigurationSuboptimal`, `HardwareLimitation`, `UnsupportedCondition`, `InsufficientEvidence`) and evaluating versioned `DiagnosticRule`s:
   - `MEM-001` (*Sustained Memory & Swap Thrashing*): requires low `MemAvailable` ratio AND (`memory` PSI `some_avg10` > threshold OR positive `pswpin + pswpout` across consecutive samples). Explicitly does **not** fire on high page-cache RAM usage alone.
   - `MEM-002` (*Limited RAM Without Compressed Swap*): $\le 8\text{ GiB}$ RAM with `0` ZRAM devices and either `0` swap or rotational HDD swap.
   - `MEM-003` (*Suboptimal Swappiness for Active Swap Medium*): ZRAM active with `vm.swappiness < 60`, or rotational HDD swap with `vm.swappiness > 30`.
   - `CPU-001` (*Sustained CPU Saturation / Run-Queue Contention*): multi-sample CPU busy $\ge 90\%$ and `loadavg_1m > logical_threads * 1.25`, distinguishing hardware core ceiling (e.g. 2-core Celeron N4020) from governor misconfiguration.
   - `CPU-002` (*Aggressive/Restrictive CPU Governor Mismatch*): e.g., `powersave` governor stuck on `acpi-cpufreq`/`intel_cpufreq` while on AC power with `schedutil` available, or `performance` governor draining battery while on `Battery` power.
   - `IO-001` (*Sustained Storage I/O Bottleneck*): multi-sample `iowait` $\ge 15\%$ or `io` PSI `some_avg10 >= 10.0` paired with block device `io_ticks` saturation (highlighting rotational HDD vs SSD root).
   - `DISK-001` (*Critical Root Filesystem Low Free Space*): `/` usage $\ge 90\%$ (`< 10%` free), degrading allocator & swapfile performance.
   - `BOOT-001` (*Elevated User Autostart Footprint on Constrained Hardware*): $\ge 5$ enabled user/XDG autostart entries on a $\le 2$-core or $\le 8\text{ GiB}$ system.
7. `compatibility.rs` & `recommender.rs`: Maps diagnostics + `SystemProfile` into `Recommendation` records with `RecommendationId`, `RiskLevel` (`Low`, `Moderate`, `Experimental`), `RequiredPrivilege` (`UnprivilegedUser`, `SystemHelper`, `AdvisoryOnly`), `Reversibility` (`FullyReversible`, `TemporaryUntilReboot`, `ManualAction`), `reboot_required`, compatibility verdict, honest expected benefit (including explicit uncertainty notes when gains depend on workload), and concrete `TuningChange` items.
8. `profiles.rs`: Four built-in `OptimizationProfile` definitions (`Balanced`, `LowMemory`, `PowerSaving`, `Performance`), each dynamically evaluated against `CompatibilityChecker`:
   - Unsupported targets (e.g., `CpuEpp` on passive `intel_cpufreq`, `PowerProfile` when `powerprofilesctl` is absent, battery tweaks on desktop PCs) are **never** forced; they are recorded in `skipped_items` with a transparent human-readable reason.
9. `planner.rs`, `backup.rs`, `transaction.rs`, `rollback.rs`: Safe Tuning Transaction Engine:
   - Generates an immutable `TuningPlan` (`plan_id`, `created_unix_secs`, `source`, `planned_changes`, `skipped_changes`, `safety_checks`, `requires_root`).
   - Persists pending plans, backups, and transaction ledger under `~/.local/share/banyux-tuner/` (`0700` dir, `0600` files, `O_NOFOLLOW`).
   - **Entry-Level Configuration Backup:** Records exact `TargetKind`, path, key, `existed_before`, `previous_value`, `file_sha256_before`, `file_mode`, and backup artifact before touching any target.
   - **Post-Apply Verification & Auto-Rollback:** Reads back live kernel/config state immediately after applying each change. If verification fails on change $k$, automatically rolls back changes $k..=0$ in reverse order, marks transaction `RolledBackAfterVerificationFailure`, preserves diagnostic logs, and returns a clear failure error.
   - **Conflict-Aware Rollback:** Before rolling back transaction $T$, computes current live value/digest and compares it against $T$'s recorded `applied_value` / `file_sha256_after`. If an external tool or user modified that setting after $T$ was applied, Rollback refuses to clobber the newer external value (unless unaffected entries can be cleanly restored), reporting `PartiallyRolledBack` or `ConflictBlocked` honestly.
10. `benchmark.rs`: Honest `BenchmarkEngine`:
    - Captures `BenchmarkSnapshot` (`system_condition`: multi-sample idle/current CPU %, loadavg, `MemAvailable`, memory/IO PSI, swap-in/out rate, disk read/write rate, active governor/swappiness/power-profile; plus optional deterministic pure-Rust in-memory latency/throughput micro-check bounded to `< 150 ms` and `< 4 MiB` buffer).
    - `compare_benchmarks(baseline, candidate)`: reports exact metric deltas, measurement duration, active config diff, comparability warnings (e.g., warns if background CPU load or AC/Battery state changed between baseline and post-test), and **never** emits fabricated composite scores or claims RAM reduction alone equals speed improvement.

---

## 4. Security Threat Model & Privilege Boundary

### 4.1 Assets & Trust Boundaries
- **Unprivileged Process (`banyux-control-center` / `banyux-tuner`):** Runs as standard desktop user (`EUID != 0`). Untrusted with direct root file access.
- **Privileged Helper (`banyux-tuner-helper`):** Executed via Polkit `pkexec` only when a user confirms a `TuningPlan` containing `RequiredPrivilege::SystemHelper` targets.

### 4.2 Threats & Concrete Mitigations

| Threat ID | Attack Vector / Failure Mode | Mitigation Enforced in Code |
|---|---|---|
| **SEC-01: Command Injection** | Malicious string in profile/parameter passed to `sh -c` or `sudo`. | Zero shell invocation anywhere. `banyux-tuner-helper` parses strict ASCII key-value lines (`MAX_REQ_BYTES = 8192`) and writes directly via `libc::openat` or executes `/usr/bin/powerprofilesctl` via `Command::new` with exact enum-matched static argument `&str`. |
| **SEC-02: Arbitrary File Write / Path Traversal** | Request attempts to write `/etc/shadow` or `/etc/sysctl.d/../../etc/passwd`. | Helper accepts **enum target variants**, never caller-supplied filesystem paths! Paths are constructed internally inside the helper from static constants (`/etc/sysctl.d/90-banyux-tuner.conf`, `/sys/devices/system/cpu/cpufreq/policy<u16>/...`). |
| **SEC-03: Symlink Race (TOCTOU)** | Local attacker replaces `/etc/sysctl.d/90-banyux-tuner.conf` or `~/.config/autostart/foo.desktop` with a symlink to a sensitive file. | All parent directories opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verified regular-dir & safe UID (`root` for `/etc`, `geteuid()` for user XDG), staged via `openat` (`O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW`, `0600`/`0644`), `fdatasync`, and replaced via `renameat`. |
| **SEC-04: Out-of-Range / Unsafe Kernel Tuning** | Setting `vm.swappiness=999`, negative values, or disabling kernel security knobs (`kernel.yama.ptrace_scope`, `randomize_va_space`). | Strict compile-time allowlist of keys and numeric bounds (`vm.swappiness` $\in [10, 100]$, `vm.vfs_cache_pressure` $\in [50, 150]$). Any other sysctl key is rejected with `SafetyViolation`. |
| **SEC-05: Unsupported Hardware Override** | Forcing `performance` governor or invalid EPP string rejected by kernel `EINVAL` or unsupported driver. | Helper reads `scaling_available_governors` / `energy_performance_available_preferences` immediately prior to write and rejects values not advertised by the kernel driver. |
| **SEC-06: Silent Overwrite of External Edits** | Rolling back an old transaction overwrites manual user edits in `/etc/sysctl.d/` or `~/.config/autostart/`. | Entry-level post-apply SHA-256 / value fingerprinting detects external drift before rollback and blocks overwriting conflicting entries. |

---

## 5. Performance & Resource Budgets (Intel Celeron N4020 Target)

| Operation | Target Budget on Celeron N4020 | Design Mechanism |
|---|---|---|
| `inspect` (full hardware & OS profile) | `< 25 ms` wall time, `< 2 MiB` heap | Direct `/proc` & `/sys` stack/small-vec reads, zero subprocesses by default. |
| `analyze` (3-sample metrics + rule engine) | `~500 ms` sampling window + `< 10 ms` compute | Single sleeping worker thread reading 5 `/proc` files per sample; rule evaluation is $O(1)$. |
| Idle background footprint when UI inactive/closed | `0%` CPU, `0` active timers, `0` daemons | Strictly on-demand worker; `0` periodic GLib timers on `System Tuner` page. |
| GTK4 main-thread frame time | `< 16 ms` (`< 25 ms` worst-case update) | All inspection, sampling, planning, transaction execution, rollback, and benchmarking run off-thread via `SystemTunerWorker`, posting structured events back to GTK via non-blocking polling channel. |

---

## 6. CLI & GTK4 Control Center Integration Design

### 6.1 CLI Commands (`banyux-tuner`)
- `banyux-tuner inspect [--json]` — Read-only hardware, OS, memory/PSI, ZRAM, storage, GPU, and power report.
- `banyux-tuner analyze [--samples 3] [--interval-ms 200] [--json]` — Collect metrics & run deterministic diagnostics.
- `banyux-tuner recommend [--json]` — Evaluate diagnostics & compatibility to list ranked safe recommendations.
- `banyux-tuner profiles [--json]` — List `balanced`, `low-memory`, `power-saving`, `performance` profiles with live hardware compatibility checks.
- `banyux-tuner plan <profile-or-rec-id> [--json]` — Create & persist a dry-run `TuningPlan` showing exact planned changes, skipped items, privilege level, and backup targets without modifying the system.
- `banyux-tuner apply <plan-id> [--yes]` — Prompt for explicit confirmation (unless `--yes` is supplied), back up originals, apply changes, verify live state, auto-rollback on verification failure, and record transaction.
- `banyux-tuner status [--json]` — Show current active tuning state, last transaction summary, and health overview.
- `banyux-tuner history [--json]` — List recorded tuning transactions and rollback states.
- `banyux-tuner rollback <transaction-id> [--yes]` — Validate conflict safety and restore pre-transaction configuration.
- `banyux-tuner benchmark [--save <path> | --compare <baseline-path>] [--json]` — Record measurable system condition snapshot or compare current condition against a saved baseline honestly.

### 6.2 GTK4 Control Center Integration (`PageId::SystemTuner`)
Added cleanly to `BANYUX Control Center` sidebar (`"System Tuner"`, `IconName::DeveloperBoard`) using existing Stitch dark/light design tokens (`PageHeader`, `ProgressMetricCard`, `StatusBadge`, `.surface-card`, `.surface-panel`):
- **Top Summary Strip:** Hardware & Profile summary (`CPU / Governor`, `Memory & PSI / Swap`, `Storage & I/O`, `Power & Active State`) + quick action bar (`Analyze System`, `Capture Baseline`, `Compare Benchmark`).
- **4 Clean Mode Tabs (avoiding navigation clutter):**
  1. **Diagnostics & Recommendations:** Bottleneck classification badge, deterministic diagnostic findings with supporting metric evidence, and one-click `Preview Plan` on each compatible recommendation.
  2. **Optimization Profiles & Preview:** Interactive cards for `Balanced`, `Low Memory`, `Power Saving`, and `Performance` showing compatible vs skipped settings, inline **Optimization Preview** diff (`Target`, `Current -> Proposed`, `Privilege`, `Persistence`, `Reversibility`), and explicit confirmation modal before `Apply Plan`.
  3. **Benchmark Comparison:** Honest side-by-side `Baseline` vs `Current` metric comparison table with measurement conditions and comparability notes.
  4. **History & Rollback:** Applied transaction log with verification status, per-entry change details, and safe `Rollback` button with conflict-check feedback.
