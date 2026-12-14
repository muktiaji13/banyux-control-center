# BANYUX System Tuner: Milestones 0-6 Engineering, Security & Performance Report

- **Project:** BANYUX System Tuner (`crates/banyux-tuner` + `BANYUX Control Center` GTK4 Integration)
- **Repository:** `/home/mukti/Projects/SO/banyux-control-center`
- **Feature Branch:** `feat/banyux-system-tuner` (branched from `main` @ `9c1b3a5`)
- **Hardware Measured On:** `Intel(R) Celeron(R) N4020 CPU @ 1.10GHz` (2C/2T, `intel_cpufreq` / `schedutil`), Intel UHD Graphics 600 (`i915`), `7.57 GiB` RAM, NVMe (`nvme0n1`) + Rotational HDD (`sda`), Linux `7.3.6-arch1-2` (`x86_64`)
- **License:** `GPL-3.0-or-later` (`Copyright (C) 2026 Mukutist`)
- **Date:** 2026-12-06

---

## 1. Per-Milestone Summary & Git Commit Ledger

| Milestone | Commit Hash | Key Deliverables & Architecture Decisions | Tests Executed & Results |
|---|---|---|---|
| **Milestone 0:** Repository Audit & Architecture Spec | `0ba416d` | Audited existing 9-route GTK4 Control Center (`0` `.unwrap()`/`.expect()`, `O_NOFOLLOW` persistence, `0` background daemons, `.deb` packaging invariants). Audited `/proc` & `/sys` privilege/persistence boundaries on real Celeron N4020 hardware. Documented architecture, threat model, MVP scope, and TDD plan. | Baseline repo audit + Linux kernel interface audit verified cleanly. |
| **Milestone 1:** System Inspector & `inspect` CLI | `11826fb` | Created `crates/banyux-tuner` workspace crate (`libc = "0.2"` only, zero GTK4 dependency). Implemented `TunerPaths`, `TunerError`, pure-Rust `Sha256`, `O_NOFOLLOW` `fs_safe` primitives, read-only `inspect_system` (OS/Kernel, CPU topology/cpufreq/EPP/thermal, Memory/PSI/sysctl, Swap/ZRAM/zswap, Block queues & volumes, DRM GPUs skipping connector nodes, Power Supply/Profile, XDG Autostart), and `banyux-tuner inspect [--json]`. | `cargo test -p banyux-tuner` (`3/3` passed in `0.04s`: synthetic N4020 sysroot, minimal container/VM, live host + CLI); `clippy -D warnings`: `0` warnings. |
| **Milestone 2:** Metrics Collector & Performance Analyzer | `2e94cd5` | Implemented bounded multi-sample `collect_metrics_window` (CPU tick deltas, loadavg, `MemAvailable`, `vmstat` `pswpin`/`pswpout`/`pgscan_direct`, PSI deltas, whole-disk `diskstats`), 8 deterministic diagnostic rules (`MEM-001`..`003`, `CPU-001`..`002`, `IO-001`, `DISK-001`, `BOOT-001`), `BottleneckClass` classifier (distinguishing page cache, single-sample transient spikes, hardware core ceilings, and sustained thrashing), and `banyux-tuner analyze`. | `cargo test -p banyux-tuner` (`8/8` passed in `0.25s`); `clippy -D warnings`: `0` warnings. |
| **Milestone 3:** Compatibility Checker & Recommendation Engine | `08c56c8` | Implemented `evaluate_target_compatibility` (gating `CpuEnergyPerformancePreference` on passive `intel_cpufreq`, `PowerProfileDaemon` when `powerprofilesctl` is absent, sysctl numeric bounds, and valid XDG `.desktop` IDs) and `generate_recommendations` with explicit `RiskLevel`, `RequiredPrivilege`, `Reversibility`, `reboot_required`, and uncertainty notes + `banyux-tuner recommend`. | `cargo test -p banyux-tuner` (`11/11` passed in `0.18s`); `clippy -D warnings`: `0` warnings. |
| **Milestone 4:** Safe Tuning Transactions, Entry Backup, Rollback & Helper | `61b1def` | Implemented `planner.rs`, `backup.rs` (entry-level key/SHA-256 backup), `transaction.rs` (confirmation gate, post-apply live verification, automatic reverse emergency rollback on verification failure), `rollback.rs` (concurrent external-edit conflict detection preserving user edits), `helper_proto.rs` + `banyux-tuner-helper` (`BANYUX-TUNER-HELPER-V1`, zero shell execution), Polkit policy `packaging/polkit/org.banyux.SystemTuner.policy`, and CLI `plan`, `apply`, `status`, `history`, `rollback`. | `cargo test -p banyux-tuner` (`16/16` passed in `0.01s` including symlink directory `ENOTDIR`/`ELOOP`, symlink file, path traversal, command injection, verification failure auto-rollback, and external conflict preservation); `clippy`: `0` warnings. |
| **Milestone 5:** Optimization Profiles & Benchmark Engine | `0073bb8` | Implemented `Balanced`, `LowMemory`, `PowerSaving`, and `Performance` profiles (automatically skipping unsupported hardware targets with explanations; zero `drop_caches`, zero app killing, zero thermal disabling), measured `BenchmarkEngine` (`SystemWide` + bounded `WorkloadSpecific` micro-workload + AC/battery/load drift warnings, zero fake scores), CLI `profiles` & `benchmark`, and static `0` `.unwrap()`/`.expect()` + overhead assertions. | `cargo test -p banyux-tuner` (`19/19` passed); `clippy`: `0` warnings. |
| **Milestone 6:** GTK4 Control Center Integration & Docs | `eeb3b3e` | Implemented off-thread `SystemTunerWorker` (`src/system/tuner_worker.rs`), responsive GTK4 `SystemTunerPage` (`src/ui/pages/system_tuner.rs`) with 4 summary cards, 4 sub-views, preview panel, and confirmation modals (`Escape` + weak-ref safe), wired `PageId::SystemTuner` into `src/ui/mod.rs` & `src/ui/window.rs` (`0` idle timers), added `scripts/install-tuner.sh`, `docs/SYSTEM_TUNER.md`, and `docs/SYSTEM_TUNER_DEV.md`. | `83/83` Control Center unit tests, `4/4` telemetry integration tests, `19/19` `banyux-tuner` tests, and full Xvfb `gtk_lifecycle` suite (`exit 0`, including 30 full 10-page cycles with `0` timer leaks); `clippy --workspace`: `0` warnings. |
| **Final Security & Architecture Review Pass** | *(HEAD commit)* | Performed independent whole-diff security & architecture review across `9c1b3a5..eeb3b3e` (`0` Critical, `7` Important, `7` Minor). Fixed all `7` Important findings with strict RED → GREEN regression tests (`tests/review_regressions_tests.rs`). | `23/23` `banyux-tuner` tests (`4/4` new review regressions), `83/83` Control Center unit tests, full Xvfb `gtk_lifecycle` suite (`exit 0`), `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings). |

---

## 2. Files Created & Modified

### Created
- `crates/banyux-tuner/Cargo.toml`
- `crates/banyux-tuner/src/{lib,error,paths,hash,fs_safe,inspector,metrics,rules,analyzer,compatibility,recommender,profiles,planner,backup,transaction,rollback,benchmark,cli,helper_proto}.rs`
- `crates/banyux-tuner/src/bin/{banyux-tuner,banyux-tuner-helper}.rs`
- `crates/banyux-tuner/tests/{inspector_tests,analyzer_tests,recommender_tests,transaction_safety_tests,profiles_and_benchmark_tests,review_regressions_tests}.rs`
- `packaging/polkit/org.banyux.SystemTuner.policy`
- `src/system/tuner_worker.rs`
- `src/ui/pages/system_tuner.rs`
- `scripts/install-tuner.sh`
- `docs/SYSTEM_TUNER.md`
- `docs/SYSTEM_TUNER_DEV.md`
- `docs/superpowers/reports/2026-12-06-banyux-system-tuner-milestone0-audit-report.md`
- `docs/superpowers/specs/2026-12-06-banyux-system-tuner-architecture-design.md`
- `docs/superpowers/plans/2026-12-06-banyux-system-tuner-implementation-plan.md`
- `docs/superpowers/reports/2026-12-06-banyux-system-tuner-final-report.md`

### Modified
- `Cargo.toml` (added `[workspace] members = [".", "crates/banyux-tuner"]` and path dependency)
- `Cargo.lock`
- `src/system/mod.rs`
- `src/ui/mod.rs`
- `src/ui/pages/mod.rs`
- `src/ui/window.rs`
- `tests/gtk_lifecycle.rs`
- `README.md`

---

## 3. Security Findings & Hardening Verified

1. **Component-by-Component `openat(..., O_NOFOLLOW | O_DIRECTORY)` & Raw Byte-Segment Validation (`fs_safe.rs`, `paths.rs`):**
   - Rejects `ENOTDIR` and `ELOOP` on symlinked leaf and intermediate directories, strips trailing slashes, and rejects raw `//`, `.`, and `..` byte segments before `std::path::Path` normalizes away `/.` (preventing `"/tmp/sym/."` `O_NOFOLLOW` bypasses). Kernel `/proc/sys` and `/sys` leaves open via `O_WRONLY | O_NOFOLLOW | O_CLOEXEC` + `fstat` without `O_CREAT`.
2. **Locale-Independent `ENOENT` Handling & `umask`-Proof Atomic Writes (`fs_safe.rs`, `banyux-tuner-helper.rs`):**
   - Replaced English-only error string checks with structured `TunerError::NotFound` so non-English GTK4 sessions (`id_ID`, `de_DE`, etc.) behave identically. Enforced `umask(0o022)` in `banyux-tuner-helper` plus explicit `libc::fchmod` before `renameat` so `/etc/sysctl.d/90-banyux-tuner.conf` is guaranteed `0644` even under `umask 0077`.
3. **Zero Command Injection & Pinned Root Helper Resolution (`helper_proto.rs`, `org.banyux.SystemTuner.policy`):**
   - `resolve_helper_binary()` prioritizes root-owned `/usr/libexec/banyux-tuner-helper` over sibling binaries, handles `BrokenPipe` cleanly without leaving zombie `pkexec` processes, validates tuning ranges (`10..=100` / `50..=150`) separately from pre-existing kernel restore ranges (`0..=200` / `0..=10000`), and performs internal mid-op rollback across multi-policy `cpufreq` updates.
4. **Power Profile Normalization, Double-Rollback Guard & Concurrent Edit Protection (`backup.rs`, `transaction.rs`, `rollback.rs`):**
   - Shared `read_active_power_profile` normalizes ACPI `"low-power"` -> `"power-saver"` across backup, verification, and conflict checks; checked `emergency_restore_all` prevents masking rollback errors; double-rollback on already `RolledBack`/`Failed` transactions is rejected; and concurrent external edits to `90-banyux-tuner.conf` or `~/.config/autostart/*.desktop` are preserved intact (`PartialConflictBlocked`).
5. **Zero `.unwrap()` / `.expect()` & Zero `/home/` Leakage:**
   - Statically verified across every `.rs` source file in both `src/` and `crates/banyux-tuner/src/`.

---

## 4. Measured Performance & Resource Footprint (Real Intel Celeron N4020)

Measured directly against `--release` (`lto = "thin"`, `codegen-units = 1`) binaries on the developer's Intel Celeron N4020 (`2C/2T`, `7.57 GiB` RAM):

| Metric | Measured Value | Target Requirement |
|---|---|---|
| `banyux-tuner` release binary size | **`1.05 MiB`** (`1,105,576 B`) | Lightweight native CLI |
| `banyux-tuner-helper` release binary size | **`0.56 MiB`** (`582,360 B`) | Minimal privileged helper |
| `banyux-control-center` release binary size | **`3.85 MiB`** (`4,034,184 B`) | Single GTK4 desktop binary |
| `banyux-tuner inspect` wall-clock latency | **`17.71 ms`** | `< 50 ms` |
| `banyux-tuner profiles` wall-clock latency | **`34.41 ms`** | `< 50 ms` |
| `banyux-tuner analyze --samples 2 --interval-ms 100` | **`121.77 ms`** (`~20.8 ms` compute + `101 ms` window) | Bounded, non-polling |
| `banyux-tuner inspect` peak RSS (`ru_maxrss`) | **`13.76 MiB`** (`14,088 KiB` incl. shared libc) | Low memory overhead |
| Idle background timers on `System Tuner` GTK4 page | **`0` timers / `0` daemons** | `0` idle CPU polling |

---

## 5. Known Limitations & Remaining Future Work

1. **Sysfs `cpufreq` Persistence Across Reboots:** Kernel `scaling_governor` and `energy_performance_preference` changes in `/sys/devices/system/cpu/cpufreq/` take effect immediately without reboot, and purposefully reset to hardware/distro defaults on reboot unless paired with `power-profiles-daemon` or a future optional boot-time systemd oneshot unit.
2. **ZRAM Block Provisioning:** When ZRAM is absent (`MEM-002`), System Tuner safely recommends installing Ubuntu/BANYUX `zram-tools` / `systemd-zram-generator` and tunes `vm.swappiness` accordingly rather than formatting raw `/dev/zram*` swap devices directly inside user sessions.
3. **Branch Merge / Release Packaging:** All work resides cleanly on local branch `feat/banyux-system-tuner` per engineering rules (no merge to `main` or `git push` performed without explicit owner permission).
