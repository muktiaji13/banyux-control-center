# BANYUX System Tuner — Developer & Security Architecture Guide

## 1. Crate & Workspace Layout

`BANYUX System Tuner` is architected as a self-contained Rust library + CLI + helper crate at `crates/banyux-tuner` inside the `banyux-control-center` Cargo workspace:

```text
crates/banyux-tuner/
├── Cargo.toml                     # Depends ONLY on libc = "0.2" (zero GTK4 / async / macro bloat)
├── src/
│   ├── lib.rs
│   ├── paths.rs                   # TunerPaths dependency-injected sysroot abstraction
│   ├── error.rs                   # Structured TunerError & CLI exit codes
│   ├── hash.rs                    # Pure-Rust FIPS 180-4 SHA-256
│   ├── fs_safe.rs                 # O_NOFOLLOW + openat + fdatasync + renameat + fsync primitives
│   ├── inspector.rs               # Read-only /proc, /sys, DRM, ZRAM, block queue, power & XDG inspection
│   ├── metrics.rs                 # Bounded multi-sample /proc/stat, loadavg, meminfo, vmstat, PSI, diskstats
│   ├── rules.rs                   # Deterministic diagnostic rules (MEM-001..003, CPU-001..002, IO-001, DISK-001, BOOT-001)
│   ├── analyzer.rs                # Bottleneck classifier (Normal, TransientSpike, SustainedPressure, etc.)
│   ├── compatibility.rs           # Hardware/driver/bounds capability gating
│   ├── recommender.rs             # Evidence-backed Recommendation Engine
│   ├── profiles.rs                # Balanced, LowMemory, PowerSaving, Performance profiles
│   ├── planner.rs                 # Dry-run TuningPlan generator & serializer
│   ├── backup.rs                  # Entry-level pre-apply state & SHA-256 fingerprint capture
│   ├── transaction.rs             # Atomic backup -> apply -> verify -> auto-rollback transaction manager
│   ├── rollback.rs                # External-drift conflict detector & entry-level restorer
│   ├── benchmark.rs               # Raw condition & deterministic micro-workload comparison engine
│   ├── cli.rs                     # CLI dispatcher
│   └── bin/
│       ├── banyux-tuner.rs        # Unprivileged CLI binary
│       └── banyux-tuner-helper.rs # Narrowly-scoped Polkit helper binary
└── tests/                         # Unit, integration, adversarial security, and overhead tests
```

Control Center GUI integration lives in:
- `src/system/tuner_worker.rs`: Off-thread `SystemTunerWorker` (`mpsc` command channel + GLib main-thread drain receiver, `0` idle timers).
- `src/ui/pages/system_tuner.rs`: GTK4 `SystemTunerPage` integrated into `src/ui/window.rs` (`PageId::SystemTuner`).

---

## 2. Mandatory Safety & Code Quality Invariants

1. **Zero `.unwrap()` and Zero `.expect()`:** Enforced statically across both `src/**/*.rs` and `crates/banyux-tuner/src/**/*.rs`.
2. **Rust 1.75 MSRV Compatibility:** Do not introduce `c"..."` literals or post-1.75 stdlib APIs.
3. **Host Isolation in Tests:** Every test that plans, applies, modifies, or rolls back configurations MUST construct an isolated `TunerPaths::from_sysroot(&temp_dir)`. Never mutate `/etc` or `/sys` on the developer host during `cargo test`.
4. **Privilege Boundary (`banyux-tuner-helper`):**
   - Accepts only `BANYUX-TUNER-HELPER-V1` ASCII key-value payloads (`<= 8192` bytes) on `stdin`.
   - Never invokes `/bin/sh` or interpolates user strings into commands.
   - Constructs all target paths internally from static constants (`90-banyux-tuner.conf`, `policy<N>/scaling_governor`, `policy<N>/energy_performance_preference`, `/usr/bin/powerprofilesctl`).
   - Enforces `O_NOFOLLOW` descriptor-pinned directory traversal and atomic `renameat` replacement.

---

## 3. Running Verification Suites

```bash
# Format & strict lint across entire workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run all Tuner unit, integration, security & overhead tests
cargo test -p banyux-tuner

# Run Control Center unit, telemetry & headless Xvfb GTK4 lifecycle tests
cargo test --lib
cargo test --test telemetry_integration
xvfb-run -a cargo test --test gtk_lifecycle
```
