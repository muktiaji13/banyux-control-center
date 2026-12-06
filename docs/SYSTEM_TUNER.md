# BANYUX System Tuner — User Documentation

**BANYUX System Tuner** is the native, hardware-aware Linux performance analysis and safe configuration tuning component for **BANYUX OS** and **BANYUX Control Center**.

It is designed to run smoothly on entry-level and mainstream Linux systems (such as Intel Celeron N4020 dual-core laptops with 4–8 GB RAM and integrated graphics) with **zero background daemons**, **zero idle polling**, and **reversible configuration transactions**.

---

## 1. Core Principles

- **Evidence-Based Diagnostics:** Never guesses or invents synthetic "speedup scores." Every finding cites exact Linux `/proc` and `/sys` measurements (CPU utilization, run-queue load, `MemAvailable`, Linux Pressure Stall Information `PSI`, swap-in/out deltas, ZRAM state, and block device queue properties).
- **Safe & Reversible by Default:** Every persistent configuration modification creates an entry-level backup first, verifies the resulting kernel/user state immediately after applying, automatically rolls back if verification fails, and checks for external edits before rolling back later.
- **No Anti-Patterns:** Never clears Linux page cache (`drop_caches`), never terminates user processes automatically, never locks minimum CPU clocks to maximum, and never disables thermal or security protections.

---

## 2. Using System Tuner in BANYUX Control Center (GTK4 GUI)

Launch **BANYUX Control Center** as a normal desktop user (never as `root`) and select **System Tuner** from the left sidebar:

1. **Diagnostics & Recommendations:**
   - Displays current bottleneck classification (`Normal Resource Utilization`, `Transient Resource Spike`, `Suboptimal System Configuration`, `Sustained Performance Pressure`, or `Hardware Capacity Ceiling`), deterministic diagnostic rules (`MEM-001`..`MEM-003`, `CPU-001`..`CPU-002`, `IO-001`, `DISK-001`, `BOOT-001`), and compatible recommendations.
2. **Profiles & Optimization Preview:**
   - Choose **Balanced**, **Low Memory**, **Power Saving**, or **Performance** and click **Preview Profile Plan**.
   - Unsupported settings on your hardware (for example, `energy_performance_preference` on passive `intel_cpufreq` CPUs or `power-profiles-daemon` when not installed) are transparently listed under **Skipped** rather than forced.
   - Review the exact `Current -> Proposed` diff and click **Apply Plan With Backup & Verification…** to confirm.
3. **Benchmark:**
   - Click **Capture Baseline** before applying changes, then click **Compare Current vs Baseline** after applying changes to inspect raw metric deltas (`CPU %`, `loadavg`, `MemAvailable`, `PSI`, `swap pages`, and deterministic micro-workload time) alongside condition-drift warnings (e.g., AC vs Battery transition).
4. **History & Rollback:**
   - Inspect every applied transaction and click **Rollback…** to restore pre-transaction settings safely without clobbering manual external edits.

---

## 3. Using the `banyux-tuner` CLI

All inspection, analysis, recommendation, profile evaluation, dry-run planning, status, history, and benchmark commands run **unprivileged** without `sudo`:

```bash
# 1. Inspect hardware, OS, memory/PSI, ZRAM, storage, GPU & power
banyux-tuner inspect
banyux-tuner inspect --json

# 2. Collect bounded multi-sample metrics & run deterministic diagnostics
banyux-tuner analyze --samples 3 --interval-ms 200

# 3. View evidence-based recommendations & compatibility
banyux-tuner recommend

# 4. Inspect optimization profiles on current hardware
banyux-tuner profiles

# 5. Create a dry-run tuning plan (does NOT modify the system)
banyux-tuner plan low-memory

# 6. Apply a reviewed plan with explicit confirmation, backup & verification
banyux-tuner apply <plan-id> --yes

# 7. View active status, transaction history, or roll back a transaction
banyux-tuner status
banyux-tuner history
banyux-tuner rollback <tx-id> --yes

# 8. Capture a baseline and compare measurable metrics after tuning
banyux-tuner benchmark --save /tmp/baseline.bench
banyux-tuner benchmark --compare /tmp/baseline.bench
```

---

## 4. Installing Standalone CLI & Polkit Helper

To install `banyux-tuner`, the narrowly-scoped privileged helper `/usr/libexec/banyux-tuner-helper`, and the Polkit policy `/usr/share/polkit-1/actions/org.banyux.SystemTuner.policy`:

```bash
# Build workspace release binaries
cargo build --workspace --release --locked

# System-wide installation (includes Polkit helper for sysctl/cpufreq tuning)
sudo ./scripts/install-tuner.sh

# Or per-user CLI-only installation into ~/.local/bin (no sudo required)
./scripts/install-tuner.sh --user
```
