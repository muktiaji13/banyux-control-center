# BANYUX Control Center — Stage 3.1: Performance & Visual Polish Report

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Baseline Commit:** `7fddf81`  
**Target Hardware:** Intel Celeron N4020 (2 cores @ 1.10 GHz), 7.6 GiB RAM

---

## 1. Confirmed Bottlenecks (Measured at `7fddf81` Before Optimization)

1. **$O(N^2)$ Main-Thread UI Stall in `TaskManagerPage::apply_snapshot` (`606.4 ms` median / `2,066.2 ms` p95 at 250 processes, `7,382` allocs):** `GtkStringList` stored PID strings, so any rank change or ephemeral process caused `string_list.splice(0, N, &all_N)` to destroy and recreate all `N` `GObject` items, triggering `GtkListView` unbind/rebind churn, cross-row `GtkSizeGroup` requisition cascades, `400` unconditional `set_tooltip_text` calls, and redundant `set_text`/CSS mutations.
2. **Main-Thread Synchronous `/proc` Collection (`19.5 ms` at 250 processes / `38.6 ms` at 500 processes, `4,019` allocs):** `ProcessCollector::collect()` blocked the GTK main thread, re-allocated `PathBuf` + `name: String` + `owner: String` per PID, and called `fs::metadata` `stat()` on surviving PIDs every tick.
3. **Whole-Application Startup & Periodic Collector Overhead:** `BanyuxShell::new` eagerly built all 9 pages upfront (`1,217` allocs, `+9–10 MiB` VmRSS on Dashboard/Placeholder), while `DashboardCollector::collect()` scanned `/sys/class/hwmon` directories and re-parsed `/proc/mounts` on every 4s tick (`5.22 ms`, `283` allocs / `106.4 KiB` per tick).

## 2. Optimizations & Visual Improvements Implemented

- **Non-Blocking `ProcessRefreshWorker` (`src/system/process.rs`, `src/ui/window.rs`):** Lazy single reusable `"banyux-proc"` thread sleeping at `0.000%` CPU on `mpsc::recv` when idle, coalescing in-flight refreshes (`pending_refresh`), zeroing `active_epoch` on navigation away so stale/off-page snapshots are dropped, sequencing per-epoch baseline resets, and delivering snapshots via `glib::MainContext::default().invoke`.
- **Zero-Churn `/proc` & System Collectors:** `Arc<str>` process names/owners, `(pid, starttime_ticks)` static identity cache (`PrevProcRecord`), reused `PathBuf` + stack `[u8; 768]` stat buffer (`-75%` allocations/scan), `OnceLock` CPU sensor path & `/` mount identity caches (`-77%` `DashboardCollector` allocations), `localtime_r` timestamps, and `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `-106 KiB` binary size).
- **Positional `StringList` Virtualization & Diff-Guarded Rows (`src/ui/pages/task_manager.rs`):** `StringList` stores slot indices `"0".."{N-1}"`, splicing only tail count deltas (`0` `splice` calls when count is unchanged), paired with `O(1)` fixed-width cell sizing (`max_width_chars(1)` + `size_request`), `vadjustment`-synced hydration, and `RenderedRowState` + `StatusBadge` diff guards (`249×` faster UI updates at 250 processes).
- **Lazy Page Construction (`LazyPageRegistry`):** Non-initial pages are built on first visit, cutting `VmRSS` by **`9.3–10.1 MiB`** and `Pss` by **`5.9–6.9 MiB`** on Dashboard, Device Health, and Placeholder pages.
- **High-RAM Visibility & Restrained Visual Polish:** Per-row RAM `%` + scaled 4px share `ProgressBar` (`#38BDF8` cyan for `Moderate >= 4%` / `384 MiB`, restrained `#F59E0B` amber for `High >= 12%` / `1 GiB` — never false danger red), toolbar `Top RAM` summary pill + one-click `Top Memory ↓` button, `3px` `#38BDF8` selected-row accent bar, active sort pill header, header `Refreshing…` state, and Inspector CPU/Memory bars + accented section headers.

## 3. Before vs After Benchmarks (Intel Celeron N4020, `GSK_RENDERER=cairo` under Xvfb)

| Metric | Stage 3 Baseline (`7fddf81`) | Stage 3.1 Optimized | Improvement |
|---|---|---|---|
| **Release Binary Size** | `1.27 MiB` (`1,335,128` B) | **`1.17 MiB`** (`1,226,552` B) | **`-106 KiB` (`-8.1%`)** |
| **100 Procs — Main-Thread Block** | `133.35 ms` (`p95 460.4 ms`) | **`2.07 ms`** (`0 ms` `/proc` I/O on UI thread) | **`64.3×` faster** |
| **250 Procs — `UI apply(shifted)`** | `606.39 ms` (`7,382` allocs) | **`2.43 ms`** (`1,217` allocs) | **`249.2×` faster (`-83.5%` allocs)** |
| **500 Procs — `UI apply(shifted)`** | `620.56 ms` (`8,344` allocs) | **`2.48 ms`** (`1,261` allocs) | **`250.3×` faster (`-84.9%` allocs)** |
| **500 Procs — `collect()` Allocs** | `4,019` allocs (`206.9 KiB`) | **`1,010` allocs** (`124.5 KiB`, off-thread) | **`-74.9%` allocs** |
| **`DashboardCollector` Allocs/Tick** | `283` allocs (`106.4 KiB`, `5.22 ms`) | **`65` allocs** (`35.5 KiB`, `1.6–3.4 ms`) | **`-77.0%` allocs** |
| **Dashboard Memory (`VmRSS` / `Pss` / `RssAnon`)** | `107.6 / 75.5 / 30.7 MiB` | **`97.5 / 68.6 / 27.5 MiB`** | **`-10.1 MiB` RSS / `-6.9 MiB` PSS** |
| **Device Health Memory (`VmRSS` / `Pss` / `RssAnon`)** | `103.8 / 73.7 / 30.5 MiB` | **`96.1 / 67.8 / 27.7 MiB`** | **`-7.7 MiB` RSS / `-5.9 MiB` PSS** |
| **Placeholder Idle (`VmRSS` / `Pss` / `RssAnon` / CPU)** | `102.2 / 71.3 / 27.6 MiB` (`0.000%`) | **`93.0 / 65.2 / 25.2 MiB` (`0.000%`)** | **`-9.2 MiB` RSS / `-6.1 MiB` PSS** |
| **Task Manager Memory (`VmRSS` / `Pss` / `RssAnon`)** | `109.1 / 77.9 / 33.4 MiB` (`15` threads) | **`117.5 / 80.2 / 34.8 MiB`** (`16` threads: `+1` worker + RAM bars) | `+1.4 MiB` `RssAnon` (`+84 kB` drift) |
