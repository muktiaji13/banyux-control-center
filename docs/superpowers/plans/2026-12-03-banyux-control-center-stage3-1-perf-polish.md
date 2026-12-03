# BANYUX Control Center (Stage 3.1: Performance & Visual Polish) Design & Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans with strict RED → GREEN → REFACTOR TDD.

**Goal:** Eliminate Task Manager UI refresh stutter (`606 ms` → `< 5 ms`), move `/proc` enumeration off the GTK main thread onto a single non-overlapping worker, reduce collector/dashboard heap allocations, add clear per-row RAM share bars and high-memory highlighting, apply restrained Stitch color accents, and lazily construct non-visible pages at startup.

**Baseline Bottlenecks Measured on Celeron N4020 (`HEAD = 7fddf81`):**
1. **`TaskManagerPage::apply_snapshot` $O(N^2)$ Stall (`606.4 ms` median / `2,066.2 ms` p95 at 250 procs, `7,382` allocs):** `StringList` stored PID strings, so any rank shift or 1 ephemeral PID triggered `string_list.splice(0, N, &all_N)`, destroying/recreating all `GObject` items and triggering cross-row `GtkSizeGroup` relayout storms plus unconditional `set_text`/CSS mutations.
2. **Main-Thread Synchronous `/proc` Scan (`19.5 ms` at 250 procs / `38.6 ms` at 500 procs, `8` allocs/PID):** Blocked the GTK main loop and re-ran `fs::metadata` + `String` clones (`name`, `owner`) for every PID every tick.
3. **App-Level Overhead:** `BanyuxShell::new` eagerly built all 9 pages (`234 ms`, `1,217` allocs); `DashboardCollector::collect` took `5.22 ms` (`283` allocs, `106.4 KiB`/tick) due to uncached `/sys/class/hwmon` directory walks, `/proc/mounts` re-parsing, and `/var/cache/apt/archives` directory scans.

## Global Constraints
- Rust 2021, `rust-version = "1.75"`, `gtk4 = { version = "0.9", features = ["v4_10"] }`, zero new crate dependencies.
- GTK widgets touched strictly on the GTK main thread; at most ONE persistent reusable worker thread (sleeping on `mpsc::recv` at `0.000%` CPU when idle, exiting cleanly on `Drop`).
- Do NOT falsely label high-RAM processes as critical/dangerous (`Amber` `#F59E0B` for high RAM, `Red` `#EF4444` reserved for critical states / destructive action).
- Responsive at `1280×800` and `1280×720`. Stop after Stage 3.1.

---

### Task 1: Zero-Churn `ProcessCollector`, Memory Tier Classification, and Non-Blocking `ProcessRefreshWorker`
- **Files:** `src/system/process.rs`, `src/system/cpu.rs`, `src/system/storage.rs`, `src/system/advisories.rs`, `Cargo.toml`
- **Deliverables:**
  - `ProcessEntry` uses `Arc<str>` for `name` and `owner`, plus `memory_percent: f32`; `TaskManagerSnapshot` carries `total_memory_bytes: u64`.
  - `ProcessCollector` caches `(name, uid, owner)` per `(pid, starttime_ticks)` to skip repeated `stat()` syscalls and `String` allocations on surviving processes, reuses a single `PathBuf` + stack `[u8; 512]` stat read buffer, and reads `MemTotal` once.
  - `ProcessMemoryTier { Low, Moderate, High }` + `classify_process_memory(memory_bytes, total_memory_bytes) -> (f32, ProcessMemoryTier)` (`Moderate >= 4.0%` or `>= 384 MiB`, `High >= 12.0%` or `>= 1 GiB`).
  - `ProcessRefreshWorker`: single lazy worker thread with `in_flight: AtomicBool` overlap guard, `epoch: AtomicU64` stale-snapshot cancellation, `reset_and_shrink()` on page exit, and thread-ID reuse across refreshes.
  - App-level collector caches: cache resolved CPU hwmon/thermal sensor `PathBuf`, cache `/` mount `(device, fs_type)`, cache APT `.deb` directory sum & Ubuntu updates stamp by `mtime`, and add `[profile.release]` (`lto = "thin"`, `codegen-units = 1`).

### Task 2: Positional `StringList` Virtualization, Diff-Guarded Row Updates, RAM Share Bars, Visual Polish, and Lazy Shell Pages
- **Files:** `src/ui/components/status_badge.rs`, `src/ui/components/page_header.rs`, `src/ui/pages/task_manager.rs`, `src/ui/window.rs`, `resources/style.css`, `tests/gtk_lifecycle.rs`
- **Deliverables:**
  - `StringList` stores positional row indices `"0".."{N-1}"`, splicing **only** the length delta (`tail` add/remove) so rank shifts perform `0` `StringObject` creations/removals.
  - Replace `GtkSizeGroup`s with `O(1)` fixed-width cell geometry (`ellipsize(End)` + `max_width_chars(1)` + `size_request(COL_WIDTH, -1)`) and per-row `RenderedRowCache` so only changed labels/bars/CSS classes touch GTK.
  - Add per-row **Memory Share Bar + RAM % / Bytes** (`Low` subtle slate/cyan, `Moderate` `#38BDF8` cyan, `High` `#F59E0B` amber), toolbar **Top Memory** pill & quick `Top Memory` sort button, `3px` `#38BDF8` selected-row accent bar, active sort pill header, header `Refreshing…` indicator, and Inspector resource share bars + accented section headers.
  - Wire `BanyuxShell` to `ProcessRefreshWorker` (discarding stale epochs after navigation) and lazy first-visit page construction for non-initial pages.
