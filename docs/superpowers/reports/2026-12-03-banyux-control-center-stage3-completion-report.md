# BANYUX Control Center — Stage 3: Task Manager Completion Report

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** Ubuntu 24.04 LTS / BANYUX OS (`rust-version = "1.75"`, GTK `v4_10`)

---

## 1. Architecture Decisions

- **Dedicated Direct `/proc` Collector (`src/system/process.rs`):** Instead of calling `sysinfo::System::refresh_processes()` on the shared `DashboardCollector` (`debug_tracked_process_count() == 0` preserved across all pages), Stage 3 uses a purpose-built `ProcessCollector` that reads only `/proc/stat`, `/proc/<pid>/stat`, and `fs::metadata("/proc/<pid>")` into a reused `512`-byte `String` buffer. This keeps per-scan syscalls minimal (~2 syscalls/PID), avoids retaining process maps when `Task Manager` is inactive, and allows deterministic unit testing against synthetic `/tmp` `/proc` trees.
- **Virtualized Native GTK4 List (`src/ui/pages/task_manager.rs`):** Built with `gtk4::ListView` + `gtk4::SingleSelection` + `gtk4::SignalListItemFactory` backed by `gtk4::StringList`, paired with a pinned Stitch sortable header bar and horizontal `gtk4::SizeGroup`s across all fixed-width columns. Only visible viewport rows (~15–20 widgets) are instantiated regardless of total process count, and unchanged PID order updates bound labels directly in place without `StringList::splice` churn or scroll resets.
- **Zero-Cycle Ownership:** Every GTK widget callback and timer closure captures `Weak` / `glib::WeakRef` handles (`Weak<TaskManagerInner>`, `Weak<RefCell<Option<TaskManagerPage>>>`, `WeakRef<gtk4::Stack>`), verified by an automated `weak_stack.upgrade().is_none()` assertion in `tests/gtk_lifecycle.rs`.

## 2. Process Collection Method & CPU Usage Calculation

- **Enumeration:** Scans numeric entries in `/proc` (`1..=u32::MAX`), parses `/proc/<pid>/stat` by locating the first `'('` and last `')'` (`rfind(')')`) so process names containing spaces or nested parentheses never shift field indices, converts `rss` pages via `libc::sysconf(_SC_PAGESIZE)` (`4096` fallback), identifies kernel threads via `pid == 2 || ppid == 2 || (flags & 0x0020_0000 != 0)`, and resolves usernames from `/etc/passwd` cached by `(len, mtime)`.
- **CPU Usage Formula:** Tracks per-process `utime + stime` keyed by `ProcKey { pid, starttime_ticks }` against aggregate `/proc/stat` CPU ticks (`user + nice + system + idle + iowait + irq + softirq + steal`):
  - Sample `0` records baselines and sets `cpu_calibrated = false` (`0.0%` / `"Measuring…"`).
  - Subsequent samples compute `((delta_proc_ticks / delta_global_cpu_ticks) * 100.0).clamp(0.0, 100.0)`, normalizing per-process CPU usage to `0–100%` of total machine CPU capacity.
  - Sub-jiffy rapid manual refreshes where `/proc/stat` ticks have not yet advanced (`cur_global_ticks <= prev_global_ticks`) preserve the last calibrated percentages and baselines rather than falling back to sub-millisecond wall-clock denominators.
  - Dead processes are evicted automatically every tick; recycled PIDs have a new `starttime_ticks` and start cleanly at baseline.

## 3. Error Handling & Safe Process Actions

- **Graceful `/proc` Resilience:** Vanishing processes (`ENOENT`/`ESRCH`), permission-restricted entries (`EACCES`/`EPERM`), and malformed `/proc/<pid>/stat` lines return `None` without panicking (zero `.unwrap()`/`.expect()` in production telemetry paths).
- **Honest On-Demand Command Line:** `/proc/<pid>/cmdline` is read (`take(4096)`) only for the currently selected process and distinguishes `Available`, `EmptyKernelThread`, `Empty`, `Restricted` (`PermissionDenied`), and `Exited` (`NotFound`).
- **Safe `SIGTERM` Termination:** Strictly uses `libc::kill(pid, libc::SIGTERM)` after modal user confirmation — never invoking a shell, never using `sudo`/`pkexec`, and never sending `SIGKILL`. Pre-flight and TOCTOU-time checks reject `PID <= 2`, kernel threads, `banyux-control-center` itself, protected session daemons (`systemd`, `init`, `dbus-daemon`, `dbus-broker`, `gnome-session-binary`, `Xorg`, `Xwayland`, including post-`execve` name re-verification), recycled PIDs (`starttime_ticks` mismatch), and any process not owned by `geteuid()`.

## 4. Timer Lifecycle

- Navigating to `PageId::TaskManager` cancels all active timers from other pages, resets `ProcessCollector` baselines, collects Sample `0` immediately, schedules a one-shot `250ms` warm-up (`CPU_WARMUP_MS`) to settle calibrated CPU percentages, and starts a `5s` periodic refresh (`config.refresh.task_manager_secs`).
- Navigating away from `Task Manager` (or closing the window) immediately removes both timers (`active_timer_count() == 0` on placeholder and `Settings` pages) and clears `ProcessCollector` baseline maps. Re-entering never creates duplicate timers.

## 5. Verification & Test Results

- `cargo fmt --check`: **PASS** (exit `0`)
- `cargo check --offline`: **PASS** (`0` warnings)
- `cargo test --offline`: **PASS** (`28` lib unit tests + `3` binary metadata tests + `4` telemetry integration tests = `35/35` passed)
- `xvfb-run -a cargo test --offline`: **PASS** (`35/35` + full GTK4 `gtk_lifecycle` suite covering sorting, name/PID search, empty results, user-scope filter, selection resync, `SIGTERM` feedback persistence, page-scoped timer transitions, and `WeakRef<GtkStack>` leak check)
- `cargo clippy --offline --all-targets -- -D warnings`: **PASS** (`0` warnings, MSRV `1.75` verified)
- `cargo build --offline --release`: **PASS** (`1.27 MiB` stripped/optimized release binary)

## 6. Celeron N4020 Benchmark Results (`1280×800`, `GSK_RENDERER=cairo` under Xvfb)

| Page / Mode | Refresh Interval | Active Timers | Startup CPU (`0..1.2s`) | Steady CPU (% of 1 Core) | `RssAnon` (Private Heap) | `Pss` | `VmRSS` |
|---|---|---|---|---|---|---|---|
| **Task Manager** (Stage 3) | `5s` | `1` (`2` in `250ms` warmup) | `320 ms` (`32` ticks) | `0.58% – 1.07%` (`0.00%` between refreshes) | `32.0 – 33.4 MiB` | `76.3 – 77.9 MiB` | `107.9 – 109.1 MiB` |
| **Device Health** (Stage 3 bin / Stage 2 ref) | `4s` | `1` | `360 ms` | `0.12%` (Stage 2: `0.12%`) | `28.3 – 30.5 MiB` (Stage 2: `26.8 – 28.5 MiB`) | `71.9 – 73.7 MiB` | `103.0 – 103.8 MiB` |
| **Dashboard** (Stage 3 bin / Stage 1–2 ref) | `4s` | `1` | `390 ms` | `0.35%` (Stage 1–2: `0.47%`) | `30.1 – 30.7 MiB` (Stage 1: `28.9 – 29.7 MiB`) | `74.6 – 75.5 MiB` | `106.8 – 107.6 MiB` |
| **Placeholder (`Storage Analyzer`)** | Idle (`None`) | `0` | `400 ms` | **`0.000%`** (`0` ticks / `8.51s`) | `27.6 MiB` (`0 kB` drift) | `71.1 – 71.3 MiB` | `102.2 MiB` |

*Benchmark conditions & limitations:* Measured via `/proc/<pid>/stat`, `/proc/<pid>/status`, and `/proc/<pid>/smaps_rollup` (`SC_CLK_TCK = 100 Hz`, `10 ms` tick granularity) on the physical **Intel Celeron N4020 (2 cores, 7.6 GiB RAM)** under `xvfb-run` + `GSK_RENDERER=cairo` software rendering inside a container namespace (~20–35 sandbox processes; ~150–300 processes on a full Ubuntu desktop session). Cairo software surfaces add ~`20–24 MiB` to `RssAnon` compared to GPU-accelerated Wayland/GL sessions.

## 7. Known Limitations & Deferred Functionality

- **Process Name Source (`comm`):** Table rows display kernel `comm` from `/proc/<pid]/stat` (`TASK_COMM_LEN`, up to 15 bytes, matching `top`/`ps`), while the full executable path and arguments are displayed in the Selected Process Details `Command Line` box.
- **Force Kill (`SIGKILL`), Signal Selection, & Renice:** Intentionally omitted per Stage 3 safety constraints (`SIGTERM` only, no root escalation).
- **Per-Process Disk/Network I/O & GPU Usage:** `/proc/<pid>/io` requires elevated privileges for many processes and adds syscall overhead; deferred outside Stage 3 scope.
- **Stage 4–8 Modules & Settings:** Remain lightweight `0`-timer placeholders until their respective stages.
