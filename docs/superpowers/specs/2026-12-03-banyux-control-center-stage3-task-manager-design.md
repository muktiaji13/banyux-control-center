# BANYUX Control Center (Stage 3: Task Manager) — Design Specification

**Date:** 2026-12-03  
**Branch:** `feat/stage-0-1-dashboard`  
**Application ID:** `org.banyux.ControlCenter`  
**Target OS:** BANYUX OS (Ubuntu 24.04 LTS baseline, GTK 4.10+ API floor, Rust MSRV 1.75)  
**Target Hardware Baseline:** Entry-level Intel Celeron N4020 dual-core, 8 GB RAM  
**Scope:** Stage 3 (`Task Manager` module) ONLY — stop completely before Stage 4 (`Storage Analyzer`).

---

## 1. Intent, Goals, Non-Goals, and Constraints

### Intent
Replace the Stage 0–2 `Task Manager` placeholder with a fast, truthful, native GTK4 process monitor and inspector tailored for entry-level hardware, matching the Stitch dark-slate visual reference (`task_manager/code.html`) and Stage 1–2 lifecycle conventions.

### Goals
- Enumerate real Linux processes directly from `/proc` with minimal syscalls and heap allocations while `Task Manager` is the active page.
- Present a responsive, virtualized GTK4 process list displaying **Process Name**, **PID**, **User/Owner**, **CPU Usage %**, **Memory Usage (RSS)**, and **Process State**.
- Provide instant in-memory sorting (`CPU` descending default, `Memory`, `Name`, `PID`) and instant in-memory search/filtering (`Name` or `PID`, plus `All System` / `User Processes` scope toggle) without rescanning `/proc`.
- Provide a live **Selected Process Details** side panel with `Name`, `PID`, `Owner`, `State`, `CPU Usage`, `CPU Time`, `Resident Memory`, `Threads`, `Priority (Nice)`, and on-demand `/proc/[pid]/cmdline` inspection with honest permission/kernel-thread reporting.
- Support safe, confirmed, graceful `SIGTERM` termination strictly limited to eligible user-owned processes via `libc::kill` with PID-reuse (`starttime`) re-verification — never shelling out, never invoking `sudo`/`pkexec`, and never targeting `PID 1`, `PID 2`, kernel threads, protected session daemons, or other users' processes.

### Non-Goals & Anti-Goals
- No Stage 4+ features (`Storage Analyzer`, `Network Monitor`, `Startup Manager`, `System Care`, `Backup & Recovery`, or full `Settings`).
- No background daemon, permanent worker thread, or polling when `Task Manager` is inactive.
- No `sysinfo::System::refresh_all()` or `refresh_processes()` on the shared `DashboardCollector` (`debug_tracked_process_count()` remains `0`).
- No `SIGKILL`, `renice`, privilege escalation, or shell command execution.

### Hard Constraints
- Rust 2021 edition, `rust-version = "1.75"` (no `c"..."` literals or post-1.75 std APIs).
- `gtk4 = { version = "0.9", features = ["v4_10"] }` (no GTK 4.12+ APIs).
- Zero new crate dependencies (`Cargo.toml` stays strictly `gtk4`, `sysinfo`, `libc`).
- Responsive without clipping or overlapping at both `1280×800` and `1280×720`.

---

## 2. Approaches Considered

### Process Telemetry Backend
1. **Approach A (Selected): Dedicated Direct `/proc` Collector (`ProcessCollector` in `src/system/process.rs`)**
   - Scans numeric `/proc/[pid]` entries, reading only `/proc/stat` (once per snapshot), `/proc/[pid]/stat` (into a single reused `String` scratch buffer), and `fs::metadata("/proc/[pid]")` for UID ownership, while deferring `/proc/[pid]/cmdline` to the single selected process in the inspector.
   - *Trade-off:* ~150 lines of dedicated `/proc` parser logic, in exchange for minimal syscall count (~2 syscalls/PID), zero `sysinfo` process-map memory retention, deterministic `TestDir` unit testing of malformed/vanishing/restricted entries, and exact `(pid, starttime)` PID-reuse protection.
2. **Approach B (Rejected): `sysinfo::System::refresh_processes()`**
   - *Why rejected:* Reads extra per-process files (`cmdline`, `exe`, `cwd`, `status`, etc.) for every PID on every tick, retains internal process allocations, and cannot be pointed at synthetic `/tmp` `/proc` trees for deterministic race/malformed-entry unit tests.

### GTK4 Process Table Architecture
1. **Approach A (Selected): Virtualized `gtk4::ListView` + `gtk4::SingleSelection` + `gtk4::SignalListItemFactory` backed by `gtk4::StringList` + Pinned Stitch Sortable Header**
   - Uses core GTK 4.0 virtualization so only ~18–25 visible row widgets exist regardless of total process count; mutates bound row widgets in place when the displayed PID sequence is unchanged and updates `StringList` via `splice` while preserving selection and scroll offset when order/membership changes.
   - *Trade-off:* Requires explicit fixed column widths shared between the custom Stitch header row and row item factory, in exchange for 100% predictable dark-slate styling, zero GObject subclass boilerplate, and O(visible rows) widget memory.
2. **Approach B (Rejected): Rebuilding `gtk4::ListBox` / `gtk4::Grid` rows on every tick**
   - *Why rejected:* Instantiating 250–400 multi-widget rows creates thousands of GTK widgets, inflates `RssAnon`, and causes layout stutter on a dual-core Celeron N4020.

---

## 3. Architecture & Data Flow

### 3.1 Direct `/proc` Process Collection (`src/system/process.rs`)
- **Global CPU Baseline (`/proc/stat`):**
  - `parse_proc_global_cpu_ticks(raw: &str) -> Option<u64>` sums all numeric fields on the aggregate `cpu ` header line (`user + nice + system + idle + iowait + irq + softirq + steal`).
- **Per-Process `/proc/[pid]/stat` Parsing (`parse_proc_stat`):**
  - Locates process `comm` safely using the **first** `'('` and **last** `')'` (`rfind(')')`), so process names containing spaces, parentheses, or hyphens (e.g., `(Web Content)`, `(isolated) (1)`) never corrupt field indexing.
  - Extracts from the space-separated fields after `')'`:
    - `[0]` `state` (`ProcessState`: `Running` `'R'`, `Sleeping` `'S'`, `Idle` `'I'`, `DiskSleep` `'D'`, `Stopped` `'T'|'t'`, `Zombie` `'Z'`, `Other(char)`)
    - `[1]` `ppid: u32`
    - `[6]` `flags: u64` (`PF_KTHREAD = 0x0020_0000`)
    - `[11]` `utime: u64`, `[12]` `stime: u64` → `total_ticks = utime.saturating_add(stime)`
    - `[16]` `nice: i32`
    - `[17]` `num_threads: u32`
    - `[19]` `starttime_ticks: u64`
    - `[21]` `rss_pages: i64` → `memory_bytes = rss_pages.max(0) as u64 * page_size`
  - Kernel thread classification: `pid == 2 || ppid == 2 || (flags & 0x0020_0000 != 0)`.
- **UID & Owner Resolution:**
  - Queries `fs::metadata("/proc/<pid>")` (`MetadataExt::uid()`). Caches `/etc/passwd` (`uid -> username`) keyed by `(len, modified)` metadata so `/etc/passwd` is parsed once and reused across refreshes; falls back to decimal UID string if unmapped, or `None` (`"Unavailable"`) if metadata is inaccessible.
- **CPU Usage Calculation:**
  - Keyed by `ProcKey { pid: u32, starttime_ticks: u64 }` in `prev_proc_ticks: HashMap<ProcKey, u64>` so recycled PIDs never inherit stale ticks.
  - On sample `0` (after startup or `reset_baseline()`), records `prev_global_ticks` and `prev_proc_ticks` and reports `cpu_ready = false` with `cpu_percent = 0.0`.
  - On subsequent samples where `delta_global = cur_global_ticks.saturating_sub(prev_global_ticks) > 0`:
    `cpu_percent = ((delta_proc as f64 / delta_global as f64) * 100.0) as f32`, clamped to `0.0..=100.0`.
    Because `/proc/stat`'s aggregate `cpu` line sums ticks across all logical cores, per-process percentages are normalized to `0–100%` of total machine capacity (matching Dashboard/Device Health CPU % and Stitch `task_manager/code.html`).
  - If `/proc/stat` is unavailable in a minimal environment, falls back to wall-clock `elapsed_secs * clk_tck * logical_cores`.
  - Dead processes are evicted automatically every sample by replacing `prev_proc_ticks` with `next_proc_ticks`.
- **On-Demand Command Line Inspection (`read_process_cmdline`):**
  - Reads up to `4096` bytes from `/proc/<pid>/cmdline` **only** for the currently selected PID.
  - Distinguishes:
    - `CmdlineState::Available(String)` (NUL-delimited bytes joined with spaces, control chars sanitized, truncated cleanly at 512 chars)
    - `CmdlineState::EmptyKernelThread` (`"Unavailable (Kernel thread)"`)
    - `CmdlineState::Empty` (`"Unavailable (No command line exposed)"`)
    - `CmdlineState::Restricted` (`"Restricted (Permission denied)"` on `EACCES`/`EPERM`)
    - `CmdlineState::Exited` (`"Unavailable (Process exited)"` on `ENOENT`/`ESRCH`)

### 3.2 Pure Snapshot Query Pipeline (Sort + Search + Scope)
- `TaskManagerQuery`:
  - `search: String` (trimmed, case-insensitive substring match against `process.name` OR decimal `process.pid`)
  - `scope: ProcessScope` (`AllSystem` default, or `UserProcesses` filtering `uid == Some(current_uid) && !is_kernel_thread`)
  - `sort_by: ProcessSortColumn` (`Cpu` default, `Memory`, `Name`, `Pid`)
  - `sort_order: SortOrder` (`Descending` default for `Cpu`/`Memory`, `Ascending` default for `Name`/`Pid`)
- `query_processes(entries: &[ProcessEntry], query: &TaskManagerQuery, current_uid: u32) -> Vec<usize>` operates strictly on the cached `TaskManagerSnapshot.processes` slice — **never** touching `/proc`.

### 3.3 Safe Process Termination (`SIGTERM` Only)
- `check_termination_eligibility(proc: &ProcessEntry, current_uid: u32, self_pid: u32) -> Result<(), TerminateDenyReason>`:
  - Rejects `pid <= 2`, `is_kernel_thread`, `pid == self_pid`, critical session daemons (`systemd`, `init`, `dbus-daemon`, `dbus-broker`, `gnome-session-binary`, `Xorg`, `Xwayland`), and any process where `proc.uid != Some(current_uid)`.
- `terminate_process_sigterm(proc_root: &Path, target: &ProcessEntry, current_uid: u32, self_pid: u32) -> TerminateOutcome`:
  1. Re-runs `check_termination_eligibility`.
  2. Re-reads `<proc_root>/<pid>/stat` and `<proc_root>/<pid>` UID metadata immediately prior to signaling to eliminate TOCTOU / PID-reuse races (`starttime_ticks` and `uid` must still match `target`).
  3. Sends `unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }` directly (no shell, no `sudo`, no `SIGKILL`).
  4. Maps `0` → `Sent`, `ESRCH` / missing `/proc/<pid>` → `AlreadyExited`, `EPERM`/`EACCES` → `PermissionDenied`, other `errno` → `SystemError(i32)`.

### 3.4 UI Layout & Timer Lifecycle (`src/ui/pages/task_manager.rs`, `src/ui/window.rs`)
- **Header (`PageHeader::new_with_refresh`):** Title `"Task Manager"`, subtitle `"View active processes, sort by resource usage, and safely terminate unresponsive applications"`, `Sampled HH:MM:SS`, and manual refresh button.
- **Toolbar:** Left `gtk4::SearchEntry` (`"Filter by process name or PID…"`, `width_request = 300`), middle process count label (`"Showing X of Y processes"`, `.mono-sm-muted .tabular-nums`), right segmented scope toggle (`All System` | `User Processes`).
- **Main Split (`gtk4::Box` Horizontal, `16px` spacing, `vexpand = true`):**
  - **Left Process Table Panel (`hexpand = true`, `vexpand = true`, `.surface-panel`):**
    - Pinned sortable header bar (`Process`, `PID`, `User`, `CPU`, `Memory`, `State`) with active sort arrow (`↓`/`↑`) highlighted in `#38BDF8`.
    - `gtk4::Stack` switching between `gtk4::ScrolledWindow` (`min_content_height = 420`, containing virtualized `gtk4::ListView`) and a centered empty-search state.
  - **Right Selected Process Inspector (`width_request = 316`, `hexpand = false`, `.surface-card`):**
    - Selected process name, `PID • User`, state `StatusBadge`, 5-row metric `dl` (`CPU Usage`, `CPU Time`, `Resident Memory`, `Threads`, `Priority (Nice)`), inset `Command` box, eligibility/action status message, and destructive **End Process (SIGTERM)** button opening a transient modal confirmation `gtk4::Window`.
- **Page-Scoped Timer (`src/ui/window.rs`):**
  - Entering `PageId::TaskManager` stops all prior timers, resets `ProcessCollector` baseline, collects Sample 0 immediately, fires a `250ms` one-shot warm-up (`CPU_WARMUP_MS`) to populate calibrated CPU %, and runs a `5s` (`config.refresh.task_manager_secs`) periodic timer.
  - Leaving `PageId::TaskManager` or closing the window stops both timers immediately (`0` timers on placeholder/`Settings` pages, no duplicate timers on re-entry).
