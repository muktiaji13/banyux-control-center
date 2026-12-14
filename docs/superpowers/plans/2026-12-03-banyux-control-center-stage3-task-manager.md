# BANYUX Control Center (Stage 3: Task Manager) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the `Task Manager` placeholder with a low-overhead, virtualized GTK4 process monitor, inspector, and safe `SIGTERM` controller backed by direct `/proc` telemetry.

**Architecture:** `ProcessCollector` in `src/system/process.rs` enumerates `/proc/[pid]` using reusable buffers, computes `(pid, starttime)`-keyed CPU deltas against `/proc/stat`, resolves owners via cached `/etc/passwd`, and supports pure in-memory sorting/filtering plus TOCTOU-checked `libc::kill(..., SIGTERM)`. `TaskManagerPage` in `src/ui/pages/task_manager.rs` renders a virtualized `gtk4::ListView` (`gtk4::StringList` + `SignalListItemFactory`) alongside a Stitch Selected Process Details card and modal confirmation dialog, wired to `BanyuxShell`'s page-scoped timer (`5s` interval, `0` timers when inactive).

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4-rs` (`0.9`, `features = ["v4_10"]`), `libc = "0.2"`, Linux `/proc` & `/etc/passwd`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage3-task-manager-design.md`

## Global Constraints

- `edition = "2021"`, `rust-version = "1.75"` (no `c"..."` literals, no `Option::is_none_or` or post-1.75 std APIs).
- `gtk4 = { version = "0.9", features = ["v4_10"] }` (no GTK 4.12+ APIs).
- Zero new crate dependencies in `Cargo.toml`.
- Keep `DashboardCollector.debug_tracked_process_count() == 0` (never call `sysinfo::System::refresh_all()` or `refresh_processes()`).
- Sorting and search/scope filtering MUST operate strictly on the cached snapshot without rescanning `/proc`.
- Process termination MUST use `libc::kill(pid, libc::SIGTERM)` only (never shell commands, never `sudo`/`pkexec`, never `SIGKILL`, never `PID <= 2`, kernel threads, self, protected session daemons, or processes owned by other UIDs).
- Responsive without clipping or overlapping at `1280×800` and `1280×720`.

## Review Focus

1. **Process `comm` containing spaces and nested parentheses (`(Web Content (1))`):** `/proc/[pid]/stat` parser must split on first `'('` and `rfind(')')` so field indices never shift. *(Pinned in Task 1)*
2. **PID reuse between refreshes or right before `SIGTERM`:** CPU delta tracking and `terminate_process_sigterm` must verify `(pid, starttime_ticks)` identity so a recycled PID never inherits stale CPU ticks or receives an unintended signal. *(Pinned in Task 1 & Task 2)*
3. **Permission-restricted `/proc/[pid]/cmdline` vs kernel-thread empty `cmdline`:** Unreadable (`chmod 000` / `EACCES`) `cmdline` must report `CmdlineState::Restricted`, whereas 0-byte `cmdline` on a kernel thread reports `CmdlineState::EmptyKernelThread` without crashing. *(Pinned in Task 2)*
4. **Search query matching partial PID or case-insensitive name with zero results:** Filtering `"999999"` must return an empty index slice cleanly without panicking or rescanning `/proc`, and UI must switch to the empty-state view while clearing stale termination targets. *(Pinned in Task 2 & Task 3)*
5. **GTK4 reference cycles & duplicate timers across `Dashboard ↔ DeviceHealth ↔ TaskManager ↔ Placeholder` transitions:** Navigating away from `TaskManager` must cancel warmup + periodic timers immediately, and dropping `BanyuxShell` must release `GtkStack` (`weak_stack.upgrade().is_none()`). *(Pinned in Task 4)*

---

### Task 1: Direct `/proc` Parser, Owner Cache, and Calibrated `ProcessCollector`

**Files:**
- Modify: `src/utils/format.rs`
- Modify: `src/system/process.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Produces in `src/utils/format.rs`:
  - `pub fn format_cpu_time_hms(total_secs: u64) -> String` (`"HH:MM:SS"`)
  - `pub fn format_process_memory(bytes: u64) -> String` (`"1.24 GiB"`, `"412.0 MiB"`, `"640 KiB"`, `"0 B"`)
- Produces in `src/system/process.rs`:
  - `pub enum ProcessState { Running, Sleeping, DiskSleep, Stopped, Zombie, Idle, Other(char) }` with `pub fn label(self) -> &'static str`
  - `pub struct RawProcStat { pub pid: u32, pub name: String, pub state: ProcessState, pub ppid: u32, pub is_kernel_thread: bool, pub total_ticks: u64, pub nice: i32, pub num_threads: u32, pub starttime_ticks: u64, pub rss_bytes: u64 }`
  - `pub struct ProcessEntry { pub pid: u32, pub name: String, pub uid: Option<u32>, pub owner: Option<String>, pub cpu_percent: f32, pub cpu_time_secs: u64, pub memory_bytes: u64, pub state: ProcessState, pub ppid: u32, pub is_kernel_thread: bool, pub num_threads: u32, pub nice: i32, pub starttime_ticks: u64 }`
  - `pub struct TaskManagerSnapshot { pub sampled_time_hms: String, pub cpu_calibrated: bool, pub total_processes: usize, pub processes: Vec<ProcessEntry> }`
  - `pub fn parse_proc_global_cpu_ticks(raw: &str) -> Option<u64>`
  - `pub fn parse_proc_stat(raw: &str, page_size: u64) -> Option<RawProcStat>`
  - `pub fn parse_passwd_map(raw: &str) -> HashMap<u32, String>`
  - `pub struct ProcessCollector` with `new()`, `with_paths(proc_root: PathBuf, passwd_path: PathBuf)`, `reset_baseline(&mut self)`, `collect(&mut self) -> TaskManagerSnapshot`

- [ ] **Step 1: Write failing unit tests in `src/utils/format.rs` and `src/system/process.rs`**
  - Test `format_cpu_time_hms` (`2538 -> "00:42:18"`, `3661 -> "01:01:01"`) and `format_process_memory`.
  - Test `parse_proc_stat` with nested parentheses/spaces `(Web Content (isolated))`, kernel thread flags (`PF_KTHREAD = 0x0020_0000` and `ppid == 2`), negative `rss`, and malformed/truncated inputs returning `None`.
  - Test `parse_proc_global_cpu_ticks` and `parse_passwd_map`.
  - Test `ProcessCollector::with_paths` on a synthetic `TestDir` `/proc` tree containing valid PIDs, non-numeric directories, a malformed PID `stat`, a `chmod 000` restricted PID `stat`, a disappearing PID between two samples, a recycled PID (same `pid`, different `starttime_ticks`), and verify calibrated `cpu_percent` delta math (`delta_proc / delta_global * 100.0`) and `rss_bytes` conversion.

- [ ] **Step 2: Run tests to verify RED failure**
  - Run: `cargo test --offline --lib process`
  - Expected: FAIL to compile (`parse_proc_stat`, `ProcessCollector`, etc. undefined).

- [ ] **Step 3: Implement formatting helpers and `ProcessCollector`**
  - Implement `format_cpu_time_hms` and `format_process_memory` in `src/utils/format.rs`.
  - Implement `ProcessCollector` in `src/system/process.rs` reusing an internal `String` read buffer, querying `libc::sysconf(libc::_SC_PAGESIZE)` and `libc::sysconf(libc::_SC_CLK_TCK)` safely with sane defaults (`4096`, `100`), caching `/etc/passwd` metadata, and preserving `parse_loadavg_total_tasks` / `read_kernel_task_count` for Stage 1 Dashboard.
  - Export `TaskManagerSnapshot` from `src/system/mod.rs`.

- [ ] **Step 4: Run library tests to verify GREEN**
  - Run: `cargo test --offline --lib`
  - Expected: PASS (`0` warnings).

- [ ] **Step 5: Commit**
  - Commit message: `feat(system): add direct /proc ProcessCollector with baseline CPU delta and error handling`

---

### Task 2: In-Memory Sorting, Search/Scope Filtering, On-Demand Cmdline, and Safe `SIGTERM`

**Files:**
- Modify: `src/system/process.rs`
- Modify: `tests/telemetry_integration.rs`

**Interfaces:**
- Consumes: `ProcessEntry`, `ProcessCollector`, `TaskManagerSnapshot` from Task 1.
- Produces in `src/system/process.rs`:
  - `pub enum ProcessSortColumn { Cpu, Memory, Name, Pid }`
  - `pub enum SortOrder { Ascending, Descending }`
  - `pub enum ProcessScope { AllSystem, UserProcesses }`
  - `pub struct TaskManagerQuery { pub search: String, pub scope: ProcessScope, pub sort_by: ProcessSortColumn, pub sort_order: SortOrder }` (Default: empty search, `AllSystem`, `Cpu`, `Descending`)
  - `pub fn query_processes(entries: &[ProcessEntry], query: &TaskManagerQuery, current_uid: u32) -> Vec<usize>`
  - `pub enum CmdlineState { Available(String), EmptyKernelThread, Empty, Restricted, Exited }` with `pub fn display_text(&self) -> String`
  - `pub fn read_process_cmdline(proc_root: &Path, pid: u32, is_kernel_thread: bool) -> CmdlineState`
  - `pub enum TerminateDenyReason { ProtectedPid, KernelThread, SelfProcess, ProtectedSystemDaemon, NotOwnedByCurrentUser }` with `pub fn message(self) -> &'static str`
  - `pub enum TerminateOutcome { Sent, AlreadyExited, PermissionDenied, Denied(TerminateDenyReason), SystemError(i32) }` with `pub fn message(&self) -> String`
  - `pub fn check_termination_eligibility(proc: &ProcessEntry, current_uid: u32, self_pid: u32) -> Result<(), TerminateDenyReason>`
  - `pub fn terminate_process_sigterm(proc_root: &Path, target: &ProcessEntry, current_uid: u32, self_pid: u32) -> TerminateOutcome`
  - `pub fn current_effective_uid() -> u32`

- [ ] **Step 1: Write failing unit & integration tests**
  - In `src/system/process.rs`:
    - Test `query_processes` sorting by `Cpu` (desc/asc), `Memory` (desc/asc), `Name` (case-insensitive asc/desc), and `Pid` (asc/desc) without touching filesystem.
    - Test `query_processes` filtering by partial case-insensitive process name, partial/exact PID digits, `UserProcesses` scope (excluding `uid != current_uid` and kernel threads), and empty search results (`vec![]`).
    - Test `read_process_cmdline` on NUL-separated arguments, empty kernel-thread `cmdline`, empty regular `cmdline`, `chmod 000` restricted `cmdline` (`CmdlineState::Restricted`), and missing PID (`CmdlineState::Exited`).
    - Test `check_termination_eligibility` blocking `PID 1`, `PID 2`, kernel threads, `self_pid`, protected daemons (`systemd`, `dbus-daemon`, `Xwayland`), and `uid = 0` when `current_uid = 1000`, while allowing an ordinary user-owned process.
    - Test `terminate_process_sigterm` detecting `AlreadyExited` when PID vanished or `starttime_ticks` changed (PID reuse!), and gracefully terminating a real spawned child `sleep` process owned by the current test user via `SIGTERM`!
  - In `tests/telemetry_integration.rs`:
    - Test live `/proc` collection via `ProcessCollector::new()` over two samples (`220ms` apart), confirming real processes (including `std::process::id()`) are collected while `DashboardCollector::debug_tracked_process_count()` remains `0`.

- [ ] **Step 2: Run tests to verify RED failure**
  - Run: `cargo test --offline process`
  - Expected: FAIL to compile (`query_processes`, `read_process_cmdline`, `terminate_process_sigterm` undefined).

- [ ] **Step 3: Implement query pipeline, cmdline reader, and TOCTOU-guarded `SIGTERM` action**
  - Implement `TaskManagerQuery`, `query_processes`, `read_process_cmdline`, `check_termination_eligibility`, and `terminate_process_sigterm` in `src/system/process.rs`.

- [ ] **Step 4: Run full non-display test suite to verify GREEN**
  - Run: `cargo test --offline`
  - Expected: PASS across all unit and telemetry integration tests.

- [ ] **Step 5: Commit**
  - Commit message: `feat(system): add in-memory process sorting/filtering, cmdline reader, and safe SIGTERM`

---

### Task 3: Native Stitch GTK4 `TaskManagerPage`, Virtualized Table, Inspector, and Confirmation Dialog

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/task_manager.rs`

**Interfaces:**
- Consumes: `TaskManagerSnapshot`, `ProcessEntry`, `TaskManagerQuery`, `ProcessSortColumn`, `SortOrder`, `ProcessScope`, `query_processes`, `read_process_cmdline`, `check_termination_eligibility`, `terminate_process_sigterm`, `current_effective_uid` from Tasks 1-2.
- Produces in `src/ui/pages/task_manager.rs`:
  - `pub struct TaskManagerPage` with:
    - `pub fn new(on_manual_refresh: Rc<dyn Fn()>) -> Self`
    - `pub fn widget(&self) -> &gtk4::Box`
    - `pub fn apply_snapshot(&self, snap: TaskManagerSnapshot)`
    - `pub fn set_search_query(&self, text: &str)`
    - `pub fn set_sort(&self, col: ProcessSortColumn)`
    - `pub fn set_scope(&self, scope: ProcessScope)`
    - `pub fn displayed_count(&self) -> usize`
    - `pub fn selected_pid(&self) -> Option<u32>`
    - `pub fn inspector_title(&self) -> String`

- [ ] **Step 1: Write failing GTK4 component tests in `tests/gtk_lifecycle.rs`**
  - Add `verify_task_manager_page_sorting_filtering_and_inspector()` to `tests/gtk_lifecycle.rs` asserting:
    - Applying a multi-process `TaskManagerSnapshot` defaults to `CPU` descending sort and populates the inspector with the top CPU process.
    - Calling `set_sort(ProcessSortColumn::Memory)` and `set_sort(ProcessSortColumn::Pid)` reorders displayed rows without rescanning `/proc`.
    - Calling `set_search_query` by name, by PID digits, and with a non-matching query (`displayed_count() == 0`, inspector shows empty/no-selection state) updates in place cleanly, and `set_scope(ProcessScope::UserProcesses)` filters out root/kernel processes.

- [ ] **Step 2: Run GTK test under Xvfb to verify RED failure**
  - Run: `xvfb-run -a cargo test --offline --test gtk_lifecycle`
  - Expected: FAIL to compile (`TaskManagerPage` undefined).

- [ ] **Step 3: Implement Stitch CSS rules and `TaskManagerPage`**
  - Add Stitch process table, virtualized `listview` row selection/hover, search entry, scope tabs, inspector command box, and destructive button/modal CSS classes to `resources/style.css` (GTK 4.10 valid CSS only).
  - Implement `TaskManagerPage` in `src/ui/pages/task_manager.rs`:
    - Virtualized `gtk4::ListView` + `gtk4::SingleSelection` + `gtk4::SignalListItemFactory` + `gtk4::StringList` with in-place bound-row label updates when displayed PID sequence is unchanged.
    - Pinned sortable column headers (`Process`, `PID`, `User`, `CPU`, `Memory`, `State`) with sort direction indicators (`↓` / `↑`).
    - Search entry (`SearchEntry`) and `All System` / `User Processes` segmented toggle operating strictly on the stored `TaskManagerSnapshot`.
    - Selected Process Details card with `Name`, `PID • User`, `StatusBadge`, `CPU Usage`, `CPU Time`, `Resident Memory`, `Threads`, `Priority (Nice)`, on-demand `/proc/<pid>/cmdline` box, feedback label, and transient modal confirmation `gtk4::Window` before calling `terminate_process_sigterm`.

- [ ] **Step 4: Run Xvfb GTK test suite to verify GREEN**
  - Run: `xvfb-run -a cargo test --offline`
  - Expected: PASS (`0` CSS parse errors, `verify_task_manager_page_sorting_filtering_and_inspector` passes).

- [ ] **Step 5: Commit**
  - Commit message: `feat(ui): implement virtualized Stitch GTK4 TaskManagerPage, inspector, and SIGTERM modal`

---

### Task 4: Wire `BanyuxShell` Page-Scoped Task Manager Timer, Lifecycle Verification, Benchmarks, and Review

**Files:**
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`
- Modify: `README.md`
- Create: `docs/superpowers/reports/2026-12-03-banyux-control-center-stage3-completion-report.md`

**Interfaces:**
- Consumes: `ProcessCollector` (Tasks 1-2) and `TaskManagerPage` (Task 3).
- Produces: Complete Stage 3 application integration in `BanyuxShell` (`PageId::TaskManager` active monitoring with `250ms` warmup + `config.refresh.task_manager_secs` `5s` timer, zero timers on placeholders/`Settings`, no duplicate timers on navigation back, zero `GtkStack` reference cycles).

- [ ] **Step 1: Update `tests/gtk_lifecycle.rs` timer lifecycle expectations (RED)**
  - Assert in `verify_dashboard_and_page_scoped_timers`:
    - Navigating to `PageId::TaskManager` activates warmup + periodic timers (`active_timer_count() == 2`), settling to `1` periodic timer after `320ms`.
    - Navigating from `TaskManager` to `StorageAnalyzer` (placeholder) and `Settings` immediately drops `active_timer_count()` to `0`.
    - Navigating back to `TaskManager` and `DeviceHealth` / `Dashboard` never creates duplicate timers (`<= 2` during warmup, `1` steady), and dropping `BanyuxShell` still leaves `weak_stack.upgrade().is_none()`.

- [ ] **Step 2: Run Xvfb GTK test to verify RED failure**
  - Run: `xvfb-run -a cargo test --offline --test gtk_lifecycle`
  - Expected: FAIL (`active_timer_count()` on `PageId::TaskManager` is `0` because `window.rs` still mounts placeholder).

- [ ] **Step 3: Wire `TaskManagerPage` and `ProcessCollector` into `src/ui/window.rs`**
  - Replace `task_manager::build_page()` in `BanyuxShell::new` with `TaskManagerPage`, dedicated `Rc<RefCell<ProcessCollector>>`, weak callbacks for manual refresh and periodic ticks, and `activate_task_manager_monitoring` (`reset_baseline()`, immediate Sample 0, `250ms` warmup, `5s` periodic refresh).
  - Update `README.md` Stage 3 status.

- [ ] **Step 4: Run full test, lint, MSRV clippy, release build, visual screenshots, benchmarks, and independent code review**
  - Run `cargo fmt --check`, `cargo check --offline`, `cargo test --offline`, `xvfb-run -a cargo test --offline`, `cargo clippy --offline --all-targets -- -D warnings`, and `cargo build --offline --release`.
  - Capture and visually inspect `1280×800` and `1280×720` screenshots and run Celeron N4020 CPU/RAM benchmarks (`Task Manager`, `Device Health`, `Dashboard`, `Storage Analyzer` placeholder).
  - Dispatch independent code-reviewer subagent, fix any confirmed Critical/Important findings via RED→GREEN TDD, write the Stage 3 completion report document, and commit cleanly.
