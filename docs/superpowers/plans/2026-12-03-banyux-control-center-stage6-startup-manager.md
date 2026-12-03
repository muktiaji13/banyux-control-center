# Stage 6: Startup Manager Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a native GTK4 Startup Manager that discovers XDG autostart apps, user/system systemd services, `@reboot` cron jobs, and informational session scripts off-thread, strictly separates boot configuration from live runtime state, supports fast in-memory filtering/sorting over a virtualized `GtkListView`, and performs confirmed, atomic, reversible user-space autostart actions.

**Architecture:** Add `src/system/startup.rs` containing pure-Rust `.desktop`, systemd `.service`/`.wants`/mask, `@reboot` cron, and session-script scanners, conservative runtime matching, secret redaction, atomic user-override writers with rollback, and a zero-parked-thread `StartupWorker`. Replace the `src/ui/pages/startup_manager.rs` placeholder with `StartupManagerPage` (4 summary cards, in-memory filter/sort bar, positional `GtkListView`, details inspector, confirmation modals, and read-only source viewer) wired lazily into `src/ui/window.rs` with `0` periodic timers.

**Tech Stack:** Rust 2021 (`rust-version = "1.75"`), `gtk4 = { version = "0.9", features = ["v4_10"] }`, `sysinfo = "0.31"`, `libc = "0.2"`.

**Spec:** `docs/superpowers/specs/2026-12-03-banyux-control-center-stage6-startup-manager-design.md`

## Global Constraints

- `rust-version = "1.75"` (no `c"..."` literals, `LazyLock`, `is_none_or`, or post-1.75 APIs).
- `gtk4` `v4_10` API floor only (no GTK 4.12+ symbols).
- Zero new crate dependencies in `Cargo.toml`.
- Zero `.unwrap()` or `.expect()` in production `src/`.
- Never execute `.desktop` `Exec` commands, shell wrappers, or unconfirmed mutations; never modify `/etc/xdg/autostart/*` or system unit files directly; redact CLI secrets (`--password=`, `--token=`, `--api-key=`, `--secret=`, `PASSWORD=`, `TOKEN=`) in displayed commands and source previews.
- Never conflate configured startup enablement (`Enabled`/`Disabled`/`Static`/`Masked`) with live runtime status (`Running`/`Inactive`/`Unavailable`).
- Fit `1280×800` directly and scroll cleanly at `1280×720` with zero horizontal overflow or collapsed `"…"` labels.

## Review Focus

1. **Minimal user override `[Desktop Entry]\nHidden=true` shadowing `/etc/xdg/autostart/foo.desktop` & `[Desktop Action]` clobbering:** A user override omitting `Name=`/`Exec=` must inherit vendor display metadata instead of becoming `Invalid`, and `[Desktop Action ...]` sub-sections must never overwrite `[Desktop Entry]` `Name=`/`Exec=`; pinned in Task 1 tests.
2. **False `"Running"` claims on generic interpreters & systemd static/disabled running services:** `Exec=sh -c ...` or `python3 ...` must report `NotTracked` (never matching random `bash`/`python3` processes!), while a `Static` or `Disabled` systemd unit that is currently `active/running` must keep `config_state = Static|Disabled` and `runtime_state = Running`; pinned in Task 1 tests.
3. **Path traversal, read-only permission failure, and rollback on user override writes:** `desktop_id` containing `../` or `/` must be rejected, unwritable user autostart directories must fail cleanly without panicking or leaving `.tmp` files, and `Restore Default` must restore vendor state reversibly; pinned in Task 2 tests.
4. **In-memory filtering/sorting & recycled `GtkListView` row diff keys:** Search/scope/mechanism/state filtering must never re-scan disk, and scrolling a 120-entry `GtkListView` must track `Option<(u64, usize)>` (`(view_gen, slot)`) with `unbind` + `teardown` cleanup; pinned in Task 1 and Task 3 tests.
5. **On-demand worker lifecycle (`0` idle timers, `0` persistent threads) across page exit & shutdown:** Entering `Startup Manager` must start `0` periodic timers, complete collection off-thread, exit the worker thread immediately when idle, discard stale epochs on rapid page exit, and release `GtkStack` cleanly on drop; pinned in Task 2 and Task 3 tests.

---

### Task 1: Multi-Mechanism Startup Discovery, Parsers, Secret Redaction & Query Engine (`src/system/startup.rs`)

**Files:**
- Create: `src/system/startup.rs`
- Modify: `src/system/mod.rs`

**Interfaces:**
- Produces:
  - `pub enum StartupMechanism { XdgAutostart, SystemdService, CronReboot, SessionScript }`
  - `pub enum StartupScope { User, System }`
  - `pub enum StartupConfigState { Enabled, Disabled, Static, Masked, Generated, Transient, Informational, Invalid }`
  - `pub enum StartupRuntimeState { Running { pid: Option<u32> }, ActiveExited, Failed, Inactive, Unavailable, NotTracked }`
  - `pub enum ScopeFilter { All, User, System }`
  - `pub enum MechanismFilter { All, XdgAutostart, SystemdService, Other }`
  - `pub enum StateFilter { All, Enabled, Disabled }`
  - `pub enum StartupSortKey { Name, State }`
  - `pub struct StartupQuery { pub search: String, pub scope: ScopeFilter, pub mechanism: MechanismFilter, pub state: StateFilter, pub sort_by: StartupSortKey, pub ascending: bool }`
  - `pub struct StartupSummaryCounts`, `pub struct StartupEntry`, `pub struct StartupSnapshot`
  - `pub struct StartupDiscoveryPaths` (configurable roots for hermetic fixture tests + `live_default()`)
  - `pub fn collect_startup_snapshot(paths: &StartupDiscoveryPaths) -> StartupSnapshot`
  - `pub fn query_startup_entries(entries: &[StartupEntry], query: &StartupQuery) -> Vec<usize>`
  - `pub fn redact_sensitive_command(raw: &str) -> String`
  - `pub fn read_source_preview(path: &Path) -> Result<String, String>`

- [ ] **Step 1: Write failing unit tests in `src/system/startup.rs` (RED)**
  Cover:
  1. `.desktop` parsing: `Exec` quoting & `%f`/`%u`/`%U`/`%i`/`%c`/`%k`/`%%` stripping, `[Desktop Action]` isolation, `Hidden=true`, `X-GNOME-Autostart-enabled=false`, `OnlyShowIn`/`NotShowIn` desktop matching, `TryExec` executable check, invalid/missing fields, and CLI secret redaction (`--token=secret123`, `API_KEY=xyz`).
  2. XDG precedence & deduplication: `~/.config/autostart/app.desktop` overriding `/etc/xdg/autostart/app.desktop` (including minimal `Hidden=true`-only user override inheriting vendor `Name`/`Exec`), and multi-dir `$XDG_CONFIG_DIRS` deduplication.
  3. systemd unit classification: User vs System scope, `Enabled` (`.wants` symlink & `foo@tty1.service` template instance), `Disabled` (`[Install] WantedBy=`), `Static` (no `[Install]`), `Masked` (`/dev/null` symlink & 0-byte file), `Generated`, bare `foo@.service` template skipping, and `systemctl list-units` runtime state mapping (`Disabled` + `Running` kept distinct; `Unavailable` when `sd_booted == false`).
  4. Cron `@reboot` & informational session script (`~/.xprofile`, `/etc/rc.local`) discovery, conservative XDG process matching (rejecting `sh`/`bash`/`python3`), and `query_startup_entries` search/scope/mechanism/state filtering + `Name`/`State` sorting.

- [ ] **Step 2: Run `cargo test --offline --lib system::startup::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `collect_startup_snapshot`, parsers, redaction, and `query_startup_entries` in `src/system/startup.rs`**

- [ ] **Step 4: Run `cargo test --offline --lib system::startup::tests` to verify GREEN**
  Expected: PASS.

---

### Task 2: Safe Reversible Management Actions & Non-Persistent `StartupWorker` (`src/system/startup.rs`)

**Files:**
- Modify: `src/system/startup.rs`

**Interfaces:**
- Produces:
  - `pub enum StartupActionRequest { SetXdgEnabled { desktop_id: String, enable: bool }, RestoreXdgDefault { desktop_id: String }, SetSystemdUserEnabled { unit_name: String, enable: bool } }`
  - `pub struct ActionOutcome { pub success: bool, pub message: String, pub snapshot: StartupSnapshot, pub undo: Option<XdgUndoToken> }`
  - `pub fn execute_startup_action(paths: &StartupDiscoveryPaths, req: &StartupActionRequest) -> Result<Option<XdgUndoToken>, String>`
  - `pub fn rollback_xdg_undo(undo: &XdgUndoToken) -> Result<(), String>`
  - `pub enum StartupWorkerEvent { Snapshot { epoch: u64, snapshot: StartupSnapshot }, ActionCompleted { epoch: u64, outcome: ActionOutcome } }`
  - `pub struct StartupWorker` with `new(on_event)`, `request_refresh() -> u64`, `request_action(req) -> u64`, `cancel_pending()`, `active_epoch() -> u64`, `is_worker_spawned() -> bool`

- [ ] **Step 1: Write failing action, rollback, failure-mode, and worker lifecycle tests in `src/system/startup.rs` (RED)**
  Cover:
  1. Disabling a vendor `/etc/xdg/autostart/steam.desktop` entry creates `~/.config/autostart/steam.desktop` (`Hidden=true`) without modifying the vendor file; re-enabling updates `Hidden=false` and `X-GNOME-Autostart-enabled=true`.
  2. `RestoreXdgDefault` removes the user override and restores the vendor state, and `rollback_xdg_undo` restores the exact prior bytes (or removes a newly created override).
  3. Path traversal (`../evil.desktop`, `sub/app.desktop`), missing vendor entry, and read-only `user_autostart_dir` permission errors fail cleanly with zero `.tmp` leftovers and zero panics; static check confirms zero `.unwrap(` / `.expect(` in production `startup.rs`.
  4. `StartupWorker` spawns lazily (`!is_worker_spawned()` initially), delivers snapshot/action events off-thread, exits its worker thread immediately when finished (`!is_worker_spawned()`), and drops stale epochs after `cancel_pending()`.

- [ ] **Step 2: Run `cargo test --offline --lib system::startup::tests` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement atomic XDG override actions, rollback, protected user systemd checks, and `StartupWorker`**

- [ ] **Step 4: Run `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings` to verify GREEN**
  Expected: PASS with zero warnings, then commit Tasks 1–2.

---

### Task 3: GTK4 `StartupManagerPage`, Confirmation/Source Modals & Shell Lifecycle

**Files:**
- Modify: `resources/style.css`
- Modify: `src/ui/pages/startup_manager.rs`
- Modify: `src/ui/window.rs`
- Modify: `tests/gtk_lifecycle.rs`

**Interfaces:**
- Produces:
  - `pub struct StartupManagerPage` in `src/ui/pages/startup_manager.rs`
  - Lazy construction, `DRAIN_HANDLERS` receiver, `0`-timer on-demand refresh, and clean exit/shutdown in `src/ui/window.rs`

- [ ] **Step 1: Add Stage 6 GTK4 UI, filtering, confirmation/action, virtualization, and lifecycle tests in `tests/gtk_lifecycle.rs` (RED)**
  Verify:
  1. `StartupManagerPage` renders multi-mechanism snapshots (XDG User/System/Override, systemd User/System `Enabled`/`Disabled`/`Static`/`Masked`, Cron `@reboot`, SessionScript), updates the 4 summary cards, filters in-memory by search/scope/mechanism/state, sorts by `Name`/`State`, updates the right inspector (distinguishing `Config State` from `Runtime State` and showing `state_reason`), and gates action buttons accurately (`Enable`/`Disable`, `Restore Default`, `ReadOnly` system services).
  2. Realized `1280×800` GTK4 window refresh + 120-entry `GtkListView` scroll-to-bottom hydrates tail rows in `< 25 ms`.
  3. `BanyuxShell` keeps `active_timer_count() == 0` on `PageId::StartupManager`, completes initial async collection off-thread (`!is_startup_worker_spawned()` once settled), cancels pending epochs on page exit / `shutdown()`, and passes `weak_stack.upgrade().is_none()` leak check.

- [ ] **Step 2: Run `GSK_RENDERER=cairo xvfb-run -a cargo test --offline --test gtk_lifecycle` to verify RED**
  Expected: FAIL.

- [ ] **Step 3: Implement `StartupManagerPage`, confirmation & source-preview modals, CSS styles, and `BanyuxShell` wiring**

- [ ] **Step 4: Run full verification suite (`fmt --check`, `check`, `test`, `xvfb-run cargo test`, `clippy -D warnings`, `build --release`) to verify GREEN and commit**
  Expected: All PASS with zero warnings.
