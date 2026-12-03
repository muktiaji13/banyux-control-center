// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{AppConfig, HealthThresholds, APP_NAME, CPU_WARMUP_MS};
use crate::system::host::{collect_host_summary, HostSummary};
use crate::system::process::ProcessRefreshWorker;
use crate::system::DashboardCollector;
use crate::ui::pages::{
    backup_recovery, dashboard::DashboardPage, device_health::DeviceHealthPage, network_monitor,
    settings, startup_manager, storage_analyzer, system_care, task_manager::TaskManagerPage,
};
use crate::ui::sidebar::SidebarView;
use crate::ui::{load_css_provider, PageId};
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::sync::Once;
use std::time::Duration;

#[derive(Default)]
struct ActiveTimers {
    warmup: Option<glib::SourceId>,
    periodic: Option<glib::SourceId>,
}

impl ActiveTimers {
    fn stop_all(&mut self) {
        if let Some(id) = self.warmup.take() {
            id.remove();
        }
        if let Some(id) = self.periodic.take() {
            id.remove();
        }
    }

    fn count(&self) -> usize {
        usize::from(self.warmup.is_some()) + usize::from(self.periodic.is_some())
    }
}

impl Drop for ActiveTimers {
    fn drop(&mut self) {
        self.stop_all();
    }
}

struct LazyPageRegistry {
    host: HostSummary,
    thresholds: HealthThresholds,
    collector: Rc<RefCell<DashboardCollector>>,
    proc_worker: Rc<ProcessRefreshWorker>,
    device_health: Rc<RefCell<Option<DeviceHealthPage>>>,
    task_manager: Rc<RefCell<Option<TaskManagerPage>>>,
    containers: HashMap<PageId, gtk4::Box>,
    built: HashMap<PageId, bool>,
}

impl LazyPageRegistry {
    fn ensure_built(&mut self, page: PageId) {
        if self.built.get(&page).copied().unwrap_or(false) {
            return;
        }
        let Some(slot_box) = self.containers.get(&page).cloned() else {
            return;
        };

        match page {
            PageId::Dashboard => {}
            PageId::DeviceHealth => {
                let col = self.collector.clone();
                let dh_weak = Rc::downgrade(&self.device_health);
                let thresholds = self.thresholds;
                let on_refresh: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(dh_rc) = dh_weak.upgrade() {
                        refresh_device_health_once(&col, &dh_rc, &thresholds);
                    }
                });
                let dh_page = DeviceHealthPage::new(&self.host, on_refresh);
                slot_box.append(dh_page.widget());
                *self.device_health.borrow_mut() = Some(dh_page);
            }
            PageId::TaskManager => {
                let worker = self.proc_worker.clone();
                let tm_weak = Rc::downgrade(&self.task_manager);
                let on_refresh: Rc<dyn Fn()> = Rc::new(move || {
                    let ep = worker.active_epoch();
                    if ep != 0 {
                        if let Some(tm_rc) = tm_weak.upgrade() {
                            if let Some(p) = tm_rc.borrow().as_ref() {
                                p.set_refreshing(true);
                            }
                        }
                        worker.request_refresh(ep);
                    }
                });
                let tm_page = TaskManagerPage::new(on_refresh);
                slot_box.append(tm_page.widget());
                *self.task_manager.borrow_mut() = Some(tm_page);
            }
            PageId::StorageAnalyzer => slot_box.append(&storage_analyzer::build_page()),
            PageId::NetworkMonitor => slot_box.append(&network_monitor::build_page()),
            PageId::StartupManager => slot_box.append(&startup_manager::build_page()),
            PageId::SystemCare => slot_box.append(&system_care::build_page()),
            PageId::BackupRecovery => slot_box.append(&backup_recovery::build_page()),
            PageId::Settings => slot_box.append(&settings::build_page()),
        }

        self.built.insert(page, true);
    }
}

#[derive(Clone)]
pub struct BanyuxShell {
    root: gtk4::Box,
    stack: gtk4::Stack,
    sidebar: SidebarView,
    timers: Rc<RefCell<ActiveTimers>>,
    proc_worker: Rc<ProcessRefreshWorker>,
}

impl BanyuxShell {
    pub fn new(config: AppConfig) -> Self {
        let host = collect_host_summary();
        let collector = Rc::new(RefCell::new(DashboardCollector::new()));
        let timers = Rc::new(RefCell::new(ActiveTimers::default()));
        let thresholds = config.thresholds;

        let stack = gtk4::Stack::new();
        stack.set_transition_type(gtk4::StackTransitionType::Crossfade);
        stack.set_transition_duration(120);
        stack.set_hexpand(true);
        stack.set_vexpand(true);

        let stack_for_sidebar = stack.downgrade();
        let sidebar = SidebarView::new(&host, move |page| {
            if let Some(stk) = stack_for_sidebar.upgrade() {
                stk.set_visible_child_name(page.stack_name());
            }
        });

        let stack_for_dash_nav = stack.downgrade();
        let on_navigate: Rc<dyn Fn(PageId)> = Rc::new(move |page| {
            if let Some(stk) = stack_for_dash_nav.upgrade() {
                stk.set_visible_child_name(page.stack_name());
            }
        });

        let dashboard_slot: Rc<RefCell<Option<DashboardPage>>> = Rc::new(RefCell::new(None));
        let device_health_slot: Rc<RefCell<Option<DeviceHealthPage>>> = Rc::new(RefCell::new(None));
        let task_manager_slot: Rc<RefCell<Option<TaskManagerPage>>> = Rc::new(RefCell::new(None));

        // Non-blocking Task Manager worker marshaling snapshots onto GTK main thread
        let tm_for_worker = Rc::downgrade(&task_manager_slot);
        let (snap_tx, snap_rx) =
            std::sync::mpsc::channel::<(u64, crate::system::TaskManagerSnapshot)>();
        let snap_rx = Rc::new(RefCell::new(snap_rx));

        let proc_worker = Rc::new(ProcessRefreshWorker::new(move |epoch, _tid, snap| {
            let _ = snap_tx.send((epoch, snap));
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let drain_id =
            register_main_thread_receiver(Rc::downgrade(&proc_worker), tm_for_worker, snap_rx);

        let collector_dash_manual = collector.clone();
        let dash_manual = Rc::downgrade(&dashboard_slot);
        let on_dash_manual_refresh: Rc<dyn Fn()> = Rc::new(move || {
            if let Some(dash_rc) = dash_manual.upgrade() {
                refresh_dashboard_once(&collector_dash_manual, &dash_rc);
            }
        });

        let dashboard_page = DashboardPage::new(&host, on_navigate, on_dash_manual_refresh);
        stack.add_named(
            dashboard_page.widget(),
            Some(PageId::Dashboard.stack_name()),
        );
        *dashboard_slot.borrow_mut() = Some(dashboard_page);

        let mut containers = HashMap::with_capacity(8);
        let mut built = HashMap::with_capacity(9);
        built.insert(PageId::Dashboard, true);

        for page in PageId::ALL_NAV {
            if page == PageId::Dashboard {
                continue;
            }
            let lazy_slot = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
            lazy_slot.set_hexpand(true);
            lazy_slot.set_vexpand(true);
            stack.add_named(&lazy_slot, Some(page.stack_name()));
            containers.insert(page, lazy_slot);
            built.insert(page, false);
        }

        let registry = Rc::new(RefCell::new(LazyPageRegistry {
            host,
            thresholds,
            collector: collector.clone(),
            proc_worker: proc_worker.clone(),
            device_health: device_health_slot.clone(),
            task_manager: task_manager_slot.clone(),
            containers,
            built,
        }));

        let scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .hexpand(true)
            .vexpand(true)
            .child(&stack)
            .build();
        scroll.add_css_class("banyux-canvas");

        let root = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        root.add_css_class("banyux-canvas");
        root.append(sidebar.widget());
        root.append(&scroll);

        let sidebar_for_notify = sidebar.clone();
        let timers_weak = Rc::downgrade(&timers);
        let reg_for_notify = registry;
        let collector_for_notify = collector.clone();
        let worker_for_notify = proc_worker.clone();
        let dash_for_notify = dashboard_slot.clone();
        let dh_for_notify = device_health_slot;
        let tm_for_notify = task_manager_slot;
        let dashboard_interval = config.refresh.dashboard_secs.max(1);
        let device_health_interval = config.refresh.device_health_secs.max(1);
        let task_manager_interval = config.refresh.task_manager_secs.max(1);

        stack.connect_visible_child_name_notify(move |stk| {
            let _keep_drain_registration = &drain_id;
            let Some(timers_rc) = timers_weak.upgrade() else {
                return;
            };
            timers_rc.borrow_mut().stop_all();
            let active = stk
                .visible_child_name()
                .and_then(|n| PageId::from_stack_name(&n))
                .unwrap_or(PageId::Dashboard);
            sidebar_for_notify.set_active(active);

            reg_for_notify.borrow_mut().ensure_built(active);

            if active != PageId::TaskManager {
                worker_for_notify.deactivate_and_reset();
            }

            match active {
                PageId::Dashboard => activate_dashboard_monitoring(
                    &timers_rc,
                    &collector_for_notify,
                    &dash_for_notify,
                    dashboard_interval,
                ),
                PageId::DeviceHealth => activate_device_health_monitoring(
                    &timers_rc,
                    &collector_for_notify,
                    &dh_for_notify,
                    device_health_interval,
                    thresholds,
                ),
                PageId::TaskManager => activate_task_manager_monitoring(
                    &timers_rc,
                    &worker_for_notify,
                    &tm_for_notify,
                    task_manager_interval,
                ),
                _ => {}
            }
        });

        stack.set_visible_child_name(PageId::Dashboard.stack_name());
        if timers.borrow().count() == 0 {
            activate_dashboard_monitoring(&timers, &collector, &dashboard_slot, dashboard_interval);
        }

        Self {
            root,
            stack,
            sidebar,
            timers,
            proc_worker,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn navigate_to(&self, page: PageId) {
        self.stack.set_visible_child_name(page.stack_name());
        self.sidebar.set_active(page);
    }

    pub fn active_page(&self) -> PageId {
        self.stack
            .visible_child_name()
            .and_then(|s| PageId::from_stack_name(&s))
            .unwrap_or(PageId::Dashboard)
    }

    pub fn active_timer_count(&self) -> usize {
        self.timers.borrow().count()
    }

    pub fn shutdown(&self) {
        self.timers.borrow_mut().stop_all();
        self.proc_worker.deactivate_and_reset();
    }

    pub fn debug_weak_stack(&self) -> glib::WeakRef<gtk4::Stack> {
        self.stack.downgrade()
    }
}

struct DrainGuard(u64);

type DrainFn = Rc<dyn Fn()>;

thread_local! {
    static DRAIN_HANDLERS: RefCell<HashMap<u64, DrainFn>> = RefCell::new(HashMap::new());
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        DRAIN_HANDLERS.with(|map| {
            map.borrow_mut().remove(&self.0);
        });
    }
}

fn register_main_thread_receiver(
    worker_weak: Weak<ProcessRefreshWorker>,
    tm_weak: Weak<RefCell<Option<TaskManagerPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<(u64, crate::system::TaskManagerSnapshot)>>>,
) -> DrainGuard {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);

    DRAIN_HANDLERS.with(|map| {
        map.borrow_mut().insert(
            id,
            Rc::new(move || {
                let Some(worker) = worker_weak.upgrade() else {
                    while rx.borrow().try_recv().is_ok() {}
                    return;
                };
                let cur_epoch = worker.active_epoch();
                let mut latest = None;
                {
                    let rx_guard = rx.borrow();
                    while let Ok((epoch, snap)) = rx_guard.try_recv() {
                        if cur_epoch != 0 && epoch == cur_epoch {
                            latest = Some(snap);
                        }
                    }
                }
                if let Some(snap) = latest {
                    if let Some(tm_rc) = tm_weak.upgrade() {
                        if let Some(page) = tm_rc.borrow().as_ref() {
                            page.apply_snapshot(snap);
                        }
                    }
                }
            }),
        );
    });

    DrainGuard(id)
}

fn dispatch_pending_worker_snapshots() {
    let handlers: Vec<DrainFn> =
        DRAIN_HANDLERS.with(|map| map.borrow().values().cloned().collect());
    for handler in handlers {
        handler();
    }
}

fn refresh_dashboard_once(
    collector: &Rc<RefCell<DashboardCollector>>,
    dashboard: &Rc<RefCell<Option<DashboardPage>>>,
) {
    let snap = collector.borrow_mut().collect();
    if let Some(page) = dashboard.borrow_mut().as_mut() {
        page.apply_snapshot(&snap);
    }
}

fn refresh_device_health_once(
    collector: &Rc<RefCell<DashboardCollector>>,
    device_health: &Rc<RefCell<Option<DeviceHealthPage>>>,
    thresholds: &HealthThresholds,
) {
    let snap = collector.borrow_mut().collect_device_health(thresholds);
    if let Some(page) = device_health.borrow().as_ref() {
        page.apply_snapshot(&snap);
    }
}

fn schedule_page_timers(
    timers: &Rc<RefCell<ActiveTimers>>,
    interval_secs: u32,
    tick: Rc<dyn Fn()>,
) {
    timers.borrow_mut().stop_all();
    tick();

    let timers_warmup: Weak<RefCell<ActiveTimers>> = Rc::downgrade(timers);
    let tick_warmup = tick.clone();
    let warmup_id = glib::timeout_add_local_once(Duration::from_millis(CPU_WARMUP_MS), move || {
        if let Some(t) = timers_warmup.upgrade() {
            t.borrow_mut().warmup = None;
        }
        tick_warmup();
    });

    let periodic_id = glib::timeout_add_seconds_local(interval_secs, move || {
        tick();
        glib::ControlFlow::Continue
    });

    let mut guard = timers.borrow_mut();
    guard.warmup = Some(warmup_id);
    guard.periodic = Some(periodic_id);
}

fn activate_dashboard_monitoring(
    timers: &Rc<RefCell<ActiveTimers>>,
    collector: &Rc<RefCell<DashboardCollector>>,
    dashboard: &Rc<RefCell<Option<DashboardPage>>>,
    interval_secs: u32,
) {
    collector.borrow_mut().reset_baselines();
    let col = collector.clone();
    let dash = Rc::downgrade(dashboard);
    schedule_page_timers(
        timers,
        interval_secs,
        Rc::new(move || {
            if let Some(dash_rc) = dash.upgrade() {
                refresh_dashboard_once(&col, &dash_rc);
            }
        }),
    );
}

fn activate_device_health_monitoring(
    timers: &Rc<RefCell<ActiveTimers>>,
    collector: &Rc<RefCell<DashboardCollector>>,
    device_health: &Rc<RefCell<Option<DeviceHealthPage>>>,
    interval_secs: u32,
    thresholds: HealthThresholds,
) {
    collector.borrow_mut().reset_baselines();
    let col = collector.clone();
    let dh = Rc::downgrade(device_health);
    schedule_page_timers(
        timers,
        interval_secs,
        Rc::new(move || {
            if let Some(dh_rc) = dh.upgrade() {
                refresh_device_health_once(&col, &dh_rc, &thresholds);
            }
        }),
    );
}

fn activate_task_manager_monitoring(
    timers: &Rc<RefCell<ActiveTimers>>,
    worker: &Rc<ProcessRefreshWorker>,
    task_manager: &Rc<RefCell<Option<TaskManagerPage>>>,
    interval_secs: u32,
) {
    let epoch = worker.activate_new_epoch();

    let wk = Rc::downgrade(worker);
    let tm = Rc::downgrade(task_manager);
    schedule_page_timers(
        timers,
        interval_secs,
        Rc::new(move || {
            let Some(worker_rc) = wk.upgrade() else {
                return;
            };
            if worker_rc.active_epoch() != epoch {
                return;
            }
            if let Some(tm_rc) = tm.upgrade() {
                if let Some(page) = tm_rc.borrow().as_ref() {
                    page.set_refreshing(true);
                }
            }
            worker_rc.request_refresh(epoch);
        }),
    );
}

static CSS_INSTALLED: Once = Once::new();

fn ensure_display_stylesheet() {
    CSS_INSTALLED.call_once(|| {
        if let Some(settings) = gtk4::Settings::default() {
            settings.set_gtk_application_prefer_dark_theme(true);
        }
        if let Some(display) = gdk::Display::default() {
            let provider = load_css_provider();
            gtk4::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
    });
}

pub fn build_application_window(
    app: &gtk4::Application,
    config: AppConfig,
) -> gtk4::ApplicationWindow {
    ensure_display_stylesheet();
    let shell = BanyuxShell::new(config);

    let window = gtk4::ApplicationWindow::builder()
        .application(app)
        .title(APP_NAME)
        .default_width(1280)
        .default_height(800)
        .width_request(960)
        .height_request(600)
        .child(shell.widget())
        .build();
    window.add_css_class("banyux-window");

    if let Ok(initial) = std::env::var("BANYUX_INITIAL_PAGE") {
        if let Some(page) = PageId::from_stack_name(initial.trim()) {
            shell.navigate_to(page);
        }
    }

    let shell_close = shell;
    window.connect_close_request(move |_| {
        shell_close.shutdown();
        glib::Propagation::Proceed
    });

    window
}
