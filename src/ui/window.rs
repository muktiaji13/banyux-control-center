// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{AppConfig, HealthThresholds, APP_NAME, CPU_WARMUP_MS};
use crate::system::host::collect_host_summary;
use crate::system::process::ProcessCollector;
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

#[derive(Clone)]
pub struct BanyuxShell {
    root: gtk4::Box,
    stack: gtk4::Stack,
    sidebar: SidebarView,
    timers: Rc<RefCell<ActiveTimers>>,
}

impl BanyuxShell {
    pub fn new(config: AppConfig) -> Self {
        let host = collect_host_summary();
        let collector = Rc::new(RefCell::new(DashboardCollector::new()));
        let process_collector = Rc::new(RefCell::new(ProcessCollector::new()));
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

        let device_health_slot: Rc<RefCell<Option<DeviceHealthPage>>> = Rc::new(RefCell::new(None));
        let collector_dh_manual = collector.clone();
        let dh_manual = Rc::downgrade(&device_health_slot);
        let on_dh_manual_refresh: Rc<dyn Fn()> = Rc::new(move || {
            if let Some(dh_rc) = dh_manual.upgrade() {
                refresh_device_health_once(&collector_dh_manual, &dh_rc, &thresholds);
            }
        });

        let device_health_page = DeviceHealthPage::new(&host, on_dh_manual_refresh);
        stack.add_named(
            device_health_page.widget(),
            Some(PageId::DeviceHealth.stack_name()),
        );
        *device_health_slot.borrow_mut() = Some(device_health_page);

        let task_manager_slot: Rc<RefCell<Option<TaskManagerPage>>> = Rc::new(RefCell::new(None));
        let proc_tm_manual = process_collector.clone();
        let tm_manual = Rc::downgrade(&task_manager_slot);
        let on_tm_manual_refresh: Rc<dyn Fn()> = Rc::new(move || {
            if let Some(tm_rc) = tm_manual.upgrade() {
                refresh_task_manager_once(&proc_tm_manual, &tm_rc);
            }
        });

        let task_manager_page = TaskManagerPage::new(on_tm_manual_refresh);
        stack.add_named(
            task_manager_page.widget(),
            Some(PageId::TaskManager.stack_name()),
        );
        *task_manager_slot.borrow_mut() = Some(task_manager_page);

        stack.add_named(
            &storage_analyzer::build_page(),
            Some(PageId::StorageAnalyzer.stack_name()),
        );
        stack.add_named(
            &network_monitor::build_page(),
            Some(PageId::NetworkMonitor.stack_name()),
        );
        stack.add_named(
            &startup_manager::build_page(),
            Some(PageId::StartupManager.stack_name()),
        );
        stack.add_named(
            &system_care::build_page(),
            Some(PageId::SystemCare.stack_name()),
        );
        stack.add_named(
            &backup_recovery::build_page(),
            Some(PageId::BackupRecovery.stack_name()),
        );
        stack.add_named(&settings::build_page(), Some(PageId::Settings.stack_name()));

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
        let collector_for_notify = collector.clone();
        let proc_for_notify = process_collector;
        let dash_for_notify = dashboard_slot.clone();
        let dh_for_notify = device_health_slot;
        let tm_for_notify = task_manager_slot;
        let dashboard_interval = config.refresh.dashboard_secs.max(1);
        let device_health_interval = config.refresh.device_health_secs.max(1);
        let task_manager_interval = config.refresh.task_manager_secs.max(1);

        stack.connect_visible_child_name_notify(move |stk| {
            let Some(timers_rc) = timers_weak.upgrade() else {
                return;
            };
            timers_rc.borrow_mut().stop_all();
            let active = stk
                .visible_child_name()
                .and_then(|n| PageId::from_stack_name(&n))
                .unwrap_or(PageId::Dashboard);
            sidebar_for_notify.set_active(active);

            if active != PageId::TaskManager {
                proc_for_notify.borrow_mut().reset_baseline();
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
                    &proc_for_notify,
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
    }

    pub fn debug_weak_stack(&self) -> glib::WeakRef<gtk4::Stack> {
        self.stack.downgrade()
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

fn refresh_task_manager_once(
    collector: &Rc<RefCell<ProcessCollector>>,
    task_manager: &Rc<RefCell<Option<TaskManagerPage>>>,
) {
    let snap = collector.borrow_mut().collect();
    if let Some(page) = task_manager.borrow().as_ref() {
        page.apply_snapshot(snap);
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
    collector: &Rc<RefCell<ProcessCollector>>,
    task_manager: &Rc<RefCell<Option<TaskManagerPage>>>,
    interval_secs: u32,
) {
    collector.borrow_mut().reset_baseline();
    let col = collector.clone();
    let tm = Rc::downgrade(task_manager);
    schedule_page_timers(
        timers,
        interval_secs,
        Rc::new(move || {
            if let Some(tm_rc) = tm.upgrade() {
                refresh_task_manager_once(&col, &tm_rc);
            }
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
