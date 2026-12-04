// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{AppConfig, HealthThresholds, APP_NAME, CPU_WARMUP_MS};
use crate::system::backup_recovery::{
    BackupJobCompletion, BackupProgressPhase, BackupRecoveryWorker, BackupWorkerEvent,
    RestoreConflictPolicy,
};
use crate::system::current_time_hms;
use crate::system::host::{collect_host_summary, HostSummary};
use crate::system::network_monitor::{NetworkMonitorSnapshot, NetworkMonitorWorker};
use crate::system::process::ProcessRefreshWorker;
use crate::system::startup::{StartupActionRequest, StartupWorker, StartupWorkerEvent};
use crate::system::storage::collect_mounted_volumes;
use crate::system::storage_scan::{ScanOptions, ScanWorkerEvent, StorageScanWorker};
use crate::system::system_care::{CareCategoryId, SystemCareWorker, SystemCareWorkerEvent};
use crate::system::DashboardCollector;
use crate::ui::pages::{
    backup_recovery::{BackupPageCallbacks, BackupRecoveryPage},
    dashboard::DashboardPage,
    device_health::DeviceHealthPage,
    network_monitor::NetworkMonitorPage,
    settings,
    startup_manager::StartupManagerPage,
    storage_analyzer::StorageAnalyzerPage,
    system_care::SystemCarePage,
    task_manager::TaskManagerPage,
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

struct NetControlState {
    live_enabled: bool,
    interval_secs: u32,
}

struct LazyPageRegistry {
    host: HostSummary,
    thresholds: HealthThresholds,
    collector: Rc<RefCell<DashboardCollector>>,
    proc_worker: Rc<ProcessRefreshWorker>,
    storage_worker: Rc<StorageScanWorker>,
    net_worker: Rc<NetworkMonitorWorker>,
    startup_worker: Rc<StartupWorker>,
    system_care_worker: Rc<SystemCareWorker>,
    backup_recovery_worker: Rc<BackupRecoveryWorker>,
    net_ctrl: Rc<RefCell<NetControlState>>,
    timers_weak: Weak<RefCell<ActiveTimers>>,
    stack_weak: glib::WeakRef<gtk4::Stack>,
    device_health: Rc<RefCell<Option<DeviceHealthPage>>>,
    task_manager: Rc<RefCell<Option<TaskManagerPage>>>,
    storage_analyzer: Rc<RefCell<Option<StorageAnalyzerPage>>>,
    network_monitor: Rc<RefCell<Option<NetworkMonitorPage>>>,
    startup_manager: Rc<RefCell<Option<StartupManagerPage>>>,
    system_care: Rc<RefCell<Option<SystemCarePage>>>,
    backup_recovery: Rc<RefCell<Option<BackupRecoveryPage>>>,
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
            PageId::StorageAnalyzer => {
                let sa_weak_ref = Rc::downgrade(&self.storage_analyzer);
                let on_refresh_vols: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(sa_rc) = sa_weak_ref.upgrade() {
                        refresh_storage_volumes_once(&sa_rc);
                    }
                });

                let wk_start = Rc::downgrade(&self.storage_worker);
                let sa_weak_start = Rc::downgrade(&self.storage_analyzer);
                let on_start_scan: Rc<dyn Fn(std::path::PathBuf)> = Rc::new(move |target| {
                    let Some(worker) = wk_start.upgrade() else {
                        return;
                    };
                    let scan_id = worker.start_scan(target.clone(), ScanOptions::default());
                    if let Some(sa_rc) = sa_weak_start.upgrade() {
                        if let Some(p) = sa_rc.borrow().as_ref() {
                            p.mark_scan_started(scan_id, &target);
                        }
                    }
                });

                let wk_cancel = Rc::downgrade(&self.storage_worker);
                let sa_weak_cancel = Rc::downgrade(&self.storage_analyzer);
                let on_cancel_scan: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(worker) = wk_cancel.upgrade() {
                        worker.clear_active_scan();
                    }
                    if let Some(sa_rc) = sa_weak_cancel.upgrade() {
                        if let Some(p) = sa_rc.borrow().as_ref() {
                            p.mark_scan_cancelled();
                        }
                    }
                });

                let wk_clear = Rc::downgrade(&self.storage_worker);
                let sa_weak_clear = Rc::downgrade(&self.storage_analyzer);
                let on_clear_scan: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(worker) = wk_clear.upgrade() {
                        worker.clear_active_scan();
                    }
                    if let Some(sa_rc) = sa_weak_clear.upgrade() {
                        if let Some(p) = sa_rc.borrow().as_ref() {
                            p.clear_scan_state();
                        }
                    }
                });

                let sa_page = StorageAnalyzerPage::new(
                    self.thresholds,
                    on_refresh_vols,
                    on_start_scan,
                    on_cancel_scan,
                    on_clear_scan,
                );
                slot_box.append(sa_page.widget());
                *self.storage_analyzer.borrow_mut() = Some(sa_page);
            }
            PageId::NetworkMonitor => {
                let init_iv = self.net_ctrl.borrow().interval_secs;
                let init_live = self.net_ctrl.borrow().live_enabled;

                let wk_ref = Rc::downgrade(&self.net_worker);
                let nm_ref = Rc::downgrade(&self.network_monitor);
                let ctrl_ref = Rc::downgrade(&self.net_ctrl);
                let on_refresh: Rc<dyn Fn()> = Rc::new(move || {
                    let Some(worker) = wk_ref.upgrade() else {
                        return;
                    };
                    let is_live = ctrl_ref
                        .upgrade()
                        .map(|c| c.borrow().live_enabled)
                        .unwrap_or(true);
                    if let Some(nm_rc) = nm_ref.upgrade() {
                        if let Some(p) = nm_rc.borrow().as_ref() {
                            p.set_refreshing(true);
                        }
                    }
                    if is_live {
                        let mut ep = worker.active_epoch();
                        if ep == 0 {
                            ep = worker.activate_new_epoch();
                        }
                        worker.request_refresh(ep);
                    } else {
                        let _ = worker.request_one_shot();
                    }
                });

                let wk_live = Rc::downgrade(&self.net_worker);
                let nm_live = Rc::downgrade(&self.network_monitor);
                let ctrl_live = Rc::downgrade(&self.net_ctrl);
                let timers_live = self.timers_weak.clone();
                let stack_live = self.stack_weak.clone();
                let on_toggle_live: Rc<dyn Fn(bool)> = Rc::new(move |enabled| {
                    let Some(ctrl_rc) = ctrl_live.upgrade() else {
                        return;
                    };
                    let iv = {
                        let mut c = ctrl_rc.borrow_mut();
                        c.live_enabled = enabled;
                        c.interval_secs
                    };
                    let on_net_page = stack_live
                        .upgrade()
                        .and_then(|s| s.visible_child_name())
                        .and_then(|n| PageId::from_stack_name(&n))
                        == Some(PageId::NetworkMonitor);
                    if !on_net_page {
                        return;
                    }
                    if let (Some(timers_rc), Some(worker)) =
                        (timers_live.upgrade(), wk_live.upgrade())
                    {
                        if enabled {
                            if let Some(nm_rc) = nm_live.upgrade() {
                                activate_network_monitoring(&timers_rc, &worker, &nm_rc, iv);
                            }
                        } else {
                            timers_rc.borrow_mut().stop_all();
                            worker.pause_monitoring();
                            if let Some(nm_rc) = nm_live.upgrade() {
                                if let Some(p) = nm_rc.borrow().as_ref() {
                                    p.set_refreshing(false);
                                }
                            }
                        }
                    }
                });

                let wk_iv = Rc::downgrade(&self.net_worker);
                let nm_iv = Rc::downgrade(&self.network_monitor);
                let ctrl_iv = Rc::downgrade(&self.net_ctrl);
                let timers_iv = self.timers_weak.clone();
                let stack_iv = self.stack_weak.clone();
                let on_change_iv: Rc<dyn Fn(u32)> = Rc::new(move |secs| {
                    let Some(ctrl_rc) = ctrl_iv.upgrade() else {
                        return;
                    };
                    let is_live = {
                        let mut c = ctrl_rc.borrow_mut();
                        c.interval_secs = secs;
                        c.live_enabled
                    };
                    let on_net_page = stack_iv
                        .upgrade()
                        .and_then(|s| s.visible_child_name())
                        .and_then(|n| PageId::from_stack_name(&n))
                        == Some(PageId::NetworkMonitor);
                    if on_net_page && is_live {
                        if let (Some(timers_rc), Some(worker), Some(nm_rc)) =
                            (timers_iv.upgrade(), wk_iv.upgrade(), nm_iv.upgrade())
                        {
                            reschedule_network_monitoring(&timers_rc, &worker, &nm_rc, secs);
                        }
                    }
                });

                let nm_page =
                    NetworkMonitorPage::new(init_iv, on_refresh, on_toggle_live, on_change_iv);
                if !init_live {
                    nm_page.sync_live_monitoring_ui(false);
                }
                slot_box.append(nm_page.widget());
                *self.network_monitor.borrow_mut() = Some(nm_page);
            }
            PageId::StartupManager => {
                let wk_ref = Rc::downgrade(&self.startup_worker);
                let sm_ref = Rc::downgrade(&self.startup_manager);
                let on_refresh: Rc<dyn Fn()> = Rc::new(move || {
                    let Some(worker) = wk_ref.upgrade() else {
                        return;
                    };
                    if worker.has_action_in_flight() {
                        return;
                    }
                    if let Some(sm_rc) = sm_ref.upgrade() {
                        if let Some(p) = sm_rc.borrow().as_ref() {
                            p.set_refreshing(true);
                        }
                    }
                    if worker.request_refresh() == 0 {
                        if let Some(sm_rc) = sm_ref.upgrade() {
                            if let Some(p) = sm_rc.borrow().as_ref() {
                                p.set_refreshing(false);
                            }
                        }
                    }
                });

                let wk_act = Rc::downgrade(&self.startup_worker);
                let sm_act = Rc::downgrade(&self.startup_manager);
                let on_action: Rc<dyn Fn(StartupActionRequest)> = Rc::new(move |req| {
                    let Some(worker) = wk_act.upgrade() else {
                        return;
                    };
                    if worker.request_action(req) == 0 {
                        if let Some(sm_rc) = sm_act.upgrade() {
                            if let Some(p) = sm_rc.borrow().as_ref() {
                                p.mark_action_dispatch_failed(
                                    "Failed to start background worker thread for startup action."
                                        .to_string(),
                                );
                            }
                        }
                    }
                });

                let sm_page = StartupManagerPage::new(on_refresh, on_action);
                slot_box.append(sm_page.widget());
                *self.startup_manager.borrow_mut() = Some(sm_page);
            }
            PageId::SystemCare => {
                let wk_scan = Rc::downgrade(&self.system_care_worker);
                let sc_scan = Rc::downgrade(&self.system_care);
                let on_scan: Rc<dyn Fn()> = Rc::new(move || {
                    let Some(worker) = wk_scan.upgrade() else {
                        return;
                    };
                    if worker.has_cleanup_in_flight() {
                        return;
                    }
                    if let Some(sc_rc) = sc_scan.upgrade() {
                        if let Some(p) = sc_rc.borrow().as_ref() {
                            p.mark_scan_started();
                        }
                    }
                    if worker.request_scan() == 0 {
                        if let Some(sc_rc) = sc_scan.upgrade() {
                            if let Some(p) = sc_rc.borrow().as_ref() {
                                p.mark_scan_cancelled();
                            }
                        }
                    }
                });

                let wk_cancel = Rc::downgrade(&self.system_care_worker);
                let sc_cancel = Rc::downgrade(&self.system_care);
                let on_cancel: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(worker) = wk_cancel.upgrade() {
                        worker.cancel_scan();
                    }
                    if let Some(sc_rc) = sc_cancel.upgrade() {
                        if let Some(p) = sc_rc.borrow().as_ref() {
                            p.mark_scan_cancelled();
                        }
                    }
                });

                let wk_clean = Rc::downgrade(&self.system_care_worker);
                let sc_clean = Rc::downgrade(&self.system_care);
                let on_cleanup: Rc<dyn Fn(CareCategoryId)> = Rc::new(move |cat_id| {
                    let Some(worker) = wk_clean.upgrade() else {
                        return;
                    };
                    if worker.request_cleanup(cat_id) == 0 {
                        if let Some(sc_rc) = sc_clean.upgrade() {
                            if let Some(p) = sc_rc.borrow().as_ref() {
                                p.mark_cleanup_dispatch_failed(
                                    "Could not start background cleanup worker (another cleanup may already be running)."
                                        .to_string(),
                                );
                            }
                        }
                    }
                });

                let sc_page = SystemCarePage::new(on_scan, on_cancel, on_cleanup);
                slot_box.append(sc_page.widget());
                *self.system_care.borrow_mut() = Some(sc_page);
            }
            PageId::BackupRecovery => {
                let wk_list = Rc::downgrade(&self.backup_recovery_worker);
                let br_list = Rc::downgrade(&self.backup_recovery);
                let on_refresh_destination: Rc<dyn Fn(std::path::PathBuf)> = Rc::new(move |dest| {
                    let Some(w) = wk_list.upgrade() else {
                        return;
                    };
                    if w.request_destination_refresh(dest) == 0 {
                        if let Some(br_rc) = br_list.upgrade() {
                            if let Some(p) = br_rc.borrow().as_ref() {
                                p.set_refreshing_indicator(false);
                            }
                        }
                    }
                });

                let wk_sp = Rc::downgrade(&self.backup_recovery_worker);
                let br_sp = Rc::downgrade(&self.backup_recovery);
                let on_request_source_preview: Rc<
                    dyn Fn(
                        crate::system::backup_recovery::SourceSelectionReport,
                        std::path::PathBuf,
                    ),
                > = Rc::new(move |report, dst| {
                    let Some(w) = wk_sp.upgrade() else {
                        return;
                    };
                    if w.request_confirmed_source_preview(report, dst) == 0 {
                        if let Some(br_rc) = br_sp.upgrade() {
                            if let Some(p) = br_rc.borrow().as_ref() {
                                p.apply_source_preview_result(Err(
                                    "Failed starting background source preview worker.".to_string(),
                                ));
                            }
                        }
                    }
                });

                let wk_bk = Rc::downgrade(&self.backup_recovery_worker);
                let br_bk = Rc::downgrade(&self.backup_recovery);
                let on_confirm_backup: Rc<
                    dyn Fn(
                        Vec<crate::system::backup_recovery::ConfirmedBackupSource>,
                        std::path::PathBuf,
                    ),
                > = Rc::new(move |confirmed_srcs, dst| {
                    let Some(w) = wk_bk.upgrade() else {
                        return;
                    };
                    if w.has_job_in_flight() {
                        return;
                    }
                    if w.request_confirmed_backup(confirmed_srcs, dst) != 0 {
                        if let Some(br_rc) = br_bk.upgrade() {
                            if let Some(p) = br_rc.borrow().as_ref() {
                                p.mark_job_started(
                                    BackupProgressPhase::BackingUp,
                                    "Streaming selected items to staging and sealing SHA-256 manifest…",
                                );
                            }
                        }
                    } else if let Some(br_rc) = br_bk.upgrade() {
                        if let Some(p) = br_rc.borrow().as_ref() {
                            p.mark_job_dispatch_failed(
                                "Could not start background backup worker (another operation may already be running)."
                                    .to_string(),
                            );
                        }
                    }
                });

                let wk_vf = Rc::downgrade(&self.backup_recovery_worker);
                let br_vf = Rc::downgrade(&self.backup_recovery);
                let on_request_verify: Rc<dyn Fn(std::path::PathBuf)> = Rc::new(move |bundle| {
                    let Some(w) = wk_vf.upgrade() else {
                        return;
                    };
                    if w.has_job_in_flight() {
                        return;
                    }
                    if w.request_verify(bundle) != 0 {
                        if let Some(br_rc) = br_vf.upgrade() {
                            if let Some(p) = br_rc.borrow().as_ref() {
                                p.mark_job_started(
                                    BackupProgressPhase::Verifying,
                                    "Verifying manifest seal and payload SHA-256 digests…",
                                );
                            }
                        }
                    } else if let Some(br_rc) = br_vf.upgrade() {
                        if let Some(p) = br_rc.borrow().as_ref() {
                            p.mark_job_dispatch_failed(
                                "Could not start background integrity verification worker."
                                    .to_string(),
                            );
                        }
                    }
                });

                let wk_rp = Rc::downgrade(&self.backup_recovery_worker);
                let br_rp = Rc::downgrade(&self.backup_recovery);
                let on_request_restore_preview: Rc<dyn Fn(std::path::PathBuf, std::path::PathBuf)> =
                    Rc::new(move |bundle, target| {
                        let Some(w) = wk_rp.upgrade() else {
                            return;
                        };
                        if w.request_restore_preview(bundle, target) == 0 {
                            if let Some(br_rc) = br_rp.upgrade() {
                                if let Some(p) = br_rc.borrow().as_ref() {
                                    p.apply_restore_preview_result(Err(
                                        "Failed starting background restore preview worker."
                                            .to_string(),
                                    ));
                                }
                            }
                        }
                    });

                let wk_rs = Rc::downgrade(&self.backup_recovery_worker);
                let br_rs = Rc::downgrade(&self.backup_recovery);
                let on_confirm_restore: Rc<
                    dyn Fn(std::path::PathBuf, std::path::PathBuf, RestoreConflictPolicy),
                > = Rc::new(move |bundle, target, policy| {
                    let Some(w) = wk_rs.upgrade() else {
                        return;
                    };
                    if w.has_job_in_flight() {
                        return;
                    }
                    if w.request_restore(bundle, target, policy) != 0 {
                        if let Some(br_rc) = br_rs.upgrade() {
                            if let Some(p) = br_rc.borrow().as_ref() {
                                p.mark_job_started(
                                    BackupProgressPhase::Restoring,
                                    "Verifying payload SHA-256 digests and restoring non-destructively…",
                                );
                            }
                        }
                    } else if let Some(br_rc) = br_rs.upgrade() {
                        if let Some(p) = br_rc.borrow().as_ref() {
                            p.mark_job_dispatch_failed(
                                "Could not start background restore worker.".to_string(),
                            );
                        }
                    }
                });

                let wk_cn = Rc::downgrade(&self.backup_recovery_worker);
                let on_cancel_active: Rc<dyn Fn()> = Rc::new(move || {
                    if let Some(w) = wk_cn.upgrade() {
                        if !w.has_job_in_flight() {
                            w.cancel_previews();
                        }
                        w.cancel_active();
                    }
                });

                let br_page = BackupRecoveryPage::new(BackupPageCallbacks {
                    on_refresh_destination,
                    on_request_source_preview,
                    on_confirm_backup,
                    on_request_verify,
                    on_request_restore_preview,
                    on_confirm_restore,
                    on_cancel_active,
                });
                slot_box.append(br_page.widget());
                *self.backup_recovery.borrow_mut() = Some(br_page);
            }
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
    storage_worker: Rc<StorageScanWorker>,
    net_worker: Rc<NetworkMonitorWorker>,
    startup_worker: Rc<StartupWorker>,
    system_care_worker: Rc<SystemCareWorker>,
    backup_recovery_worker: Rc<BackupRecoveryWorker>,
    net_ctrl: Rc<RefCell<NetControlState>>,
    storage_analyzer_slot: Rc<RefCell<Option<StorageAnalyzerPage>>>,
    network_monitor_slot: Rc<RefCell<Option<NetworkMonitorPage>>>,
    startup_manager_slot: Rc<RefCell<Option<StartupManagerPage>>>,
    system_care_slot: Rc<RefCell<Option<SystemCarePage>>>,
    backup_recovery_slot: Rc<RefCell<Option<BackupRecoveryPage>>>,
}

impl BanyuxShell {
    pub fn new(config: AppConfig) -> Self {
        let host = collect_host_summary();
        let collector = Rc::new(RefCell::new(DashboardCollector::new()));
        let timers = Rc::new(RefCell::new(ActiveTimers::default()));
        let thresholds = config.thresholds;

        let stack = gtk4::Stack::new();
        stack.set_vhomogeneous(false);
        stack.set_hhomogeneous(false);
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
        let storage_analyzer_slot: Rc<RefCell<Option<StorageAnalyzerPage>>> =
            Rc::new(RefCell::new(None));
        let network_monitor_slot: Rc<RefCell<Option<NetworkMonitorPage>>> =
            Rc::new(RefCell::new(None));
        let startup_manager_slot: Rc<RefCell<Option<StartupManagerPage>>> =
            Rc::new(RefCell::new(None));
        let system_care_slot: Rc<RefCell<Option<SystemCarePage>>> = Rc::new(RefCell::new(None));
        let backup_recovery_slot: Rc<RefCell<Option<BackupRecoveryPage>>> =
            Rc::new(RefCell::new(None));
        let net_ctrl = Rc::new(RefCell::new(NetControlState {
            live_enabled: true,
            interval_secs: config.refresh.network_monitor_secs.max(1),
        }));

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

        // Non-blocking Storage Analyzer scan worker marshaling progress & results onto GTK main thread
        let sa_for_worker = Rc::downgrade(&storage_analyzer_slot);
        let (sa_tx, sa_rx) = std::sync::mpsc::channel::<ScanWorkerEvent>();
        let sa_rx = Rc::new(RefCell::new(sa_rx));

        let storage_worker = Rc::new(StorageScanWorker::new(move |event| {
            let _ = sa_tx.send(event);
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let sa_drain_id =
            register_storage_receiver(Rc::downgrade(&storage_worker), sa_for_worker, sa_rx);

        // Non-blocking Network Monitor worker marshaling snapshots onto GTK main thread
        let nm_for_worker = Rc::downgrade(&network_monitor_slot);
        let (nm_tx, nm_rx) = std::sync::mpsc::channel::<(u64, NetworkMonitorSnapshot)>();
        let nm_rx = Rc::new(RefCell::new(nm_rx));

        let net_worker = Rc::new(NetworkMonitorWorker::new(move |epoch, snap| {
            let _ = nm_tx.send((epoch, snap));
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let nm_drain_id =
            register_network_receiver(Rc::downgrade(&net_worker), nm_for_worker, nm_rx);

        // Non-blocking Startup Manager worker marshaling snapshots & action outcomes onto GTK main thread
        let sm_for_worker = Rc::downgrade(&startup_manager_slot);
        let (sm_tx, sm_rx) = std::sync::mpsc::channel::<StartupWorkerEvent>();
        let sm_rx = Rc::new(RefCell::new(sm_rx));

        let startup_worker = Rc::new(StartupWorker::new(move |event| {
            let _ = sm_tx.send(event);
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let sm_drain_id =
            register_startup_receiver(Rc::downgrade(&startup_worker), sm_for_worker, sm_rx);

        // Non-blocking System Care scan & cleanup worker marshaling progress & outcomes onto GTK main thread
        let sc_for_worker = Rc::downgrade(&system_care_slot);
        let (sc_tx, sc_rx) = std::sync::mpsc::channel::<SystemCareWorkerEvent>();
        let sc_rx = Rc::new(RefCell::new(sc_rx));

        let system_care_worker = Rc::new(SystemCareWorker::new(move |event| {
            let _ = sc_tx.send(event);
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let sc_drain_id =
            register_system_care_receiver(Rc::downgrade(&system_care_worker), sc_for_worker, sc_rx);

        // Non-blocking Backup & Recovery worker marshaling previews, progress, and terminal job records onto GTK main thread
        let br_for_worker = Rc::downgrade(&backup_recovery_slot);
        let (br_tx, br_rx) = std::sync::mpsc::channel::<BackupWorkerEvent>();
        let br_rx = Rc::new(RefCell::new(br_rx));

        let backup_recovery_worker = Rc::new(BackupRecoveryWorker::new(move |event| {
            let _ = br_tx.send(event);
            glib::MainContext::default().invoke(dispatch_pending_worker_snapshots);
        }));

        let br_drain_id = register_backup_recovery_receiver(
            Rc::downgrade(&backup_recovery_worker),
            br_for_worker,
            br_rx,
        );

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
            storage_worker: storage_worker.clone(),
            net_worker: net_worker.clone(),
            startup_worker: startup_worker.clone(),
            system_care_worker: system_care_worker.clone(),
            backup_recovery_worker: backup_recovery_worker.clone(),
            net_ctrl: net_ctrl.clone(),
            timers_weak: Rc::downgrade(&timers),
            stack_weak: stack.downgrade(),
            device_health: device_health_slot.clone(),
            task_manager: task_manager_slot.clone(),
            storage_analyzer: storage_analyzer_slot.clone(),
            network_monitor: network_monitor_slot.clone(),
            startup_manager: startup_manager_slot.clone(),
            system_care: system_care_slot.clone(),
            backup_recovery: backup_recovery_slot.clone(),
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
        let storage_worker_for_notify = storage_worker.clone();
        let net_worker_for_notify = net_worker.clone();
        let startup_worker_for_notify = startup_worker.clone();
        let system_care_worker_for_notify = system_care_worker.clone();
        let backup_recovery_worker_for_notify = backup_recovery_worker.clone();
        let net_ctrl_for_notify = net_ctrl.clone();
        let dash_for_notify = dashboard_slot.clone();
        let dh_for_notify = device_health_slot;
        let tm_for_notify = task_manager_slot;
        let sa_for_notify = storage_analyzer_slot.clone();
        let nm_for_notify = network_monitor_slot.clone();
        let sm_for_notify = startup_manager_slot.clone();
        let sc_for_notify = system_care_slot.clone();
        let br_for_notify = backup_recovery_slot.clone();
        let dashboard_interval = config.refresh.dashboard_secs.max(1);
        let device_health_interval = config.refresh.device_health_secs.max(1);
        let task_manager_interval = config.refresh.task_manager_secs.max(1);

        stack.connect_visible_child_name_notify(move |stk| {
            let _keep_drain_registration = (
                &drain_id,
                &sa_drain_id,
                &nm_drain_id,
                &sm_drain_id,
                &sc_drain_id,
                &br_drain_id,
            );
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
            if active != PageId::StorageAnalyzer && storage_worker_for_notify.active_scan_id() != 0
            {
                storage_worker_for_notify.clear_active_scan();
                if let Some(sa) = sa_for_notify.borrow().as_ref() {
                    if sa.is_scanning() {
                        sa.mark_scan_cancelled();
                    }
                }
            }
            if active != PageId::NetworkMonitor {
                net_worker_for_notify.deactivate_and_reset();
            }
            if active != PageId::StartupManager && startup_worker_for_notify.active_epoch() != 0 {
                startup_worker_for_notify.cancel_pending();
                if !startup_worker_for_notify.has_action_in_flight() {
                    if let Some(sm) = sm_for_notify.borrow().as_ref() {
                        sm.set_refreshing(false);
                    }
                }
            }
            if active != PageId::SystemCare
                && system_care_worker_for_notify.active_scan_epoch() != 0
            {
                system_care_worker_for_notify.cancel_scan();
                if !system_care_worker_for_notify.has_cleanup_in_flight() {
                    if let Some(sc) = sc_for_notify.borrow().as_ref() {
                        sc.mark_scan_cancelled();
                    }
                }
            }
            if active != PageId::BackupRecovery
                && (backup_recovery_worker_for_notify.active_source_preview_epoch() != 0
                    || backup_recovery_worker_for_notify.active_restore_preview_epoch() != 0)
            {
                backup_recovery_worker_for_notify.cancel_previews();
                if let Some(br) = br_for_notify.borrow().as_ref() {
                    br.mark_previews_cancelled();
                }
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
                PageId::StorageAnalyzer => {
                    // Refresh volume overview via lightweight statvfs only; never auto-start a filesystem scan.
                    refresh_storage_volumes_once(&sa_for_notify);
                }
                PageId::NetworkMonitor => {
                    let (live, iv) = {
                        let c = net_ctrl_for_notify.borrow();
                        (c.live_enabled, c.interval_secs)
                    };
                    if live {
                        activate_network_monitoring(
                            &timers_rc,
                            &net_worker_for_notify,
                            &nm_for_notify,
                            iv,
                        );
                    } else {
                        let needs_initial = nm_for_notify
                            .borrow()
                            .as_ref()
                            .map(|p| !p.has_snapshot())
                            .unwrap_or(false);
                        if needs_initial {
                            if let Some(p) = nm_for_notify.borrow().as_ref() {
                                p.set_refreshing(true);
                            }
                            let _ = net_worker_for_notify.request_one_shot();
                        }
                    }
                }
                PageId::StartupManager if !startup_worker_for_notify.has_action_in_flight() => {
                    // On-demand asynchronous collection with 0 periodic timers
                    if let Some(p) = sm_for_notify.borrow().as_ref() {
                        p.set_refreshing(true);
                    }
                    if startup_worker_for_notify.request_refresh() == 0 {
                        if let Some(p) = sm_for_notify.borrow().as_ref() {
                            p.set_refreshing(false);
                        }
                    }
                }
                PageId::SystemCare if !system_care_worker_for_notify.has_cleanup_in_flight() => {
                    // Initial read-only asynchronous scan with 0 periodic timers; never runs cleanup!
                    if let Some(p) = sc_for_notify.borrow().as_ref() {
                        p.mark_scan_started();
                    }
                    if system_care_worker_for_notify.request_scan() == 0 {
                        if let Some(p) = sc_for_notify.borrow().as_ref() {
                            p.mark_scan_cancelled();
                        }
                    }
                }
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
            storage_worker,
            net_worker,
            startup_worker,
            system_care_worker,
            backup_recovery_worker,
            net_ctrl,
            storage_analyzer_slot,
            network_monitor_slot,
            startup_manager_slot,
            system_care_slot,
            backup_recovery_slot,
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

    pub fn is_storage_scan_worker_spawned(&self) -> bool {
        self.storage_worker.is_worker_spawned()
    }

    pub fn is_network_worker_spawned(&self) -> bool {
        self.net_worker.is_worker_spawned()
    }

    pub fn is_startup_worker_spawned(&self) -> bool {
        self.startup_worker.is_worker_spawned()
    }

    pub fn is_system_care_worker_spawned(&self) -> bool {
        self.system_care_worker.is_worker_spawned()
    }

    pub fn is_backup_recovery_worker_spawned(&self) -> bool {
        self.backup_recovery_worker.is_worker_spawned()
    }

    pub fn backup_recovery_page(&self) -> Option<BackupRecoveryPage> {
        self.backup_recovery_slot.borrow().clone()
    }

    pub fn request_system_care_scan_once(&self) {
        if self.active_page() != PageId::SystemCare
            || self.system_care_worker.has_cleanup_in_flight()
        {
            return;
        }
        if let Some(page) = self.system_care_slot.borrow().as_ref() {
            page.mark_scan_started();
        }
        if self.system_care_worker.request_scan() == 0 {
            if let Some(page) = self.system_care_slot.borrow().as_ref() {
                page.mark_scan_cancelled();
            }
        }
    }

    pub fn request_startup_refresh_once(&self) {
        if self.active_page() != PageId::StartupManager
            || self.startup_worker.has_action_in_flight()
        {
            return;
        }
        if let Some(page) = self.startup_manager_slot.borrow().as_ref() {
            page.set_refreshing(true);
        }
        if self.startup_worker.request_refresh() == 0 {
            if let Some(page) = self.startup_manager_slot.borrow().as_ref() {
                page.set_refreshing(false);
            }
        }
    }

    pub fn set_network_live_monitoring(&self, enabled: bool) {
        let iv = {
            let mut c = self.net_ctrl.borrow_mut();
            c.live_enabled = enabled;
            c.interval_secs
        };
        if let Some(page) = self.network_monitor_slot.borrow().as_ref() {
            page.sync_live_monitoring_ui(enabled);
        }
        if self.active_page() == PageId::NetworkMonitor {
            if enabled {
                activate_network_monitoring(
                    &self.timers,
                    &self.net_worker,
                    &self.network_monitor_slot,
                    iv,
                );
            } else {
                self.timers.borrow_mut().stop_all();
                self.net_worker.pause_monitoring();
                if let Some(page) = self.network_monitor_slot.borrow().as_ref() {
                    page.set_refreshing(false);
                }
            }
        }
    }

    pub fn request_network_snapshot_once(&self) {
        if self.active_page() != PageId::NetworkMonitor {
            return;
        }
        if let Some(page) = self.network_monitor_slot.borrow().as_ref() {
            page.set_refreshing(true);
        }
        let is_live = self.net_ctrl.borrow().live_enabled;
        if is_live {
            let mut ep = self.net_worker.active_epoch();
            if ep == 0 {
                ep = self.net_worker.activate_new_epoch();
            }
            self.net_worker.request_refresh(ep);
        } else {
            let _ = self.net_worker.request_one_shot();
        }
    }

    pub fn set_network_interval_secs(&self, secs: u32) {
        let clamped = match secs {
            1 => 1,
            5 => 5,
            _ => 2,
        };
        let is_live = {
            let mut c = self.net_ctrl.borrow_mut();
            c.interval_secs = clamped;
            c.live_enabled
        };
        if let Some(page) = self.network_monitor_slot.borrow().as_ref() {
            page.sync_interval_secs_ui(clamped);
        }
        if self.active_page() == PageId::NetworkMonitor && is_live {
            reschedule_network_monitoring(
                &self.timers,
                &self.net_worker,
                &self.network_monitor_slot,
                clamped,
            );
        }
    }

    pub fn start_storage_scan_for_path(&self, target: std::path::PathBuf) {
        self.navigate_to(PageId::StorageAnalyzer);
        let scan_id = self
            .storage_worker
            .start_scan(target.clone(), ScanOptions::default());
        if let Some(page) = self.storage_analyzer_slot.borrow().as_ref() {
            page.mark_scan_started(scan_id, &target);
        }
    }

    pub fn shutdown(&self) {
        self.timers.borrow_mut().stop_all();
        if let Some(p) = self.backup_recovery_slot.borrow().as_ref() {
            p.cancel_open_dialogs();
        }
        self.proc_worker.deactivate_and_reset();
        self.storage_worker.clear_active_scan();
        self.net_worker.deactivate_and_reset();
        self.startup_worker.shutdown();
        self.system_care_worker.shutdown();
        self.backup_recovery_worker.shutdown();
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

fn next_drain_handler_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn register_main_thread_receiver(
    worker_weak: Weak<ProcessRefreshWorker>,
    tm_weak: Weak<RefCell<Option<TaskManagerPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<(u64, crate::system::TaskManagerSnapshot)>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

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

fn register_storage_receiver(
    worker_weak: Weak<StorageScanWorker>,
    sa_weak: Weak<RefCell<Option<StorageAnalyzerPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<ScanWorkerEvent>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

    DRAIN_HANDLERS.with(|map| {
        map.borrow_mut().insert(
            id,
            Rc::new(move || {
                let Some(worker) = worker_weak.upgrade() else {
                    while rx.borrow().try_recv().is_ok() {}
                    return;
                };
                let cur_id = worker.active_scan_id();
                let mut latest_progress: Option<ScanWorkerEvent> = None;
                let mut finished_event: Option<ScanWorkerEvent> = None;
                {
                    let rx_guard = rx.borrow();
                    while let Ok(ev) = rx_guard.try_recv() {
                        match &ev {
                            ScanWorkerEvent::Progress { scan_id, .. }
                                if cur_id != 0 && *scan_id == cur_id =>
                            {
                                latest_progress = Some(ev);
                            }
                            ScanWorkerEvent::Finished { scan_id, .. }
                                if cur_id != 0 && *scan_id == cur_id =>
                            {
                                finished_event = Some(ev);
                            }
                            _ => {}
                        }
                    }
                }

                let Some(sa_rc) = sa_weak.upgrade() else {
                    return;
                };
                let Some(page) = sa_rc.borrow().as_ref().cloned() else {
                    return;
                };
                if let Some(fin) = finished_event {
                    page.handle_worker_event(cur_id, fin);
                } else if let Some(prog) = latest_progress {
                    page.handle_worker_event(cur_id, prog);
                }
            }),
        );
    });

    DrainGuard(id)
}

fn register_network_receiver(
    worker_weak: Weak<NetworkMonitorWorker>,
    nm_weak: Weak<RefCell<Option<NetworkMonitorPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<(u64, NetworkMonitorSnapshot)>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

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
                    if let Some(nm_rc) = nm_weak.upgrade() {
                        if let Some(page) = nm_rc.borrow().as_ref() {
                            page.apply_snapshot(snap);
                        }
                    }
                }
            }),
        );
    });

    DrainGuard(id)
}

fn register_startup_receiver(
    worker_weak: Weak<StartupWorker>,
    sm_weak: Weak<RefCell<Option<StartupManagerPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<StartupWorkerEvent>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

    DRAIN_HANDLERS.with(|map| {
        map.borrow_mut().insert(
            id,
            Rc::new(move || {
                let Some(worker) = worker_weak.upgrade() else {
                    while rx.borrow().try_recv().is_ok() {}
                    return;
                };
                let cur_snap_epoch = worker.active_epoch();
                let cur_act_epoch = worker.active_action_epoch();
                let mut latest_snapshot = None;
                let mut latest_action = None;
                {
                    let rx_guard = rx.borrow();
                    while let Ok(ev) = rx_guard.try_recv() {
                        match ev {
                            StartupWorkerEvent::Snapshot { epoch, snapshot } => {
                                if cur_snap_epoch != 0 && epoch == cur_snap_epoch {
                                    latest_snapshot = Some(snapshot);
                                }
                            }
                            StartupWorkerEvent::ActionCompleted { epoch, outcome } => {
                                if cur_act_epoch != 0 && epoch == cur_act_epoch {
                                    latest_action = Some(outcome);
                                }
                            }
                        }
                    }
                }
                if latest_action.is_none() && latest_snapshot.is_none() {
                    return;
                }
                let Some(sm_rc) = sm_weak.upgrade() else {
                    return;
                };
                let Some(page) = sm_rc.borrow().as_ref().cloned() else {
                    return;
                };
                if let Some(outcome) = latest_action {
                    page.apply_action_outcome(outcome);
                } else if let Some(snapshot) = latest_snapshot {
                    page.apply_snapshot(snapshot);
                }
            }),
        );
    });

    DrainGuard(id)
}

fn register_system_care_receiver(
    worker_weak: Weak<SystemCareWorker>,
    sc_weak: Weak<RefCell<Option<SystemCarePage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<SystemCareWorkerEvent>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

    DRAIN_HANDLERS.with(|map| {
        map.borrow_mut().insert(
            id,
            Rc::new(move || {
                let Some(worker) = worker_weak.upgrade() else {
                    while rx.borrow().try_recv().is_ok() {}
                    return;
                };
                let cur_scan_ep = worker.active_scan_epoch();
                let cur_clean_ep = worker.active_cleanup_epoch();
                let mut latest_progress = None;
                let mut latest_snapshot = None;
                let mut latest_cleanup = None;
                {
                    let rx_guard = rx.borrow();
                    while let Ok(ev) = rx_guard.try_recv() {
                        match ev {
                            SystemCareWorkerEvent::ScanProgress { epoch, progress } => {
                                if cur_scan_ep != 0 && epoch == cur_scan_ep {
                                    latest_progress = Some(progress);
                                }
                            }
                            SystemCareWorkerEvent::ScanCompleted { epoch, snapshot } => {
                                if cur_scan_ep != 0 && epoch == cur_scan_ep {
                                    latest_snapshot = Some((epoch, snapshot));
                                }
                            }
                            SystemCareWorkerEvent::CleanupCompleted { epoch, outcome } => {
                                if cur_clean_ep != 0 && epoch == cur_clean_ep {
                                    latest_cleanup = Some((epoch, outcome));
                                }
                            }
                        }
                    }
                }
                if latest_cleanup.is_none()
                    && latest_snapshot.is_none()
                    && latest_progress.is_none()
                {
                    return;
                }
                let Some(sc_rc) = sc_weak.upgrade() else {
                    return;
                };
                let Some(page) = sc_rc.borrow().as_ref().cloned() else {
                    return;
                };
                if let Some((clean_ep, outcome)) = latest_cleanup {
                    page.apply_cleanup_outcome(outcome);
                    if let Some((snap_ep, snapshot)) = latest_snapshot {
                        if snap_ep > clean_ep {
                            page.apply_snapshot(snapshot);
                        }
                    }
                } else if let Some((_, snapshot)) = latest_snapshot {
                    page.apply_snapshot(snapshot);
                } else if let Some(progress) = latest_progress {
                    page.apply_scan_progress(progress);
                }
            }),
        );
    });

    DrainGuard(id)
}

fn register_backup_recovery_receiver(
    worker_weak: Weak<BackupRecoveryWorker>,
    br_weak: Weak<RefCell<Option<BackupRecoveryPage>>>,
    rx: Rc<RefCell<std::sync::mpsc::Receiver<BackupWorkerEvent>>>,
) -> DrainGuard {
    let id = next_drain_handler_id();

    DRAIN_HANDLERS.with(|map| {
        map.borrow_mut().insert(
            id,
            Rc::new(move || {
                let Some(worker) = worker_weak.upgrade() else {
                    while rx.borrow().try_recv().is_ok() {}
                    return;
                };
                let cur_dest_ep = worker.active_dest_list_epoch();
                let cur_sp_ep = worker.active_source_preview_epoch();
                let cur_rp_ep = worker.active_restore_preview_epoch();
                let cur_job_ep = worker.active_job_epoch();

                let mut latest_dest = None;
                let mut latest_src_prev = None;
                let mut latest_rst_prev = None;
                let mut latest_progress = None;
                // Never coalesce JobCompleted into Option so zero history records are dropped!
                let mut completed_jobs: Vec<BackupJobCompletion> = Vec::new();

                {
                    let rx_guard = rx.borrow();
                    while let Ok(ev) = rx_guard.try_recv() {
                        match ev {
                            BackupWorkerEvent::DestinationListed {
                                epoch,
                                dest_path,
                                avail_bytes,
                                orphan_staging_count,
                                result,
                            } => {
                                if cur_dest_ep != 0 && epoch == cur_dest_ep {
                                    latest_dest = Some((
                                        epoch,
                                        dest_path,
                                        avail_bytes,
                                        orphan_staging_count,
                                        result,
                                    ));
                                }
                            }
                            BackupWorkerEvent::SourcePreviewReady { epoch, result } => {
                                if cur_sp_ep != 0 && epoch == cur_sp_ep {
                                    latest_src_prev = Some(result);
                                }
                            }
                            BackupWorkerEvent::RestorePreviewReady { epoch, result, .. } => {
                                if cur_rp_ep != 0 && epoch == cur_rp_ep {
                                    latest_rst_prev = Some(result);
                                }
                            }
                            BackupWorkerEvent::JobProgress { epoch, progress } => {
                                if cur_job_ep != 0 && epoch == cur_job_ep {
                                    latest_progress = Some((epoch, progress));
                                }
                            }
                            BackupWorkerEvent::JobCompleted(done) => {
                                completed_jobs.push(*done);
                            }
                        }
                    }
                }

                if latest_dest.is_none()
                    && latest_src_prev.is_none()
                    && latest_rst_prev.is_none()
                    && latest_progress.is_none()
                    && completed_jobs.is_empty()
                {
                    return;
                }

                let Some(br_rc) = br_weak.upgrade() else {
                    return;
                };
                let Some(page) = br_rc.borrow().as_ref().cloned() else {
                    return;
                };

                let hms = current_time_hms();
                let mut last_completed_epoch = 0u64;
                for done in completed_jobs {
                    last_completed_epoch = last_completed_epoch.max(done.epoch);
                    page.apply_job_completed(done, &hms);
                }

                if let Some((prog_ep, progress)) = latest_progress {
                    if prog_ep > last_completed_epoch {
                        page.apply_job_progress(progress);
                    }
                }

                // Re-check `worker.active_dest_list_epoch()` AFTER `completed_jobs` runs so a newly
                // triggered post-backup refresh never gets overwritten by an earlier pre-backup listing!
                if let Some((dest_ep, dest_path, avail_bytes, orphan_staging_count, result)) =
                    latest_dest
                {
                    if dest_ep == worker.active_dest_list_epoch() {
                        page.set_orphan_staging_count(orphan_staging_count);
                        page.apply_destination_listing(dest_path, avail_bytes, result, &hms);
                    }
                }

                if let Some(res) = latest_src_prev {
                    page.apply_source_preview_result(res.map(|opt| opt.map(|b| *b)));
                }

                if let Some(res) = latest_rst_prev {
                    page.apply_restore_preview_result(res.map(|opt| opt.map(|b| *b)));
                }
            }),
        );
    });

    DrainGuard(id)
}

fn refresh_storage_volumes_once(storage_page: &Rc<RefCell<Option<StorageAnalyzerPage>>>) {
    let vols = collect_mounted_volumes();
    let hms = current_time_hms();
    if let Some(page) = storage_page.borrow().as_ref() {
        page.apply_volumes(vols, &hms);
    }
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

fn activate_network_monitoring(
    timers: &Rc<RefCell<ActiveTimers>>,
    worker: &Rc<NetworkMonitorWorker>,
    network_monitor: &Rc<RefCell<Option<NetworkMonitorPage>>>,
    interval_secs: u32,
) {
    let epoch = worker.activate_new_epoch();
    schedule_network_for_epoch(timers, worker, network_monitor, epoch, interval_secs, true);
}

fn reschedule_network_monitoring(
    timers: &Rc<RefCell<ActiveTimers>>,
    worker: &Rc<NetworkMonitorWorker>,
    network_monitor: &Rc<RefCell<Option<NetworkMonitorPage>>>,
    interval_secs: u32,
) {
    let cur = worker.active_epoch();
    if cur == 0 {
        let epoch = worker.activate_new_epoch();
        schedule_network_for_epoch(timers, worker, network_monitor, epoch, interval_secs, true);
    } else {
        schedule_network_for_epoch(timers, worker, network_monitor, cur, interval_secs, false);
    }
}

fn schedule_network_for_epoch(
    timers: &Rc<RefCell<ActiveTimers>>,
    worker: &Rc<NetworkMonitorWorker>,
    network_monitor: &Rc<RefCell<Option<NetworkMonitorPage>>>,
    epoch: u64,
    interval_secs: u32,
    with_warmup: bool,
) {
    let wk = Rc::downgrade(worker);
    let nm = Rc::downgrade(network_monitor);
    let tick: Rc<dyn Fn()> = Rc::new(move || {
        let Some(worker_rc) = wk.upgrade() else {
            return;
        };
        if worker_rc.active_epoch() != epoch {
            return;
        };
        if let Some(nm_rc) = nm.upgrade() {
            if let Some(page) = nm_rc.borrow().as_ref() {
                page.set_refreshing(true);
            }
        }
        worker_rc.request_refresh(epoch);
    });

    if with_warmup {
        schedule_page_timers(timers, interval_secs, tick);
    } else {
        timers.borrow_mut().stop_all();
        let periodic_id = glib::timeout_add_seconds_local(interval_secs, move || {
            tick();
            glib::ControlFlow::Continue
        });
        timers.borrow_mut().periodic = Some(periodic_id);
    }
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

    let (def_w, def_h) = gdk::Display::default()
        .and_then(|d| d.monitors().item(0))
        .and_downcast::<gdk::Monitor>()
        .map(|m| {
            let g = m.geometry();
            (g.width().clamp(960, 1280), g.height().clamp(600, 800))
        })
        .unwrap_or((1280, 800));

    let window = gtk4::ApplicationWindow::builder()
        .application(app)
        .title(APP_NAME)
        .default_width(def_w)
        .default_height(def_h)
        .width_request(960)
        .height_request(600)
        .child(shell.widget())
        .build();
    window.add_css_class("banyux-window");

    if std::env::var("BANYUX_NET_PAUSED").ok().as_deref() == Some("1") {
        shell.set_network_live_monitoring(false);
    }
    if let Ok(initial) = std::env::var("BANYUX_INITIAL_PAGE") {
        if let Some(page) = PageId::from_stack_name(initial.trim()) {
            shell.navigate_to(page);
        }
    }
    if let Ok(scan_path) = std::env::var("BANYUX_SA_SCAN_PATH") {
        let trimmed = scan_path.trim();
        if !trimmed.is_empty() {
            shell.start_storage_scan_for_path(std::path::PathBuf::from(trimmed));
        }
    }
    if let Some(br_dst) = std::env::var_os("BANYUX_BR_DEST") {
        let trimmed = trim_os_ascii_whitespace(&br_dst);
        if !trimmed.is_empty() {
            shell.navigate_to(PageId::BackupRecovery);
            if let Some(p) = shell.backup_recovery_page() {
                p.set_destination_path(std::path::PathBuf::from(trimmed));
            }
        }
    }
    if let Some(br_src) = std::env::var_os("BANYUX_BR_SOURCE") {
        let parsed = parse_br_source_env_os_paths(&br_src);
        if !parsed.is_empty() {
            shell.navigate_to(PageId::BackupRecovery);
            if let Some(p) = shell.backup_recovery_page() {
                let _ = p.add_source_paths(parsed);
            }
        }
    }

    let shell_close = shell;
    window.connect_close_request(move |_| {
        shell_close.shutdown();
        glib::Propagation::Proceed
    });

    window
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_os_ascii_whitespace(raw: &std::ffi::OsStr) -> &std::ffi::OsStr {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(trim_ascii_bytes(raw.as_bytes()))
}

fn parse_br_source_env_os_paths(raw: &std::ffi::OsStr) -> Vec<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let trimmed = trim_ascii_bytes(raw.as_bytes());
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains(&b'\n') {
        return trimmed
            .split(|&b| b == b'\n')
            .map(trim_ascii_bytes)
            .filter(|s| !s.is_empty())
            .map(|s| std::path::PathBuf::from(std::ffi::OsStr::from_bytes(s)))
            .collect();
    }
    let colon_segs: Vec<&[u8]> = trimmed
        .split(|&b| b == b':')
        .map(trim_ascii_bytes)
        .filter(|s| !s.is_empty())
        .collect();
    if colon_segs.len() >= 2 && colon_segs.iter().all(|s| s.starts_with(b"/")) {
        return colon_segs
            .into_iter()
            .map(|s| std::path::PathBuf::from(std::ffi::OsStr::from_bytes(s)))
            .collect();
    }
    vec![std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        trimmed,
    ))]
}
