// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_control_center::app::is_running_as_root;
use banyux_control_center::config::AppConfig;
use banyux_control_center::system::host::collect_host_summary;
use banyux_control_center::ui::icons::{load_icon_texture, IconName, IconTone};
use banyux_control_center::ui::pages::{
    backup_recovery, device_health, network_monitor, settings, startup_manager, storage_analyzer,
    system_care, task_manager,
};
use banyux_control_center::ui::sidebar::SidebarView;
use banyux_control_center::ui::window::BanyuxShell;
use banyux_control_center::ui::PageId;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

fn main() {
    assert!(is_running_as_root(0));
    assert!(!is_running_as_root(1000));

    if gtk4::init().is_err() {
        eprintln!(
            "[SKIP] No graphical display detected; run under xvfb-run -a cargo test for GTK UI verification."
        );
        return;
    }

    verify_stylesheet_and_icons();
    verify_sidebar_and_placeholders();
    verify_device_health_page_in_place_updates();
    verify_dashboard_and_page_scoped_timers();
    println!("gtk_lifecycle: all Stage 0, Stage 1 & Stage 2 GTK4 UI and timer lifecycle checks ok");
}

fn verify_stylesheet_and_icons() {
    let provider = gtk4::CssProvider::new();
    let errors = Rc::new(Cell::new(0usize));
    let errors_clone = errors.clone();
    provider.connect_parsing_error(move |_, _, err| {
        eprintln!("GTK CSS parse error: {err}");
        errors_clone.set(errors_clone.get() + 1);
    });
    #[allow(deprecated)]
    provider.load_from_data(include_str!("../resources/style.css"));
    assert_eq!(errors.get(), 0);

    for icon in IconName::ALL {
        for tone in [
            IconTone::Primary,
            IconTone::Muted,
            IconTone::OnSurface,
            IconTone::OnPrimaryContainer,
            IconTone::OnSuccessContainer,
            IconTone::Warning,
            IconTone::Danger,
        ] {
            let tex = load_icon_texture(icon, tone);
            assert!(tex.width() > 0 && tex.height() > 0);
        }
    }
}

fn verify_sidebar_and_placeholders() {
    let host = collect_host_summary();
    let selected = Rc::new(Cell::new(PageId::Dashboard));
    let sel_clone = selected.clone();
    let sidebar = SidebarView::new(&host, move |p| sel_clone.set(p));
    sidebar.set_active(PageId::Settings);
    sidebar.set_active(PageId::Dashboard);

    let placeholders = [
        task_manager::build_page(),
        storage_analyzer::build_page(),
        network_monitor::build_page(),
        startup_manager::build_page(),
        system_care::build_page(),
        backup_recovery::build_page(),
        settings::build_page(),
    ];
    assert_eq!(placeholders.len(), 7);
}

fn verify_device_health_page_in_place_updates() {
    use banyux_control_center::config::HealthThresholds;
    use banyux_control_center::system::cpu::{CpuSnapshot, CpuUsage};
    use banyux_control_center::system::health::evaluate_device_health;
    use banyux_control_center::system::memory::MemorySnapshot;
    use banyux_control_center::system::DeviceHealthSnapshot;

    let host = collect_host_summary();
    let page = device_health::DeviceHealthPage::new(&host, Rc::new(|| {}));
    let thresholds = HealthThresholds::default();

    let cpu = CpuSnapshot {
        model_name: None,
        usage: CpuUsage::Ready(18.5),
        logical_cores: 2,
        temperature_celsius: None,
    };
    let memory = MemorySnapshot::from_raw(
        8 * 1024 * 1024 * 1024,
        3 * 1024 * 1024 * 1024,
        5 * 1024 * 1024 * 1024,
        0,
        0,
    );
    let report = evaluate_device_health(&cpu, &memory, None, &thresholds);
    let snap = DeviceHealthSnapshot {
        sampled_time_hms: "13:15:00".to_string(),
        host: host.clone(),
        cpu,
        memory,
        root_storage: None,
        report,
    };
    page.apply_snapshot(&snap);
    assert_eq!(page.headline_text(), "Device Status: Healthy");

    let empty_cpu = CpuSnapshot {
        model_name: None,
        usage: CpuUsage::Calibrating,
        logical_cores: 2,
        temperature_celsius: None,
    };
    let empty_mem = MemorySnapshot::from_raw(0, 0, 0, 0, 0);
    let unavail_report = evaluate_device_health(&empty_cpu, &empty_mem, None, &thresholds);
    let unavail_snap = DeviceHealthSnapshot {
        sampled_time_hms: "13:15:04".to_string(),
        host,
        cpu: empty_cpu,
        memory: empty_mem,
        root_storage: None,
        report: unavail_report,
    };
    page.apply_snapshot(&unavail_snap);
    assert_eq!(page.headline_text(), "Device Status: Unavailable");
}

fn verify_dashboard_and_page_scoped_timers() {
    let shell = BanyuxShell::new(AppConfig::default());
    assert_eq!(shell.active_page(), PageId::Dashboard);
    // Warmup + periodic timer active initially on Dashboard
    assert_eq!(shell.active_timer_count(), 2);

    // Switching to DeviceHealth cancels Dashboard timers and starts DeviceHealth warmup + periodic timers
    shell.navigate_to(PageId::DeviceHealth);
    assert_eq!(shell.active_page(), PageId::DeviceHealth);
    assert_eq!(shell.active_timer_count(), 2);

    let ctx = glib::MainContext::default();
    let deadline = Instant::now() + Duration::from_millis(320);
    while Instant::now() < deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }

    // DeviceHealth one-shot warmup has settled; only its 4s periodic timer remains
    assert_eq!(shell.active_timer_count(), 1);

    // Switching from DeviceHealth to an unimplemented placeholder (TaskManager) stops ALL polling
    shell.navigate_to(PageId::TaskManager);
    assert_eq!(shell.active_page(), PageId::TaskManager);
    assert_eq!(shell.active_timer_count(), 0);

    // Switching to Settings also keeps 0 active timers
    shell.navigate_to(PageId::Settings);
    assert_eq!(shell.active_page(), PageId::Settings);
    assert_eq!(shell.active_timer_count(), 0);

    // Re-entering DeviceHealth restarts warmup + periodic timers cleanly
    shell.navigate_to(PageId::DeviceHealth);
    assert_eq!(shell.active_timer_count(), 2);

    // Switching back to Dashboard transitions cleanly and shutdown (window close) leaves 0 timers
    shell.navigate_to(PageId::Dashboard);
    assert_eq!(shell.active_timer_count(), 2);
    shell.shutdown();
    assert_eq!(shell.active_timer_count(), 0);

    // Dropping BanyuxShell without explicit shutdown() must stop timers and release GtkStack (0 Rc/GObject cycles)
    let leak_probe_shell = BanyuxShell::new(AppConfig::default());
    let weak_stack = leak_probe_shell.debug_weak_stack();
    drop(leak_probe_shell);
    while ctx.iteration(false) {}
    assert!(
        weak_stack.upgrade().is_none(),
        "GtkStack leaked due to strong reference cycle in BanyuxShell"
    );
}
