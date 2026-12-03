// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_control_center::system::host::collect_host_summary;
use banyux_control_center::ui::icons::{load_icon_texture, IconName, IconTone};
use banyux_control_center::ui::pages::{
    backup_recovery, device_health, network_monitor, settings, startup_manager, storage_analyzer,
    system_care, task_manager,
};
use banyux_control_center::ui::sidebar::SidebarView;
use banyux_control_center::ui::PageId;
use gtk4::prelude::*;
use std::cell::Cell;
use std::rc::Rc;

fn main() {
    if gtk4::init().is_err() {
        eprintln!(
            "[SKIP] No graphical display detected; run under xvfb-run -a cargo test for GTK UI verification."
        );
        return;
    }

    verify_stylesheet_and_icons();
    verify_sidebar_and_placeholders();
    println!("gtk_lifecycle: Stage 0 UI theme, icons, sidebar, and placeholders ok");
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
    assert_eq!(
        errors.get(),
        0,
        "resources/style.css must produce zero GTK4 CSS parsing errors"
    );

    let tones = [
        IconTone::Primary,
        IconTone::Muted,
        IconTone::OnSurface,
        IconTone::OnPrimaryContainer,
        IconTone::OnSuccessContainer,
        IconTone::Warning,
        IconTone::Danger,
    ];
    for icon in IconName::ALL {
        for tone in tones {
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
        device_health::build_page(),
        task_manager::build_page(),
        storage_analyzer::build_page(),
        network_monitor::build_page(),
        startup_manager::build_page(),
        system_care::build_page(),
        backup_recovery::build_page(),
        settings::build_page(),
    ];
    assert_eq!(placeholders.len(), 8);
}
