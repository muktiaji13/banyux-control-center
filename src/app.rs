// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{load_config, APP_ID, APP_NAME};
use crate::ui::window::build_application_window_with_report;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

pub fn is_running_as_root(euid: u32) -> bool {
    euid == 0
}

pub fn ensure_application_identity() {
    if glib::prgname().as_deref() != Some(APP_ID) {
        glib::set_prgname(Some(APP_ID));
    }
    if glib::application_name().as_deref() != Some(APP_NAME) {
        glib::set_application_name(APP_NAME);
    }
}

pub fn register_installed_icon_theme_paths() {
    gtk4::Window::set_default_icon_name(APP_ID);

    let Some(display) = gdk::Display::default() else {
        return;
    };
    let icon_theme = gtk4::IconTheme::for_display(&display);

    // Dynamically support custom installation prefixes (<prefix>/bin/banyux-control-center -> <prefix>/share/icons)
    // without hardcoding any developer home path.
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(prefix_dir) = exe_path.parent().and_then(|bin_dir| bin_dir.parent()) {
            let candidate_icons = prefix_dir.join("share").join("icons");
            if candidate_icons.join("hicolor").is_dir() {
                let already_present = icon_theme
                    .search_path()
                    .iter()
                    .any(|p| p == &candidate_icons);
                if !already_present {
                    icon_theme.add_search_path(&candidate_icons);
                }
            }
        }
    }
}

pub fn run() -> glib::ExitCode {
    if std::env::var_os("GSK_RENDERER").is_none() {
        std::env::set_var("GSK_RENDERER", "cairo");
    }
    ensure_application_identity();
    let app = gtk4::Application::builder().application_id(APP_ID).build();

    app.connect_activate(|app| {
        register_installed_icon_theme_paths();
        if let Some(existing) = app.active_window() {
            existing.present();
            return;
        }
        let report = load_config();
        let win = build_application_window_with_report(app, report);
        win.maximize();
        win.present();
    });

    app.run()
}
