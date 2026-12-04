// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{load_config, APP_ID};
use crate::ui::window::build_application_window_with_report;
use gtk4::glib;
use gtk4::prelude::*;

pub fn is_running_as_root(euid: u32) -> bool {
    euid == 0
}

pub fn run() -> glib::ExitCode {
    let app = gtk4::Application::builder().application_id(APP_ID).build();

    app.connect_activate(|app| {
        if let Some(existing) = app.active_window() {
            existing.present();
            return;
        }
        let report = load_config();
        let win = build_application_window_with_report(app, report);
        win.present();
    });

    app.run()
}
