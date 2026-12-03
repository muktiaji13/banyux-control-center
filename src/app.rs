// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{AppConfig, APP_ID};
use crate::ui::window::build_application_window;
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
        let win = build_application_window(app, AppConfig::default());
        win.present();
    });

    app.run()
}
