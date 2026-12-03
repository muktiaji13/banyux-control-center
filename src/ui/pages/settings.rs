// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Settings",
        subtitle: "Application refresh intervals, theme preferences, and BANYUX Control Center information",
        stage_badge: "Application Configuration",
        icon: IconName::Settings,
        summary: "Refresh intervals are currently managed centrally via src/config.rs (Dashboard 4s, Device Health 4s, Task Manager 5s, Storage Analyzer 10s, Network Monitor 2s).",
        planned_items: &[
            "Per-module active refresh interval customization",
            "Dark / system theme preference controls",
            "Application metadata and Mukutist developer & support information",
        ],
    })
}
