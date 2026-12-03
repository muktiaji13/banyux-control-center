// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Startup Manager",
        subtitle: "User XDG autostart entries and desktop session startup configuration",
        stage_badge: "Scheduled for Stage 6",
        icon: IconName::RocketLaunch,
        summary: "Startup entries are never enabled, disabled, or modified without explicit user confirmation.",
        planned_items: &[
            "Discovered XDG autostart applications and commands",
            "Current enabled or disabled state inspection",
            "Confirmed toggle controls for user session startup items",
        ],
    })
}
