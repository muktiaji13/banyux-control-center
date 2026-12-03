// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Device Health",
        subtitle: "Hardware telemetry, thermal sensors, storage health, and diagnostic checks",
        stage_badge: "Scheduled for Stage 2",
        icon: IconName::MonitorHeart,
        summary: "This module will inspect hardware health without treating optional or absent sensors as system errors.",
        planned_items: &[
            "Processor architecture, frequency scaling, and memory topology",
            "Available thermal sensors across /sys/class/hwmon and thermal zones",
            "Storage health indicators and battery wear status when supported",
            "On-demand hardware diagnostic scan and structured results",
        ],
    })
}
