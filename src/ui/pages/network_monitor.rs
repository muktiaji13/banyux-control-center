// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Network Monitor",
        subtitle:
            "Interface link state, IP configuration, cumulative counters, and live throughput graph",
        stage_badge: "Scheduled for Stage 5",
        icon: IconName::Lan,
        summary:
            "Samples interface counters every 2 seconds strictly while Network Monitor is open.",
        planned_items: &[
            "Physical, wireless, and virtual interface inventory with link state",
            "IPv4/IPv6 address and default gateway summary",
            "Cumulative upload/download byte counters",
            "Lightweight real-time throughput history graph",
        ],
    })
}
