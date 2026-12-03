// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Task Manager",
        subtitle: "Live running process inspection, sorting, search, and confirmed termination",
        stage_badge: "Scheduled for Stage 3",
        icon: IconName::Memory,
        summary: "Process table enumeration only runs while Task Manager is active to keep idle overhead near zero.",
        planned_items: &[
            "Running process list with PID, name, CPU %, memory usage, and state",
            "Instant process search and column sorting",
            "Detailed process inspection drawer",
            "Explicit user confirmation dialog before terminating any process",
        ],
    })
}
