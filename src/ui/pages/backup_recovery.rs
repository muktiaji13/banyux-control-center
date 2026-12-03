// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Backup & Recovery",
        subtitle: "Backup destinations, snapshot history, and restore point management",
        stage_badge: "Scheduled for Stage 8",
        icon: IconName::Backup,
        summary: "Will integrate with a documented Ubuntu-compatible backup backend after backend requirements verification.",
        planned_items: &[
            "Configured backup target locations and free space checks",
            "Last backup status and snapshot history",
            "Restore point inspection and confirmed backup/restore workflows",
        ],
    })
}
