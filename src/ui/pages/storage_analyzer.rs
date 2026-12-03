// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "Storage Analyzer",
        subtitle: "Mounted partitions, folder breakdown, large file discovery, and safe cache cleanup",
        stage_badge: "Scheduled for Stage 4",
        icon: IconName::HardDrive,
        summary: "Filesystem traversal runs on demand using cancellable background tasks and never deletes files automatically.",
        planned_items: &[
            "Mounted partitions, filesystem types, used space, and free capacity",
            "On-demand folder and large file analysis",
            "Package and user cache inspection",
            "Safe cleanup workflow gated by explicit user confirmation",
        ],
    })
}
