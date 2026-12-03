// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::placeholder_page::{build_placeholder_page, PlaceholderPageSpec};
use crate::ui::icons::IconName;

pub fn build_page() -> gtk4::Box {
    build_placeholder_page(&PlaceholderPageSpec {
        title: "System Care",
        subtitle: "Package update status, failed systemd units, advisories, and system log overview",
        stage_badge: "Scheduled for Stage 7",
        icon: IconName::Build,
        summary: "Provides read-only diagnostics and actionable guidance without executing automatic system repairs.",
        planned_items: &[
            "Ubuntu / BANYUX OS package update status overview",
            "Failed systemd service inspection",
            "Consolidated system warnings and diagnostic recommendations",
            "Recent system journal warning/error summary",
        ],
    })
}
