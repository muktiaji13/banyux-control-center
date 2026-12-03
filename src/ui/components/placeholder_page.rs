// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use gtk4::prelude::*;

pub struct PlaceholderPageSpec<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub stage_badge: &'a str,
    pub icon: IconName,
    pub summary: &'a str,
    pub planned_items: &'a [&'a str],
}

pub fn build_placeholder_page(spec: &PlaceholderPageSpec<'_>) -> gtk4::Box {
    let page = gtk4::Box::new(gtk4::Orientation::Vertical, 24);
    page.set_margin_top(24);
    page.set_margin_bottom(24);
    page.set_margin_start(24);
    page.set_margin_end(24);
    page.set_hexpand(true);

    let header = PageHeader::new_simple(spec.title, spec.subtitle);
    page.append(header.widget());

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
    card.add_css_class("surface-card");

    let top_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    let icon_box = gtk4::CenterBox::new();
    icon_box.add_css_class("icon-box-primary");
    icon_box.set_size_request(36, 36);
    icon_box.set_hexpand(false);
    icon_box.set_vexpand(false);
    icon_box.set_halign(gtk4::Align::Start);
    icon_box.set_valign(gtk4::Align::Start);
    let icon = icon_image(spec.icon, IconTone::OnPrimaryContainer, 18);
    icon_box.set_center_widget(Some(&icon));
    top_row.append(&icon_box);

    let title_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    title_col.set_hexpand(true);
    let heading_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let heading = gtk4::Label::new(Some("Module Placeholder"));
    heading.add_css_class("title-md");
    heading_row.append(&heading);
    let badge = StatusBadge::new(BadgeTone::Info, true, spec.stage_badge);
    heading_row.append(badge.widget());

    let summary = gtk4::Label::new(Some(spec.summary));
    summary.add_css_class("body-sm-muted");
    summary.set_halign(gtk4::Align::Start);
    summary.set_wrap(true);

    title_col.append(&heading_row);
    title_col.append(&summary);
    top_row.append(&title_col);
    card.append(&top_row);

    let list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    for item in spec.planned_items {
        let lbl = gtk4::Label::new(Some(&format!("• {item}")));
        lbl.add_css_class("body-md");
        lbl.set_halign(gtk4::Align::Start);
        lbl.set_wrap(true);
        list_box.append(&lbl);
    }
    card.append(&list_box);

    let idle_note = gtk4::Label::new(Some(
        "Monitoring status: Idle (0 active timers while viewing this placeholder page).",
    ));
    idle_note.add_css_class("mono-sm-muted");
    idle_note.set_halign(gtk4::Align::Start);
    card.append(&idle_note);

    page.append(&card);
    page
}
