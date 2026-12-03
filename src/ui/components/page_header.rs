// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::icons::{icon_image, IconName, IconTone};
use gtk4::prelude::*;

#[derive(Clone)]
pub struct PageHeader {
    root: gtk4::Box,
    title_label: gtk4::Label,
    subtitle_label: gtk4::Label,
    sampled_label: Option<gtk4::Label>,
}

impl PageHeader {
    pub fn new_simple(title: &str, subtitle: &str) -> Self {
        let (root, title_label, subtitle_label) = build_base_header(title, subtitle);
        Self {
            root,
            title_label,
            subtitle_label,
            sampled_label: None,
        }
    }

    pub fn new_with_refresh(
        title: &str,
        subtitle: &str,
        on_refresh: impl Fn() + 'static,
    ) -> Self {
        let (root, title_label, subtitle_label) = build_base_header(title, subtitle);

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        actions.set_valign(gtk4::Align::Center);

        let sampled_label = gtk4::Label::new(Some("Sampled --:--:--"));
        sampled_label.add_css_class("mono-sm-muted");
        sampled_label.add_css_class("tabular-nums");

        let btn_content = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        btn_content.append(&icon_image(IconName::Refresh, IconTone::OnSurface, 16));
        let btn_lbl = gtk4::Label::new(Some("Refresh Snapshot"));
        btn_lbl.add_css_class("label-lg");
        btn_content.append(&btn_lbl);

        let refresh_btn = gtk4::Button::new();
        refresh_btn.add_css_class("btn-secondary");
        refresh_btn.set_child(Some(&btn_content));
        refresh_btn.connect_clicked(move |_| on_refresh());

        actions.append(&sampled_label);
        actions.append(&refresh_btn);
        root.append(&actions);

        Self {
            root,
            title_label,
            subtitle_label,
            sampled_label: Some(sampled_label),
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_title(&self, title: &str) {
        self.title_label.set_text(title);
    }

    pub fn set_subtitle(&self, subtitle: &str) {
        self.subtitle_label.set_text(subtitle);
    }

    pub fn set_sampled_time(&self, hms: &str) {
        if let Some(lbl) = &self.sampled_label {
            lbl.set_text(&format!("Sampled {hms}"));
        }
    }
}

fn build_base_header(title: &str, subtitle: &str) -> (gtk4::Box, gtk4::Label, gtk4::Label) {
    let root = gtk4::Box::new(gtk4::Orientation::Horizontal, 16);
    root.add_css_class("page-header-bar");
    root.set_hexpand(true);

    let text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    text_col.set_hexpand(true);

    let title_label = gtk4::Label::new(Some(title));
    title_label.add_css_class("headline-lg");
    title_label.set_halign(gtk4::Align::Start);
    title_label.set_wrap(true);

    let subtitle_label = gtk4::Label::new(Some(subtitle));
    subtitle_label.add_css_class("body-sm-muted");
    subtitle_label.set_halign(gtk4::Align::Start);
    subtitle_label.set_wrap(true);

    text_col.append(&title_label);
    text_col.append(&subtitle_label);
    root.append(&text_col);

    (root, title_label, subtitle_label)
}
