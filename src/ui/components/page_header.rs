// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::icons::{icon_image, IconName, IconTone};
use gtk4::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Clone)]
pub struct PageHeader {
    root: gtk4::Box,
    subtitle_label: gtk4::Label,
    sampled_label: Option<gtk4::Label>,
    last_sampled_text: Rc<RefCell<String>>,
}

impl PageHeader {
    pub fn new_simple(title: &str, subtitle: &str) -> Self {
        let (root, subtitle_label) = build_base_header(title, subtitle);
        Self {
            root,
            subtitle_label,
            sampled_label: None,
            last_sampled_text: Rc::new(RefCell::new(String::new())),
        }
    }

    pub fn new_with_refresh(title: &str, subtitle: &str, on_refresh: impl Fn() + 'static) -> Self {
        let (root, subtitle_label) = build_base_header(title, subtitle);

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        actions.set_valign(gtk4::Align::Center);

        let initial_sampled = "Sampled --:--:--";
        let sampled_label = gtk4::Label::new(Some(initial_sampled));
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
            subtitle_label,
            sampled_label: Some(sampled_label),
            last_sampled_text: Rc::new(RefCell::new(initial_sampled.to_string())),
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_subtitle(&self, subtitle: &str) {
        if self.subtitle_label.text().as_str() != subtitle {
            self.subtitle_label.set_text(subtitle);
        }
    }

    pub fn set_sampled_time(&self, hms: &str) {
        let formatted = format!("Sampled {hms}");
        *self.last_sampled_text.borrow_mut() = formatted.clone();
        if let Some(lbl) = &self.sampled_label {
            lbl.remove_css_class("tone-primary");
            if lbl.text().as_str() != formatted {
                lbl.set_text(&formatted);
            }
        }
    }

    pub fn set_refreshing(&self, refreshing: bool) {
        if let Some(lbl) = &self.sampled_label {
            if refreshing {
                lbl.add_css_class("tone-primary");
                if lbl.text().as_str() != "Refreshing…" {
                    lbl.set_text("Refreshing…");
                }
            } else {
                lbl.remove_css_class("tone-primary");
                if lbl.text().as_str() == "Refreshing…" {
                    let prev = self.last_sampled_text.borrow().clone();
                    if !prev.is_empty() {
                        lbl.set_text(&prev);
                    }
                }
            }
        }
    }

    pub fn is_refreshing(&self) -> bool {
        self.sampled_label
            .as_ref()
            .is_some_and(|lbl| lbl.text().as_str() == "Refreshing…")
    }
}

fn build_base_header(title: &str, subtitle: &str) -> (gtk4::Box, gtk4::Label) {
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

    (root, subtitle_label)
}
