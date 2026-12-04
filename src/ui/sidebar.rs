// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::host::HostSummary;
use crate::ui::icons::{icon_image, set_icon_tone, IconName, IconTone};
use crate::ui::PageId;
use gtk4::prelude::*;
use std::rc::Rc;

struct NavEntryWidgets {
    page: PageId,
    button: gtk4::Button,
    icon: gtk4::Image,
}

#[derive(Clone)]
pub struct SidebarView {
    root: gtk4::Box,
    entries: Rc<Vec<NavEntryWidgets>>,
}

impl SidebarView {
    pub fn new(host: &HostSummary, on_select: impl Fn(PageId) + 'static) -> Self {
        let on_select = Rc::new(on_select);

        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 24);
        root.add_css_class("banyux-sidebar");
        root.set_width_request(220);
        root.set_hexpand(false);
        root.set_vexpand(true);

        let top_group = gtk4::Box::new(gtk4::Orientation::Vertical, 24);

        let brand_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        brand_row.set_margin_start(4);
        brand_row.set_margin_top(4);

        let logo_box = gtk4::CenterBox::new();
        logo_box.add_css_class("brand-logo-box");
        logo_box.set_size_request(34, 34);
        logo_box.set_hexpand(false);
        logo_box.set_vexpand(false);
        logo_box.set_valign(gtk4::Align::Center);
        let logo_img = icon_image(IconName::BanyuxLogo, IconTone::Primary, 24);
        logo_box.set_center_widget(Some(&logo_img));

        let wordmark = gtk4::Box::new(gtk4::Orientation::Vertical, 1);
        wordmark.set_valign(gtk4::Align::Center);
        let banyux_lbl = gtk4::Label::new(Some("BANYUX"));
        banyux_lbl.add_css_class("brand-title");
        banyux_lbl.set_halign(gtk4::Align::Start);
        let cc_lbl = gtk4::Label::new(Some("Control Center"));
        cc_lbl.add_css_class("brand-subtitle");
        cc_lbl.set_halign(gtk4::Align::Start);
        wordmark.append(&banyux_lbl);
        wordmark.append(&cc_lbl);

        brand_row.append(&logo_box);
        brand_row.append(&wordmark);
        top_group.append(&brand_row);

        let nav_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        let mut entries = Vec::with_capacity(PageId::ALL_NAV.len());

        for page in PageId::CORE_MODULES {
            let entry = build_nav_button(page, &on_select);
            nav_box.append(&entry.button);
            entries.push(entry);
        }

        let settings_wrap = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        settings_wrap.add_css_class("sidebar-nav-separator");
        let settings_entry = build_nav_button(PageId::Settings, &on_select);
        settings_wrap.append(&settings_entry.button);
        nav_box.append(&settings_wrap);
        entries.push(settings_entry);

        top_group.append(&nav_box);
        root.append(&top_group);

        let spacer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        spacer.set_vexpand(true);
        root.append(&spacer);

        let footer = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        footer.add_css_class("sidebar-footer");
        footer.set_margin_start(4);
        footer.set_margin_end(4);

        let host_lbl = gtk4::Label::new(Some(&host.hostname));
        host_lbl.add_css_class("mono-sm");
        host_lbl.set_halign(gtk4::Align::Start);
        host_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let os_lbl = gtk4::Label::new(Some(&host.os_pretty_name));
        os_lbl.add_css_class("label-sm-muted");
        os_lbl.set_halign(gtk4::Align::Start);
        os_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let kernel_lbl = gtk4::Label::new(Some(&format!("Linux {}", host.kernel_release)));
        kernel_lbl.add_css_class("mono-sm-muted");
        kernel_lbl.set_halign(gtk4::Align::Start);
        kernel_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        footer.append(&host_lbl);
        footer.append(&os_lbl);
        footer.append(&kernel_lbl);
        root.append(&footer);

        let view = Self {
            root,
            entries: Rc::new(entries),
        };
        view.set_active(PageId::Dashboard);
        view
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_active(&self, active: PageId) {
        for entry in self.entries.iter() {
            if entry.page == active {
                entry.button.add_css_class("active");
                set_icon_tone(&entry.icon, entry.page.icon(), IconTone::Primary);
            } else {
                entry.button.remove_css_class("active");
                set_icon_tone(&entry.icon, entry.page.icon(), IconTone::Muted);
            }
        }
    }
}

fn build_nav_button(page: PageId, on_select: &Rc<impl Fn(PageId) + 'static>) -> NavEntryWidgets {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    let icon = icon_image(page.icon(), IconTone::Muted, 18);
    let lbl = gtk4::Label::new(Some(page.title()));
    lbl.set_halign(gtk4::Align::Start);
    lbl.set_hexpand(true);

    row.append(&icon);
    row.append(&lbl);

    let button = gtk4::Button::new();
    button.add_css_class("nav-item");
    button.set_child(Some(&row));

    let cb = on_select.clone();
    button.connect_clicked(move |_| cb(page));

    NavEntryWidgets { page, button, icon }
}
