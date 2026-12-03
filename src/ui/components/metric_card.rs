// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::icons::{icon_image, IconName, IconTone};
use gtk4::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricTagTone {
    Success,
    Warning,
    Danger,
    Muted,
}

impl MetricTagTone {
    fn css_class(self) -> &'static str {
        match self {
            Self::Success => "tone-success",
            Self::Warning => "tone-warning",
            Self::Danger => "tone-danger",
            Self::Muted => "tone-muted",
        }
    }
}

const ALL_TAG_TONES: [&str; 4] = ["tone-success", "tone-warning", "tone-danger", "tone-muted"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarTone {
    Normal,
    Warning,
    Danger,
}

#[derive(Clone)]
pub struct ProgressMetricCard {
    root: gtk4::Box,
    tag_label: gtk4::Label,
    primary_label: gtk4::Label,
    secondary_label: gtk4::Label,
    progress: gtk4::ProgressBar,
}

impl ProgressMetricCard {
    pub fn new(icon: IconName, title: &str) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        root.add_css_class("surface-card");
        root.set_hexpand(true);
        root.set_vexpand(false);

        let header = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        header.append(&icon_image(icon, IconTone::Primary, 18));

        let title_label = gtk4::Label::new(Some(title));
        title_label.add_css_class("title-sm-muted");
        title_label.set_halign(gtk4::Align::Start);
        title_label.set_hexpand(true);
        header.append(&title_label);

        let tag_label = gtk4::Label::new(Some("—"));
        tag_label.add_css_class("mono-sm");
        tag_label.add_css_class("tabular-nums");
        tag_label.add_css_class("tone-muted");
        tag_label.set_halign(gtk4::Align::End);
        header.append(&tag_label);

        let mid = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        mid.set_vexpand(true);
        mid.set_valign(gtk4::Align::Center);

        let primary_label = gtk4::Label::new(Some("—"));
        primary_label.add_css_class("headline-lg");
        primary_label.add_css_class("tabular-nums");
        primary_label.set_halign(gtk4::Align::Start);
        primary_label.set_hexpand(true);
        mid.append(&primary_label);

        let secondary_label = gtk4::Label::new(Some(""));
        secondary_label.add_css_class("body-sm-muted");
        secondary_label.add_css_class("tabular-nums");
        secondary_label.set_halign(gtk4::Align::End);
        secondary_label.set_valign(gtk4::Align::Baseline);
        secondary_label.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        mid.append(&secondary_label);

        let progress = gtk4::ProgressBar::new();
        progress.add_css_class("metric-bar");
        progress.set_fraction(0.0);

        root.append(&header);
        root.append(&mid);
        root.append(&progress);

        Self {
            root,
            tag_label,
            primary_label,
            secondary_label,
            progress,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_tag(&self, text: &str, tone: MetricTagTone) {
        for cls in ALL_TAG_TONES {
            self.tag_label.remove_css_class(cls);
        }
        self.tag_label.add_css_class(tone.css_class());
        self.tag_label.set_text(text);
    }

    pub fn set_primary_value(&self, text: &str) {
        self.primary_label.set_text(text);
    }

    pub fn set_secondary_label(&self, text: &str) {
        self.secondary_label.set_text(text);
    }

    pub fn set_progress(&self, fraction: f64, tone: BarTone) {
        self.progress.remove_css_class("bar-warning");
        self.progress.remove_css_class("bar-danger");
        match tone {
            BarTone::Normal => {}
            BarTone::Warning => self.progress.add_css_class("bar-warning"),
            BarTone::Danger => self.progress.add_css_class("bar-danger"),
        }
        self.progress.set_fraction(fraction.clamp(0.0, 1.0));
    }
}

#[derive(Clone)]
pub struct DualRateMetricCard {
    root: gtk4::Box,
    iface_label: gtk4::Label,
    rx_label: gtk4::Label,
    tx_label: gtk4::Label,
}

impl DualRateMetricCard {
    pub fn new(icon: IconName, title: &str) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        root.add_css_class("surface-card");
        root.set_hexpand(true);
        root.set_vexpand(false);

        let header = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        header.append(&icon_image(icon, IconTone::Primary, 18));

        let title_label = gtk4::Label::new(Some(title));
        title_label.add_css_class("title-sm-muted");
        title_label.set_halign(gtk4::Align::Start);
        title_label.set_hexpand(true);
        header.append(&title_label);

        let iface_label = gtk4::Label::new(Some("Offline"));
        iface_label.add_css_class("mono-sm");
        iface_label.add_css_class("tone-muted");
        iface_label.set_halign(gtk4::Align::End);
        header.append(&iface_label);

        let rates_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        rates_box.set_vexpand(true);
        rates_box.set_valign(gtk4::Align::End);

        let dl_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let dl_lbl = gtk4::Label::new(Some("Download"));
        dl_lbl.add_css_class("body-sm-muted");
        dl_lbl.set_halign(gtk4::Align::Start);
        dl_lbl.set_hexpand(true);
        let rx_label = gtk4::Label::new(Some("—"));
        rx_label.add_css_class("mono-md");
        rx_label.add_css_class("tabular-nums");
        rx_label.set_halign(gtk4::Align::End);
        dl_row.append(&dl_lbl);
        dl_row.append(&rx_label);

        let ul_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let ul_lbl = gtk4::Label::new(Some("Upload"));
        ul_lbl.add_css_class("body-sm-muted");
        ul_lbl.set_halign(gtk4::Align::Start);
        ul_lbl.set_hexpand(true);
        let tx_label = gtk4::Label::new(Some("—"));
        tx_label.add_css_class("mono-md-muted");
        tx_label.add_css_class("tabular-nums");
        tx_label.set_halign(gtk4::Align::End);
        ul_row.append(&ul_lbl);
        ul_row.append(&tx_label);

        rates_box.append(&dl_row);
        rates_box.append(&ul_row);

        root.append(&header);
        root.append(&rates_box);

        Self {
            root,
            iface_label,
            rx_label,
            tx_label,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_network_display(
        &self,
        iface_tag: &str,
        tag_tone: MetricTagTone,
        rx_text: &str,
        tx_text: &str,
    ) {
        for cls in ALL_TAG_TONES {
            self.iface_label.remove_css_class(cls);
        }
        self.iface_label.add_css_class(tag_tone.css_class());
        self.iface_label.set_text(iface_tag);
        self.rx_label.set_text(rx_text);
        self.tx_label.set_text(tx_text);
    }
}
