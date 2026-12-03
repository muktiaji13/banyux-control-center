// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use gtk4::prelude::*;
use std::cell::Cell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTone {
    Success,
    Warning,
    Danger,
    Info,
    Muted,
}

impl BadgeTone {
    fn badge_class(self) -> &'static str {
        match self {
            Self::Success => "badge-success",
            Self::Warning => "badge-warning",
            Self::Danger => "badge-danger",
            Self::Info => "badge-info",
            Self::Muted => "badge-muted",
        }
    }

    fn dot_class(self) -> &'static str {
        match self {
            Self::Success => "dot-success",
            Self::Warning => "dot-warning",
            Self::Danger => "dot-danger",
            Self::Info => "dot-info",
            Self::Muted => "dot-muted",
        }
    }
}

const ALL_BADGE_CLASSES: [&str; 5] = [
    "badge-success",
    "badge-warning",
    "badge-danger",
    "badge-info",
    "badge-muted",
];
const ALL_DOT_CLASSES: [&str; 5] = [
    "dot-success",
    "dot-warning",
    "dot-danger",
    "dot-info",
    "dot-muted",
];

#[derive(Clone)]
pub struct StatusBadge {
    root: gtk4::Box,
    dot: Option<gtk4::Box>,
    label: gtk4::Label,
    current_tone: Cell<BadgeTone>,
}

impl StatusBadge {
    pub fn new(tone: BadgeTone, show_dot: bool, text: &str) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        root.add_css_class("status-badge");
        root.add_css_class(tone.badge_class());
        root.set_valign(gtk4::Align::Center);

        let dot = if show_dot {
            let d = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
            d.add_css_class("badge-dot");
            d.add_css_class(tone.dot_class());
            d.set_valign(gtk4::Align::Center);
            root.append(&d);
            Some(d)
        } else {
            None
        };

        let label = gtk4::Label::new(Some(text));
        root.append(&label);

        Self {
            root,
            dot,
            label,
            current_tone: Cell::new(tone),
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_state(&self, tone: BadgeTone, text: &str) {
        if self.current_tone.get() != tone {
            for cls in ALL_BADGE_CLASSES {
                self.root.remove_css_class(cls);
            }
            self.root.add_css_class(tone.badge_class());

            if let Some(dot) = &self.dot {
                for cls in ALL_DOT_CLASSES {
                    dot.remove_css_class(cls);
                }
                dot.add_css_class(tone.dot_class());
            }
            self.current_tone.set(tone);
        }

        if self.label.text().as_str() != text {
            self.label.set_text(text);
        }
    }
}
