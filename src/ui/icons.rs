// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::ui::theme::{current_resolved_theme, ResolvedTheme};
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconName {
    BanyuxLogo,
    Dashboard,
    MonitorHeart,
    Memory,
    HardDrive,
    Lan,
    RocketLaunch,
    Build,
    Backup,
    Settings,
    VerifiedUser,
    Refresh,
    DeveloperBoard,
    Wifi,
    Warning,
    Update,
    ChevronRight,
}

impl IconName {
    pub const ALL: [IconName; 17] = [
        IconName::BanyuxLogo,
        IconName::Dashboard,
        IconName::MonitorHeart,
        IconName::Memory,
        IconName::HardDrive,
        IconName::Lan,
        IconName::RocketLaunch,
        IconName::Build,
        IconName::Backup,
        IconName::Settings,
        IconName::VerifiedUser,
        IconName::Refresh,
        IconName::DeveloperBoard,
        IconName::Wifi,
        IconName::Warning,
        IconName::Update,
        IconName::ChevronRight,
    ];

    fn raw_svg(self) -> &'static str {
        match self {
            Self::BanyuxLogo => include_str!("../../resources/icons/banyux_logo.svg"),
            Self::Dashboard => include_str!("../../resources/icons/dashboard.svg"),
            Self::MonitorHeart => include_str!("../../resources/icons/monitor_heart.svg"),
            Self::Memory => include_str!("../../resources/icons/memory.svg"),
            Self::HardDrive => include_str!("../../resources/icons/hard_drive.svg"),
            Self::Lan => include_str!("../../resources/icons/lan.svg"),
            Self::RocketLaunch => include_str!("../../resources/icons/rocket_launch.svg"),
            Self::Build => include_str!("../../resources/icons/build.svg"),
            Self::Backup => include_str!("../../resources/icons/backup.svg"),
            Self::Settings => include_str!("../../resources/icons/settings.svg"),
            Self::VerifiedUser => include_str!("../../resources/icons/verified_user.svg"),
            Self::Refresh => include_str!("../../resources/icons/refresh.svg"),
            Self::DeveloperBoard => include_str!("../../resources/icons/developer_board.svg"),
            Self::Wifi => include_str!("../../resources/icons/wifi.svg"),
            Self::Warning => include_str!("../../resources/icons/warning.svg"),
            Self::Update => include_str!("../../resources/icons/update.svg"),
            Self::ChevronRight => include_str!("../../resources/icons/chevron_right.svg"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconTone {
    Primary,
    Muted,
    OnSurface,
    OnPrimaryContainer,
    OnSuccessContainer,
    Warning,
    Danger,
}

impl IconTone {
    pub fn hex(self) -> &'static str {
        self.hex_for_theme(ResolvedTheme::Dark)
    }

    pub fn hex_for_theme(self, theme: ResolvedTheme) -> &'static str {
        match theme {
            ResolvedTheme::Dark => match self {
                Self::Primary => "#38BDF8",
                Self::Muted => "#9CA3AF",
                Self::OnSurface => "#F9FAFB",
                Self::OnPrimaryContainer => "#C4E7FF",
                Self::OnSuccessContainer => "#6BFF8F",
                Self::Warning => "#F59E0B",
                Self::Danger => "#EF4444",
            },
            ResolvedTheme::Light => match self {
                Self::Primary => "#0284C7",
                Self::Muted => "#64748B",
                Self::OnSurface => "#0F172A",
                Self::OnPrimaryContainer => "#0369A1",
                Self::OnSuccessContainer => "#15803D",
                Self::Warning => "#B45309",
                Self::Danger => "#DC2626",
            },
        }
    }
}

pub fn render_svg_markup(name: IconName, tone: IconTone) -> String {
    render_svg_markup_for_theme(name, tone, ResolvedTheme::Dark)
}

pub fn render_svg_markup_for_theme(name: IconName, tone: IconTone, theme: ResolvedTheme) -> String {
    name.raw_svg()
        .replace("currentColor", tone.hex_for_theme(theme))
}

struct LiveIconSlot {
    image_weak: glib::WeakRef<gtk4::Image>,
    name: Cell<IconName>,
    tone: Cell<IconTone>,
}

thread_local! {
    static TEXTURE_CACHE: RefCell<HashMap<(IconName, IconTone, ResolvedTheme), gdk::Texture>> =
        RefCell::new(HashMap::new());
    static LIVE_ICONS: RefCell<Vec<LiveIconSlot>> = const { RefCell::new(Vec::new()) };
}

fn fallback_transparent_texture() -> gdk::Texture {
    static PIXEL: [u8; 4] = [0, 0, 0, 0];
    gdk::MemoryTexture::new(
        1,
        1,
        gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_static(&PIXEL),
        4,
    )
    .upcast::<gdk::Texture>()
}

pub fn load_icon_texture(name: IconName, tone: IconTone) -> gdk::Texture {
    load_icon_texture_for_theme(name, tone, current_resolved_theme())
}

pub fn load_icon_texture_for_theme(
    name: IconName,
    tone: IconTone,
    theme: ResolvedTheme,
) -> gdk::Texture {
    TEXTURE_CACHE.with(|cache| {
        if let Some(existing) = cache.borrow().get(&(name, tone, theme)) {
            return existing.clone();
        }
        let svg = render_svg_markup_for_theme(name, tone, theme);
        let bytes = glib::Bytes::from(svg.as_bytes());
        let texture =
            gdk::Texture::from_bytes(&bytes).unwrap_or_else(|_| fallback_transparent_texture());
        cache
            .borrow_mut()
            .insert((name, tone, theme), texture.clone());
        texture
    })
}

pub fn icon_image(name: IconName, tone: IconTone, pixel_size: i32) -> gtk4::Image {
    let tex = load_icon_texture(name, tone);
    let img = gtk4::Image::from_paintable(Some(&tex));
    img.set_pixel_size(pixel_size);

    LIVE_ICONS.with(|list| {
        let mut slots = list.borrow_mut();
        slots.retain(|s| s.image_weak.upgrade().is_some());
        slots.push(LiveIconSlot {
            image_weak: img.downgrade(),
            name: Cell::new(name),
            tone: Cell::new(tone),
        });
    });

    img
}

pub fn set_icon_tone(image: &gtk4::Image, name: IconName, tone: IconTone) {
    let tex = load_icon_texture(name, tone);
    image.set_paintable(Some(&tex));

    LIVE_ICONS.with(|list| {
        let mut slots = list.borrow_mut();
        let mut matched = false;
        slots.retain(|slot| {
            let Some(live_img) = slot.image_weak.upgrade() else {
                return false;
            };
            if &live_img == image {
                slot.name.set(name);
                slot.tone.set(tone);
                matched = true;
            }
            true
        });
        if !matched {
            slots.push(LiveIconSlot {
                image_weak: image.downgrade(),
                name: Cell::new(name),
                tone: Cell::new(tone),
            });
        }
    });
}

pub fn apply_resolved_theme_to_icons(theme: ResolvedTheme) {
    let snapshot: Vec<(gtk4::Image, IconName, IconTone)> = LIVE_ICONS.with(|list| {
        let mut slots = list.borrow_mut();
        let mut out = Vec::with_capacity(slots.len());
        slots.retain(|slot| {
            let Some(img) = slot.image_weak.upgrade() else {
                return false;
            };
            out.push((img, slot.name.get(), slot.tone.get()));
            true
        });
        out
    });

    for (img, name, tone) in snapshot {
        let tex = load_icon_texture_for_theme(name, tone, theme);
        img.set_paintable(Some(&tex));
    }
}
