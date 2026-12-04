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

fn parse_hex_rgb(hex: &str) -> (u8, u8, u8) {
    let raw = hex.strip_prefix('#').unwrap_or(hex);
    if raw.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&raw[0..2], 16),
            u8::from_str_radix(&raw[2..4], 16),
            u8::from_str_radix(&raw[4..6], 16),
        ) {
            return (r, g, b);
        }
    }
    (0x38, 0xBD, 0xF8)
}

pub fn render_fallback_icon_texture(
    name: IconName,
    tone: IconTone,
    theme: ResolvedTheme,
) -> gdk::Texture {
    const SIZE: usize = 24;
    let (r, g, b) = parse_hex_rgb(tone.hex_for_theme(theme));
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let mut put = |x: usize, y: usize, alpha: u8| {
        if x < SIZE && y < SIZE {
            let idx = (y * SIZE + x) * 4;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = rgba[idx + 3].max(alpha);
        }
    };

    // Crisp outer geometric frame (rounded square / circle) + distinct inner motif so icons remain visible even without librsvg
    for y in 3..21 {
        for x in 3..21 {
            let on_border = x == 3 || x == 20 || y == 3 || y == 20;
            let corner = (x == 3 || x == 20) && (y == 3 || y == 20);
            if on_border && !corner {
                put(x, y, 220);
            }
        }
    }

    match name {
        IconName::BanyuxLogo => {
            for y in 6..18 {
                put(7, y, 255);
                put(8, y, 255);
            }
            for x in 8..16 {
                put(x, 6, 255);
                put(x, 11, 255);
                put(x, 17, 255);
            }
            for y in [7, 8, 9, 10, 12, 13, 14, 15, 16] {
                put(16, y, 255);
            }
        }
        IconName::ChevronRight => {
            for i in 0..5 {
                put(9 + i, 7 + i, 255);
                put(10 + i, 7 + i, 255);
                put(9 + i, 16 - i, 255);
                put(10 + i, 16 - i, 255);
            }
        }
        IconName::Warning => {
            for y in 7..14 {
                put(11, y, 255);
                put(12, y, 255);
            }
            for y in 16..18 {
                put(11, y, 255);
                put(12, y, 255);
            }
        }
        IconName::Dashboard => {
            for y in 6..11 {
                for x in 6..11 {
                    put(x, y, 230);
                    put(x + 7, y, 230);
                    put(x, y + 7, 230);
                    put(x + 7, y + 7, 230);
                }
            }
        }
        _ => {
            for y in 8..16 {
                for x in 8..16 {
                    if x == 8 || x == 15 || y == 8 || y == 15 || (x == y) {
                        put(x, y, 240);
                    }
                }
            }
        }
    }

    gdk::MemoryTexture::new(
        SIZE as i32,
        SIZE as i32,
        gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_owned(rgba),
        SIZE * 4,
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
    static SVG_WARN_ONCE: std::sync::Once = std::sync::Once::new();
    TEXTURE_CACHE.with(|cache| {
        if let Some(existing) = cache.borrow().get(&(name, tone, theme)) {
            return existing.clone();
        }
        let svg = render_svg_markup_for_theme(name, tone, theme);
        let bytes = glib::Bytes::from(svg.as_bytes());
        let texture = gdk::Texture::from_bytes(&bytes).unwrap_or_else(|err| {
            SVG_WARN_ONCE.call_once(|| {
                eprintln!(
                    "banyux-control-center: SVG loader unavailable ({err}); using built-in geometric icon fallback (install 'librsvg2-common' for full vector icons)."
                );
            });
            render_fallback_icon_texture(name, tone, theme)
        });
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
