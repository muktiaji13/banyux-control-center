// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use gtk4::gdk;
use gtk4::glib;
use std::cell::RefCell;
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
        match self {
            Self::Primary => "#38BDF8",
            Self::Muted => "#9CA3AF",
            Self::OnSurface => "#F9FAFB",
            Self::OnPrimaryContainer => "#C4E7FF",
            Self::OnSuccessContainer => "#6BFF8F",
            Self::Warning => "#F59E0B",
            Self::Danger => "#EF4444",
        }
    }
}

pub fn render_svg_markup(name: IconName, tone: IconTone) -> String {
    name.raw_svg().replace("currentColor", tone.hex())
}

thread_local! {
    static TEXTURE_CACHE: RefCell<HashMap<(IconName, IconTone), gdk::Texture>> =
        RefCell::new(HashMap::new());
}

pub fn load_icon_texture(name: IconName, tone: IconTone) -> gdk::Texture {
    TEXTURE_CACHE.with(|cache| {
        if let Some(existing) = cache.borrow().get(&(name, tone)) {
            return existing.clone();
        }
        let svg = render_svg_markup(name, tone);
        let bytes = glib::Bytes::from(svg.as_bytes());
        let texture = gdk::Texture::from_bytes(&bytes)
            .unwrap_or_else(|e| panic!("embedded SVG {:?} failed to decode: {e}", name));
        cache.borrow_mut().insert((name, tone), texture.clone());
        texture
    })
}

pub fn icon_image(name: IconName, tone: IconTone, pixel_size: i32) -> gtk4::Image {
    let tex = load_icon_texture(name, tone);
    let img = gtk4::Image::from_paintable(Some(&tex));
    img.set_pixel_size(pixel_size);
    img
}

pub fn set_icon_tone(image: &gtk4::Image, name: IconName, tone: IconTone) {
    let tex = load_icon_texture(name, tone);
    image.set_paintable(Some(&tex));
}
