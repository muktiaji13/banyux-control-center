// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

pub mod components;
pub mod icons;
pub mod pages;
pub mod sidebar;
pub mod theme;
pub mod window;

use crate::ui::icons::IconName;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageId {
    Dashboard,
    DeviceHealth,
    TaskManager,
    StorageAnalyzer,
    NetworkMonitor,
    StartupManager,
    SystemCare,
    BackupRecovery,
    SystemTuner,
    Settings,
}

impl PageId {
    pub const CORE_MODULES: [PageId; 9] = [
        PageId::Dashboard,
        PageId::DeviceHealth,
        PageId::TaskManager,
        PageId::StorageAnalyzer,
        PageId::NetworkMonitor,
        PageId::StartupManager,
        PageId::SystemCare,
        PageId::BackupRecovery,
        PageId::SystemTuner,
    ];

    pub const ALL_NAV: [PageId; 10] = [
        PageId::Dashboard,
        PageId::DeviceHealth,
        PageId::TaskManager,
        PageId::StorageAnalyzer,
        PageId::NetworkMonitor,
        PageId::StartupManager,
        PageId::SystemCare,
        PageId::BackupRecovery,
        PageId::SystemTuner,
        PageId::Settings,
    ];

    pub fn stack_name(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::DeviceHealth => "device-health",
            Self::TaskManager => "task-manager",
            Self::StorageAnalyzer => "storage-analyzer",
            Self::NetworkMonitor => "network-monitor",
            Self::StartupManager => "startup-manager",
            Self::SystemCare => "system-care",
            Self::BackupRecovery => "backup-recovery",
            Self::SystemTuner => "system-tuner",
            Self::Settings => "settings",
        }
    }

    pub fn from_stack_name(name: &str) -> Option<Self> {
        Self::ALL_NAV.into_iter().find(|p| p.stack_name() == name)
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::DeviceHealth => "Device Health",
            Self::TaskManager => "Task Manager",
            Self::StorageAnalyzer => "Storage Analyzer",
            Self::NetworkMonitor => "Network Monitor",
            Self::StartupManager => "Startup Manager",
            Self::SystemCare => "System Care",
            Self::BackupRecovery => "Backup & Recovery",
            Self::SystemTuner => "System Tuner",
            Self::Settings => "Settings",
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Dashboard => IconName::Dashboard,
            Self::DeviceHealth => IconName::MonitorHeart,
            Self::TaskManager => IconName::Memory,
            Self::StorageAnalyzer => IconName::HardDrive,
            Self::NetworkMonitor => IconName::Lan,
            Self::StartupManager => IconName::RocketLaunch,
            Self::SystemCare => IconName::Build,
            Self::BackupRecovery => IconName::Backup,
            Self::SystemTuner => IconName::DeveloperBoard,
            Self::Settings => IconName::Settings,
        }
    }

    pub fn is_core_module(self) -> bool {
        !matches!(self, Self::Settings)
    }
}

pub fn load_css_provider() -> gtk4::CssProvider {
    let provider = gtk4::CssProvider::new();
    #[allow(deprecated)]
    provider.load_from_data(include_str!("../../resources/style.css"));
    provider
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::icons::{render_svg_markup, IconName, IconTone};

    #[test]
    fn page_ids_preserve_core_modules_plus_separate_settings_route() {
        assert_eq!(PageId::CORE_MODULES.len(), 9);
        assert!(PageId::CORE_MODULES.iter().all(|p| p.is_core_module()));
        assert_eq!(PageId::ALL_NAV.len(), 10);
        assert_eq!(PageId::ALL_NAV[9], PageId::Settings);
        assert!(!PageId::Settings.is_core_module());

        for page in PageId::ALL_NAV {
            assert_eq!(PageId::from_stack_name(page.stack_name()), Some(page));
        }
    }

    #[test]
    fn svg_templates_substitute_semantic_hex_colors_cleanly() {
        for icon in IconName::ALL {
            let rendered = render_svg_markup(icon, IconTone::Primary);
            assert!(rendered.contains("<svg"));
            assert!(!rendered.contains("currentColor"));
            assert!(rendered.contains("#38BDF8"));
        }
    }

    #[test]
    fn theme_resolution_and_light_icon_hex_palette_behave_deterministically() {
        use crate::ui::icons::render_svg_markup_for_theme;
        use crate::ui::theme::{
            resolve_theme_from_system_values, resolve_theme_from_system_values_with_hint,
            ResolvedTheme,
        };

        assert_eq!(
            resolve_theme_from_system_values(Some("prefer-dark"), Some("Yaru"), None),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from_system_values_with_hint(
                Some("default"),
                Some("Adwaita"),
                None,
                Some(true)
            ),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from_system_values(Some("prefer-light"), Some("Yaru-dark"), None),
            ResolvedTheme::Light
        );
        assert_eq!(
            resolve_theme_from_system_values(Some("default"), Some("Yaru-dark"), None),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from_system_values(Some("default"), Some("Yaru"), Some("Adwaita:dark")),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from_system_values(Some("default"), Some("Yaru"), None),
            ResolvedTheme::Light
        );
        assert_eq!(
            resolve_theme_from_system_values(None, None, None),
            ResolvedTheme::Dark
        );

        let dark_refresh = render_svg_markup_for_theme(
            IconName::Refresh,
            IconTone::OnSurface,
            ResolvedTheme::Dark,
        );
        let light_refresh = render_svg_markup_for_theme(
            IconName::Refresh,
            IconTone::OnSurface,
            ResolvedTheme::Light,
        );
        assert!(dark_refresh.contains("#F9FAFB"));
        assert!(light_refresh.contains("#0F172A"));
    }
}
