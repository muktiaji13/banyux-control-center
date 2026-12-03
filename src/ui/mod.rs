// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

pub mod components;
pub mod icons;
pub mod pages;
pub mod sidebar;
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
    Settings,
}

impl PageId {
    pub const CORE_MODULES: [PageId; 8] = [
        PageId::Dashboard,
        PageId::DeviceHealth,
        PageId::TaskManager,
        PageId::StorageAnalyzer,
        PageId::NetworkMonitor,
        PageId::StartupManager,
        PageId::SystemCare,
        PageId::BackupRecovery,
    ];

    pub const ALL_NAV: [PageId; 9] = [
        PageId::Dashboard,
        PageId::DeviceHealth,
        PageId::TaskManager,
        PageId::StorageAnalyzer,
        PageId::NetworkMonitor,
        PageId::StartupManager,
        PageId::SystemCare,
        PageId::BackupRecovery,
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
    fn page_ids_preserve_eight_core_modules_plus_separate_settings_route() {
        assert_eq!(PageId::CORE_MODULES.len(), 8);
        assert!(PageId::CORE_MODULES.iter().all(|p| p.is_core_module()));
        assert_eq!(PageId::ALL_NAV.len(), 9);
        assert_eq!(PageId::ALL_NAV[8], PageId::Settings);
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
}
