// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist
//
// This file is part of BANYUX Control Center (org.banyux.ControlCenter).
// Licensed under the GNU General Public License v3.0 or later; see LICENSE.

#![allow(dead_code)]

pub const APP_NAME: &str = "BANYUX Control Center";
pub const APP_ID: &str = "org.banyux.ControlCenter";
pub const DEVELOPER: &str = "Mukutist";
pub const DEVELOPER_DOMAIN: &str = "mukutist.my.id";
pub const SUPPORT_CONTACT: &str = "support@mukutist.my.id";
pub const SECURITY_CONTACT: &str = "security@mukutist.my.id";

fn main() {
    // Entry point stub for project metadata validation prior to Stage 0–1 implementation.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_and_application_metadata_are_consistent() {
        assert_eq!(env!("CARGO_PKG_NAME"), "banyux-control-center");
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.0");
        assert_eq!(env!("CARGO_PKG_LICENSE"), "GPL-3.0-or-later");
        assert_eq!(
            env!("CARGO_PKG_AUTHORS"),
            "Mukutist <banyux-dev@mukutist.my.id>"
        );
        assert_eq!(APP_NAME, "BANYUX Control Center");
        assert_eq!(APP_ID, "org.banyux.ControlCenter");
        assert_eq!(DEVELOPER, "Mukutist");
        assert_eq!(DEVELOPER_DOMAIN, "mukutist.my.id");
    }

    #[test]
    fn license_file_contains_complete_official_gplv3_and_mukutist_copyright() {
        let license = include_str!("../LICENSE");
        let normalized = license.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(normalized.contains("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007"));
        assert!(normalized.contains("END OF TERMS AND CONDITIONS"));
        assert!(normalized.contains("Copyright (C) 2026 Mukutist"));
        assert!(normalized
            .contains("either version 3 of the License, or (at your option) any later version"));
    }

    #[test]
    fn debian_and_desktop_metadata_match_project_identity() {
        let control = include_str!("../packaging/debian/control");
        assert!(control.contains("Package: banyux-control-center"));
        assert!(control.contains("Maintainer: Mukutist <banyux-dev@mukutist.my.id>"));
        assert!(control.contains("Homepage: https://mukutist.my.id"));

        let copyright = include_str!("../packaging/debian/copyright");
        assert!(copyright.contains("Copyright: 2026 Mukutist"));
        assert!(copyright.contains("License: GPL-3.0+"));

        let desktop = include_str!("../packaging/debian/banyux-control-center.desktop");
        assert!(desktop.contains("Name=BANYUX Control Center"));
        assert!(desktop.contains("Icon=org.banyux.ControlCenter"));
        assert!(desktop.contains("StartupWMClass=org.banyux.ControlCenter"));
    }
}
