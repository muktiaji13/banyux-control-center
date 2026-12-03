// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::advisories::{AdvisorySeverity, AdvisoryTarget, OverallHealth, SystemAdvisory};
use crate::system::cpu::CpuUsage;
use crate::system::host::HostSummary;
use crate::system::network::NetworkState;
use crate::system::DashboardSnapshot;
use crate::ui::components::metric_card::{
    BarTone, DualRateMetricCard, MetricTagTone, ProgressMetricCard,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, set_icon_tone, IconName, IconTone};
use crate::ui::PageId;
use crate::utils::format::{
    format_bytes_short, format_gib, format_percent, format_rate_bytes_per_sec, format_temp_celsius,
    format_uptime,
};
use gtk4::prelude::*;
use std::rc::Rc;

const STATUS_ICON_CLASSES: [&str; 3] = [
    "status-icon-box-healthy",
    "status-icon-box-warning",
    "status-icon-box-danger",
];

pub struct DashboardPage {
    root: gtk4::Box,
    header: PageHeader,
    status_icon_box: gtk4::CenterBox,
    status_icon: gtk4::Image,
    status_headline: gtk4::Label,
    status_badge: StatusBadge,
    status_summary: gtk4::Label,
    cpu_card: ProgressMetricCard,
    ram_card: ProgressMetricCard,
    storage_card: ProgressMetricCard,
    network_card: DualRateMetricCard,
    alerts_count_label: gtk4::Label,
    alerts_list_box: gtk4::Box,
    rendered_advisories: Option<Vec<SystemAdvisory>>,
    task_manager_subtitle: gtk4::Label,
    on_navigate: Rc<dyn Fn(PageId)>,
}

impl DashboardPage {
    pub fn new(
        host: &HostSummary,
        on_navigate: Rc<dyn Fn(PageId)>,
        on_manual_refresh: Rc<dyn Fn()>,
    ) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 24);
        root.set_margin_top(24);
        root.set_margin_bottom(24);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);

        let refresh_cb = on_manual_refresh.clone();
        let header = PageHeader::new_with_refresh(
            &format!("Welcome back, {}", host.username),
            &format!(
                "System overview for {} • Uptime {}",
                host.hostname,
                format_uptime(host.uptime_secs)
            ),
            move || refresh_cb(),
        );
        root.append(header.widget());

        // Overall System Status Banner
        let banner = gtk4::Box::new(gtk4::Orientation::Horizontal, 16);
        banner.add_css_class("surface-card");
        banner.set_hexpand(true);

        let banner_left = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        banner_left.set_hexpand(true);

        let status_icon_box = gtk4::CenterBox::new();
        status_icon_box.add_css_class("status-icon-box-healthy");
        status_icon_box.set_size_request(40, 40);
        status_icon_box.set_hexpand(false);
        status_icon_box.set_vexpand(false);
        status_icon_box.set_valign(gtk4::Align::Center);
        let status_icon = icon_image(IconName::VerifiedUser, IconTone::OnSuccessContainer, 22);
        status_icon_box.set_center_widget(Some(&status_icon));
        banner_left.append(&status_icon_box);

        let banner_text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        banner_text_col.set_hexpand(true);
        banner_text_col.set_valign(gtk4::Align::Center);

        let banner_title_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let status_headline = gtk4::Label::new(Some("System Healthy"));
        status_headline.add_css_class("title-md");
        status_headline.set_halign(gtk4::Align::Start);
        let status_badge = StatusBadge::new(BadgeTone::Success, true, "All Core Checks Passed");
        banner_title_row.append(&status_headline);
        banner_title_row.append(status_badge.widget());

        let status_summary = gtk4::Label::new(Some(
            "Collecting baseline telemetry for memory, thermals, and root filesystem (/)…",
        ));
        status_summary.add_css_class("body-sm-muted");
        status_summary.set_halign(gtk4::Align::Start);
        status_summary.set_wrap(true);

        banner_text_col.append(&banner_title_row);
        banner_text_col.append(&status_summary);
        banner_left.append(&banner_text_col);
        banner.append(&banner_left);

        let review_btn = gtk4::Button::with_label("Review Advisories");
        review_btn.add_css_class("btn-elevated");
        review_btn.set_valign(gtk4::Align::Center);
        let nav_care = on_navigate.clone();
        review_btn.connect_clicked(move |_| nav_care(PageId::SystemCare));
        banner.append(&review_btn);

        root.append(&banner);

        // 4-Card Responsive Metric Grid
        let metrics_flow = gtk4::FlowBox::new();
        metrics_flow.add_css_class("metrics-grid");
        metrics_flow.set_max_children_per_line(4);
        metrics_flow.set_min_children_per_line(1);
        metrics_flow.set_homogeneous(true);
        metrics_flow.set_column_spacing(16);
        metrics_flow.set_row_spacing(16);
        metrics_flow.set_selection_mode(gtk4::SelectionMode::None);
        metrics_flow.set_hexpand(true);
        metrics_flow.set_vexpand(false);
        metrics_flow.set_valign(gtk4::Align::Start);

        let cpu_card = ProgressMetricCard::new(IconName::Memory, "CPU Usage");
        let ram_card = ProgressMetricCard::new(IconName::DeveloperBoard, "Memory (RAM)");
        let storage_card = ProgressMetricCard::new(IconName::HardDrive, "Root Filesystem (/)");
        let network_card = DualRateMetricCard::new(IconName::Wifi, "Network Activity");

        metrics_flow.insert(cpu_card.widget(), -1);
        metrics_flow.insert(ram_card.widget(), -1);
        metrics_flow.insert(storage_card.widget(), -1);
        metrics_flow.insert(network_card.widget(), -1);
        root.append(&metrics_flow);

        // Lower 7:5 Grid: Recent System Alerts & Quick Access
        let lower_grid = gtk4::Grid::new();
        lower_grid.set_column_homogeneous(true);
        lower_grid.set_column_spacing(16);
        lower_grid.set_row_spacing(16);
        lower_grid.set_hexpand(true);

        let alerts_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        alerts_panel.add_css_class("surface-panel");
        alerts_panel.set_hexpand(true);
        alerts_panel.set_valign(gtk4::Align::Start);

        let alerts_header = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        alerts_header.add_css_class("panel-header");
        let alerts_title = gtk4::Label::new(Some("Recent System Alerts"));
        alerts_title.add_css_class("headline-md");
        alerts_title.set_halign(gtk4::Align::Start);
        alerts_title.set_hexpand(true);
        let alerts_count_label = gtk4::Label::new(Some("0 active"));
        alerts_count_label.add_css_class("label-md-muted");
        alerts_count_label.add_css_class("tabular-nums");
        alerts_header.append(&alerts_title);
        alerts_header.append(&alerts_count_label);

        let alerts_list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        alerts_panel.append(&alerts_header);
        alerts_panel.append(&alerts_list_box);

        let quick_col = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        quick_col.set_hexpand(true);
        quick_col.set_valign(gtk4::Align::Start);

        let quick_heading = gtk4::Label::new(Some("Quick Access"));
        quick_heading.add_css_class("headline-md");
        quick_heading.set_halign(gtk4::Align::Start);
        quick_col.append(&quick_heading);

        let quick_cards = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        let (dev_card, _) = build_quick_access_card(
            IconName::MonitorHeart,
            "Device Health",
            "Inspect hardware sensors & diagnostics",
            PageId::DeviceHealth,
            &on_navigate,
        );
        let (tm_card, task_manager_subtitle) = build_quick_access_card(
            IconName::Memory,
            "Task Manager",
            "Inspect or end running processes",
            PageId::TaskManager,
            &on_navigate,
        );
        let (backup_card, _) = build_quick_access_card(
            IconName::Backup,
            "Backup & Recovery",
            "Configure system snapshots & restore points",
            PageId::BackupRecovery,
            &on_navigate,
        );

        quick_cards.append(&dev_card);
        quick_cards.append(&tm_card);
        quick_cards.append(&backup_card);
        quick_col.append(&quick_cards);

        lower_grid.attach(&alerts_panel, 0, 0, 7, 1);
        lower_grid.attach(&quick_col, 7, 0, 5, 1);
        root.append(&lower_grid);

        Self {
            root,
            header,
            status_icon_box,
            status_icon,
            status_headline,
            status_badge,
            status_summary,
            cpu_card,
            ram_card,
            storage_card,
            network_card,
            alerts_count_label,
            alerts_list_box,
            rendered_advisories: None,
            task_manager_subtitle,
            on_navigate,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn apply_snapshot(&mut self, snap: &DashboardSnapshot) {
        self.header.set_subtitle(&format!(
            "System overview for {} • Uptime {}",
            snap.host.hostname,
            format_uptime(snap.host.uptime_secs)
        ));
        self.header.set_sampled_time(&snap.sampled_time_hms);

        self.update_status_banner(snap);
        self.update_cpu_card(snap);
        self.update_memory_card(snap);
        self.update_storage_card(snap);
        self.update_network_card(snap);
        self.update_alerts_panel(&snap.advisories);

        let tm_sub = match snap.kernel_tasks {
            Some(tasks) => format!("{tasks} active tasks • Inspect or end processes"),
            None => "Inspect or end running processes".to_string(),
        };
        self.task_manager_subtitle.set_text(&tm_sub);
    }

    fn update_status_banner(&self, snap: &DashboardSnapshot) {
        for cls in STATUS_ICON_CLASSES {
            self.status_icon_box.remove_css_class(cls);
        }
        match snap.overall.health {
            OverallHealth::Healthy => {
                self.status_icon_box
                    .add_css_class("status-icon-box-healthy");
                set_icon_tone(
                    &self.status_icon,
                    IconName::VerifiedUser,
                    IconTone::OnSuccessContainer,
                );
                self.status_badge
                    .set_state(BadgeTone::Success, &snap.overall.badge_text);
            }
            OverallHealth::Attention => {
                self.status_icon_box
                    .add_css_class("status-icon-box-warning");
                set_icon_tone(&self.status_icon, IconName::Warning, IconTone::Warning);
                self.status_badge
                    .set_state(BadgeTone::Warning, &snap.overall.badge_text);
            }
            OverallHealth::Critical => {
                self.status_icon_box.add_css_class("status-icon-box-danger");
                set_icon_tone(&self.status_icon, IconName::Warning, IconTone::Danger);
                self.status_badge
                    .set_state(BadgeTone::Danger, &snap.overall.badge_text);
            }
        }

        self.status_headline.set_text(snap.overall.headline);
        self.status_summary.set_text(&snap.overall.summary);
    }

    fn update_cpu_card(&self, snap: &DashboardSnapshot) {
        match snap.cpu.temperature_celsius {
            Some(temp) => {
                let tone = if temp >= 90.0 {
                    MetricTagTone::Danger
                } else if temp >= 80.0 {
                    MetricTagTone::Warning
                } else {
                    MetricTagTone::Success
                };
                self.cpu_card.set_tag(&format_temp_celsius(temp), tone);
            }
            None => {
                self.cpu_card.set_tag("Unavailable", MetricTagTone::Muted);
            }
        }

        match snap.cpu.usage {
            CpuUsage::Calibrating => {
                self.cpu_card.set_primary_value("Measuring…");
                self.cpu_card.set_progress(0.0, BarTone::Normal);
            }
            CpuUsage::Ready(pct) => {
                let bar_tone = if pct >= 90.0 {
                    BarTone::Danger
                } else if pct >= 80.0 {
                    BarTone::Warning
                } else {
                    BarTone::Normal
                };
                self.cpu_card.set_primary_value(&format_percent(pct));
                self.cpu_card.set_progress((pct / 100.0) as f64, bar_tone);
            }
        }

        self.cpu_card
            .set_secondary_label(&format!("{} cores active", snap.cpu.logical_cores));
    }

    fn update_memory_card(&self, snap: &DashboardSnapshot) {
        self.ram_card
            .set_tag(&format_gib(snap.memory.total_bytes), MetricTagTone::Muted);
        self.ram_card
            .set_primary_value(&format_gib(snap.memory.used_bytes));
        self.ram_card
            .set_secondary_label(&format_percent(snap.memory.usage_percent));

        let tone = if snap.memory.usage_percent >= 92.0 {
            BarTone::Danger
        } else if snap.memory.usage_percent >= 85.0 {
            BarTone::Warning
        } else {
            BarTone::Normal
        };
        self.ram_card
            .set_progress((snap.memory.usage_percent / 100.0) as f64, tone);
    }

    fn update_storage_card(&self, snap: &DashboardSnapshot) {
        match &snap.root_storage {
            Some(root) => {
                self.storage_card
                    .set_tag(&format_gib(root.total_bytes), MetricTagTone::Muted);
                self.storage_card
                    .set_primary_value(&format_gib(root.used_bytes));
                self.storage_card.set_secondary_label(&format!(
                    "{} • {}",
                    format_percent(root.usage_percent),
                    root.fs_type
                ));
                self.storage_card.widget().set_tooltip_text(Some(&format!(
                    "Root filesystem (/) on {} • {} available",
                    root.short_device(),
                    format_bytes_short(root.avail_bytes)
                )));

                let tone = if root.usage_percent >= 95.0 {
                    BarTone::Danger
                } else if root.usage_percent >= 85.0 {
                    BarTone::Warning
                } else {
                    BarTone::Normal
                };
                self.storage_card
                    .set_progress((root.usage_percent / 100.0) as f64, tone);
            }
            None => {
                self.storage_card
                    .set_tag("Unavailable", MetricTagTone::Muted);
                self.storage_card.set_primary_value("Unavailable");
                self.storage_card.set_secondary_label("/");
                self.storage_card.set_progress(0.0, BarTone::Normal);
            }
        }
    }

    fn update_network_card(&self, snap: &DashboardSnapshot) {
        match &snap.network {
            NetworkState::Offline => {
                self.network_card
                    .set_network_display("Offline", MetricTagTone::Muted, "—", "—");
            }
            NetworkState::Calibrating { interface } => {
                self.network_card.set_network_display(
                    interface,
                    MetricTagTone::Success,
                    "Measuring…",
                    "Measuring…",
                );
            }
            NetworkState::Active {
                interface,
                rx_bytes_per_sec,
                tx_bytes_per_sec,
            } => {
                self.network_card.set_network_display(
                    interface,
                    MetricTagTone::Success,
                    &format_rate_bytes_per_sec(*rx_bytes_per_sec),
                    &format_rate_bytes_per_sec(*tx_bytes_per_sec),
                );
            }
        }
    }

    fn update_alerts_panel(&mut self, advisories: &[SystemAdvisory]) {
        self.alerts_count_label
            .set_text(&format!("{} active", advisories.len()));

        if self.rendered_advisories.as_deref() == Some(advisories) {
            return;
        }
        self.rendered_advisories = Some(advisories.to_vec());

        while let Some(child) = self.alerts_list_box.first_child() {
            self.alerts_list_box.remove(&child);
        }

        if advisories.is_empty() {
            let empty_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            empty_row.add_css_class("alert-row-last");
            let icon = icon_image(IconName::VerifiedUser, IconTone::OnSuccessContainer, 20);
            icon.set_valign(gtk4::Align::Start);
            empty_row.append(&icon);

            let text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            let title = gtk4::Label::new(Some("No active system alerts"));
            title.add_css_class("title-sm");
            title.set_halign(gtk4::Align::Start);
            let desc = gtk4::Label::new(Some(
                "Monitored memory, thermals, and root filesystem (/) are within normal operating limits.",
            ));
            desc.add_css_class("body-sm-muted");
            desc.set_halign(gtk4::Align::Start);
            desc.set_wrap(true);

            text_col.append(&title);
            text_col.append(&desc);
            empty_row.append(&text_col);
            self.alerts_list_box.append(&empty_row);
            return;
        }

        let visible: Vec<&SystemAdvisory> = advisories.iter().take(5).collect();
        let last_idx = visible.len().saturating_sub(1);

        for (idx, adv) in visible.into_iter().enumerate() {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class(if idx == last_idx {
                "alert-row-last"
            } else {
                "alert-row"
            });

            let (ic_name, ic_tone, badge_tone, badge_label) = match adv.severity {
                AdvisorySeverity::InfoUpdate => (
                    IconName::Update,
                    IconTone::Primary,
                    BadgeTone::Info,
                    "Update",
                ),
                AdvisorySeverity::Advisory => (
                    IconName::Warning,
                    IconTone::Warning,
                    BadgeTone::Warning,
                    "Advisory",
                ),
                AdvisorySeverity::Warning => (
                    IconName::Warning,
                    IconTone::Warning,
                    BadgeTone::Warning,
                    "Warning",
                ),
                AdvisorySeverity::Critical => (
                    IconName::Warning,
                    IconTone::Danger,
                    BadgeTone::Danger,
                    "Critical",
                ),
            };

            let icon = icon_image(ic_name, ic_tone, 20);
            icon.set_valign(gtk4::Align::Start);
            icon.set_margin_top(2);
            row.append(&icon);

            let body_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            body_col.set_hexpand(true);

            let top_line = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let title_lbl = gtk4::Label::new(Some(&adv.title));
            title_lbl.add_css_class("title-sm");
            title_lbl.set_halign(gtk4::Align::Start);
            title_lbl.set_wrap(true);
            let badge = StatusBadge::new(badge_tone, false, badge_label);
            top_line.append(&title_lbl);
            top_line.append(badge.widget());

            let desc_lbl = gtk4::Label::new(Some(&adv.description));
            desc_lbl.add_css_class("body-sm-muted");
            desc_lbl.set_halign(gtk4::Align::Start);
            desc_lbl.set_wrap(true);

            body_col.append(&top_line);
            body_col.append(&desc_lbl);
            row.append(&body_col);

            let action_btn = gtk4::Button::with_label(adv.action_label);
            action_btn.add_css_class("btn-link-action");
            action_btn.set_valign(gtk4::Align::Start);
            let target_page = map_advisory_target(adv.target);
            let nav_cb = self.on_navigate.clone();
            action_btn.connect_clicked(move |_| nav_cb(target_page));
            row.append(&action_btn);

            self.alerts_list_box.append(&row);
        }
    }
}

fn map_advisory_target(target: AdvisoryTarget) -> PageId {
    match target {
        AdvisoryTarget::DeviceHealth => PageId::DeviceHealth,
        AdvisoryTarget::TaskManager => PageId::TaskManager,
        AdvisoryTarget::StorageAnalyzer => PageId::StorageAnalyzer,
        AdvisoryTarget::SystemCare => PageId::SystemCare,
    }
}

fn build_quick_access_card(
    icon: IconName,
    title: &str,
    initial_subtitle: &str,
    target: PageId,
    on_navigate: &Rc<dyn Fn(PageId)>,
) -> (gtk4::Button, gtk4::Label) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);

    let icon_box = gtk4::CenterBox::new();
    icon_box.add_css_class("icon-box-primary");
    icon_box.set_size_request(36, 36);
    icon_box.set_hexpand(false);
    icon_box.set_vexpand(false);
    icon_box.set_valign(gtk4::Align::Center);
    let img = icon_image(icon, IconTone::OnPrimaryContainer, 18);
    icon_box.set_center_widget(Some(&img));
    row.append(&icon_box);

    let text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    text_col.set_hexpand(true);
    text_col.set_valign(gtk4::Align::Center);

    let title_lbl = gtk4::Label::new(Some(title));
    title_lbl.add_css_class("title-sm");
    title_lbl.set_halign(gtk4::Align::Start);

    let subtitle_lbl = gtk4::Label::new(Some(initial_subtitle));
    subtitle_lbl.add_css_class("body-sm-muted");
    subtitle_lbl.add_css_class("tabular-nums");
    subtitle_lbl.set_halign(gtk4::Align::Start);
    subtitle_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    text_col.append(&title_lbl);
    text_col.append(&subtitle_lbl);
    row.append(&text_col);

    let chevron = icon_image(IconName::ChevronRight, IconTone::Muted, 18);
    chevron.set_valign(gtk4::Align::Center);
    row.append(&chevron);

    let button = gtk4::Button::new();
    button.add_css_class("quick-access-card");
    button.set_child(Some(&row));

    let nav = on_navigate.clone();
    button.connect_clicked(move |_| nav(target));

    (button, subtitle_lbl)
}
