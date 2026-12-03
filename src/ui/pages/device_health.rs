// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::cpu::CpuUsage;
use crate::system::health::HealthStatus;
use crate::system::host::HostSummary;
use crate::system::DeviceHealthSnapshot;
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, set_icon_tone, IconName, IconTone};
use crate::utils::format::{
    format_bytes_short, format_gib, format_percent, format_temp_celsius, format_uptime,
};
use gtk4::prelude::*;
use std::rc::Rc;

const SUMMARY_ICON_CLASSES: [&str; 4] = [
    "status-icon-box-healthy",
    "status-icon-box-warning",
    "status-icon-box-danger",
    "status-icon-box-muted",
];

const VALUE_TONE_CLASSES: [&str; 4] = ["tone-success", "tone-warning", "tone-danger", "tone-muted"];

pub struct DeviceHealthPage {
    root: gtk4::Box,
    header: PageHeader,
    summary_icon_box: gtk4::CenterBox,
    summary_icon: gtk4::Image,
    summary_headline: gtk4::Label,
    summary_badge: StatusBadge,
    summary_description: gtk4::Label,
    pill_thermal_val: gtk4::Label,
    pill_memory_val: gtk4::Label,
    pill_storage_val: gtk4::Label,
    cpu_badge: StatusBadge,
    cpu_model_val: gtk4::Label,
    cpu_cores_val: gtk4::Label,
    cpu_usage_val: gtk4::Label,
    cpu_temp_val: gtk4::Label,
    cpu_sensor_val: gtk4::Label,
    cpu_bar: gtk4::ProgressBar,
    mem_badge: StatusBadge,
    mem_total_val: gtk4::Label,
    mem_used_val: gtk4::Label,
    mem_avail_val: gtk4::Label,
    mem_pct_val: gtk4::Label,
    mem_swap_val: gtk4::Label,
    mem_bar: gtk4::ProgressBar,
    storage_badge: StatusBadge,
    storage_fs_val: gtk4::Label,
    storage_total_val: gtk4::Label,
    storage_used_val: gtk4::Label,
    storage_avail_val: gtk4::Label,
    storage_smart_val: gtk4::Label,
    storage_bar: gtk4::ProgressBar,
    sys_hostname_val: gtk4::Label,
    sys_os_val: gtk4::Label,
    sys_kernel_val: gtk4::Label,
    sys_arch_val: gtk4::Label,
    sys_uptime_val: gtk4::Label,
}

impl DeviceHealthPage {
    pub fn new(host: &HostSummary, on_manual_refresh: Rc<dyn Fn()>) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 20);
        root.set_margin_top(20);
        root.set_margin_bottom(20);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);

        let refresh_cb = on_manual_refresh;
        let header = PageHeader::new_with_refresh(
            "Device Health",
            "Hardware specifications, thermal sensors, memory & swap, and root filesystem (/) health",
            move || refresh_cb(),
        );
        root.append(header.widget());

        // Top Health Summary Banner + 3-Sensor Strip
        let summary_card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        summary_card.add_css_class("surface-card");
        summary_card.set_hexpand(true);

        let top_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let summary_icon_box = gtk4::CenterBox::new();
        summary_icon_box.add_css_class("status-icon-box-healthy");
        summary_icon_box.set_size_request(40, 40);
        summary_icon_box.set_hexpand(false);
        summary_icon_box.set_vexpand(false);
        summary_icon_box.set_valign(gtk4::Align::Center);
        let summary_icon = icon_image(IconName::VerifiedUser, IconTone::OnSuccessContainer, 22);
        summary_icon_box.set_center_widget(Some(&summary_icon));
        top_row.append(&summary_icon_box);

        let summary_text_col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        summary_text_col.set_hexpand(true);
        summary_text_col.set_valign(gtk4::Align::Center);

        let headline_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let summary_headline = gtk4::Label::new(Some("Device Status: Healthy"));
        summary_headline.add_css_class("title-md");
        summary_headline.set_halign(gtk4::Align::Start);
        headline_row.append(&summary_headline);

        let summary_description = gtk4::Label::new(Some(
            "Evaluating readable processor, memory, and root filesystem (/) telemetry…",
        ));
        summary_description.add_css_class("body-sm-muted");
        summary_description.set_halign(gtk4::Align::Start);
        summary_description.set_wrap(true);

        summary_text_col.append(&headline_row);
        summary_text_col.append(&summary_description);
        top_row.append(&summary_text_col);

        let summary_badge = StatusBadge::new(BadgeTone::Success, true, "Healthy");
        top_row.append(summary_badge.widget());
        summary_card.append(&top_row);

        let strip_grid = gtk4::Grid::new();
        strip_grid.add_css_class("health-strip-divider");
        strip_grid.set_column_homogeneous(true);
        strip_grid.set_column_spacing(12);
        strip_grid.set_row_spacing(8);
        strip_grid.set_hexpand(true);

        let (pill_thermal, pill_thermal_val) =
            build_inset_pill("CPU Thermal Sensor", "Unavailable");
        let (pill_mem, pill_memory_val) = build_inset_pill("Memory & Swap", "Measuring…");
        let (pill_stor, pill_storage_val) = build_inset_pill("Root Filesystem (/)", "Measuring…");

        strip_grid.attach(&pill_thermal, 0, 0, 1, 1);
        strip_grid.attach(&pill_mem, 1, 0, 1, 1);
        strip_grid.attach(&pill_stor, 2, 0, 1, 1);
        summary_card.append(&strip_grid);
        root.append(&summary_card);

        // 2x2 Hardware Subsystem Cards Grid
        let sub_flow = gtk4::FlowBox::new();
        sub_flow.add_css_class("metrics-grid");
        sub_flow.set_max_children_per_line(2);
        sub_flow.set_min_children_per_line(1);
        sub_flow.set_homogeneous(true);
        sub_flow.set_column_spacing(16);
        sub_flow.set_row_spacing(16);
        sub_flow.set_selection_mode(gtk4::SelectionMode::None);
        sub_flow.set_hexpand(true);
        sub_flow.set_vexpand(false);
        sub_flow.set_valign(gtk4::Align::Start);

        // 1. Processor (CPU)
        let (cpu_card, cpu_badge, mut cpu_vals, cpu_bar) = build_subsystem_card(
            IconName::Memory,
            "Processor (CPU)",
            BadgeTone::Success,
            "Healthy",
            &[
                ("Model", false),
                ("Logical CPUs", true),
                ("CPU Usage", true),
                ("CPU Temperature", true),
                ("Thermal Sensor", true),
            ],
            true,
        );
        let cpu_sensor_val = cpu_vals.pop().unwrap();
        let cpu_temp_val = cpu_vals.pop().unwrap();
        let cpu_usage_val = cpu_vals.pop().unwrap();
        let cpu_cores_val = cpu_vals.pop().unwrap();
        let cpu_model_val = cpu_vals.pop().unwrap();
        let cpu_bar = cpu_bar.unwrap();

        // 2. Memory (RAM & Swap)
        let (mem_card, mem_badge, mut mem_vals, mem_bar) = build_subsystem_card(
            IconName::DeveloperBoard,
            "Memory (RAM & Swap)",
            BadgeTone::Success,
            "Healthy",
            &[
                ("Total RAM", true),
                ("Used RAM", true),
                ("Available RAM", true),
                ("RAM Usage", true),
                ("Swap (Used / Total)", true),
            ],
            true,
        );
        let mem_swap_val = mem_vals.pop().unwrap();
        let mem_pct_val = mem_vals.pop().unwrap();
        let mem_avail_val = mem_vals.pop().unwrap();
        let mem_used_val = mem_vals.pop().unwrap();
        let mem_total_val = mem_vals.pop().unwrap();
        let mem_bar = mem_bar.unwrap();

        // 3. Storage Health (Root /)
        let (storage_card, storage_badge, mut stor_vals, storage_bar) = build_subsystem_card(
            IconName::HardDrive,
            "Storage Health (Root /)",
            BadgeTone::Success,
            "Healthy",
            &[
                ("Root Filesystem", true),
                ("Total Capacity", true),
                ("Used Capacity", true),
                ("Available Capacity", true),
                ("SMART Health", true),
            ],
            true,
        );
        let storage_smart_val = stor_vals.pop().unwrap();
        let storage_avail_val = stor_vals.pop().unwrap();
        let storage_used_val = stor_vals.pop().unwrap();
        let storage_total_val = stor_vals.pop().unwrap();
        let storage_fs_val = stor_vals.pop().unwrap();
        let storage_bar = storage_bar.unwrap();

        // 4. System Information
        let (sys_card, _sys_badge, mut sys_vals, _) = build_subsystem_card(
            IconName::MonitorHeart,
            "System Information",
            BadgeTone::Info,
            "Active",
            &[
                ("Hostname", true),
                ("Operating System", false),
                ("Kernel Version", true),
                ("CPU Architecture", true),
                ("System Uptime", true),
            ],
            false,
        );
        let sys_uptime_val = sys_vals.pop().unwrap();
        let sys_arch_val = sys_vals.pop().unwrap();
        let sys_kernel_val = sys_vals.pop().unwrap();
        let sys_os_val = sys_vals.pop().unwrap();
        let sys_hostname_val = sys_vals.pop().unwrap();

        sys_hostname_val.set_text(&host.hostname);
        sys_os_val.set_text(&host.os_pretty_name);
        sys_kernel_val.set_text(&format!("Linux {}", host.kernel_release));
        sys_arch_val.set_text(&host.cpu_arch);
        sys_uptime_val.set_text(&format_uptime(host.uptime_secs));

        sub_flow.insert(&cpu_card, -1);
        sub_flow.insert(&mem_card, -1);
        sub_flow.insert(&storage_card, -1);
        sub_flow.insert(&sys_card, -1);
        root.append(&sub_flow);

        Self {
            root,
            header,
            summary_icon_box,
            summary_icon,
            summary_headline,
            summary_badge,
            summary_description,
            pill_thermal_val,
            pill_memory_val,
            pill_storage_val,
            cpu_badge,
            cpu_model_val,
            cpu_cores_val,
            cpu_usage_val,
            cpu_temp_val,
            cpu_sensor_val,
            cpu_bar,
            mem_badge,
            mem_total_val,
            mem_used_val,
            mem_avail_val,
            mem_pct_val,
            mem_swap_val,
            mem_bar,
            storage_badge,
            storage_fs_val,
            storage_total_val,
            storage_used_val,
            storage_avail_val,
            storage_smart_val,
            storage_bar,
            sys_hostname_val,
            sys_os_val,
            sys_kernel_val,
            sys_arch_val,
            sys_uptime_val,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn headline_text(&self) -> String {
        self.summary_headline.text().to_string()
    }

    pub fn apply_snapshot(&self, snap: &DeviceHealthSnapshot) {
        self.header.set_sampled_time(&snap.sampled_time_hms);
        self.update_summary_banner(snap);
        self.update_cpu_section(snap);
        self.update_memory_section(snap);
        self.update_storage_section(snap);

        self.sys_hostname_val.set_text(&snap.host.hostname);
        self.sys_os_val.set_text(&snap.host.os_pretty_name);
        self.sys_kernel_val
            .set_text(&format!("Linux {}", snap.host.kernel_release));
        self.sys_arch_val.set_text(&snap.host.cpu_arch);
        self.sys_uptime_val
            .set_text(&format_uptime(snap.host.uptime_secs));
    }

    fn update_summary_banner(&self, snap: &DeviceHealthSnapshot) {
        for cls in SUMMARY_ICON_CLASSES {
            self.summary_icon_box.remove_css_class(cls);
        }

        let (box_cls, icon_name, icon_tone, badge_tone) = match snap.report.overall_status {
            HealthStatus::Healthy => (
                "status-icon-box-healthy",
                IconName::VerifiedUser,
                IconTone::OnSuccessContainer,
                BadgeTone::Success,
            ),
            HealthStatus::AttentionNeeded => (
                "status-icon-box-warning",
                IconName::Warning,
                IconTone::Warning,
                BadgeTone::Warning,
            ),
            HealthStatus::Critical => (
                "status-icon-box-danger",
                IconName::Warning,
                IconTone::Danger,
                BadgeTone::Danger,
            ),
            HealthStatus::Unavailable => (
                "status-icon-box-muted",
                IconName::MonitorHeart,
                IconTone::Muted,
                BadgeTone::Muted,
            ),
        };

        self.summary_icon_box.add_css_class(box_cls);
        set_icon_tone(&self.summary_icon, icon_name, icon_tone);
        self.summary_headline.set_text(snap.report.headline);
        self.summary_badge
            .set_state(badge_tone, snap.report.badge_text);
        self.summary_description.set_text(&snap.report.summary);

        // Pill 1: CPU Thermal Sensor
        match snap.cpu.temperature_celsius {
            Some(t) => set_label_with_status_tone(
                &self.pill_thermal_val,
                &format!(
                    "{} • {}",
                    format_temp_celsius(t),
                    snap.report.thermal_sensor_status.label()
                ),
                Some(snap.report.thermal_sensor_status),
            ),
            None => set_label_with_status_tone(
                &self.pill_thermal_val,
                "Unavailable",
                Some(HealthStatus::Unavailable),
            ),
        }

        // Pill 2: Memory & Swap
        if snap.memory.total_bytes > 0 {
            set_label_with_status_tone(
                &self.pill_memory_val,
                &format!(
                    "{} RAM • {}",
                    format_percent(snap.memory.usage_percent),
                    snap.report.memory_status.label()
                ),
                Some(snap.report.memory_status),
            );
        } else {
            set_label_with_status_tone(
                &self.pill_memory_val,
                "Unavailable",
                Some(HealthStatus::Unavailable),
            );
        }

        // Pill 3: Root Filesystem (/)
        match &snap.root_storage {
            Some(root) => set_label_with_status_tone(
                &self.pill_storage_val,
                &format!(
                    "{} used • {}",
                    format_percent(root.usage_percent),
                    snap.report.storage_status.label()
                ),
                Some(snap.report.storage_status),
            ),
            None => set_label_with_status_tone(
                &self.pill_storage_val,
                "Unavailable",
                Some(HealthStatus::Unavailable),
            ),
        }
    }

    fn update_cpu_section(&self, snap: &DeviceHealthSnapshot) {
        self.cpu_badge.set_state(
            status_to_badge_tone(snap.report.cpu_status),
            snap.report.cpu_status.label(),
        );

        match &snap.cpu.model_name {
            Some(model) => {
                set_label_with_status_tone(&self.cpu_model_val, model, None);
                self.cpu_model_val.set_tooltip_text(Some(model));
            }
            None => {
                set_label_with_status_tone(
                    &self.cpu_model_val,
                    "Unavailable",
                    Some(HealthStatus::Unavailable),
                );
                self.cpu_model_val.set_tooltip_text(None);
            }
        }

        self.cpu_cores_val
            .set_text(&format!("{} logical", snap.cpu.logical_cores));

        match snap.cpu.usage {
            CpuUsage::Calibrating => {
                set_label_with_status_tone(
                    &self.cpu_usage_val,
                    "Measuring…",
                    Some(HealthStatus::Unavailable),
                );
                set_bar_state(&self.cpu_bar, 0.0, HealthStatus::Healthy);
            }
            CpuUsage::Ready(pct) => {
                set_label_with_status_tone(
                    &self.cpu_usage_val,
                    &format_percent(pct),
                    elevated_only_tone(snap.report.cpu_load_status),
                );
                set_bar_state(
                    &self.cpu_bar,
                    (pct / 100.0) as f64,
                    snap.report.cpu_load_status,
                );
            }
        }

        match snap.cpu.temperature_celsius {
            Some(t) => set_label_with_status_tone(
                &self.cpu_temp_val,
                &format_temp_celsius(t),
                Some(snap.report.thermal_sensor_status),
            ),
            None => set_label_with_status_tone(
                &self.cpu_temp_val,
                "Unavailable",
                Some(HealthStatus::Unavailable),
            ),
        }

        set_label_with_status_tone(
            &self.cpu_sensor_val,
            snap.report.thermal_sensor_status.label(),
            Some(snap.report.thermal_sensor_status),
        );
    }

    fn update_memory_section(&self, snap: &DeviceHealthSnapshot) {
        self.mem_badge.set_state(
            status_to_badge_tone(snap.report.memory_status),
            snap.report.memory_status.label(),
        );

        if snap.memory.total_bytes == 0 {
            for lbl in [
                &self.mem_total_val,
                &self.mem_used_val,
                &self.mem_avail_val,
                &self.mem_pct_val,
                &self.mem_swap_val,
            ] {
                set_label_with_status_tone(lbl, "Unavailable", Some(HealthStatus::Unavailable));
            }
            set_bar_state(&self.mem_bar, 0.0, HealthStatus::Unavailable);
            return;
        }

        set_label_with_status_tone(
            &self.mem_total_val,
            &format_gib(snap.memory.total_bytes),
            None,
        );
        set_label_with_status_tone(
            &self.mem_used_val,
            &format_gib(snap.memory.used_bytes),
            None,
        );
        set_label_with_status_tone(
            &self.mem_avail_val,
            &format_gib(snap.memory.available_bytes),
            None,
        );
        set_label_with_status_tone(
            &self.mem_pct_val,
            &format_percent(snap.memory.usage_percent),
            Some(snap.report.ram_status),
        );

        match snap.memory.swap_usage_percent {
            Some(swap_pct) => set_label_with_status_tone(
                &self.mem_swap_val,
                &format!(
                    "{} / {} ({})",
                    format_bytes_short(snap.memory.swap_used_bytes),
                    format_bytes_short(snap.memory.swap_total_bytes),
                    format_percent(swap_pct)
                ),
                elevated_only_tone(snap.report.swap_status),
            ),
            None => set_label_with_status_tone(
                &self.mem_swap_val,
                "Unavailable (Not configured)",
                Some(HealthStatus::Unavailable),
            ),
        }

        set_bar_state(
            &self.mem_bar,
            (snap.memory.usage_percent / 100.0) as f64,
            snap.report.ram_status,
        );
    }

    fn update_storage_section(&self, snap: &DeviceHealthSnapshot) {
        self.storage_badge.set_state(
            status_to_badge_tone(snap.report.storage_status),
            snap.report.storage_status.label(),
        );

        set_label_with_status_tone(
            &self.storage_smart_val,
            snap.report.smart_state.label(),
            Some(HealthStatus::Unavailable),
        );

        match &snap.root_storage {
            Some(root) => {
                let fs_desc = format!("/ ({} • {})", root.fs_type, root.short_device());
                set_label_with_status_tone(&self.storage_fs_val, &fs_desc, None);
                self.storage_fs_val.set_tooltip_text(Some(&root.device));
                set_label_with_status_tone(
                    &self.storage_total_val,
                    &format_gib(root.total_bytes),
                    None,
                );
                set_label_with_status_tone(
                    &self.storage_used_val,
                    &format!(
                        "{} ({})",
                        format_gib(root.used_bytes),
                        format_percent(root.usage_percent)
                    ),
                    Some(snap.report.storage_status),
                );
                set_label_with_status_tone(
                    &self.storage_avail_val,
                    &format_gib(root.avail_bytes),
                    None,
                );
                set_bar_state(
                    &self.storage_bar,
                    (root.usage_percent / 100.0) as f64,
                    snap.report.storage_status,
                );
            }
            None => {
                for lbl in [
                    &self.storage_fs_val,
                    &self.storage_total_val,
                    &self.storage_used_val,
                    &self.storage_avail_val,
                ] {
                    set_label_with_status_tone(lbl, "Unavailable", Some(HealthStatus::Unavailable));
                }
                self.storage_fs_val.set_tooltip_text(None);
                set_bar_state(&self.storage_bar, 0.0, HealthStatus::Unavailable);
            }
        }
    }
}

fn status_to_badge_tone(status: HealthStatus) -> BadgeTone {
    match status {
        HealthStatus::Healthy => BadgeTone::Success,
        HealthStatus::AttentionNeeded => BadgeTone::Warning,
        HealthStatus::Critical => BadgeTone::Danger,
        HealthStatus::Unavailable => BadgeTone::Muted,
    }
}

fn elevated_only_tone(status: HealthStatus) -> Option<HealthStatus> {
    match status {
        HealthStatus::AttentionNeeded | HealthStatus::Critical | HealthStatus::Unavailable => {
            Some(status)
        }
        HealthStatus::Healthy => None,
    }
}

fn set_label_with_status_tone(label: &gtk4::Label, text: &str, status_tone: Option<HealthStatus>) {
    for cls in VALUE_TONE_CLASSES {
        label.remove_css_class(cls);
    }
    if let Some(st) = status_tone {
        let cls = match st {
            HealthStatus::Healthy => "tone-success",
            HealthStatus::AttentionNeeded => "tone-warning",
            HealthStatus::Critical => "tone-danger",
            HealthStatus::Unavailable => "tone-muted",
        };
        label.add_css_class(cls);
    }
    label.set_text(text);
}

fn set_bar_state(bar: &gtk4::ProgressBar, fraction: f64, status: HealthStatus) {
    bar.remove_css_class("bar-warning");
    bar.remove_css_class("bar-danger");
    match status {
        HealthStatus::AttentionNeeded => bar.add_css_class("bar-warning"),
        HealthStatus::Critical => bar.add_css_class("bar-danger"),
        HealthStatus::Healthy | HealthStatus::Unavailable => {}
    }
    bar.set_fraction(fraction.clamp(0.0, 1.0));
}

fn build_inset_pill(label_text: &str, initial_val: &str) -> (gtk4::Box, gtk4::Label) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    row.add_css_class("health-inset-pill");
    row.set_hexpand(true);

    let key_lbl = gtk4::Label::new(Some(label_text));
    key_lbl.add_css_class("body-sm-muted");
    key_lbl.set_halign(gtk4::Align::Start);
    key_lbl.set_hexpand(true);

    let val_lbl = gtk4::Label::new(Some(initial_val));
    val_lbl.add_css_class("mono-sm");
    val_lbl.add_css_class("tabular-nums");
    val_lbl.add_css_class("tone-muted");
    val_lbl.set_halign(gtk4::Align::End);
    val_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    row.append(&key_lbl);
    row.append(&val_lbl);
    (row, val_lbl)
}

fn build_subsystem_card(
    icon: IconName,
    title: &str,
    initial_tone: BadgeTone,
    initial_badge_text: &str,
    rows: &[(&str, bool)],
    with_progress: bool,
) -> (
    gtk4::Box,
    StatusBadge,
    Vec<gtk4::Label>,
    Option<gtk4::ProgressBar>,
) {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("surface-card");
    card.set_hexpand(true);
    card.set_vexpand(false);

    let header = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    header.add_css_class("subsystem-card-header");
    header.append(&icon_image(icon, IconTone::Primary, 18));

    let title_lbl = gtk4::Label::new(Some(title));
    title_lbl.add_css_class("headline-md");
    title_lbl.set_halign(gtk4::Align::Start);
    title_lbl.set_hexpand(true);
    header.append(&title_lbl);

    let badge = StatusBadge::new(initial_tone, false, initial_badge_text);
    header.append(badge.widget());
    card.append(&header);

    let kv_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    let mut val_labels = Vec::with_capacity(rows.len());

    for &(key, is_mono) in rows {
        let line = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let dt = gtk4::Label::new(Some(key));
        dt.add_css_class("body-sm-muted");
        dt.set_halign(gtk4::Align::Start);

        let dd = gtk4::Label::new(Some("—"));
        dd.add_css_class(if is_mono { "mono-sm" } else { "body-md" });
        dd.add_css_class("tabular-nums");
        dd.set_halign(gtk4::Align::End);
        dd.set_hexpand(true);
        dd.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        line.append(&dt);
        line.append(&dd);
        kv_box.append(&line);
        val_labels.push(dd);
    }
    card.append(&kv_box);

    let progress = if with_progress {
        let bar = gtk4::ProgressBar::new();
        bar.add_css_class("metric-bar");
        bar.set_margin_top(2);
        bar.set_fraction(0.0);
        card.append(&bar);
        Some(bar)
    } else {
        None
    };

    (card, badge, val_labels, progress)
}
