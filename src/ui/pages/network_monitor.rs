// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::normalize_network_interval_secs;
use crate::system::network_monitor::{
    AdminState, InterfaceKind, InterfaceSnapshot, IpConfigState, LinkState, NetworkMonitorSnapshot,
    SystemConnectivity, ThroughputState, TrafficPoint, MAX_TRAFFIC_HISTORY,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use crate::ui::theme::{current_resolved_theme, ResolvedTheme};
use crate::utils::format::{format_process_memory, format_rate_bytes_per_sec};
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

const MIN_CHART_SCALE_BPS: u64 = 65_536; // 64 KB/s floor so idle background noise stays near baseline

#[derive(Default, Clone)]
struct ChartSeries {
    points: Vec<TrafficPoint>,
    scale_bps: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct RenderedIfaceRow {
    name: String,
    meta_text: String,
    ip_text: String,
    rate_text: String,
    badge_tone: BadgeTone,
    badge_text: &'static str,
}

struct IfaceRowWidgets {
    name_lbl: gtk4::Label,
    meta_lbl: gtk4::Label,
    ip_lbl: gtk4::Label,
    rate_lbl: gtk4::Label,
    state_badge: StatusBadge,
    rendered_key: Cell<Option<(u64, usize)>>,
    rendered: RefCell<Option<RenderedIfaceRow>>,
}

struct MutableState {
    snapshot: Option<NetworkMonitorSnapshot>,
    user_selected_iface: Option<String>,
    selected_iface: Option<String>,
    live_monitoring: bool,
    interval_secs: u32,
    view_gen: u64,
}

struct DetailLabels {
    title_lbl: gtk4::Label,
    type_val: gtk4::Label,
    layers_val: gtk4::Label,
    reachability_val: gtk4::Label,
    hw_val: gtk4::Label,
    ipv4_val: gtk4::Label,
    ipv6_val: gtk4::Label,
    gateway_val: gtk4::Label,
    routes_val: gtk4::Label,
    dns_val: gtk4::Label,
    counters_val: gtk4::Label,
}

struct NetworkMonitorInner {
    header: PageHeader,
    sys_badge: StatusBadge,
    sys_route_lbl: gtk4::Label,
    sys_dns_lbl: gtk4::Label,
    sampling_status_lbl: gtk4::Label,
    live_btn: gtk4::Button,
    iv_1s_btn: gtk4::Button,
    iv_2s_btn: gtk4::Button,
    iv_5s_btn: gtk4::Button,
    // 3 Top Summary Cards
    conn_badge: StatusBadge,
    conn_iface_lbl: gtk4::Label,
    conn_layers_lbl: gtk4::Label,
    rx_rate_lbl: gtk4::Label,
    rx_sub_lbl: gtk4::Label,
    tx_rate_lbl: gtk4::Label,
    tx_sub_lbl: gtk4::Label,
    // Cairo Chart
    chart_title_lbl: gtk4::Label,
    chart_scale_lbl: gtk4::Label,
    chart_area: gtk4::DrawingArea,
    chart_series: Rc<RefCell<ChartSeries>>,
    // Virtualized Interface List
    iface_count_lbl: gtk4::Label,
    iface_scroll: gtk4::ScrolledWindow,
    string_list: gtk4::StringList,
    selection: gtk4::SingleSelection,
    row_pool: RefCell<HashMap<gtk4::Box, IfaceRowWidgets>>,
    bound_rows: RefCell<HashMap<gtk4::Box, usize>>,
    syncing_selection: Cell<bool>,
    // Right Details Inspector
    details: DetailLabels,
    state: RefCell<MutableState>,
    on_toggle_live: Rc<dyn Fn(bool)>,
    on_change_interval: Rc<dyn Fn(u32)>,
}

#[derive(Clone)]
pub struct NetworkMonitorPage {
    root: gtk4::Box,
    inner: Rc<NetworkMonitorInner>,
}

impl NetworkMonitorPage {
    pub fn new(
        initial_interval_secs: u32,
        on_manual_refresh: Rc<dyn Fn()>,
        on_toggle_live: Rc<dyn Fn(bool)>,
        on_change_interval: Rc<dyn Fn(u32)>,
    ) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        root.set_margin_top(16);
        root.set_margin_bottom(16);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let refresh_cb = on_manual_refresh;
        let header = PageHeader::new_with_refresh(
            "Network Monitor",
            "Inspect interfaces, layered connection status, routing, DNS, and live RX/TX traffic",
            move || refresh_cb(),
        );
        root.append(header.widget());

        // 1. System Connectivity & Live Monitoring Control Strip
        let ctrl_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        ctrl_bar.add_css_class("surface-card");
        ctrl_bar.set_hexpand(true);

        let sys_badge = StatusBadge::new(BadgeTone::Muted, true, "Calibrating");
        ctrl_bar.append(sys_badge.widget());

        let sys_meta_col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        sys_meta_col.set_hexpand(true);
        sys_meta_col.set_valign(gtk4::Align::Center);

        let sys_route_lbl = gtk4::Label::new(Some("Default Route: Inspecting…"));
        sys_route_lbl.add_css_class("mono-xs-muted");
        sys_route_lbl.set_hexpand(true);
        sys_route_lbl.set_halign(gtk4::Align::Fill);
        sys_route_lbl.set_xalign(0.0);
        sys_route_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let sys_dns_lbl = gtk4::Label::new(Some("DNS: Inspecting…"));
        sys_dns_lbl.add_css_class("mono-xs-muted");
        sys_dns_lbl.set_hexpand(true);
        sys_dns_lbl.set_halign(gtk4::Align::Fill);
        sys_dns_lbl.set_xalign(0.0);
        sys_dns_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        sys_meta_col.append(&sys_route_lbl);
        sys_meta_col.append(&sys_dns_lbl);
        ctrl_bar.append(&sys_meta_col);

        let sampling_status_lbl = gtk4::Label::new(Some(&format!(
            "Live • every {}s",
            initial_interval_secs.max(1)
        )));
        sampling_status_lbl.add_css_class("mono-xs-muted");
        sampling_status_lbl.add_css_class("tabular-nums");
        sampling_status_lbl.set_valign(gtk4::Align::Center);
        ctrl_bar.append(&sampling_status_lbl);

        let live_btn = gtk4::Button::with_label("● Live ON");
        live_btn.add_css_class("nm-live-btn");
        live_btn.add_css_class("active");
        live_btn.set_valign(gtk4::Align::Center);
        ctrl_bar.append(&live_btn);

        let iv_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 2);
        iv_box.add_css_class("tm-scope-bar");
        iv_box.set_valign(gtk4::Align::Center);

        let iv_1s_btn = gtk4::Button::with_label("1s");
        iv_1s_btn.add_css_class("tm-scope-tab");
        let iv_2s_btn = gtk4::Button::with_label("2s");
        iv_2s_btn.add_css_class("tm-scope-tab");
        let iv_5s_btn = gtk4::Button::with_label("5s");
        iv_5s_btn.add_css_class("tm-scope-tab");
        iv_box.append(&iv_1s_btn);
        iv_box.append(&iv_2s_btn);
        iv_box.append(&iv_5s_btn);
        ctrl_bar.append(&iv_box);

        root.append(&ctrl_bar);

        // 2. Three Top Summary Cards (Stitch network_monitor/code.html)
        let cards_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        cards_row.set_homogeneous(true);
        cards_row.set_hexpand(true);

        // Card 1: Selected Interface Status
        let conn_card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        conn_card.add_css_class("surface-card");
        let conn_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let conn_title = gtk4::Label::new(Some("Selected Interface"));
        conn_title.add_css_class("title-sm-muted");
        conn_title.set_hexpand(true);
        conn_title.set_halign(gtk4::Align::Start);
        let conn_badge = StatusBadge::new(BadgeTone::Muted, false, "Inspecting");
        conn_top.append(&conn_title);
        conn_top.append(conn_badge.widget());

        let conn_iface_lbl = gtk4::Label::new(Some("—"));
        conn_iface_lbl.add_css_class("headline-md");
        conn_iface_lbl.set_hexpand(true);
        conn_iface_lbl.set_halign(gtk4::Align::Fill);
        conn_iface_lbl.set_xalign(0.0);
        conn_iface_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let conn_layers_lbl = gtk4::Label::new(Some("Waiting for sample…"));
        conn_layers_lbl.add_css_class("mono-xs-muted");
        conn_layers_lbl.set_hexpand(true);
        conn_layers_lbl.set_halign(gtk4::Align::Fill);
        conn_layers_lbl.set_xalign(0.0);
        conn_layers_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        conn_card.append(&conn_top);
        conn_card.append(&conn_iface_lbl);
        conn_card.append(&conn_layers_lbl);

        // Card 2: Download Rate (RX)
        let rx_card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        rx_card.add_css_class("surface-card");
        let rx_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let rx_title = gtk4::Label::new(Some("Download Rate (RX)"));
        rx_title.add_css_class("title-sm-muted");
        rx_title.set_hexpand(true);
        rx_title.set_halign(gtk4::Align::Start);
        rx_top.append(&rx_title);
        rx_top.append(&icon_image(IconName::Wifi, IconTone::Primary, 16));

        let rx_rate_lbl = gtk4::Label::new(Some("Measuring…"));
        rx_rate_lbl.add_css_class("headline-md");
        rx_rate_lbl.add_css_class("tabular-nums");
        rx_rate_lbl.add_css_class("tone-primary");
        rx_rate_lbl.set_halign(gtk4::Align::Start);

        let rx_sub_lbl = gtk4::Label::new(Some("Peak — • Total —"));
        rx_sub_lbl.add_css_class("mono-xs-muted");
        rx_sub_lbl.add_css_class("tabular-nums");
        rx_sub_lbl.set_hexpand(true);
        rx_sub_lbl.set_halign(gtk4::Align::Fill);
        rx_sub_lbl.set_xalign(0.0);
        rx_sub_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        rx_card.append(&rx_top);
        rx_card.append(&rx_rate_lbl);
        rx_card.append(&rx_sub_lbl);

        // Card 3: Upload Rate (TX)
        let tx_card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        tx_card.add_css_class("surface-card");
        let tx_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let tx_title = gtk4::Label::new(Some("Upload Rate (TX)"));
        tx_title.add_css_class("title-sm-muted");
        tx_title.set_hexpand(true);
        tx_title.set_halign(gtk4::Align::Start);
        tx_top.append(&tx_title);
        tx_top.append(&icon_image(IconName::Lan, IconTone::OnSuccessContainer, 16));

        let tx_rate_lbl = gtk4::Label::new(Some("Measuring…"));
        tx_rate_lbl.add_css_class("headline-md");
        tx_rate_lbl.add_css_class("tabular-nums");
        tx_rate_lbl.add_css_class("tone-success");
        tx_rate_lbl.set_halign(gtk4::Align::Start);

        let tx_sub_lbl = gtk4::Label::new(Some("Peak — • Total —"));
        tx_sub_lbl.add_css_class("mono-xs-muted");
        tx_sub_lbl.add_css_class("tabular-nums");
        tx_sub_lbl.set_hexpand(true);
        tx_sub_lbl.set_halign(gtk4::Align::Fill);
        tx_sub_lbl.set_xalign(0.0);
        tx_sub_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        tx_card.append(&tx_top);
        tx_card.append(&tx_rate_lbl);
        tx_card.append(&tx_sub_lbl);

        cards_row.append(&conn_card);
        cards_row.append(&rx_card);
        cards_row.append(&tx_card);
        root.append(&cards_row);

        // 3. Lightweight Native Cairo Traffic History Chart
        let chart_card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        chart_card.add_css_class("surface-card");
        chart_card.set_hexpand(true);

        let chart_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let chart_title_lbl = gtk4::Label::new(Some("Traffic History (Last 30 Samples)"));
        chart_title_lbl.add_css_class("title-md");
        chart_title_lbl.set_hexpand(true);
        chart_title_lbl.set_halign(gtk4::Align::Fill);
        chart_title_lbl.set_xalign(0.0);
        chart_title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let chart_scale_lbl = gtk4::Label::new(Some("Scale: 64 KB/s"));
        chart_scale_lbl.add_css_class("mono-xs-muted");
        chart_scale_lbl.add_css_class("tabular-nums");
        chart_scale_lbl.set_valign(gtk4::Align::Center);

        let leg_rx_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        leg_rx_box.set_valign(gtk4::Align::Center);
        let leg_rx_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        leg_rx_bar.add_css_class("nm-legend-rx");
        leg_rx_bar.set_valign(gtk4::Align::Center);
        let leg_rx_lbl = gtk4::Label::new(Some("Download"));
        leg_rx_lbl.add_css_class("label-md-muted");
        leg_rx_box.append(&leg_rx_bar);
        leg_rx_box.append(&leg_rx_lbl);

        let leg_tx_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        leg_tx_box.set_valign(gtk4::Align::Center);
        let leg_tx_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        leg_tx_bar.add_css_class("nm-legend-tx");
        leg_tx_bar.set_valign(gtk4::Align::Center);
        let leg_tx_lbl = gtk4::Label::new(Some("Upload"));
        leg_tx_lbl.add_css_class("label-md-muted");
        leg_tx_box.append(&leg_tx_bar);
        leg_tx_box.append(&leg_tx_lbl);

        chart_hdr.append(&chart_title_lbl);
        chart_hdr.append(&chart_scale_lbl);
        chart_hdr.append(&leg_rx_box);
        chart_hdr.append(&leg_tx_box);
        chart_card.append(&chart_hdr);

        let chart_series = Rc::new(RefCell::new(ChartSeries {
            points: Vec::with_capacity(MAX_TRAFFIC_HISTORY),
            scale_bps: MIN_CHART_SCALE_BPS,
        }));
        let series_for_draw = chart_series.clone();

        let chart_area = gtk4::DrawingArea::new();
        chart_area.set_content_height(92);
        chart_area.set_hexpand(true);
        chart_area.set_draw_func(move |_, cr, width, height| {
            draw_traffic_chart(cr, width, height, &series_for_draw.borrow());
        });

        let chart_frame = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        chart_frame.add_css_class("nm-chart-frame");
        chart_frame.append(&chart_area);
        chart_card.append(&chart_frame);
        root.append(&chart_card);

        // 4. Lower Split Workspace: Virtualized Interface List + Interface & Routing Details
        let split = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        split.set_homogeneous(true);
        split.set_hexpand(true);
        split.set_vexpand(true);

        // Left: Network Interfaces Panel
        let list_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        list_panel.add_css_class("surface-panel");
        list_panel.set_hexpand(true);
        list_panel.set_vexpand(true);

        let list_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        list_hdr.add_css_class("panel-header");
        let list_title = gtk4::Label::new(Some("Network Interfaces"));
        list_title.add_css_class("title-md");
        list_title.set_hexpand(true);
        list_title.set_halign(gtk4::Align::Start);
        let iface_count_lbl = gtk4::Label::new(Some("0 interfaces"));
        iface_count_lbl.add_css_class("mono-xs-muted");
        iface_count_lbl.add_css_class("tabular-nums");
        list_hdr.append(&list_title);
        list_hdr.append(&iface_count_lbl);
        list_panel.append(&list_hdr);

        let string_list = gtk4::StringList::new(&[]);
        let selection = gtk4::SingleSelection::new(Some(string_list.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(false);
        let factory = gtk4::SignalListItemFactory::new();
        let list_view = gtk4::ListView::new(Some(selection.clone()), Some(factory.clone()));
        list_view.add_css_class("tm-listview");

        let iface_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(185)
            .hexpand(true)
            .vexpand(true)
            .child(&list_view)
            .build();
        list_panel.append(&iface_scroll);

        // Right: Interface & Routing Details Inspector
        let detail_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        detail_panel.add_css_class("surface-panel");
        detail_panel.set_hexpand(true);
        detail_panel.set_vexpand(true);

        let det_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        det_hdr.add_css_class("panel-header");
        let det_title_lbl = gtk4::Label::new(Some("Interface & Network Details"));
        det_title_lbl.add_css_class("title-md");
        det_title_lbl.set_hexpand(true);
        det_title_lbl.set_halign(gtk4::Align::Fill);
        det_title_lbl.set_xalign(0.0);
        det_title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        det_hdr.append(&det_title_lbl);
        detail_panel.append(&det_hdr);

        let det_body = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        det_body.set_margin_top(8);
        det_body.set_margin_bottom(10);
        det_body.set_margin_start(14);
        det_body.set_margin_end(14);

        let type_val = append_detail_row(&det_body, "Type & Driver", true);
        let layers_val = append_detail_row(&det_body, "State Layers", true);
        let reachability_val = append_detail_row(&det_body, "Internet Check", true);
        let hw_val = append_detail_row(&det_body, "MAC / MTU / Link", true);
        let ipv4_val = append_detail_row(&det_body, "IPv4 Address", true);
        let ipv6_val = append_detail_row(&det_body, "IPv6 Address", true);
        let gateway_val = append_detail_row(&det_body, "Default Gateway", true);
        let routes_val = append_detail_row(&det_body, "Interface Routes", true);
        let dns_val = append_detail_row(&det_body, "DNS Servers", true);
        let counters_val = append_detail_row(&det_body, "Packets & Errors", false);

        let det_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(185)
            .hexpand(true)
            .vexpand(true)
            .child(&det_body)
            .build();
        detail_panel.append(&det_scroll);

        split.append(&list_panel);
        split.append(&detail_panel);
        root.append(&split);

        let init_iv = normalize_network_interval_secs(initial_interval_secs);

        let inner = Rc::new(NetworkMonitorInner {
            header,
            sys_badge,
            sys_route_lbl,
            sys_dns_lbl,
            sampling_status_lbl,
            live_btn,
            iv_1s_btn,
            iv_2s_btn,
            iv_5s_btn,
            conn_badge,
            conn_iface_lbl,
            conn_layers_lbl,
            rx_rate_lbl,
            rx_sub_lbl,
            tx_rate_lbl,
            tx_sub_lbl,
            chart_title_lbl,
            chart_scale_lbl,
            chart_area,
            chart_series,
            iface_count_lbl,
            iface_scroll,
            string_list,
            selection,
            row_pool: RefCell::new(HashMap::new()),
            bound_rows: RefCell::new(HashMap::new()),
            syncing_selection: Cell::new(false),
            details: DetailLabels {
                title_lbl: det_title_lbl,
                type_val,
                layers_val,
                reachability_val,
                hw_val,
                ipv4_val,
                ipv6_val,
                gateway_val,
                routes_val,
                dns_val,
                counters_val,
            },
            state: RefCell::new(MutableState {
                snapshot: None,
                user_selected_iface: None,
                selected_iface: None,
                live_monitoring: true,
                interval_secs: init_iv,
                view_gen: 1,
            }),
            on_toggle_live,
            on_change_interval,
        });

        sync_control_buttons(&inner);
        wire_iface_factory(&factory, Rc::downgrade(&inner));
        wire_controls(&inner);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn apply_snapshot(&self, snapshot: NetworkMonitorSnapshot) {
        self.inner
            .header
            .set_sampled_time(&snapshot.sampled_time_hms);

        let (selected_pos, total_ifaces) = {
            let mut st = self.inner.state.borrow_mut();
            st.user_selected_iface = st
                .user_selected_iface
                .as_ref()
                .filter(|sel| snapshot.interfaces.iter().any(|i| &i.name == *sel))
                .cloned();

            let resolved_sel = st
                .user_selected_iface
                .clone()
                .or_else(|| snapshot.primary_iface.clone())
                .or_else(|| snapshot.interfaces.first().map(|i| i.name.clone()));

            let pos = resolved_sel
                .as_ref()
                .and_then(|sel| snapshot.interfaces.iter().position(|i| &i.name == sel));

            st.selected_iface = resolved_sel;
            let count = snapshot.interfaces.len();
            st.snapshot = Some(snapshot);
            st.view_gen = st.view_gen.wrapping_add(1);
            (pos, count)
        };

        self.inner.syncing_selection.set(true);
        splice_positional_list(&self.inner.string_list, total_ifaces);
        if let Some(pos) = selected_pos {
            self.inner.selection.set_selected(pos as u32);
        } else {
            self.inner
                .selection
                .set_selected(gtk4::INVALID_LIST_POSITION);
        }
        self.inner.syncing_selection.set(false);

        hydrate_visible_iface_rows(&self.inner);
        refresh_summary_chart_and_details(&self.inner);
    }

    pub fn has_snapshot(&self) -> bool {
        self.inner.state.borrow().snapshot.is_some()
    }

    pub fn set_refreshing(&self, refreshing: bool) {
        self.inner.header.set_refreshing(refreshing);
    }

    pub fn is_refreshing(&self) -> bool {
        self.inner.header.is_refreshing()
    }

    pub fn select_interface(&self, name: &str) -> bool {
        let pos = {
            let mut st = self.inner.state.borrow_mut();
            let Some(snap) = &st.snapshot else {
                return false;
            };
            let Some(idx) = snap.interfaces.iter().position(|i| i.name == name) else {
                return false;
            };
            st.user_selected_iface = Some(name.to_string());
            st.selected_iface = Some(name.to_string());
            idx
        };

        self.inner.syncing_selection.set(true);
        self.inner.selection.set_selected(pos as u32);
        self.inner.syncing_selection.set(false);
        refresh_summary_chart_and_details(&self.inner);
        true
    }

    pub fn set_live_monitoring(&self, enabled: bool) {
        set_live_state(&self.inner, enabled, true);
    }

    pub fn sync_live_monitoring_ui(&self, enabled: bool) {
        set_live_state(&self.inner, enabled, false);
    }

    pub fn set_interval_secs(&self, secs: u32) {
        set_interval_state(&self.inner, secs, true);
    }

    pub fn sync_interval_secs_ui(&self, secs: u32) {
        set_interval_state(&self.inner, secs, false);
    }

    pub fn interval_secs(&self) -> u32 {
        self.inner.state.borrow().interval_secs
    }

    pub fn queue_chart_redraw(&self) {
        self.inner.chart_area.queue_draw();
    }

    pub fn selected_iface_name(&self) -> Option<String> {
        self.inner.state.borrow().selected_iface.clone()
    }

    pub fn connectivity_badge_text(&self) -> String {
        self.inner
            .state
            .borrow()
            .snapshot
            .as_ref()
            .map(|s| s.connectivity.headline().to_string())
            .unwrap_or_default()
    }

    pub fn reachability_text(&self) -> String {
        self.inner.details.reachability_val.text().to_string()
    }

    pub fn download_rate_text(&self) -> String {
        self.inner.rx_rate_lbl.text().to_string()
    }

    pub fn upload_rate_text(&self) -> String {
        self.inner.tx_rate_lbl.text().to_string()
    }

    pub fn sampling_status_text(&self) -> String {
        self.inner.sampling_status_lbl.text().to_string()
    }

    pub fn scroll_interfaces_to_bottom_for_test(&self) {
        let vadj = self.inner.iface_scroll.vadjustment();
        vadj.set_value((vadj.upper() - vadj.page_size()).max(0.0));
        hydrate_visible_iface_rows(&self.inner);
    }

    pub fn bound_iface_row_names_for_test(&self) -> Vec<String> {
        let pool = self.inner.row_pool.borrow();
        let mut items: Vec<(usize, String)> = self
            .inner
            .bound_rows
            .borrow()
            .iter()
            .filter_map(|(b, &slot)| pool.get(b).map(|w| (slot, w.name_lbl.text().to_string())))
            .collect();
        items.sort_by_key(|(slot, _)| *slot);
        items.into_iter().map(|(_, n)| n).collect()
    }
}

fn append_detail_row(parent: &gtk4::Box, label: &str, with_border: bool) -> gtk4::Label {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    if with_border {
        row.add_css_class("nm-detail-row");
    } else {
        row.set_margin_top(5);
    }
    let dt = gtk4::Label::new(Some(label));
    dt.add_css_class("label-md-muted");
    dt.set_halign(gtk4::Align::Start);
    dt.set_valign(gtk4::Align::Start);
    dt.set_size_request(112, -1);
    dt.set_xalign(0.0);

    let dd = gtk4::Label::new(Some("—"));
    dd.add_css_class("mono-xs-muted");
    dd.add_css_class("tabular-nums");
    dd.set_hexpand(true);
    dd.set_halign(gtk4::Align::Fill);
    dd.set_xalign(1.0);
    dd.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    row.append(&dt);
    row.append(&dd);
    parent.append(&row);
    dd
}

fn set_text_if_changed(lbl: &gtk4::Label, next: &str) {
    if lbl.text().as_str() != next {
        lbl.set_text(next);
    }
}

fn set_tooltip_if_long(lbl: &gtk4::Label, text: &str, max_plain_len: usize) {
    if text.len() > max_plain_len {
        lbl.set_tooltip_text(Some(text));
    } else if lbl.tooltip_text().is_some() {
        lbl.set_tooltip_text(None);
    }
}

fn set_live_state(inner: &NetworkMonitorInner, enabled: bool, notify: bool) {
    {
        let mut st = inner.state.borrow_mut();
        st.live_monitoring = enabled;
    }
    sync_control_buttons(inner);
    if notify {
        (inner.on_toggle_live)(enabled);
    }
}

fn set_interval_state(inner: &NetworkMonitorInner, secs: u32, notify: bool) {
    let clamped = normalize_network_interval_secs(secs);
    {
        let mut st = inner.state.borrow_mut();
        st.interval_secs = clamped;
    }
    sync_control_buttons(inner);
    if notify {
        (inner.on_change_interval)(clamped);
    }
}

fn sync_control_buttons(inner: &NetworkMonitorInner) {
    let (live, iv) = {
        let st = inner.state.borrow();
        (st.live_monitoring, st.interval_secs)
    };

    if live {
        inner.live_btn.add_css_class("active");
        inner.live_btn.set_label("● Live ON");
        set_text_if_changed(&inner.sampling_status_lbl, &format!("Live • every {iv}s"));
    } else {
        inner.live_btn.remove_css_class("active");
        inner.live_btn.set_label("Paused");
        set_text_if_changed(&inner.sampling_status_lbl, "Paused • manual snapshot only");
    }

    for (btn, target) in [
        (&inner.iv_1s_btn, 1u32),
        (&inner.iv_2s_btn, 2u32),
        (&inner.iv_5s_btn, 5u32),
    ] {
        if iv == target {
            btn.add_css_class("active");
        } else {
            btn.remove_css_class("active");
        }
    }
}

fn splice_positional_list(list: &gtk4::StringList, new_len: usize) {
    let old_len = list.n_items() as usize;
    if new_len > old_len {
        let added: Vec<String> = (old_len..new_len).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = added.iter().map(String::as_str).collect();
        list.splice(old_len as u32, 0, &refs);
    } else if new_len < old_len {
        list.splice(new_len as u32, (old_len - new_len) as u32, &[]);
    }
}

fn visible_slot_window(scroll: &gtk4::ScrolledWindow, total: usize) -> std::ops::Range<usize> {
    if total == 0 {
        return 0..0;
    }
    let vadj = scroll.vadjustment();
    let upper = vadj.upper();
    let page = vadj.page_size();
    if upper <= 0.0 || page <= 0.0 || upper <= page {
        return 0..total.min(36);
    }
    let row_h = (upper / total as f64).max(1.0);
    let first = ((vadj.value() / row_h).floor() as usize).saturating_sub(6);
    let span = ((page / row_h).ceil() as usize) + 14;
    first..(first + span).min(total)
}

fn hydrate_visible_iface_rows(inner: &NetworkMonitorInner) {
    let total = inner
        .state
        .borrow()
        .snapshot
        .as_ref()
        .map(|s| s.interfaces.len())
        .unwrap_or(0);
    let window = visible_slot_window(&inner.iface_scroll, total);
    let bound: Vec<(gtk4::Box, usize)> = inner
        .bound_rows
        .borrow()
        .iter()
        .filter(|(_, &slot)| window.contains(&slot))
        .map(|(b, &slot)| (b.clone(), slot))
        .collect();
    for (row_box, slot) in bound {
        hydrate_single_iface_row(inner, &row_box, slot);
    }
}

fn iface_badge_spec(iface: &InterfaceSnapshot) -> (BadgeTone, &'static str) {
    if iface.admin_state == AdminState::Down {
        (BadgeTone::Muted, "Down")
    } else if iface.link_state == LinkState::Disconnected {
        (BadgeTone::Muted, "No Carrier")
    } else if iface.kind == InterfaceKind::Loopback {
        (BadgeTone::Info, "Loopback")
    } else if iface.assessment.default_route_present
        && iface.assessment.interface_up
        && iface.assessment.link_connected
        && (iface.assessment.ip_state == IpConfigState::GlobalAddressing
            || iface.kind == InterfaceKind::VpnTunnel)
    {
        (BadgeTone::Success, "Primary")
    } else if iface.assessment.link_connected
        && iface.assessment.ip_state == IpConfigState::GlobalAddressing
    {
        (BadgeTone::Info, "Local IP")
    } else if iface.assessment.link_connected {
        (BadgeTone::Warning, "Link Only")
    } else {
        (BadgeTone::Muted, "Up")
    }
}

fn hydrate_single_iface_row(inner: &NetworkMonitorInner, row_box: &gtk4::Box, slot: usize) {
    let pool = inner.row_pool.borrow();
    let Some(w) = pool.get(row_box) else {
        return;
    };

    let st = inner.state.borrow();
    if w.rendered_key.get() == Some((st.view_gen, slot)) {
        return;
    }
    let Some(snap) = &st.snapshot else {
        return;
    };
    let Some(iface) = snap.interfaces.get(slot) else {
        return;
    };

    let meta_text = format!("{} • {}", iface.kind.label(), iface.locality.label());
    let ip_text = iface
        .ipv4_addrs
        .first()
        .or_else(|| iface.ipv6_addrs.first())
        .cloned()
        .unwrap_or_else(|| "No IP".to_string());

    let rate_text = match iface.throughput {
        ThroughputState::Calibrating => "—".to_string(),
        ThroughputState::Active {
            rx_bytes_per_sec,
            tx_bytes_per_sec,
            ..
        } => format!(
            "↓ {}  ↑ {}",
            format_rate_bytes_per_sec(rx_bytes_per_sec),
            format_rate_bytes_per_sec(tx_bytes_per_sec)
        ),
    };
    let (badge_tone, badge_text) = iface_badge_spec(iface);

    let next_state = RenderedIfaceRow {
        name: iface.name.clone(),
        meta_text,
        ip_text,
        rate_text,
        badge_tone,
        badge_text,
    };

    w.rendered_key.set(Some((st.view_gen, slot)));
    if w.rendered.borrow().as_ref() == Some(&next_state) {
        return;
    }

    set_text_if_changed(&w.name_lbl, &next_state.name);
    set_text_if_changed(&w.meta_lbl, &next_state.meta_text);
    set_text_if_changed(&w.ip_lbl, &next_state.ip_text);
    set_text_if_changed(&w.rate_lbl, &next_state.rate_text);
    w.state_badge
        .set_state(next_state.badge_tone, next_state.badge_text);
    *w.rendered.borrow_mut() = Some(next_state);
}

fn refresh_summary_chart_and_details(inner: &NetworkMonitorInner) {
    let st = inner.state.borrow();
    let Some(snap) = &st.snapshot else {
        return;
    };

    // System Connectivity Strip
    let sys_tone = match snap.connectivity {
        SystemConnectivity::RoutedActive => BadgeTone::Success,
        SystemConnectivity::LocalOnly | SystemConnectivity::LinkOnlyNoIp => BadgeTone::Warning,
        SystemConnectivity::Offline => BadgeTone::Muted,
    };
    inner
        .sys_badge
        .set_state(sys_tone, snap.connectivity.headline());

    let route_txt = if let Some(dr) = &snap.default_route {
        match &dr.gateway {
            Some(gw) => format!(
                "Default Route: {} via {} (metric {}) • Internet reachability not actively probed",
                dr.iface, gw, dr.metric
            ),
            None => format!(
                "Default Route: {} (on-link, metric {}) • Internet reachability not actively probed",
                dr.iface, dr.metric
            ),
        }
    } else {
        "Default Route: None present • Local or loopback traffic only".to_string()
    };
    set_text_if_changed(&inner.sys_route_lbl, &route_txt);
    set_tooltip_if_long(&inner.sys_route_lbl, &route_txt, 56);

    let dns_txt = if snap.dns.nameservers.is_empty() {
        "DNS: Unavailable (no nameservers configured)".to_string()
    } else if snap.dns.uses_systemd_stub {
        format!(
            "DNS: {} (via systemd-resolved)",
            snap.dns.nameservers.join(", ")
        )
    } else {
        format!("DNS: {}", snap.dns.nameservers.join(", "))
    };
    set_text_if_changed(&inner.sys_dns_lbl, &dns_txt);
    set_tooltip_if_long(&inner.sys_dns_lbl, &dns_txt, 56);

    let n_ifaces = snap.interfaces.len();
    set_text_if_changed(
        &inner.iface_count_lbl,
        &format!(
            "{n_ifaces} {}",
            if n_ifaces == 1 {
                "interface"
            } else {
                "interfaces"
            }
        ),
    );

    let selected = st
        .selected_iface
        .as_ref()
        .and_then(|sel| snap.interfaces.iter().find(|i| &i.name == sel))
        .or_else(|| snap.interfaces.first());

    let Some(iface) = selected else {
        inner.conn_badge.set_state(BadgeTone::Muted, "None");
        set_text_if_changed(&inner.conn_iface_lbl, "No Interfaces");
        set_text_if_changed(&inner.conn_layers_lbl, "—");
        inner.conn_layers_lbl.set_tooltip_text(None);
        set_text_if_changed(&inner.rx_rate_lbl, "—");
        set_text_if_changed(&inner.rx_sub_lbl, "—");
        set_text_if_changed(&inner.tx_rate_lbl, "—");
        set_text_if_changed(&inner.tx_sub_lbl, "—");
        set_text_if_changed(&inner.chart_title_lbl, "Traffic History");
        set_text_if_changed(&inner.chart_scale_lbl, "Scale: 64 KB/s");
        {
            let mut cs = inner.chart_series.borrow_mut();
            cs.points.clear();
            cs.scale_bps = MIN_CHART_SCALE_BPS;
        }
        inner.chart_area.queue_draw();
        set_text_if_changed(&inner.details.title_lbl, "Interface Details");
        for lbl in [
            &inner.details.type_val,
            &inner.details.layers_val,
            &inner.details.reachability_val,
            &inner.details.hw_val,
            &inner.details.ipv4_val,
            &inner.details.ipv6_val,
            &inner.details.gateway_val,
            &inner.details.routes_val,
            &inner.details.dns_val,
            &inner.details.counters_val,
        ] {
            set_text_if_changed(lbl, "—");
            lbl.set_tooltip_text(None);
        }
        return;
    };

    // Card 1: Selected Interface Status
    let (b_tone, b_txt) = iface_badge_spec(iface);
    inner.conn_badge.set_state(b_tone, b_txt);
    set_text_if_changed(
        &inner.conn_iface_lbl,
        &format!("{} ({})", iface.name, iface.kind.label()),
    );
    let ip_short = match iface.assessment.ip_state {
        IpConfigState::GlobalAddressing => "IP OK",
        IpConfigState::LinkLocalOnly => "Link-Local",
        IpConfigState::Unconfigured => "No IP",
    };
    let compact_layers = format!(
        "{} • {} • {ip_short} • Route: {}",
        iface.admin_state.label(),
        iface.link_state.label(),
        if iface.assessment.default_route_present {
            "Default"
        } else if !iface.routes.is_empty() {
            "Subnet"
        } else {
            "None"
        }
    );
    set_text_if_changed(&inner.conn_layers_lbl, &compact_layers);
    set_tooltip_if_long(&inner.conn_layers_lbl, &compact_layers, 44);

    // Cards 2 & 3: Download & Upload Rates + Totals
    let (rx_rate_str, tx_rate_str) = if iface.counters.is_none() {
        ("Unavailable".to_string(), "Unavailable".to_string())
    } else {
        match iface.throughput {
            ThroughputState::Calibrating => {
                ("Calibrating…".to_string(), "Calibrating…".to_string())
            }
            ThroughputState::Active {
                rx_bytes_per_sec,
                tx_bytes_per_sec,
                ..
            } => (
                format_rate_bytes_per_sec(rx_bytes_per_sec),
                format_rate_bytes_per_sec(tx_bytes_per_sec),
            ),
        }
    };
    set_text_if_changed(&inner.rx_rate_lbl, &rx_rate_str);
    set_text_if_changed(&inner.tx_rate_lbl, &tx_rate_str);

    if let Some(c) = iface.counters {
        set_text_if_changed(
            &inner.rx_sub_lbl,
            &format!(
                "Peak {} • Total {} ({} pkts)",
                format_rate_bytes_per_sec(iface.peak_rx_bps),
                format_process_memory(c.rx_bytes),
                c.rx_packets
            ),
        );
        set_text_if_changed(
            &inner.tx_sub_lbl,
            &format!(
                "Peak {} • Total {} ({} pkts)",
                format_rate_bytes_per_sec(iface.peak_tx_bps),
                format_process_memory(c.tx_bytes),
                c.tx_packets
            ),
        );
    } else {
        set_text_if_changed(&inner.rx_sub_lbl, "Counters unavailable");
        set_text_if_changed(&inner.tx_sub_lbl, "Counters unavailable");
    }

    // Cairo Chart Series
    let scale_bps = iface
        .peak_rx_bps
        .max(iface.peak_tx_bps)
        .max(MIN_CHART_SCALE_BPS);
    set_text_if_changed(
        &inner.chart_title_lbl,
        &format!("Traffic History — {}", iface.name),
    );
    set_text_if_changed(
        &inner.chart_scale_lbl,
        &format!("Scale: {}", format_rate_bytes_per_sec(scale_bps)),
    );
    {
        let mut cs = inner.chart_series.borrow_mut();
        cs.points.clear();
        cs.points.extend_from_slice(&iface.history);
        cs.scale_bps = scale_bps;
    }
    inner.chart_area.queue_draw();

    // Right Details Inspector
    set_text_if_changed(
        &inner.details.title_lbl,
        &format!("Interface Details — {}", iface.name),
    );
    let drv_str = match &iface.driver {
        Some(d) => format!(
            "{} ({} • driver {})",
            iface.kind.label(),
            iface.locality.label(),
            d
        ),
        None => format!("{} ({})", iface.kind.label(), iface.locality.label()),
    };
    set_text_if_changed(&inner.details.type_val, &drv_str);

    let full_layers = format!(
        "Up: {} • Link: {} • {ip_short} • Def Route: {}",
        if iface.assessment.interface_up {
            "Yes"
        } else {
            "No"
        },
        iface.link_state.label(),
        if iface.assessment.default_route_present {
            "Yes"
        } else {
            "No"
        }
    );
    set_text_if_changed(&inner.details.layers_val, &full_layers);
    set_tooltip_if_long(&inner.details.layers_val, &full_layers, 42);

    let reach_str = iface.assessment.internet_reachability.label();
    set_text_if_changed(&inner.details.reachability_val, reach_str);

    let mac_part = iface.mac_address.as_deref().unwrap_or("None / Layer 3");
    let mtu_part = iface
        .mtu
        .map(|m| format!("MTU {m}"))
        .unwrap_or_else(|| "MTU Unavailable".to_string());
    let spd_part = iface
        .speed_mbps
        .map(|s| format!("{s} Mbps"))
        .unwrap_or_else(|| "Speed Unavailable".to_string());
    let hw_str = format!("{mac_part} • {mtu_part} • {spd_part}");
    set_text_if_changed(&inner.details.hw_val, &hw_str);
    set_tooltip_if_long(&inner.details.hw_val, &hw_str, 42);

    let v4_str = if iface.ipv4_addrs.is_empty() {
        "Unassigned".to_string()
    } else {
        iface.ipv4_addrs.join(", ")
    };
    set_text_if_changed(&inner.details.ipv4_val, &v4_str);
    set_tooltip_if_long(&inner.details.ipv4_val, &v4_str, 40);

    let v6_str = if iface.ipv6_addrs.is_empty() {
        "Unassigned".to_string()
    } else {
        iface.ipv6_addrs.join(", ")
    };
    set_text_if_changed(&inner.details.ipv6_val, &v6_str);
    set_tooltip_if_long(&inner.details.ipv6_val, &v6_str, 40);

    let gw_str = if let Some(gw) = &iface.default_gateway {
        gw.clone()
    } else if iface.assessment.default_route_present {
        "On-link / Direct Tunnel".to_string()
    } else {
        "None on this interface".to_string()
    };
    set_text_if_changed(&inner.details.gateway_val, &gw_str);

    let routes_str = if iface.routes.is_empty() {
        "No routes bound".to_string()
    } else {
        iface
            .routes
            .iter()
            .take(3)
            .map(|r| match &r.gateway {
                Some(g) => format!("{} via {}", r.destination, g),
                None => format!("{} (on-link)", r.destination),
            })
            .collect::<Vec<_>>()
            .join(" • ")
    };
    set_text_if_changed(&inner.details.routes_val, &routes_str);
    set_tooltip_if_long(&inner.details.routes_val, &routes_str, 42);

    let dns_detail = if snap.dns.nameservers.is_empty() {
        "Unavailable".to_string()
    } else if snap.dns.search_domains.is_empty() {
        snap.dns.nameservers.join(", ")
    } else {
        format!(
            "{} (search: {})",
            snap.dns.nameservers.join(", "),
            snap.dns.search_domains.join(", ")
        )
    };
    set_text_if_changed(&inner.details.dns_val, &dns_detail);
    set_tooltip_if_long(&inner.details.dns_val, &dns_detail, 42);

    let cnt_str = if let Some(c) = iface.counters {
        format!(
            "RX {} pkts ({} err, {} drop) • TX {} pkts ({} err, {} drop)",
            c.rx_packets, c.rx_errs, c.rx_drop, c.tx_packets, c.tx_errs, c.tx_drop
        )
    } else {
        "Unavailable".to_string()
    };
    set_text_if_changed(&inner.details.counters_val, &cnt_str);
    set_tooltip_if_long(&inner.details.counters_val, &cnt_str, 42);
}

fn draw_traffic_chart(cr: &gtk4::cairo::Context, width: i32, height: i32, series: &ChartSeries) {
    let w = width.max(1) as f64;
    let h = height.max(1) as f64;
    let is_light = current_resolved_theme() == ResolvedTheme::Light;

    // Theme-aware background (#F1F5F9 Light / #111827 Dark)
    if is_light {
        cr.set_source_rgb(
            0xF1 as f64 / 255.0,
            0xF5 as f64 / 255.0,
            0xF9 as f64 / 255.0,
        );
    } else {
        cr.set_source_rgb(
            0x11 as f64 / 255.0,
            0x18 as f64 / 255.0,
            0x27 as f64 / 255.0,
        );
    }
    let _ = cr.paint();

    // Subtle horizontal grid lines (#CBD5E1 Light / #1E293B Dark)
    if is_light {
        cr.set_source_rgb(
            0xCB as f64 / 255.0,
            0xD5 as f64 / 255.0,
            0xE1 as f64 / 255.0,
        );
    } else {
        cr.set_source_rgb(
            0x1E as f64 / 255.0,
            0x29 as f64 / 255.0,
            0x3B as f64 / 255.0,
        );
    }
    cr.set_line_width(1.0);
    for frac in [0.25, 0.50, 0.75] {
        let y = (h * frac).floor() + 0.5;
        cr.move_to(0.0, y);
        cr.line_to(w, y);
    }
    let _ = cr.stroke();

    if series.points.is_empty() {
        return;
    }

    let scale = series.scale_bps.max(1) as f64;
    let pad_top = 6.0;
    let pad_bot = 4.0;
    let usable_h = (h - pad_top - pad_bot).max(4.0);
    let slots = MAX_TRAFFIC_HISTORY.max(2) as f64;
    let step_x = w / (slots - 1.0);
    let start_slot = MAX_TRAFFIC_HISTORY.saturating_sub(series.points.len());

    let y_for = |bps: u64| -> f64 {
        let ratio = (bps as f64 / scale).clamp(0.0, 1.0);
        pad_top + usable_h * (1.0 - ratio)
    };

    let (rx_r, rx_g, rx_b) = if is_light {
        (
            0x02 as f64 / 255.0,
            0x84 as f64 / 255.0,
            0xC7 as f64 / 255.0,
        )
    } else {
        (
            0x38 as f64 / 255.0,
            0xBD as f64 / 255.0,
            0xF8 as f64 / 255.0,
        )
    };
    let (tx_r, tx_g, tx_b) = if is_light {
        (
            0x16 as f64 / 255.0,
            0xA3 as f64 / 255.0,
            0x4A as f64 / 255.0,
        )
    } else {
        (
            0x22 as f64 / 255.0,
            0xC5 as f64 / 255.0,
            0x5E as f64 / 255.0,
        )
    };

    // Subtle translucent fill under Download
    cr.set_source_rgba(rx_r, rx_g, rx_b, 0.12);
    let first_x = (start_slot as f64) * step_x;
    cr.move_to(first_x, h - pad_bot);
    for (idx, pt) in series.points.iter().enumerate() {
        let x = ((start_slot + idx) as f64) * step_x;
        cr.line_to(x, y_for(pt.rx_bytes_per_sec));
    }
    let last_x = ((start_slot + series.points.len() - 1) as f64) * step_x;
    cr.line_to(last_x, h - pad_bot);
    cr.close_path();
    let _ = cr.fill();

    // Download polyline
    cr.set_source_rgb(rx_r, rx_g, rx_b);
    cr.set_line_width(2.0);
    for (idx, pt) in series.points.iter().enumerate() {
        let x = ((start_slot + idx) as f64) * step_x;
        let y = y_for(pt.rx_bytes_per_sec);
        if idx == 0 {
            cr.move_to(x, y);
        } else {
            cr.line_to(x, y);
        }
    }
    if series.points.len() == 1 {
        cr.line_to(w, y_for(series.points[0].rx_bytes_per_sec));
    }
    let _ = cr.stroke();

    // Upload polyline
    cr.set_source_rgb(tx_r, tx_g, tx_b);
    cr.set_line_width(2.0);
    for (idx, pt) in series.points.iter().enumerate() {
        let x = ((start_slot + idx) as f64) * step_x;
        let y = y_for(pt.tx_bytes_per_sec);
        if idx == 0 {
            cr.move_to(x, y);
        } else {
            cr.line_to(x, y);
        }
    }
    if series.points.len() == 1 {
        cr.line_to(w, y_for(series.points[0].tx_bytes_per_sec));
    }
    let _ = cr.stroke();
}

fn wire_iface_factory(factory: &gtk4::SignalListItemFactory, weak: Weak<NetworkMonitorInner>) {
    let weak_setup = weak.clone();
    factory.connect_setup(move |_, item| {
        let Some(list_item) = item.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        row.set_hexpand(true);

        let left = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        left.set_hexpand(true);

        let name_lbl = gtk4::Label::new(None);
        name_lbl.add_css_class("mono-sm");
        name_lbl.set_hexpand(true);
        name_lbl.set_halign(gtk4::Align::Fill);
        name_lbl.set_xalign(0.0);
        name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let meta_lbl = gtk4::Label::new(None);
        meta_lbl.add_css_class("mono-xs-muted");
        meta_lbl.set_hexpand(true);
        meta_lbl.set_halign(gtk4::Align::Fill);
        meta_lbl.set_xalign(0.0);
        meta_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        left.append(&name_lbl);
        left.append(&meta_lbl);

        let right = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        right.set_size_request(156, -1);
        right.set_valign(gtk4::Align::Center);

        let ip_lbl = gtk4::Label::new(None);
        ip_lbl.add_css_class("mono-xs-muted");
        ip_lbl.add_css_class("tabular-nums");
        ip_lbl.set_hexpand(true);
        ip_lbl.set_halign(gtk4::Align::Fill);
        ip_lbl.set_xalign(1.0);
        ip_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let rate_lbl = gtk4::Label::new(None);
        rate_lbl.add_css_class("mono-xs-muted");
        rate_lbl.add_css_class("tabular-nums");
        rate_lbl.set_hexpand(true);
        rate_lbl.set_halign(gtk4::Align::Fill);
        rate_lbl.set_xalign(1.0);
        rate_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        right.append(&ip_lbl);
        right.append(&rate_lbl);

        let state_badge = StatusBadge::new(BadgeTone::Muted, false, "—");

        row.append(&left);
        row.append(&right);
        row.append(state_badge.widget());
        list_item.set_child(Some(&row));

        if let Some(rc) = weak_setup.upgrade() {
            rc.row_pool.borrow_mut().insert(
                row,
                IfaceRowWidgets {
                    name_lbl,
                    meta_lbl,
                    ip_lbl,
                    rate_lbl,
                    state_badge,
                    rendered_key: Cell::new(None),
                    rendered: RefCell::new(None),
                },
            );
        }
    });

    let weak_bind = weak.clone();
    factory.connect_bind(move |_, item| {
        let Some(list_item) = item.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() else {
            return;
        };
        let slot = list_item.position() as usize;
        if let Some(rc) = weak_bind.upgrade() {
            rc.bound_rows.borrow_mut().insert(row_box.clone(), slot);
            hydrate_single_iface_row(&rc, &row_box, slot);
        }
    });

    let weak_unbind = weak.clone();
    factory.connect_unbind(move |_, item| {
        let Some(list_item) = item.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() else {
            return;
        };
        if let Some(rc) = weak_unbind.upgrade() {
            rc.bound_rows.borrow_mut().remove(&row_box);
            if let Some(w) = rc.row_pool.borrow().get(&row_box) {
                w.rendered_key.set(None);
            }
        }
    });

    factory.connect_teardown(move |_, item| {
        let Some(list_item) = item.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() else {
            return;
        };
        if let Some(rc) = weak.upgrade() {
            rc.bound_rows.borrow_mut().remove(&row_box);
            rc.row_pool.borrow_mut().remove(&row_box);
        }
    });
}

fn wire_controls(inner: &Rc<NetworkMonitorInner>) {
    let weak = Rc::downgrade(inner);
    inner.live_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            let next = !rc.state.borrow().live_monitoring;
            set_live_state(&rc, next, true);
        }
    });

    for (btn, secs) in [
        (&inner.iv_1s_btn, 1u32),
        (&inner.iv_2s_btn, 2u32),
        (&inner.iv_5s_btn, 5u32),
    ] {
        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                set_interval_state(&rc, secs, true);
            }
        });
    }

    let weak = Rc::downgrade(inner);
    inner.selection.connect_selected_notify(move |sel| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.syncing_selection.get() {
            return;
        }
        let pos = sel.selected();
        if pos == gtk4::INVALID_LIST_POSITION {
            return;
        }
        let chosen = {
            let st = rc.state.borrow();
            st.snapshot
                .as_ref()
                .and_then(|s| s.interfaces.get(pos as usize))
                .map(|i| i.name.clone())
        };
        if let Some(name) = chosen {
            {
                let mut st = rc.state.borrow_mut();
                st.user_selected_iface = Some(name.clone());
                st.selected_iface = Some(name);
            }
            refresh_summary_chart_and_details(&rc);
        }
    });

    let vadj = inner.iface_scroll.vadjustment();
    let weak = Rc::downgrade(inner);
    vadj.connect_value_changed(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_iface_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    vadj.connect_page_size_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_iface_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    vadj.connect_upper_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_iface_rows(&rc);
        }
    });
}
