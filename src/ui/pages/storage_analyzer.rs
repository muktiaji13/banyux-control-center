// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::HealthThresholds;
use crate::system::process::SortOrder;
use crate::system::storage::StorageVolume;
use crate::system::storage_scan::{
    query_dir_children, query_large_files, DirSortColumn, ScanOutcome, ScanProgress, ScanSummary,
    ScanWorkerEvent,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use crate::utils::format::{format_percent, format_process_memory};
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::Arc;

const VOL_DEV_WIDTH: i32 = 136;
const VOL_FS_WIDTH: i32 = 76;
const VOL_NUM_WIDTH: i32 = 96;
const VOL_PCT_WIDTH: i32 = 76;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanTargetMode {
    SelectedVolume,
    HomeDir,
}

#[derive(Clone, PartialEq, Eq)]
struct RenderedDirRow {
    node_idx: usize,
    name: Arc<str>,
    meta_text: String,
    total_bytes: u64,
    share_tenths: u16,
    unreadable: bool,
}

struct DirRowWidgets {
    name_lbl: gtk4::Label,
    meta_lbl: gtk4::Label,
    pct_lbl: gtk4::Label,
    size_lbl: gtk4::Label,
    share_bar: gtk4::ProgressBar,
    open_btn: gtk4::Button,
    slot_idx: Cell<usize>,
    rendered_key: Cell<Option<(u64, usize)>>,
    rendered: RefCell<Option<RenderedDirRow>>,
}

#[derive(Clone, PartialEq, Eq)]
struct RenderedFileRow {
    file_idx: usize,
    name: Arc<str>,
    parent_dir: Arc<str>,
    file_type: &'static str,
    size_bytes: u64,
    rel_permille: u16,
}

struct FileRowWidgets {
    name_lbl: gtk4::Label,
    size_lbl: gtk4::Label,
    rel_bar: gtk4::ProgressBar,
    type_lbl: gtk4::Label,
    loc_lbl: gtk4::Label,
    rendered_key: Cell<Option<(u64, usize)>>,
    rendered: RefCell<Option<RenderedFileRow>>,
}

struct MutableState {
    volumes: Vec<StorageVolume>,
    selected_vol_idx: usize,
    home_dir: Option<PathBuf>,
    target_mode: ScanTargetMode,
    is_scanning: bool,
    active_scan_id: u64,
    has_scan_state: bool,
    status_text: String,
    summary: Option<ScanSummary>,
    current_dir_idx: usize,
    dir_sort_by: DirSortColumn,
    dir_sort_order: SortOrder,
    displayed_dir_indices: Vec<usize>,
    dir_view_gen: u64,
    file_search: String,
    file_sort_order: SortOrder,
    displayed_file_indices: Vec<usize>,
    file_view_gen: u64,
}

struct StorageAnalyzerInner {
    thresholds: HealthThresholds,
    header: PageHeader,
    ov_title_lbl: gtk4::Label,
    ov_meta_lbl: gtk4::Label,
    ov_sub_lbl: gtk4::Label,
    ov_pct_lbl: gtk4::Label,
    ov_bar: gtk4::ProgressBar,
    vol_list_box: gtk4::Box,
    vol_row_btns: RefCell<Vec<gtk4::Button>>,
    tab_vol_btn: gtk4::Button,
    tab_home_btn: gtk4::Button,
    target_path_lbl: gtk4::Label,
    start_scan_btn: gtk4::Button,
    cancel_scan_btn: gtk4::Button,
    clear_scan_btn: gtk4::Button,
    scan_badge: StatusBadge,
    scan_progress_bar: gtk4::ProgressBar,
    scan_detail_lbl: gtk4::Label,
    // Directory Explorer widgets
    parent_btn: gtk4::Button,
    dir_sort_size_btn: gtk4::Button,
    dir_sort_size_lbl: gtk4::Label,
    dir_sort_name_btn: gtk4::Button,
    dir_sort_name_lbl: gtk4::Label,
    dir_path_lbl: gtk4::Label,
    dir_stats_lbl: gtk4::Label,
    dir_stack: gtk4::Stack,
    dir_empty_lbl: gtk4::Label,
    dir_scroll: gtk4::ScrolledWindow,
    dir_string_list: gtk4::StringList,
    dir_pool: RefCell<HashMap<gtk4::Box, DirRowWidgets>>,
    dir_bound: RefCell<HashMap<gtk4::Box, usize>>,
    // Large Files widgets
    file_count_lbl: gtk4::Label,
    file_sort_btn: gtk4::Button,
    file_sort_lbl: gtk4::Label,
    file_search_entry: gtk4::SearchEntry,
    file_stack: gtk4::Stack,
    file_empty_lbl: gtk4::Label,
    file_scroll: gtk4::ScrolledWindow,
    file_string_list: gtk4::StringList,
    file_pool: RefCell<HashMap<gtk4::Box, FileRowWidgets>>,
    file_bound: RefCell<HashMap<gtk4::Box, usize>>,
    syncing_search: Cell<bool>,
    state: RefCell<MutableState>,
    on_start_scan: Rc<dyn Fn(PathBuf)>,
    on_cancel_scan: Rc<dyn Fn()>,
    on_clear_scan: Rc<dyn Fn()>,
}

#[derive(Clone)]
pub struct StorageAnalyzerPage {
    root: gtk4::Box,
    inner: Rc<StorageAnalyzerInner>,
}

impl StorageAnalyzerPage {
    pub fn new(
        thresholds: HealthThresholds,
        on_refresh_volumes: Rc<dyn Fn()>,
        on_start_scan: Rc<dyn Fn(PathBuf)>,
        on_cancel_scan: Rc<dyn Fn()>,
        on_clear_scan: Rc<dyn Fn()>,
    ) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        root.set_margin_top(16);
        root.set_margin_bottom(16);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let refresh_cb = on_refresh_volumes;
        let header = PageHeader::new_with_refresh(
            "Storage Analyzer",
            "Inspect mounted volumes, analyze directory usage, and discover large files safely (read-only)",
            move || refresh_cb(),
        );
        root.append(header.widget());

        // 1. Storage Overview & Mounted Volumes Panel
        let overview_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        overview_panel.add_css_class("surface-panel");
        overview_panel.set_hexpand(true);

        let ov_top = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        ov_top.set_margin_top(12);
        ov_top.set_margin_bottom(12);
        ov_top.set_margin_start(16);
        ov_top.set_margin_end(16);

        let ov_hdr_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let ov_left = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        ov_left.set_hexpand(true);

        let ov_title_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        ov_title_row.append(&icon_image(IconName::HardDrive, IconTone::Primary, 18));
        let ov_title_lbl = gtk4::Label::new(Some("Primary Volume (/)"));
        ov_title_lbl.add_css_class("title-md");
        ov_title_lbl.set_halign(gtk4::Align::Start);
        ov_title_row.append(&ov_title_lbl);

        let ov_meta_lbl = gtk4::Label::new(Some("—"));
        ov_meta_lbl.add_css_class("mono-xs-muted");
        ov_meta_lbl.set_valign(gtk4::Align::Center);
        ov_title_row.append(&ov_meta_lbl);
        ov_left.append(&ov_title_row);

        let ov_sub_lbl = gtk4::Label::new(Some("Reading volume capacity…"));
        ov_sub_lbl.add_css_class("body-sm-muted");
        ov_sub_lbl.set_halign(gtk4::Align::Start);
        ov_left.append(&ov_sub_lbl);

        let ov_pct_lbl = gtk4::Label::new(Some("0.0% Used"));
        ov_pct_lbl.add_css_class("mono-md");
        ov_pct_lbl.add_css_class("tabular-nums");
        ov_pct_lbl.set_valign(gtk4::Align::Center);

        ov_hdr_row.append(&ov_left);
        ov_hdr_row.append(&ov_pct_lbl);
        ov_top.append(&ov_hdr_row);

        let ov_bar = gtk4::ProgressBar::new();
        ov_bar.add_css_class("metric-bar");
        ov_bar.set_hexpand(true);
        ov_top.append(&ov_bar);
        overview_panel.append(&ov_top);

        // Mounted Volumes Table Header + Compact Scrollable List
        let vol_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        vol_hdr.add_css_class("tm-table-header");
        vol_hdr.set_hexpand(true);
        let vh_mnt = make_col_hdr("Mount Point", gtk4::Align::Start, true, -1);
        let vh_dev = make_col_hdr("Device", gtk4::Align::Start, false, VOL_DEV_WIDTH);
        let vh_fs = make_col_hdr("Filesystem", gtk4::Align::Start, false, VOL_FS_WIDTH);
        let vh_tot = make_col_hdr("Total", gtk4::Align::End, false, VOL_NUM_WIDTH);
        let vh_used = make_col_hdr("Used", gtk4::Align::End, false, VOL_NUM_WIDTH);
        let vh_avail = make_col_hdr("Available", gtk4::Align::End, false, VOL_NUM_WIDTH);
        let vh_pct = make_col_hdr("Usage", gtk4::Align::End, false, VOL_PCT_WIDTH);
        vol_hdr.append(&vh_mnt);
        vol_hdr.append(&vh_dev);
        vol_hdr.append(&vh_fs);
        vol_hdr.append(&vh_tot);
        vol_hdr.append(&vh_used);
        vol_hdr.append(&vh_avail);
        vol_hdr.append(&vh_pct);
        overview_panel.append(&vol_hdr);

        let vol_list_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        vol_list_box.set_hexpand(true);

        let vol_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .propagate_natural_height(true)
            .max_content_height(104)
            .hexpand(true)
            .child(&vol_list_box)
            .build();
        overview_panel.append(&vol_scroll);
        root.append(&overview_panel);

        // 2. Scan Controls & Live Progress Card
        let scan_card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        scan_card.add_css_class("surface-card");
        scan_card.set_hexpand(true);

        let ctrl_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        ctrl_row.set_hexpand(true);

        let target_tabs = gtk4::Box::new(gtk4::Orientation::Horizontal, 2);
        target_tabs.add_css_class("tm-scope-bar");
        target_tabs.set_valign(gtk4::Align::Center);

        let tab_vol_btn = gtk4::Button::with_label("Selected Volume");
        tab_vol_btn.add_css_class("tm-scope-tab");
        tab_vol_btn.add_css_class("active");

        let tab_home_btn = gtk4::Button::with_label("Home (~)");
        tab_home_btn.add_css_class("tm-scope-tab");

        target_tabs.append(&tab_vol_btn);
        target_tabs.append(&tab_home_btn);
        ctrl_row.append(&target_tabs);

        let target_pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        target_pill.add_css_class("tm-top-mem-pill");
        target_pill.set_valign(gtk4::Align::Center);
        let target_path_lbl = gtk4::Label::new(Some("Target: /"));
        target_path_lbl.add_css_class("mono-xs-muted");
        target_path_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
        target_path_lbl.set_max_width_chars(34);
        target_pill.append(&target_path_lbl);
        ctrl_row.append(&target_pill);

        let ctrl_spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        ctrl_spacer.set_hexpand(true);
        ctrl_row.append(&ctrl_spacer);

        let start_scan_btn = gtk4::Button::with_label("Start Scan");
        start_scan_btn.add_css_class("btn-primary");

        let cancel_scan_btn = gtk4::Button::with_label("Cancel Scan");
        cancel_scan_btn.add_css_class("btn-secondary");
        cancel_scan_btn.set_sensitive(false);

        let clear_scan_btn = gtk4::Button::with_label("Clear Status");
        clear_scan_btn.add_css_class("btn-secondary");
        clear_scan_btn.set_sensitive(false);

        ctrl_row.append(&start_scan_btn);
        ctrl_row.append(&cancel_scan_btn);
        ctrl_row.append(&clear_scan_btn);
        scan_card.append(&ctrl_row);

        let status_strip = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        status_strip.add_css_class("sa-scan-strip");
        status_strip.set_hexpand(true);

        let scan_badge = StatusBadge::new(BadgeTone::Muted, true, "Ready");
        status_strip.append(scan_badge.widget());

        let scan_progress_bar = gtk4::ProgressBar::new();
        scan_progress_bar.add_css_class("metric-bar");
        scan_progress_bar.set_width_request(130);
        scan_progress_bar.set_valign(gtk4::Align::Center);
        scan_progress_bar.set_pulse_step(0.18);
        status_strip.append(&scan_progress_bar);

        let scan_detail_lbl = gtk4::Label::new(Some(
            "Read-only mode • Click Start Scan to analyze directory and file usage",
        ));
        scan_detail_lbl.add_css_class("mono-xs-muted");
        scan_detail_lbl.add_css_class("tabular-nums");
        scan_detail_lbl.set_hexpand(true);
        scan_detail_lbl.set_halign(gtk4::Align::Start);
        scan_detail_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        status_strip.append(&scan_detail_lbl);

        scan_card.append(&status_strip);
        root.append(&scan_card);

        // 3. Two-Column Analysis Workspace: Directory Usage Explorer + Largest Files
        let split = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        split.set_homogeneous(true);
        split.set_hexpand(true);
        split.set_vexpand(true);

        // Left: Directory Usage Explorer
        let dir_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        dir_panel.add_css_class("surface-panel");
        dir_panel.set_hexpand(true);
        dir_panel.set_vexpand(true);

        let dir_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        dir_hdr.add_css_class("panel-header");
        let dir_title = gtk4::Label::new(Some("Directory Usage"));
        dir_title.add_css_class("title-md");
        dir_title.set_halign(gtk4::Align::Start);
        dir_hdr.append(&dir_title);

        let dir_hdr_spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        dir_hdr_spacer.set_hexpand(true);
        dir_hdr.append(&dir_hdr_spacer);

        let parent_btn = gtk4::Button::with_label("↑ Parent");
        parent_btn.add_css_class("tm-quick-sort-btn");
        parent_btn.set_sensitive(false);
        dir_hdr.append(&parent_btn);

        let (dir_sort_size_btn, dir_sort_size_lbl) = make_sort_pill("Size ↓", true);
        let (dir_sort_name_btn, dir_sort_name_lbl) = make_sort_pill("Name", false);
        dir_hdr.append(&dir_sort_size_btn);
        dir_hdr.append(&dir_sort_name_btn);
        dir_panel.append(&dir_hdr);

        let dir_subbar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        dir_subbar.add_css_class("sa-subbar");
        let dir_path_lbl = gtk4::Label::new(Some("No folder loaded"));
        dir_path_lbl.add_css_class("mono-xs-muted");
        dir_path_lbl.set_hexpand(true);
        dir_path_lbl.set_halign(gtk4::Align::Start);
        dir_path_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Start);

        let dir_stats_lbl = gtk4::Label::new(Some("—"));
        dir_stats_lbl.add_css_class("mono-xs-muted");
        dir_stats_lbl.add_css_class("tabular-nums");
        dir_stats_lbl.set_halign(gtk4::Align::End);

        dir_subbar.append(&dir_path_lbl);
        dir_subbar.append(&dir_stats_lbl);
        dir_panel.append(&dir_subbar);

        let dir_string_list = gtk4::StringList::new(&[]);
        let dir_selection = gtk4::NoSelection::new(Some(dir_string_list.clone()));
        let dir_factory = gtk4::SignalListItemFactory::new();
        let dir_list_view = gtk4::ListView::new(Some(dir_selection), Some(dir_factory.clone()));
        dir_list_view.add_css_class("tm-listview");
        dir_list_view.set_single_click_activate(false);

        let dir_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(210)
            .hexpand(true)
            .vexpand(true)
            .child(&dir_list_view)
            .build();

        let dir_empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        dir_empty_box.set_valign(gtk4::Align::Center);
        dir_empty_box.set_halign(gtk4::Align::Center);
        dir_empty_box.set_margin_top(24);
        dir_empty_box.set_margin_bottom(24);
        dir_empty_box.set_margin_start(16);
        dir_empty_box.set_margin_end(16);
        let dir_empty_lbl = gtk4::Label::new(Some(
            "No directory scan loaded yet.\nSelect a volume or Home (~) and click Start Scan.",
        ));
        dir_empty_lbl.add_css_class("body-sm-muted");
        dir_empty_lbl.set_justify(gtk4::Justification::Center);
        dir_empty_lbl.set_wrap(true);
        dir_empty_box.append(&dir_empty_lbl);

        let dir_stack = gtk4::Stack::new();
        dir_stack.set_hhomogeneous(false);
        dir_stack.set_vhomogeneous(false);
        dir_stack.set_hexpand(true);
        dir_stack.set_vexpand(true);
        dir_stack.add_named(&dir_empty_box, Some("empty"));
        dir_stack.add_named(&dir_scroll, Some("list"));
        dir_stack.set_visible_child_name("empty");
        dir_panel.append(&dir_stack);

        // Right: Largest Files Discovery
        let file_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        file_panel.add_css_class("surface-panel");
        file_panel.set_hexpand(true);
        file_panel.set_vexpand(true);

        let file_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        file_hdr.add_css_class("panel-header");
        let file_title = gtk4::Label::new(Some("Largest Files"));
        file_title.add_css_class("title-md");
        file_title.set_halign(gtk4::Align::Start);
        file_hdr.append(&file_title);

        let file_count_lbl = gtk4::Label::new(Some("0 files"));
        file_count_lbl.add_css_class("mono-xs-muted");
        file_count_lbl.add_css_class("tabular-nums");
        file_hdr.append(&file_count_lbl);

        let file_hdr_spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        file_hdr_spacer.set_hexpand(true);
        file_hdr.append(&file_hdr_spacer);

        let (file_sort_btn, file_sort_lbl) = make_sort_pill("Size ↓", true);
        file_hdr.append(&file_sort_btn);
        file_panel.append(&file_hdr);

        let file_filter_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        file_filter_bar.add_css_class("sa-subbar");
        let file_search_entry = gtk4::SearchEntry::new();
        file_search_entry.add_css_class("tm-search-entry");
        file_search_entry.set_placeholder_text(Some("Filter largest files by filename…"));
        file_search_entry.set_hexpand(true);
        file_filter_bar.append(&file_search_entry);
        file_panel.append(&file_filter_bar);

        let file_string_list = gtk4::StringList::new(&[]);
        let file_selection = gtk4::NoSelection::new(Some(file_string_list.clone()));
        let file_factory = gtk4::SignalListItemFactory::new();
        let file_list_view = gtk4::ListView::new(Some(file_selection), Some(file_factory.clone()));
        file_list_view.add_css_class("tm-listview");

        let file_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(210)
            .hexpand(true)
            .vexpand(true)
            .child(&file_list_view)
            .build();

        let file_empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        file_empty_box.set_valign(gtk4::Align::Center);
        file_empty_box.set_halign(gtk4::Align::Center);
        file_empty_box.set_margin_top(24);
        file_empty_box.set_margin_bottom(24);
        file_empty_box.set_margin_start(16);
        file_empty_box.set_margin_end(16);
        let file_empty_lbl = gtk4::Label::new(Some(
            "Largest regular files in the scanned path will appear here.",
        ));
        file_empty_lbl.add_css_class("body-sm-muted");
        file_empty_lbl.set_justify(gtk4::Justification::Center);
        file_empty_lbl.set_wrap(true);
        file_empty_box.append(&file_empty_lbl);

        let file_stack = gtk4::Stack::new();
        file_stack.set_hhomogeneous(false);
        file_stack.set_vhomogeneous(false);
        file_stack.set_hexpand(true);
        file_stack.set_vexpand(true);
        file_stack.add_named(&file_empty_box, Some("empty"));
        file_stack.add_named(&file_scroll, Some("list"));
        file_stack.set_visible_child_name("empty");
        file_panel.append(&file_stack);

        split.append(&dir_panel);
        split.append(&file_panel);
        root.append(&split);

        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_dir());
        if home_dir.is_none() {
            tab_home_btn.set_visible(false);
        }

        let inner = Rc::new(StorageAnalyzerInner {
            thresholds,
            header,
            ov_title_lbl,
            ov_meta_lbl,
            ov_sub_lbl,
            ov_pct_lbl,
            ov_bar,
            vol_list_box,
            vol_row_btns: RefCell::new(Vec::new()),
            tab_vol_btn,
            tab_home_btn,
            target_path_lbl,
            start_scan_btn,
            cancel_scan_btn,
            clear_scan_btn,
            scan_badge,
            scan_progress_bar,
            scan_detail_lbl,
            parent_btn,
            dir_sort_size_btn,
            dir_sort_size_lbl,
            dir_sort_name_btn,
            dir_sort_name_lbl,
            dir_path_lbl,
            dir_stats_lbl,
            dir_stack,
            dir_empty_lbl,
            dir_scroll,
            dir_string_list,
            dir_pool: RefCell::new(HashMap::new()),
            dir_bound: RefCell::new(HashMap::new()),
            file_count_lbl,
            file_sort_btn,
            file_sort_lbl,
            file_search_entry,
            file_stack,
            file_empty_lbl,
            file_scroll,
            file_string_list,
            file_pool: RefCell::new(HashMap::new()),
            file_bound: RefCell::new(HashMap::new()),
            syncing_search: Cell::new(false),
            state: RefCell::new(MutableState {
                volumes: Vec::new(),
                selected_vol_idx: 0,
                home_dir,
                target_mode: ScanTargetMode::SelectedVolume,
                is_scanning: false,
                active_scan_id: 0,
                has_scan_state: false,
                status_text: "Ready".to_string(),
                summary: None,
                current_dir_idx: 0,
                dir_sort_by: DirSortColumn::Size,
                dir_sort_order: SortOrder::Descending,
                displayed_dir_indices: Vec::new(),
                dir_view_gen: 1,
                file_search: String::new(),
                file_sort_order: SortOrder::Descending,
                displayed_file_indices: Vec::new(),
                file_view_gen: 1,
            }),
            on_start_scan,
            on_cancel_scan,
            on_clear_scan,
        });

        wire_dir_factory(&dir_factory, Rc::downgrade(&inner));
        wire_file_factory(&file_factory, Rc::downgrade(&inner));
        wire_controls(&inner, &dir_list_view);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn apply_volumes(&self, volumes: Vec<StorageVolume>, sampled_hms: &str) {
        self.inner.header.set_sampled_time(sampled_hms);
        {
            let mut st = self.inner.state.borrow_mut();
            let prev_mnt = st
                .volumes
                .get(st.selected_vol_idx)
                .map(|v| v.mount_point.clone());
            st.volumes = volumes;
            st.selected_vol_idx = prev_mnt
                .and_then(|m| st.volumes.iter().position(|v| v.mount_point == m))
                .unwrap_or(0);
        }
        rebuild_volume_rows(&self.inner);
        sync_overview_and_target_widgets(&self.inner);
    }

    pub fn select_volume(&self, idx: usize) {
        {
            let mut st = self.inner.state.borrow_mut();
            if idx >= st.volumes.len() {
                return;
            }
            st.selected_vol_idx = idx;
            st.target_mode = ScanTargetMode::SelectedVolume;
        }
        sync_volume_row_active_classes(&self.inner);
        sync_overview_and_target_widgets(&self.inner);
    }

    pub fn volume_count(&self) -> usize {
        self.inner.state.borrow().volumes.len()
    }

    pub fn selected_mount_point(&self) -> Option<String> {
        let st = self.inner.state.borrow();
        st.volumes
            .get(st.selected_vol_idx)
            .map(|v| v.mount_point.clone())
    }

    pub fn scan_target_path(&self) -> PathBuf {
        resolve_scan_target(&self.inner.state.borrow())
    }

    pub fn is_scanning(&self) -> bool {
        self.inner.state.borrow().is_scanning
    }

    pub fn status_badge_text(&self) -> String {
        self.inner.state.borrow().status_text.clone()
    }

    pub fn mark_scan_started(&self, scan_id: u64, target: &Path) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.is_scanning = true;
            st.active_scan_id = scan_id;
            st.has_scan_state = true;
            st.status_text = "Scanning".to_string();
        }
        self.inner
            .target_path_lbl
            .set_text(&format!("Target: {}", target.display()));
        self.inner.scan_badge.set_state(BadgeTone::Info, "Scanning");
        self.inner.scan_progress_bar.set_fraction(0.0);
        self.inner.scan_progress_bar.pulse();
        self.inner.scan_detail_lbl.set_text(&format!(
            "Scanning {} in background (read-only)…",
            target.display()
        ));
        sync_scan_buttons(&self.inner);
    }

    pub fn mark_scan_cancelled(&self) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.is_scanning = false;
            st.active_scan_id = 0;
            st.has_scan_state = true;
            st.status_text = "Cancelled".to_string();
        }
        self.inner
            .scan_badge
            .set_state(BadgeTone::Warning, "Cancelled");
        self.inner.scan_progress_bar.set_fraction(0.0);
        self.inner
            .scan_detail_lbl
            .set_text("Scan cancelled by user • Existing filesystem untouched");
        sync_scan_buttons(&self.inner);
    }

    pub fn clear_scan_state(&self) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.is_scanning = false;
            st.active_scan_id = 0;
            st.has_scan_state = false;
            st.status_text = "Ready".to_string();
            st.summary = None;
            st.current_dir_idx = 0;
            st.displayed_dir_indices.clear();
            st.displayed_dir_indices.shrink_to_fit();
            st.displayed_file_indices.clear();
            st.displayed_file_indices.shrink_to_fit();
            st.file_search.clear();
            st.dir_view_gen = st.dir_view_gen.wrapping_add(1);
            st.file_view_gen = st.file_view_gen.wrapping_add(1);
        }

        for w in self.inner.dir_pool.borrow().values() {
            w.rendered_key.set(None);
            *w.rendered.borrow_mut() = None;
        }
        for w in self.inner.file_pool.borrow().values() {
            w.rendered_key.set(None);
            *w.rendered.borrow_mut() = None;
        }

        self.inner.syncing_search.set(true);
        self.inner.file_search_entry.set_text("");
        self.inner.syncing_search.set(false);

        self.inner.scan_badge.set_state(BadgeTone::Muted, "Ready");
        self.inner.scan_progress_bar.set_fraction(0.0);
        self.inner
            .scan_detail_lbl
            .set_text("Read-only mode • Click Start Scan to analyze directory and file usage");

        splice_positional_list(&self.inner.dir_string_list, 0);
        splice_positional_list(&self.inner.file_string_list, 0);
        self.inner.dir_path_lbl.set_text("No folder loaded");
        self.inner.dir_stats_lbl.set_text("—");
        self.inner.parent_btn.set_sensitive(false);
        self.inner.dir_empty_lbl.set_text(
            "No directory scan loaded yet.\nSelect a volume or Home (~) and click Start Scan.",
        );
        self.inner.dir_stack.set_visible_child_name("empty");
        self.inner.file_count_lbl.set_text("0 files");
        self.inner
            .file_empty_lbl
            .set_text("Largest regular files in the scanned path will appear here.");
        self.inner.file_stack.set_visible_child_name("empty");
        sync_scan_buttons(&self.inner);
    }

    pub fn handle_worker_event(&self, active_scan_id: u64, event: ScanWorkerEvent) {
        let tracked_id = self.inner.state.borrow().active_scan_id;
        match event {
            ScanWorkerEvent::Progress { scan_id, progress } => {
                if active_scan_id == 0
                    || scan_id != active_scan_id
                    || (tracked_id != 0 && tracked_id != scan_id)
                {
                    return;
                }
                apply_progress(&self.inner, &progress);
            }
            ScanWorkerEvent::Finished { scan_id, outcome } => {
                if active_scan_id == 0
                    || scan_id != active_scan_id
                    || (tracked_id != 0 && tracked_id != scan_id)
                {
                    return;
                }
                apply_outcome(&self.inner, outcome);
            }
        }
    }

    pub fn displayed_dir_names(&self) -> Vec<String> {
        let st = self.inner.state.borrow();
        let Some(sum) = &st.summary else {
            return Vec::new();
        };
        st.displayed_dir_indices
            .iter()
            .filter_map(|&idx| sum.tree.nodes.get(idx).map(|n| n.name.to_string()))
            .collect()
    }

    pub fn current_dir_path(&self) -> Option<PathBuf> {
        let st = self.inner.state.borrow();
        let sum = st.summary.as_ref()?;
        sum.tree
            .nodes
            .get(st.current_dir_idx)
            .map(|n| n.path.clone())
    }

    pub fn can_navigate_parent(&self) -> bool {
        let st = self.inner.state.borrow();
        st.summary
            .as_ref()
            .and_then(|s| s.tree.nodes.get(st.current_dir_idx))
            .and_then(|n| n.parent)
            .is_some()
    }

    pub fn open_directory_at(&self, row_idx: usize) -> bool {
        open_dir_row(&self.inner, row_idx)
    }

    pub fn navigate_parent(&self) -> bool {
        navigate_to_parent(&self.inner)
    }

    pub fn set_dir_sort(&self, col: DirSortColumn) {
        update_dir_sort(&self.inner, col);
    }

    pub fn displayed_large_file_names(&self) -> Vec<String> {
        let st = self.inner.state.borrow();
        let Some(sum) = &st.summary else {
            return Vec::new();
        };
        st.displayed_file_indices
            .iter()
            .filter_map(|&idx| sum.large_files.get(idx).map(|f| f.name.to_string()))
            .collect()
    }

    pub fn set_file_search(&self, query: &str) {
        self.inner.syncing_search.set(true);
        self.inner.file_search_entry.set_text(query);
        self.inner.syncing_search.set(false);
        apply_file_search(&self.inner, query);
    }

    pub fn toggle_file_sort(&self) {
        flip_file_sort_order(&self.inner);
    }

    pub fn scan_detail_text(&self) -> String {
        self.inner.scan_detail_lbl.text().to_string()
    }

    pub fn dir_empty_text(&self) -> String {
        self.inner.dir_empty_lbl.text().to_string()
    }

    pub fn scroll_lists_to_bottom_for_test(&self) {
        let dv = self.inner.dir_scroll.vadjustment();
        dv.set_value((dv.upper() - dv.page_size()).max(0.0));
        hydrate_visible_dir_rows(&self.inner);

        let fv = self.inner.file_scroll.vadjustment();
        fv.set_value((fv.upper() - fv.page_size()).max(0.0));
        hydrate_visible_file_rows(&self.inner);
    }

    pub fn bound_dir_row_names_for_test(&self) -> Vec<String> {
        let pool = self.inner.dir_pool.borrow();
        let mut items: Vec<(usize, String)> = self
            .inner
            .dir_bound
            .borrow()
            .iter()
            .filter_map(|(b, &slot)| pool.get(b).map(|w| (slot, w.name_lbl.text().to_string())))
            .collect();
        items.sort_by_key(|(slot, _)| *slot);
        items.into_iter().map(|(_, s)| s).collect()
    }

    pub fn bound_file_row_names_for_test(&self) -> Vec<String> {
        let pool = self.inner.file_pool.borrow();
        let mut items: Vec<(usize, String)> = self
            .inner
            .file_bound
            .borrow()
            .iter()
            .filter_map(|(b, &slot)| pool.get(b).map(|w| (slot, w.name_lbl.text().to_string())))
            .collect();
        items.sort_by_key(|(slot, _)| *slot);
        items.into_iter().map(|(_, s)| s).collect()
    }
}

fn make_col_hdr(title: &str, align: gtk4::Align, hexpand: bool, width: i32) -> gtk4::Label {
    let lbl = gtk4::Label::new(Some(title));
    lbl.add_css_class("label-md-muted");
    lbl.set_halign(gtk4::Align::Fill);
    lbl.set_xalign(if align == gtk4::Align::End { 1.0 } else { 0.0 });
    lbl.set_hexpand(hexpand);
    if width > 0 {
        lbl.set_size_request(width, -1);
    }
    lbl
}

fn make_sort_pill(label: &str, active: bool) -> (gtk4::Button, gtk4::Label) {
    let lbl = gtk4::Label::new(Some(label));
    let btn = gtk4::Button::new();
    btn.add_css_class("tm-sort-btn");
    if active {
        btn.add_css_class("active");
    }
    btn.set_child(Some(&lbl));
    (btn, lbl)
}

fn resolve_scan_target(st: &MutableState) -> PathBuf {
    if st.target_mode == ScanTargetMode::HomeDir {
        if let Some(home) = &st.home_dir {
            return home.clone();
        }
    }
    st.volumes
        .get(st.selected_vol_idx)
        .map(|v| PathBuf::from(&v.mount_point))
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn rebuild_volume_rows(inner: &Rc<StorageAnalyzerInner>) {
    while let Some(child) = inner.vol_list_box.first_child() {
        inner.vol_list_box.remove(&child);
    }
    inner.vol_row_btns.borrow_mut().clear();

    let (vols, selected_idx) = {
        let st = inner.state.borrow();
        (st.volumes.clone(), st.selected_vol_idx)
    };

    let mut btns = Vec::with_capacity(vols.len());
    for (idx, vol) in vols.iter().enumerate() {
        let row_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        row_box.set_hexpand(true);

        let mnt_lbl = gtk4::Label::new(Some(&vol.mount_point));
        mnt_lbl.add_css_class("mono-sm");
        mnt_lbl.set_halign(gtk4::Align::Fill);
        mnt_lbl.set_xalign(0.0);
        mnt_lbl.set_hexpand(true);
        mnt_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

        let dev_lbl = gtk4::Label::new(Some(vol.short_device()));
        dev_lbl.add_css_class("mono-sm-muted");
        dev_lbl.set_halign(gtk4::Align::Fill);
        dev_lbl.set_xalign(0.0);
        dev_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
        dev_lbl.set_size_request(VOL_DEV_WIDTH, -1);

        let fs_lbl = gtk4::Label::new(Some(&vol.fs_type));
        fs_lbl.add_css_class("mono-sm-muted");
        fs_lbl.set_halign(gtk4::Align::Fill);
        fs_lbl.set_xalign(0.0);
        fs_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        fs_lbl.set_size_request(VOL_FS_WIDTH, -1);

        let tot_lbl = gtk4::Label::new(Some(&format_process_memory(vol.total_bytes)));
        tot_lbl.add_css_class("mono-sm");
        tot_lbl.add_css_class("tabular-nums");
        tot_lbl.set_halign(gtk4::Align::Fill);
        tot_lbl.set_xalign(1.0);
        tot_lbl.set_size_request(VOL_NUM_WIDTH, -1);

        let used_lbl = gtk4::Label::new(Some(&format_process_memory(vol.used_bytes)));
        used_lbl.add_css_class("mono-sm");
        used_lbl.add_css_class("tabular-nums");
        used_lbl.set_halign(gtk4::Align::Fill);
        used_lbl.set_xalign(1.0);
        used_lbl.set_size_request(VOL_NUM_WIDTH, -1);

        let avail_lbl = gtk4::Label::new(Some(&format_process_memory(vol.avail_bytes)));
        avail_lbl.add_css_class("mono-sm-muted");
        avail_lbl.add_css_class("tabular-nums");
        avail_lbl.set_halign(gtk4::Align::Fill);
        avail_lbl.set_xalign(1.0);
        avail_lbl.set_size_request(VOL_NUM_WIDTH, -1);

        let pct_lbl = gtk4::Label::new(Some(&format_percent(vol.usage_percent)));
        pct_lbl.add_css_class("mono-sm");
        pct_lbl.add_css_class("tabular-nums");
        if vol.usage_percent >= inner.thresholds.storage_critical_pct {
            pct_lbl.add_css_class("tone-danger");
        } else if vol.usage_percent >= inner.thresholds.storage_warning_pct {
            pct_lbl.add_css_class("tone-warning");
        } else {
            pct_lbl.add_css_class("tone-primary");
        }
        pct_lbl.set_halign(gtk4::Align::Fill);
        pct_lbl.set_xalign(1.0);
        pct_lbl.set_size_request(VOL_PCT_WIDTH, -1);

        row_box.append(&mnt_lbl);
        row_box.append(&dev_lbl);
        row_box.append(&fs_lbl);
        row_box.append(&tot_lbl);
        row_box.append(&used_lbl);
        row_box.append(&avail_lbl);
        row_box.append(&pct_lbl);

        let btn = gtk4::Button::new();
        btn.add_css_class("sa-volume-row");
        if idx == selected_idx {
            btn.add_css_class("active");
        }
        btn.set_child(Some(&row_box));

        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    st.selected_vol_idx = idx;
                    st.target_mode = ScanTargetMode::SelectedVolume;
                }
                sync_volume_row_active_classes(&rc);
                sync_overview_and_target_widgets(&rc);
            }
        });

        inner.vol_list_box.append(&btn);
        btns.push(btn);
    }

    *inner.vol_row_btns.borrow_mut() = btns;
}

fn sync_volume_row_active_classes(inner: &StorageAnalyzerInner) {
    let selected = inner.state.borrow().selected_vol_idx;
    for (i, btn) in inner.vol_row_btns.borrow().iter().enumerate() {
        if i == selected {
            btn.add_css_class("active");
        } else {
            btn.remove_css_class("active");
        }
    }
}

fn sync_overview_and_target_widgets(inner: &StorageAnalyzerInner) {
    let show_home = {
        let mut st = inner.state.borrow_mut();
        let selected_mnt = st
            .volumes
            .get(st.selected_vol_idx)
            .map(|v| Path::new(&v.mount_point));
        let distinct_home = match (&st.home_dir, selected_mnt) {
            (Some(home), Some(mnt)) => home.as_path() != mnt,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !distinct_home && st.target_mode == ScanTargetMode::HomeDir {
            st.target_mode = ScanTargetMode::SelectedVolume;
        }
        distinct_home
    };
    inner.tab_home_btn.set_visible(show_home);

    let st = inner.state.borrow();
    if let Some(vol) = st.volumes.get(st.selected_vol_idx) {
        let title = if vol.mount_point == "/" {
            "Root Volume (/)".to_string()
        } else {
            format!("Mounted Volume ({})", vol.mount_point)
        };
        inner.ov_title_lbl.set_text(&title);
        inner
            .ov_meta_lbl
            .set_text(&format!("{} • {}", vol.fs_type, vol.device));
        inner.ov_sub_lbl.set_text(&format!(
            "{} used of {} • {} available",
            format_process_memory(vol.used_bytes),
            format_process_memory(vol.total_bytes),
            format_process_memory(vol.avail_bytes)
        ));
        inner
            .ov_pct_lbl
            .set_text(&format!("{} Used", format_percent(vol.usage_percent)));

        inner
            .ov_bar
            .set_fraction((vol.usage_percent as f64 / 100.0).clamp(0.0, 1.0));
        inner.ov_bar.remove_css_class("bar-warning");
        inner.ov_bar.remove_css_class("bar-danger");
        inner.ov_pct_lbl.remove_css_class("tone-warning");
        inner.ov_pct_lbl.remove_css_class("tone-danger");
        if vol.usage_percent >= inner.thresholds.storage_critical_pct {
            inner.ov_bar.add_css_class("bar-danger");
            inner.ov_pct_lbl.add_css_class("tone-danger");
        } else if vol.usage_percent >= inner.thresholds.storage_warning_pct {
            inner.ov_bar.add_css_class("bar-warning");
            inner.ov_pct_lbl.add_css_class("tone-warning");
        }

        let short_mnt = if vol.mount_point == "/" {
            "Volume (/)".to_string()
        } else {
            let name = Path::new(&vol.mount_point)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| vol.mount_point.clone());
            format!("Volume ({name})")
        };
        inner.tab_vol_btn.set_label(&short_mnt);
    } else {
        inner.ov_title_lbl.set_text("Storage Unavailable");
        inner.ov_meta_lbl.set_text("—");
        inner
            .ov_sub_lbl
            .set_text("No mounted storage volumes could be inspected");
        inner.ov_pct_lbl.set_text("—");
        inner.ov_bar.set_fraction(0.0);
    }

    match st.target_mode {
        ScanTargetMode::SelectedVolume => {
            inner.tab_vol_btn.add_css_class("active");
            inner.tab_home_btn.remove_css_class("active");
        }
        ScanTargetMode::HomeDir => {
            inner.tab_vol_btn.remove_css_class("active");
            inner.tab_home_btn.add_css_class("active");
        }
    }

    let target = resolve_scan_target(&st);
    inner
        .target_path_lbl
        .set_text(&format!("Target: {}", target.display()));
}

fn sync_scan_buttons(inner: &StorageAnalyzerInner) {
    let st = inner.state.borrow();
    inner.start_scan_btn.set_sensitive(!st.is_scanning);
    inner.cancel_scan_btn.set_sensitive(st.is_scanning);
    inner
        .clear_scan_btn
        .set_sensitive(!st.is_scanning && st.has_scan_state);
}

fn apply_progress(inner: &StorageAnalyzerInner, prog: &ScanProgress) {
    inner.scan_progress_bar.pulse();
    let restricted_note = if prog.permission_denied_count > 0 {
        format!(" • {} restricted", prog.permission_denied_count)
    } else {
        String::new()
    };
    inner.scan_detail_lbl.set_text(&format!(
        "{} dirs • {} files • {}{} — {}",
        prog.dirs_scanned,
        prog.files_scanned,
        format_process_memory(prog.bytes_scanned),
        restricted_note,
        prog.current_path
    ));
}

fn apply_outcome(inner: &StorageAnalyzerInner, outcome: ScanOutcome) {
    match outcome {
        ScanOutcome::Completed(summary) => {
            inner.header.set_sampled_time(&summary.sampled_time_hms);
            let detail = {
                let mut notes = Vec::new();
                if summary.permission_denied_count > 0 {
                    notes.push(format!(
                        "{} restricted skipped",
                        summary.permission_denied_count
                    ));
                }
                if summary.mounts_skipped > 0 {
                    notes.push(format!("{} other mounts skipped", summary.mounts_skipped));
                }
                if summary.tree.dirs_truncated {
                    notes.push("directory index capped at 25,000".to_string());
                }
                let suffix = if notes.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", notes.join(", "))
                };
                format!(
                    "Scanned {} dirs • {} files • {} in {} ms{}",
                    summary.total_dirs,
                    summary.total_files,
                    format_process_memory(summary.total_bytes),
                    summary.elapsed_ms,
                    suffix
                )
            };

            let badge_tone = if summary.permission_denied_count > 0 {
                BadgeTone::Warning
            } else {
                BadgeTone::Success
            };

            {
                let mut st = inner.state.borrow_mut();
                st.is_scanning = false;
                st.active_scan_id = 0;
                st.has_scan_state = true;
                st.status_text = "Completed".to_string();
                st.current_dir_idx = 0;
                st.summary = Some(summary);
            }

            inner.scan_badge.set_state(badge_tone, "Completed");
            inner.scan_progress_bar.set_fraction(1.0);
            inner.scan_detail_lbl.set_text(&detail);
            sync_scan_buttons(inner);
            recompute_dir_view(inner, true);
            recompute_file_view(inner, true);
        }
        ScanOutcome::Cancelled {
            dirs_scanned,
            files_scanned,
        } => {
            {
                let mut st = inner.state.borrow_mut();
                st.is_scanning = false;
                st.active_scan_id = 0;
                st.has_scan_state = true;
                st.status_text = "Cancelled".to_string();
            }
            inner.scan_badge.set_state(BadgeTone::Warning, "Cancelled");
            inner.scan_progress_bar.set_fraction(0.0);
            inner.scan_detail_lbl.set_text(&format!(
                "Scan cancelled after {dirs_scanned} dirs and {files_scanned} files"
            ));
            sync_scan_buttons(inner);
        }
        ScanOutcome::Failed(msg) => {
            {
                let mut st = inner.state.borrow_mut();
                st.is_scanning = false;
                st.active_scan_id = 0;
                st.has_scan_state = true;
                st.status_text = "Failed".to_string();
            }
            inner.scan_badge.set_state(BadgeTone::Danger, "Failed");
            inner.scan_progress_bar.set_fraction(0.0);
            inner.scan_detail_lbl.set_text(&msg);
            sync_scan_buttons(inner);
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

fn recompute_dir_view(inner: &StorageAnalyzerInner, reset_scroll: bool) {
    let (
        has_summary,
        dir_path_txt,
        stats_txt,
        can_up,
        count,
        sort_by,
        sort_order,
        cur_unreadable,
        cur_direct_subdirs,
    ) = {
        let mut st = inner.state.borrow_mut();
        let sort_by = st.dir_sort_by;
        let sort_order = st.dir_sort_order;
        let raw_cur = st.current_dir_idx;
        let (cur_idx, children, path_txt, stats_txt, can_up, unreadable, direct_subdirs) = {
            let Some(sum) = &st.summary else {
                return;
            };
            let cur_idx = raw_cur.min(sum.tree.nodes.len().saturating_sub(1));
            let children = query_dir_children(&sum.tree, cur_idx, sort_by, sort_order);
            let node = &sum.tree.nodes[cur_idx];
            let path_txt = node.path.to_string_lossy().into_owned();
            let stats_txt = if node.direct_files > 0 {
                format!(
                    "{} subdirs • {} direct files ({}) • {} total",
                    node.direct_subdirs,
                    node.direct_files,
                    format_process_memory(node.direct_file_bytes),
                    format_process_memory(node.total_bytes)
                )
            } else {
                format!(
                    "{} subdirs • {} total",
                    node.direct_subdirs,
                    format_process_memory(node.total_bytes)
                )
            };
            (
                cur_idx,
                children,
                path_txt,
                stats_txt,
                node.parent.is_some(),
                node.unreadable,
                node.direct_subdirs,
            )
        };
        st.current_dir_idx = cur_idx;
        st.displayed_dir_indices = children;
        st.dir_view_gen = st.dir_view_gen.wrapping_add(1);
        (
            true,
            path_txt,
            stats_txt,
            can_up,
            st.displayed_dir_indices.len(),
            sort_by,
            sort_order,
            unreadable,
            direct_subdirs,
        )
    };
    if !has_summary {
        return;
    }

    inner.dir_path_lbl.set_text(&dir_path_txt);
    inner.dir_stats_lbl.set_text(&stats_txt);
    inner.parent_btn.set_sensitive(can_up);
    sync_dir_sort_buttons(inner, sort_by, sort_order);

    splice_positional_list(&inner.dir_string_list, count);
    if count == 0 {
        let empty_msg = if cur_unreadable {
            "Folder contents could not be read (permission denied)."
        } else if cur_direct_subdirs > 0 {
            "Subdirectory listing omitted after reaching the 25,000-folder index limit (size totals remain exact)."
        } else {
            "No subdirectories inside this folder."
        };
        inner.dir_empty_lbl.set_text(empty_msg);
        inner.dir_stack.set_visible_child_name("empty");
    } else {
        inner.dir_stack.set_visible_child_name("list");
        if reset_scroll {
            inner.dir_scroll.vadjustment().set_value(0.0);
        }
        hydrate_visible_dir_rows(inner);
    }
}

fn sync_dir_sort_buttons(inner: &StorageAnalyzerInner, sort_by: DirSortColumn, order: SortOrder) {
    let arrow = match order {
        SortOrder::Descending => "↓",
        SortOrder::Ascending => "↑",
    };
    match sort_by {
        DirSortColumn::Size => {
            inner.dir_sort_size_btn.add_css_class("active");
            inner.dir_sort_name_btn.remove_css_class("active");
            inner.dir_sort_size_lbl.set_text(&format!("Size {arrow}"));
            inner.dir_sort_name_lbl.set_text("Name");
        }
        DirSortColumn::Name => {
            inner.dir_sort_size_btn.remove_css_class("active");
            inner.dir_sort_name_btn.add_css_class("active");
            inner.dir_sort_size_lbl.set_text("Size");
            inner.dir_sort_name_lbl.set_text(&format!("Name {arrow}"));
        }
    }
}

fn recompute_file_view(inner: &StorageAnalyzerInner, reset_scroll: bool) {
    let (count, total_top, has_search, order) = {
        let mut st = inner.state.borrow_mut();
        let Some(sum) = &st.summary else {
            return;
        };
        let order = st.file_sort_order;
        let has_search = !st.file_search.trim().is_empty();
        let indices = query_large_files(&sum.large_files, &st.file_search, order);
        let total_top = sum.large_files.len();
        st.displayed_file_indices = indices;
        st.file_view_gen = st.file_view_gen.wrapping_add(1);
        (
            st.displayed_file_indices.len(),
            total_top,
            has_search,
            order,
        )
    };

    let arrow = match order {
        SortOrder::Descending => "↓",
        SortOrder::Ascending => "↑",
    };
    inner.file_sort_lbl.set_text(&format!("Size {arrow}"));
    if has_search {
        inner
            .file_count_lbl
            .set_text(&format!("{count} of {total_top} files"));
    } else {
        inner.file_count_lbl.set_text(&format!("Top {count} files"));
    }

    splice_positional_list(&inner.file_string_list, count);
    if count == 0 {
        inner.file_empty_lbl.set_text(if has_search {
            "No large files match the current filename filter."
        } else {
            "No non-empty regular files found in the scanned folder."
        });
        inner.file_stack.set_visible_child_name("empty");
    } else {
        inner.file_stack.set_visible_child_name("list");
        if reset_scroll {
            inner.file_scroll.vadjustment().set_value(0.0);
        }
        hydrate_visible_file_rows(inner);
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

fn hydrate_visible_dir_rows(inner: &StorageAnalyzerInner) {
    let total = inner.state.borrow().displayed_dir_indices.len();
    let window = visible_slot_window(&inner.dir_scroll, total);
    let bound: Vec<(gtk4::Box, usize)> = inner
        .dir_bound
        .borrow()
        .iter()
        .filter(|(_, &slot)| window.contains(&slot))
        .map(|(b, &slot)| (b.clone(), slot))
        .collect();
    for (row_box, slot) in bound {
        hydrate_single_dir_row(inner, &row_box, slot);
    }
}

fn hydrate_single_dir_row(inner: &StorageAnalyzerInner, row_box: &gtk4::Box, slot: usize) {
    let pool = inner.dir_pool.borrow();
    let Some(w) = pool.get(row_box) else {
        return;
    };
    w.slot_idx.set(slot);

    let st = inner.state.borrow();
    if w.rendered_key.get() == Some((st.dir_view_gen, slot)) {
        return;
    }
    let Some(sum) = &st.summary else {
        return;
    };
    let Some(&node_idx) = st.displayed_dir_indices.get(slot) else {
        return;
    };
    let Some(node) = sum.tree.nodes.get(node_idx) else {
        return;
    };
    let parent_total = sum
        .tree
        .nodes
        .get(st.current_dir_idx)
        .map(|p| p.total_bytes)
        .unwrap_or(0);
    let share_pct = if parent_total > 0 {
        ((node.total_bytes as f64 / parent_total as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let share_tenths = (share_pct * 10.0).round() as u16;
    let meta_text = if node.unreadable {
        format!(
            "{} dirs • {} files • Restricted",
            node.direct_subdirs, node.recursive_files
        )
    } else {
        format!(
            "{} dirs • {} files",
            node.direct_subdirs, node.recursive_files
        )
    };

    let next_state = RenderedDirRow {
        node_idx,
        name: node.name.clone(),
        meta_text,
        total_bytes: node.total_bytes,
        share_tenths,
        unreadable: node.unreadable,
    };

    w.rendered_key.set(Some((st.dir_view_gen, slot)));
    if w.rendered.borrow().as_ref() == Some(&next_state) {
        return;
    }

    w.name_lbl.set_text(&next_state.name);
    if next_state.name.len() > 26 {
        w.name_lbl.set_tooltip_text(Some(next_state.name.as_ref()));
    } else if w.name_lbl.tooltip_text().is_some() {
        w.name_lbl.set_tooltip_text(None);
    }
    w.meta_lbl.set_text(&next_state.meta_text);
    w.pct_lbl
        .set_text(&format!("{:.1}%", share_tenths as f32 / 10.0));
    w.size_lbl
        .set_text(&format_process_memory(next_state.total_bytes));
    w.share_bar
        .set_fraction((share_pct / 100.0).clamp(0.0, 1.0));
    if share_tenths >= 500 {
        w.share_bar.add_css_class("mem-high");
        w.share_bar.remove_css_class("mem-moderate");
    } else if share_tenths >= 150 {
        w.share_bar.add_css_class("mem-moderate");
        w.share_bar.remove_css_class("mem-high");
    } else {
        w.share_bar.remove_css_class("mem-moderate");
        w.share_bar.remove_css_class("mem-high");
    }
    w.open_btn.set_sensitive(true);
    *w.rendered.borrow_mut() = Some(next_state);
}

fn hydrate_visible_file_rows(inner: &StorageAnalyzerInner) {
    let total = inner.state.borrow().displayed_file_indices.len();
    let window = visible_slot_window(&inner.file_scroll, total);
    let bound: Vec<(gtk4::Box, usize)> = inner
        .file_bound
        .borrow()
        .iter()
        .filter(|(_, &slot)| window.contains(&slot))
        .map(|(b, &slot)| (b.clone(), slot))
        .collect();
    for (row_box, slot) in bound {
        hydrate_single_file_row(inner, &row_box, slot);
    }
}

fn hydrate_single_file_row(inner: &StorageAnalyzerInner, row_box: &gtk4::Box, slot: usize) {
    let pool = inner.file_pool.borrow();
    let Some(w) = pool.get(row_box) else {
        return;
    };

    let st = inner.state.borrow();
    if w.rendered_key.get() == Some((st.file_view_gen, slot)) {
        return;
    }
    let Some(sum) = &st.summary else {
        return;
    };
    let Some(&file_idx) = st.displayed_file_indices.get(slot) else {
        return;
    };
    let Some(file) = sum.large_files.get(file_idx) else {
        return;
    };
    let max_bytes = sum
        .large_files
        .first()
        .map(|f| f.size_bytes)
        .unwrap_or(1)
        .max(1);
    let rel_frac = (file.size_bytes as f64 / max_bytes as f64).clamp(0.0, 1.0);
    let rel_permille = (rel_frac * 1000.0).round() as u16;

    let next_state = RenderedFileRow {
        file_idx,
        name: file.name.clone(),
        parent_dir: file.parent_dir.clone(),
        file_type: file.file_type,
        size_bytes: file.size_bytes,
        rel_permille,
    };

    w.rendered_key.set(Some((st.file_view_gen, slot)));
    if w.rendered.borrow().as_ref() == Some(&next_state) {
        return;
    }

    w.name_lbl.set_text(&next_state.name);
    if next_state.name.len() > 28 {
        w.name_lbl.set_tooltip_text(Some(next_state.name.as_ref()));
    } else if w.name_lbl.tooltip_text().is_some() {
        w.name_lbl.set_tooltip_text(None);
    }
    w.size_lbl
        .set_text(&format_process_memory(next_state.size_bytes));
    w.rel_bar.set_fraction(rel_frac);
    w.rel_bar.add_css_class("mem-moderate");
    w.type_lbl.set_text(next_state.file_type);
    w.loc_lbl.set_text(&next_state.parent_dir);
    if next_state.parent_dir.len() > 34 {
        w.loc_lbl
            .set_tooltip_text(Some(next_state.parent_dir.as_ref()));
    } else if w.loc_lbl.tooltip_text().is_some() {
        w.loc_lbl.set_tooltip_text(None);
    }

    *w.rendered.borrow_mut() = Some(next_state);
}

fn wire_dir_factory(factory: &gtk4::SignalListItemFactory, weak: Weak<StorageAnalyzerInner>) {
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
        meta_lbl.add_css_class("tabular-nums");
        meta_lbl.set_hexpand(true);
        meta_lbl.set_halign(gtk4::Align::Fill);
        meta_lbl.set_xalign(0.0);
        meta_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        left.append(&name_lbl);
        left.append(&meta_lbl);

        let size_col = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
        size_col.set_size_request(132, -1);
        size_col.set_valign(gtk4::Align::Center);

        let top_nums = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
        let pct_lbl = gtk4::Label::new(None);
        pct_lbl.add_css_class("mono-xs-muted");
        pct_lbl.add_css_class("tabular-nums");
        pct_lbl.set_halign(gtk4::Align::Start);

        let size_lbl = gtk4::Label::new(None);
        size_lbl.add_css_class("mono-sm");
        size_lbl.add_css_class("tabular-nums");
        size_lbl.set_hexpand(true);
        size_lbl.set_halign(gtk4::Align::End);

        top_nums.append(&pct_lbl);
        top_nums.append(&size_lbl);

        let share_bar = gtk4::ProgressBar::new();
        share_bar.add_css_class("tm-mem-bar");
        share_bar.set_hexpand(true);

        size_col.append(&top_nums);
        size_col.append(&share_bar);

        let open_btn = gtk4::Button::with_label("Open ›");
        open_btn.add_css_class("sa-open-btn");
        open_btn.set_valign(gtk4::Align::Center);

        let slot_cell = Cell::new(0usize);
        let weak_btn = weak_setup.clone();
        let row_weak = row.downgrade();
        open_btn.connect_clicked(move |_| {
            if let (Some(rc), Some(r_box)) = (weak_btn.upgrade(), row_weak.upgrade()) {
                let slot = rc
                    .dir_pool
                    .borrow()
                    .get(&r_box)
                    .map(|w| w.slot_idx.get())
                    .unwrap_or(0);
                open_dir_row(&rc, slot);
            }
        });

        row.append(&left);
        row.append(&size_col);
        row.append(&open_btn);
        list_item.set_child(Some(&row));

        if let Some(rc) = weak_setup.upgrade() {
            rc.dir_pool.borrow_mut().insert(
                row,
                DirRowWidgets {
                    name_lbl,
                    meta_lbl,
                    pct_lbl,
                    size_lbl,
                    share_bar,
                    open_btn,
                    slot_idx: slot_cell,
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
            rc.dir_bound.borrow_mut().insert(row_box.clone(), slot);
            hydrate_single_dir_row(&rc, &row_box, slot);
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
            rc.dir_bound.borrow_mut().remove(&row_box);
            if let Some(w) = rc.dir_pool.borrow().get(&row_box) {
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
            rc.dir_bound.borrow_mut().remove(&row_box);
            rc.dir_pool.borrow_mut().remove(&row_box);
        }
    });
}

fn wire_file_factory(factory: &gtk4::SignalListItemFactory, weak: Weak<StorageAnalyzerInner>) {
    let weak_setup = weak.clone();
    factory.connect_setup(move |_, item| {
        let Some(list_item) = item.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        col.set_hexpand(true);

        let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let name_lbl = gtk4::Label::new(None);
        name_lbl.add_css_class("mono-sm");
        name_lbl.set_hexpand(true);
        name_lbl.set_halign(gtk4::Align::Fill);
        name_lbl.set_xalign(0.0);
        name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let size_lbl = gtk4::Label::new(None);
        size_lbl.add_css_class("mono-md");
        size_lbl.add_css_class("tabular-nums");
        size_lbl.set_halign(gtk4::Align::End);

        top.append(&name_lbl);
        top.append(&size_lbl);

        let rel_bar = gtk4::ProgressBar::new();
        rel_bar.add_css_class("tm-mem-bar");
        rel_bar.set_hexpand(true);

        let bot = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let type_lbl = gtk4::Label::new(None);
        type_lbl.add_css_class("sa-type-pill");
        type_lbl.set_valign(gtk4::Align::Center);

        let loc_lbl = gtk4::Label::new(None);
        loc_lbl.add_css_class("mono-xs-muted");
        loc_lbl.set_hexpand(true);
        loc_lbl.set_halign(gtk4::Align::Fill);
        loc_lbl.set_xalign(0.0);
        loc_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Start);

        bot.append(&type_lbl);
        bot.append(&loc_lbl);

        col.append(&top);
        col.append(&rel_bar);
        col.append(&bot);
        list_item.set_child(Some(&col));

        if let Some(rc) = weak_setup.upgrade() {
            rc.file_pool.borrow_mut().insert(
                col,
                FileRowWidgets {
                    name_lbl,
                    size_lbl,
                    rel_bar,
                    type_lbl,
                    loc_lbl,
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
            rc.file_bound.borrow_mut().insert(row_box.clone(), slot);
            hydrate_single_file_row(&rc, &row_box, slot);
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
            rc.file_bound.borrow_mut().remove(&row_box);
            if let Some(w) = rc.file_pool.borrow().get(&row_box) {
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
            rc.file_bound.borrow_mut().remove(&row_box);
            rc.file_pool.borrow_mut().remove(&row_box);
        }
    });
}

fn wire_controls(inner: &Rc<StorageAnalyzerInner>, dir_list_view: &gtk4::ListView) {
    let weak = Rc::downgrade(inner);
    inner.tab_vol_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            rc.state.borrow_mut().target_mode = ScanTargetMode::SelectedVolume;
            sync_overview_and_target_widgets(&rc);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.tab_home_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            rc.state.borrow_mut().target_mode = ScanTargetMode::HomeDir;
            sync_overview_and_target_widgets(&rc);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.start_scan_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            if rc.state.borrow().is_scanning {
                return;
            }
            let target = resolve_scan_target(&rc.state.borrow());
            (rc.on_start_scan)(target);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.cancel_scan_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            (rc.on_cancel_scan)();
        }
    });

    let weak = Rc::downgrade(inner);
    inner.clear_scan_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            (rc.on_clear_scan)();
        }
    });

    let weak = Rc::downgrade(inner);
    inner.parent_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            navigate_to_parent(&rc);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.dir_sort_size_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            update_dir_sort(&rc, DirSortColumn::Size);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.dir_sort_name_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            update_dir_sort(&rc, DirSortColumn::Name);
        }
    });

    let weak = Rc::downgrade(inner);
    dir_list_view.connect_activate(move |_, pos| {
        if let Some(rc) = weak.upgrade() {
            open_dir_row(&rc, pos as usize);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.file_sort_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            flip_file_sort_order(&rc);
        }
    });

    let weak = Rc::downgrade(inner);
    inner
        .file_search_entry
        .connect_search_changed(move |entry| {
            if let Some(rc) = weak.upgrade() {
                if rc.syncing_search.get() {
                    return;
                }
                apply_file_search(&rc, entry.text().as_str());
            }
        });

    // Keep virtualized viewports hydrated across scrolling & initial allocation
    let dir_vadj = inner.dir_scroll.vadjustment();
    let weak = Rc::downgrade(inner);
    dir_vadj.connect_value_changed(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_dir_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    dir_vadj.connect_page_size_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_dir_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    dir_vadj.connect_upper_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_dir_rows(&rc);
        }
    });

    let file_vadj = inner.file_scroll.vadjustment();
    let weak = Rc::downgrade(inner);
    file_vadj.connect_value_changed(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_file_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    file_vadj.connect_page_size_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_file_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    file_vadj.connect_upper_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_file_rows(&rc);
        }
    });
}

fn open_dir_row(inner: &StorageAnalyzerInner, row_idx: usize) -> bool {
    let target_node = {
        let st = inner.state.borrow();
        let Some(sum) = &st.summary else {
            return false;
        };
        let Some(&node_idx) = st.displayed_dir_indices.get(row_idx) else {
            return false;
        };
        if node_idx >= sum.tree.nodes.len() {
            return false;
        }
        node_idx
    };
    inner.state.borrow_mut().current_dir_idx = target_node;
    recompute_dir_view(inner, true);
    true
}

fn navigate_to_parent(inner: &StorageAnalyzerInner) -> bool {
    let parent_idx = {
        let st = inner.state.borrow();
        let Some(sum) = &st.summary else {
            return false;
        };
        sum.tree
            .nodes
            .get(st.current_dir_idx)
            .and_then(|n| n.parent)
    };
    let Some(p_idx) = parent_idx else {
        return false;
    };
    inner.state.borrow_mut().current_dir_idx = p_idx;
    recompute_dir_view(inner, true);
    true
}

fn update_dir_sort(inner: &StorageAnalyzerInner, col: DirSortColumn) {
    {
        let mut st = inner.state.borrow_mut();
        if st.dir_sort_by == col {
            st.dir_sort_order = st.dir_sort_order.toggle();
        } else {
            st.dir_sort_by = col;
            st.dir_sort_order = col.default_order();
        }
    }
    recompute_dir_view(inner, false);
}

fn apply_file_search(inner: &StorageAnalyzerInner, query: &str) {
    inner.state.borrow_mut().file_search = query.to_string();
    recompute_file_view(inner, true);
}

fn flip_file_sort_order(inner: &StorageAnalyzerInner) {
    {
        let mut st = inner.state.borrow_mut();
        st.file_sort_order = st.file_sort_order.toggle();
    }
    recompute_file_view(inner, true);
}
