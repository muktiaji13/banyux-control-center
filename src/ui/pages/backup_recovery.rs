// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::backup_recovery::{
    push_history_record, sanitize_display_text, BackupEnvConfig, BackupHistoryRecord,
    BackupJobCompletion, BackupOpStatus, BackupProgressInfo, BackupProgressPhase,
    BackupSnapshotSummary, IntegrityStatus, RestoreConflictPolicy, RestorePreview,
    SnapshotConsistency, SourceBackupPreview,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use crate::utils::format::format_bytes_short;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupViewTab {
    Snapshots,
    History,
}

pub struct BackupPageCallbacks {
    pub on_refresh_destination: Rc<dyn Fn(PathBuf)>,
    pub on_request_source_preview: Rc<dyn Fn(PathBuf, PathBuf)>,
    pub on_confirm_backup: Rc<dyn Fn(PathBuf, PathBuf)>,
    pub on_request_verify: Rc<dyn Fn(PathBuf)>,
    pub on_request_restore_preview: Rc<dyn Fn(PathBuf, PathBuf)>,
    pub on_confirm_restore: Rc<dyn Fn(PathBuf, PathBuf, RestoreConflictPolicy)>,
    pub on_cancel_active: Rc<dyn Fn()>,
}

#[derive(Clone, PartialEq, Eq)]
struct RenderedSnapshotRow {
    title: String,
    subtitle: String,
    created: String,
    scope_txt: String,
    badge_tone: BadgeTone,
    badge_text: &'static str,
}

struct SnapshotRowSlot {
    list_row: gtk4::ListBoxRow,
    title_lbl: gtk4::Label,
    sub_lbl: gtk4::Label,
    created_lbl: gtk4::Label,
    scope_lbl: gtk4::Label,
    badge: StatusBadge,
    rendered: RefCell<Option<RenderedSnapshotRow>>,
}

#[derive(Clone, PartialEq, Eq)]
struct RenderedHistoryRow {
    title: String,
    subtitle: String,
    counts_txt: String,
    badge_tone: BadgeTone,
    badge_text: &'static str,
}

struct HistoryRowSlot {
    list_row: gtk4::ListBoxRow,
    title_lbl: gtk4::Label,
    sub_lbl: gtk4::Label,
    counts_lbl: gtk4::Label,
    badge: StatusBadge,
    rendered: RefCell<Option<RenderedHistoryRow>>,
}

struct InspectorWidgets {
    title_lbl: gtk4::Label,
    sub_lbl: gtk4::Label,
    badge: StatusBadge,
    bundle_val: gtk4::Label,
    scope_val: gtk4::Label,
    consistency_val: gtk4::Label,
    excluded_val: gtk4::Label,
    seal_val: gtk4::Label,
    notes_lbl: gtk4::Label,
    restore_target_lbl: gtk4::Label,
    choose_target_btn: gtk4::Button,
    verify_btn: gtk4::Button,
    restore_btn: gtk4::Button,
}

struct MutableState {
    env: BackupEnvConfig,
    source_path: Option<PathBuf>,
    last_source_preview: Option<SourceBackupPreview>,
    dest_path: Option<PathBuf>,
    dest_avail_bytes: Option<u64>,
    dest_error: Option<String>,
    orphan_staging_count: u64,
    discard_verified_cache_on_next_list: bool,
    restore_target_path: Option<PathBuf>,
    snapshots: Vec<BackupSnapshotSummary>,
    selected_bundle_path: Option<PathBuf>,
    history: Vec<BackupHistoryRecord>,
    active_tab: BackupViewTab,
    preview_in_flight: bool,
    job_in_flight: bool,
    cancelling: bool,
    status_tone: BadgeTone,
    status_badge_txt: String,
    status_detail_txt: String,
    progress_fraction: f64,
    progress_pulse: bool,
    latest_diagnostics: Vec<String>,
}

struct BackupRecoveryInner {
    root_weak: glib::WeakRef<gtk4::Box>,
    header: PageHeader,
    // 4 Summary Cards
    src_val_lbl: gtk4::Label,
    src_sub_lbl: gtk4::Label,
    dst_val_lbl: gtk4::Label,
    dst_sub_lbl: gtk4::Label,
    snap_val_lbl: gtk4::Label,
    snap_sub_lbl: gtk4::Label,
    op_val_lbl: gtk4::Label,
    op_sub_lbl: gtk4::Label,
    // Selector + Progress Bar Card
    src_path_lbl: gtk4::Label,
    choose_src_btn: gtk4::Button,
    dst_path_lbl: gtk4::Label,
    choose_dst_btn: gtk4::Button,
    status_badge: StatusBadge,
    progress_bar: gtk4::ProgressBar,
    status_text_lbl: gtk4::Label,
    preview_backup_btn: gtk4::Button,
    cancel_btn: gtk4::Button,
    // Left Panel: Segmented Snapshots / History Views
    tab_snapshots_btn: gtk4::Button,
    tab_history_btn: gtk4::Button,
    view_stack: gtk4::Stack,
    snap_content_stack: gtk4::Stack,
    snap_empty_lbl: gtk4::Label,
    snap_list_box: gtk4::ListBox,
    snap_slots: RefCell<Vec<SnapshotRowSlot>>,
    hist_content_stack: gtk4::Stack,
    hist_list_box: gtk4::ListBox,
    hist_slots: RefCell<Vec<HistoryRowSlot>>,
    syncing_selection: Cell<bool>,
    bottom_summary_lbl: gtk4::Label,
    view_diag_btn: gtk4::Button,
    // Right Panel: Inspector
    inspector: InspectorWidgets,
    state: RefCell<MutableState>,
    callbacks: BackupPageCallbacks,
}

#[derive(Clone)]
pub struct BackupRecoveryPage {
    root: gtk4::Box,
    inner: Rc<BackupRecoveryInner>,
}

impl BackupRecoveryPage {
    pub fn new(callbacks: BackupPageCallbacks) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        root.set_margin_top(12);
        root.set_margin_bottom(12);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let hdr_slot: Rc<RefCell<Option<Weak<BackupRecoveryInner>>>> = Rc::new(RefCell::new(None));
        let hdr_cb = hdr_slot.clone();
        let header = PageHeader::new_with_refresh(
            "Backup & Recovery",
            "Back up user folders with SHA-256 manifests, verify snapshot integrity, and restore safely",
            move || {
                if let Some(weak) = hdr_cb.borrow().as_ref() {
                    if let Some(rc) = weak.upgrade() {
                        let (dest_opt, busy) = {
                            let mut st = rc.state.borrow_mut();
                            let busy = st.job_in_flight;
                            let dest_opt = st.dest_path.clone();
                            if !busy && dest_opt.is_some() {
                                st.discard_verified_cache_on_next_list = true;
                            }
                            (dest_opt, busy)
                        };
                        if !busy {
                            if let Some(dest) = dest_opt {
                                rc.header.set_refreshing(true);
                                (rc.callbacks.on_refresh_destination)(dest);
                            }
                        }
                    }
                }
            },
        );
        root.append(header.widget());

        // 1. Four Honest Summary Cards
        let cards_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        cards_row.set_homogeneous(true);
        cards_row.set_hexpand(true);

        let (c1, src_val_lbl, src_sub_lbl) = build_summary_card(
            "Selected Source",
            IconName::HardDrive,
            IconTone::Primary,
            Some("tone-primary"),
        );
        let (c2, dst_val_lbl, dst_sub_lbl) = build_summary_card(
            "Destination Space",
            IconName::Backup,
            IconTone::Primary,
            Some("tone-primary"),
        );
        let (c3, snap_val_lbl, snap_sub_lbl) =
            build_summary_card("Snapshots", IconName::VerifiedUser, IconTone::Muted, None);
        let (c4, op_val_lbl, op_sub_lbl) =
            build_summary_card("Latest Operation", IconName::Update, IconTone::Muted, None);

        cards_row.append(&c1);
        cards_row.append(&c2);
        cards_row.append(&c3);
        cards_row.append(&c4);
        root.append(&cards_row);

        // 2. Two-Row Selector & Live Progress Control Card
        let ctrl_card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        ctrl_card.add_css_class("surface-card");
        ctrl_card.add_css_class("br-control-card");
        ctrl_card.set_hexpand(true);

        let selectors_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        selectors_row.set_homogeneous(true);
        selectors_row.set_hexpand(true);

        let (src_sel_box, src_path_lbl, choose_src_btn) =
            build_folder_selector_box("Source:", "No source folder selected", "Choose Source…");
        let (dst_sel_box, dst_path_lbl, choose_dst_btn) = build_folder_selector_box(
            "Destination:",
            "No destination folder selected",
            "Choose Destination…",
        );
        selectors_row.append(&src_sel_box);
        selectors_row.append(&dst_sel_box);
        ctrl_card.append(&selectors_row);

        let action_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        action_row.set_hexpand(true);

        let status_badge = StatusBadge::new(BadgeTone::Muted, true, "Idle");

        let progress_bar = gtk4::ProgressBar::new();
        progress_bar.add_css_class("metric-bar");
        progress_bar.set_width_request(140);
        progress_bar.set_valign(gtk4::Align::Center);
        progress_bar.set_pulse_step(0.16);

        let status_text_lbl = gtk4::Label::new(Some(
            "Select a user source folder and a destination folder to preview and create a SHA-256 verified backup.",
        ));
        status_text_lbl.add_css_class("mono-xs-muted");
        status_text_lbl.add_css_class("tabular-nums");
        status_text_lbl.set_hexpand(true);
        status_text_lbl.set_halign(gtk4::Align::Fill);
        status_text_lbl.set_xalign(0.0);
        status_text_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let preview_backup_btn = gtk4::Button::with_label("Preview & Back Up…");
        preview_backup_btn.add_css_class("btn-primary");
        preview_backup_btn.set_valign(gtk4::Align::Center);
        preview_backup_btn.set_sensitive(false);

        let cancel_btn = gtk4::Button::with_label("Cancel");
        cancel_btn.add_css_class("btn-secondary");
        cancel_btn.set_valign(gtk4::Align::Center);
        cancel_btn.set_sensitive(false);

        action_row.append(status_badge.widget());
        action_row.append(&progress_bar);
        action_row.append(&status_text_lbl);
        action_row.append(&preview_backup_btn);
        action_row.append(&cancel_btn);
        ctrl_card.append(&action_row);
        root.append(&ctrl_card);

        // 3. Two-Column Main Workspace
        let workspace = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        workspace.set_hexpand(true);
        workspace.set_vexpand(true);

        // Left Panel: Segmented Snapshots / Operation History
        let left_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        left_panel.add_css_class("surface-panel");
        left_panel.set_hexpand(true);
        left_panel.set_vexpand(true);

        let seg_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        seg_bar.add_css_class("panel-header");

        let tab_snapshots_btn = gtk4::Button::with_label("Snapshots in Destination (0)");
        tab_snapshots_btn.add_css_class("sm-filter-pill");
        tab_snapshots_btn.add_css_class("active");

        let tab_history_btn = gtk4::Button::with_label("Operation History (0)");
        tab_history_btn.add_css_class("sm-filter-pill");

        let seg_note = gtk4::Label::new(Some("User-folder snapshots • Non-destructive restore"));
        seg_note.add_css_class("mono-xs-muted");
        seg_note.set_hexpand(true);
        seg_note.set_halign(gtk4::Align::Fill);
        seg_note.set_xalign(1.0);
        seg_note.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        seg_bar.append(&tab_snapshots_btn);
        seg_bar.append(&tab_history_btn);
        seg_bar.append(&seg_note);
        left_panel.append(&seg_bar);

        let view_stack = gtk4::Stack::new();
        view_stack.set_vhomogeneous(false);
        view_stack.set_hhomogeneous(false);
        view_stack.set_hexpand(true);
        view_stack.set_vexpand(true);

        // Tab A: Snapshots in Destination
        let snap_tab_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        snap_tab_box.set_hexpand(true);
        snap_tab_box.set_vexpand(true);

        let snap_tbl_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        snap_tbl_hdr.add_css_class("tm-table-header");
        snap_tbl_hdr.append(&make_col_hdr("Snapshot / Source", true, -1, 0.0));
        snap_tbl_hdr.append(&make_col_hdr("Created", false, 132, 0.0));
        snap_tbl_hdr.append(&make_col_hdr("Payload", false, 118, 1.0));
        snap_tbl_hdr.append(&make_col_hdr("Integrity", false, 96, 0.5));
        snap_tab_box.append(&snap_tbl_hdr);

        let snap_content_stack = gtk4::Stack::new();
        snap_content_stack.set_vhomogeneous(false);
        snap_content_stack.set_hhomogeneous(false);
        snap_content_stack.set_hexpand(true);
        snap_content_stack.set_vexpand(true);

        let snap_empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        snap_empty_box.set_valign(gtk4::Align::Center);
        snap_empty_box.set_halign(gtk4::Align::Center);
        snap_empty_box.set_margin_top(20);
        snap_empty_box.set_margin_bottom(20);
        snap_empty_box.set_margin_start(16);
        snap_empty_box.set_margin_end(16);
        let snap_empty_lbl = gtk4::Label::new(Some(
            "No backup destination selected yet.\nChoose a destination folder (local drive or mounted USB storage) to browse existing snapshots or create a new backup.",
        ));
        snap_empty_lbl.add_css_class("body-sm-muted");
        snap_empty_lbl.set_justify(gtk4::Justification::Center);
        snap_empty_lbl.set_wrap(true);
        snap_empty_box.append(&snap_empty_lbl);
        snap_content_stack.add_named(&snap_empty_box, Some("empty"));

        let snap_list_box = gtk4::ListBox::new();
        snap_list_box.set_selection_mode(gtk4::SelectionMode::Single);
        snap_list_box.add_css_class("sc-category-list");
        let snap_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(165)
            .hexpand(true)
            .vexpand(true)
            .child(&snap_list_box)
            .build();
        snap_content_stack.add_named(&snap_scroll, Some("list"));
        snap_content_stack.set_visible_child_name("empty");
        snap_tab_box.append(&snap_content_stack);

        view_stack.add_named(&snap_tab_box, Some("snapshots"));

        // Tab B: Session Operation History
        let hist_tab_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        hist_tab_box.set_hexpand(true);
        hist_tab_box.set_vexpand(true);

        let hist_tbl_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        hist_tbl_hdr.add_css_class("tm-table-header");
        hist_tbl_hdr.append(&make_col_hdr("Operation & Target", true, -1, 0.0));
        hist_tbl_hdr.append(&make_col_hdr("Counts", false, 150, 1.0));
        hist_tbl_hdr.append(&make_col_hdr("Status", false, 116, 0.5));
        hist_tab_box.append(&hist_tbl_hdr);

        let hist_content_stack = gtk4::Stack::new();
        hist_content_stack.set_vhomogeneous(false);
        hist_content_stack.set_hhomogeneous(false);
        hist_content_stack.set_hexpand(true);
        hist_content_stack.set_vexpand(true);

        let hist_empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        hist_empty_box.set_valign(gtk4::Align::Center);
        hist_empty_box.set_halign(gtk4::Align::Center);
        hist_empty_box.set_margin_top(20);
        hist_empty_box.set_margin_bottom(20);
        let hist_empty_lbl = gtk4::Label::new(Some(
            "No backup, verification, or restore operations recorded in this session.",
        ));
        hist_empty_lbl.add_css_class("body-sm-muted");
        hist_empty_lbl.set_justify(gtk4::Justification::Center);
        hist_empty_box.append(&hist_empty_lbl);
        hist_content_stack.add_named(&hist_empty_box, Some("empty"));

        let hist_list_box = gtk4::ListBox::new();
        hist_list_box.set_selection_mode(gtk4::SelectionMode::None);
        hist_list_box.add_css_class("sc-category-list");
        let hist_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(165)
            .hexpand(true)
            .vexpand(true)
            .child(&hist_list_box)
            .build();
        hist_content_stack.add_named(&hist_scroll, Some("list"));
        hist_content_stack.set_visible_child_name("empty");
        hist_tab_box.append(&hist_content_stack);

        view_stack.add_named(&hist_tab_box, Some("history"));
        view_stack.set_visible_child_name("snapshots");
        left_panel.append(&view_stack);

        // Persistent Bottom Diagnostics Strip
        let bottom_strip = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        bottom_strip.add_css_class("sc-audit-strip");

        let bottom_summary_lbl = gtk4::Label::new(Some(
            "Safety policy: read-only on source • symlinks skipped • SHA-256 verified before restore",
        ));
        bottom_summary_lbl.add_css_class("mono-xs-muted");
        bottom_summary_lbl.add_css_class("tabular-nums");
        bottom_summary_lbl.set_hexpand(true);
        bottom_summary_lbl.set_halign(gtk4::Align::Fill);
        bottom_summary_lbl.set_xalign(0.0);
        bottom_summary_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let view_diag_btn = gtk4::Button::with_label("View Diagnostics");
        view_diag_btn.add_css_class("sc-audit-btn");

        bottom_strip.append(&bottom_summary_lbl);
        bottom_strip.append(&view_diag_btn);
        left_panel.append(&bottom_strip);

        workspace.append(&left_panel);

        // Right Panel: Snapshot & Restore Inspector
        let (inspector_card, inspector) = build_inspector_panel();
        workspace.append(&inspector_card);
        root.append(&workspace);

        let inner = Rc::new(BackupRecoveryInner {
            root_weak: root.downgrade(),
            header,
            src_val_lbl,
            src_sub_lbl,
            dst_val_lbl,
            dst_sub_lbl,
            snap_val_lbl,
            snap_sub_lbl,
            op_val_lbl,
            op_sub_lbl,
            src_path_lbl,
            choose_src_btn,
            dst_path_lbl,
            choose_dst_btn,
            status_badge,
            progress_bar,
            status_text_lbl,
            preview_backup_btn,
            cancel_btn,
            tab_snapshots_btn,
            tab_history_btn,
            view_stack,
            snap_content_stack,
            snap_empty_lbl,
            snap_list_box,
            snap_slots: RefCell::new(Vec::new()),
            hist_content_stack,
            hist_list_box,
            hist_slots: RefCell::new(Vec::new()),
            syncing_selection: Cell::new(false),
            bottom_summary_lbl,
            view_diag_btn,
            inspector,
            state: RefCell::new(MutableState {
                env: BackupEnvConfig::live_default(),
                source_path: None,
                last_source_preview: None,
                dest_path: None,
                dest_avail_bytes: None,
                dest_error: None,
                orphan_staging_count: 0,
                discard_verified_cache_on_next_list: false,
                restore_target_path: None,
                snapshots: Vec::new(),
                selected_bundle_path: None,
                history: Vec::new(),
                active_tab: BackupViewTab::Snapshots,
                preview_in_flight: false,
                job_in_flight: false,
                cancelling: false,
                status_tone: BadgeTone::Muted,
                status_badge_txt: "Idle".to_string(),
                status_detail_txt:
                    "Select a user source folder and a destination folder to preview and create a SHA-256 verified backup."
                        .to_string(),
                progress_fraction: 0.0,
                progress_pulse: false,
                latest_diagnostics: Vec::new(),
            }),
            callbacks,
        });

        *hdr_slot.borrow_mut() = Some(Rc::downgrade(&inner));
        wire_controls(&inner);
        refresh_all_ui(&inner);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_source_path(&self, path: PathBuf) {
        let cancel_stale_preview = {
            let mut st = self.inner.state.borrow_mut();
            st.source_path = Some(path);
            st.last_source_preview = None;
            cancel_in_flight_preview_ui(&mut st)
        };
        refresh_all_ui(&self.inner);
        if cancel_stale_preview {
            (self.inner.callbacks.on_cancel_active)();
        }
    }

    pub fn set_destination_path(&self, path: PathBuf) {
        let (cancel_stale_preview, should_refresh) = {
            let mut st = self.inner.state.borrow_mut();
            st.dest_path = Some(path.clone());
            st.dest_error = None;
            st.orphan_staging_count = 0;
            let was_prev = cancel_in_flight_preview_ui(&mut st);
            (was_prev, !st.job_in_flight)
        };
        refresh_all_ui(&self.inner);
        if cancel_stale_preview {
            (self.inner.callbacks.on_cancel_active)();
        }
        if should_refresh {
            self.inner.header.set_refreshing(true);
            (self.inner.callbacks.on_refresh_destination)(path);
        }
    }

    pub fn set_restore_target_path(&self, path: PathBuf) {
        let cancel_stale_preview = {
            let mut st = self.inner.state.borrow_mut();
            st.restore_target_path = Some(path);
            cancel_in_flight_preview_ui(&mut st)
        };
        refresh_all_ui(&self.inner);
        if cancel_stale_preview {
            (self.inner.callbacks.on_cancel_active)();
        }
    }

    pub fn set_orphan_staging_count(&self, count: u64) {
        self.inner.state.borrow_mut().orphan_staging_count = count;
    }

    pub fn set_refreshing_indicator(&self, refreshing: bool) {
        self.inner.header.set_refreshing(refreshing);
    }

    pub fn mark_job_dispatch_failed(&self, message: String) {
        self.inner.header.set_refreshing(false);
        {
            let mut st = self.inner.state.borrow_mut();
            st.job_in_flight = false;
            st.preview_in_flight = false;
            st.cancelling = false;
            st.progress_pulse = false;
            st.progress_fraction = 0.0;
            st.status_tone = BadgeTone::Danger;
            st.status_badge_txt = "Dispatch Failed".to_string();
            st.status_detail_txt = message.clone();
            st.latest_diagnostics = vec![message];
        }
        refresh_all_ui(&self.inner);
    }

    pub fn apply_destination_listing(
        &self,
        dest_path: PathBuf,
        avail_bytes: u64,
        result: Result<Vec<BackupSnapshotSummary>, String>,
        sampled_hms: &str,
    ) {
        let job_running = self.inner.state.borrow().job_in_flight;
        if !job_running {
            self.inner.header.set_refreshing(false);
        }
        self.inner.header.set_sampled_time(sampled_hms);

        {
            let mut st = self.inner.state.borrow_mut();
            if st.dest_path.as_ref() != Some(&dest_path) {
                st.dest_path = Some(dest_path);
            }
            let discard_cache = std::mem::take(&mut st.discard_verified_cache_on_next_list);
            match result {
                Ok(list) => {
                    // Preserve Verified status across automatic refreshes, keyed by exact `bundle_path`
                    // (cleared when the user explicitly clicks Refresh in the page header).
                    let prev_verified: std::collections::HashMap<
                        PathBuf,
                        (IntegrityStatus, String, Vec<String>),
                    > = if discard_cache {
                        std::collections::HashMap::new()
                    } else {
                        st.snapshots
                            .iter()
                            .filter(|s| s.integrity == IntegrityStatus::Verified)
                            .map(|s| {
                                (
                                    s.bundle_path.clone(),
                                    (s.integrity, s.status_note.clone(), s.issues.clone()),
                                )
                            })
                            .collect()
                    };

                    let mut merged = list;
                    for item in &mut merged {
                        if item.integrity == IntegrityStatus::Unchecked {
                            if let Some((v_stat, v_note, v_issues)) =
                                prev_verified.get(&item.bundle_path)
                            {
                                item.integrity = *v_stat;
                                item.status_note = v_note.clone();
                                item.issues = v_issues.clone();
                            }
                        }
                    }

                    let keep_sel = st
                        .selected_bundle_path
                        .as_ref()
                        .and_then(|sel| merged.iter().find(|s| &s.bundle_path == sel))
                        .map(|s| s.bundle_path.clone())
                        .or_else(|| merged.first().map(|s| s.bundle_path.clone()));

                    st.dest_avail_bytes = Some(avail_bytes);
                    st.dest_error = None;
                    st.selected_bundle_path = keep_sel;
                    st.snapshots = merged;
                }
                Err(err) => {
                    st.dest_avail_bytes = None;
                    st.dest_error = Some(err.clone());
                    st.orphan_staging_count = 0;
                    st.snapshots.clear();
                    st.selected_bundle_path = None;
                    if !st.job_in_flight {
                        st.status_tone = BadgeTone::Danger;
                        st.status_badge_txt = "Destination Error".to_string();
                        st.status_detail_txt = err.clone();
                        st.latest_diagnostics = vec![err];
                    }
                }
            }
        }

        refresh_all_ui(&self.inner);
    }

    pub fn apply_source_preview_result(&self, result: Result<Option<SourceBackupPreview>, String>) {
        let open_preview = {
            let mut st = self.inner.state.borrow_mut();
            st.preview_in_flight = false;
            st.cancelling = false;
            st.progress_pulse = false;
            match result {
                Ok(Some(preview)) => {
                    st.last_source_preview = Some(preview.clone());
                    st.status_tone = if preview.has_sufficient_space {
                        BadgeTone::Info
                    } else {
                        BadgeTone::Warning
                    };
                    st.status_badge_txt = "Preview Ready".to_string();
                    st.status_detail_txt = format!(
                        "Source preview: {} file(s), {} dir(s), {} ({} excluded).",
                        preview.file_count,
                        preview.dir_count,
                        format_bytes_short(preview.total_bytes),
                        preview.exclusions.total()
                    );
                    Some(preview)
                }
                Ok(None) => {
                    st.status_tone = BadgeTone::Muted;
                    st.status_badge_txt = "Cancelled".to_string();
                    st.status_detail_txt = "Source preview cancelled.".to_string();
                    None
                }
                Err(err) => {
                    st.status_tone = BadgeTone::Danger;
                    st.status_badge_txt = "Blocked".to_string();
                    st.status_detail_txt = err.clone();
                    st.latest_diagnostics = vec![err];
                    None
                }
            }
        };

        refresh_all_ui(&self.inner);
        if let Some(preview) = open_preview {
            let _ = show_backup_preview_modal(&self.inner, &preview);
        }
    }

    pub fn apply_restore_preview_result(&self, result: Result<Option<RestorePreview>, String>) {
        let open_preview = {
            let mut st = self.inner.state.borrow_mut();
            st.preview_in_flight = false;
            st.cancelling = false;
            st.progress_pulse = false;
            match result {
                Ok(Some(preview)) => {
                    st.status_tone = BadgeTone::Info;
                    st.status_badge_txt = "Restore Preview".to_string();
                    st.status_detail_txt = format!(
                        "Restore preview ready: {} missing file(s), {} existing conflict(s).",
                        preview.missing_files, preview.existing_file_conflicts
                    );
                    Some(preview)
                }
                Ok(None) => {
                    st.status_tone = BadgeTone::Muted;
                    st.status_badge_txt = "Cancelled".to_string();
                    st.status_detail_txt = "Restore preview cancelled.".to_string();
                    None
                }
                Err(err) => {
                    st.status_tone = BadgeTone::Danger;
                    st.status_badge_txt = "Blocked".to_string();
                    st.status_detail_txt = err.clone();
                    st.latest_diagnostics = vec![err];
                    None
                }
            }
        };

        refresh_all_ui(&self.inner);
        if let Some(preview) = open_preview {
            let _ = show_restore_preview_modal(&self.inner, &preview);
        }
    }

    pub fn mark_job_started(&self, phase: BackupProgressPhase, message: &str) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.preview_in_flight = false;
            st.job_in_flight = true;
            st.cancelling = false;
            st.status_tone = BadgeTone::Info;
            st.status_badge_txt = match phase {
                BackupProgressPhase::ScanningSource => "Scanning…".to_string(),
                BackupProgressPhase::BackingUp => "Backing Up…".to_string(),
                BackupProgressPhase::Verifying => "Verifying…".to_string(),
                BackupProgressPhase::PreviewingRestore => "Previewing…".to_string(),
                BackupProgressPhase::Restoring => "Restoring…".to_string(),
            };
            st.status_detail_txt = message.to_string();
            st.progress_fraction = 0.04;
            st.progress_pulse = false;
        }
        self.inner.header.set_refreshing(true);
        refresh_all_ui(&self.inner);
    }

    pub fn apply_job_progress(&self, progress: BackupProgressInfo) {
        {
            let mut st = self.inner.state.borrow_mut();
            if !st.job_in_flight && !st.preview_in_flight {
                return;
            }
            if !st.cancelling {
                st.status_tone = BadgeTone::Info;
                st.status_badge_txt = match progress.phase {
                    BackupProgressPhase::ScanningSource => "Scanning…".to_string(),
                    BackupProgressPhase::BackingUp => "Backing Up…".to_string(),
                    BackupProgressPhase::Verifying => "Verifying…".to_string(),
                    BackupProgressPhase::PreviewingRestore => "Previewing…".to_string(),
                    BackupProgressPhase::Restoring => "Restoring…".to_string(),
                };
                let item_tail = if progress.current_item.is_empty() {
                    String::new()
                } else {
                    format!(" • {}", progress.current_item)
                };
                st.status_detail_txt = match (progress.files_total, progress.bytes_total) {
                    (Some(ft), Some(bt)) if bt > 0 => format!(
                        "{}/{} file(s) ({} / {}){item_tail}",
                        progress.files_done,
                        ft,
                        format_bytes_short(progress.bytes_done),
                        format_bytes_short(bt)
                    ),
                    _ => format!(
                        "{} file(s) ({}){item_tail}",
                        progress.files_done,
                        format_bytes_short(progress.bytes_done)
                    ),
                };
            }

            if let Some(bt) = progress.bytes_total {
                if bt > 0 {
                    st.progress_fraction =
                        (progress.bytes_done as f64 / bt as f64).clamp(0.02, 0.99);
                    st.progress_pulse = false;
                } else {
                    st.progress_fraction = 1.0;
                    st.progress_pulse = false;
                }
            } else if let Some(ft) = progress.files_total {
                if ft > 0 {
                    st.progress_fraction =
                        (progress.files_done as f64 / ft as f64).clamp(0.02, 0.99);
                    st.progress_pulse = false;
                }
            } else {
                st.progress_pulse = true;
            }
        }
        refresh_status_and_sensitivity(&self.inner);
    }

    pub fn mark_cancelling(&self) {
        {
            let mut st = self.inner.state.borrow_mut();
            if st.job_in_flight {
                st.cancelling = true;
                st.status_tone = BadgeTone::Warning;
                st.status_badge_txt = "Cancelling…".to_string();
                st.status_detail_txt =
                    "Stopping active operation safely and cleaning temporary files…".to_string();
            } else if st.preview_in_flight {
                st.preview_in_flight = false;
                st.cancelling = false;
                st.progress_pulse = false;
                st.status_tone = BadgeTone::Muted;
                st.status_badge_txt = "Cancelled".to_string();
                st.status_detail_txt = "Preview cancelled.".to_string();
            }
        }
        refresh_all_ui(&self.inner);
    }

    pub fn mark_previews_cancelled(&self) {
        let changed = {
            let mut st = self.inner.state.borrow_mut();
            cancel_in_flight_preview_ui(&mut st)
        };
        if changed {
            refresh_all_ui(&self.inner);
        }
    }

    pub fn apply_job_completed(&self, completion: BackupJobCompletion, sampled_hms: &str) {
        self.inner.header.set_refreshing(false);
        self.inner.header.set_sampled_time(sampled_hms);

        let refresh_dest_after = {
            let mut st = self.inner.state.borrow_mut();
            st.job_in_flight = false;
            st.preview_in_flight = false;
            st.cancelling = false;
            st.progress_pulse = false;

            let (tone, badge_txt, frac) = op_status_visuals(completion.history.status);
            st.status_tone = tone;
            st.status_badge_txt = badge_txt.to_string();
            st.status_detail_txt = completion.history.summary_message.clone();
            st.progress_fraction = frac;
            st.latest_diagnostics = completion.history.diagnostics.clone();

            if let Some(v_rep) = &completion.verify {
                if let Some(snap) = st
                    .snapshots
                    .iter_mut()
                    .find(|s| s.bundle_path == v_rep.bundle_path)
                {
                    snap.integrity = v_rep.status;
                    snap.status_note = v_rep.summary_message.clone();
                    snap.issues = v_rep.issues.clone();
                    if let Some(cons) = v_rep.consistency {
                        snap.consistency = cons;
                    }
                }
            }

            let mut need_dest_refresh = None;
            if let Some(b_out) = &completion.backup {
                if let Some(bp) = &b_out.bundle_path {
                    st.selected_bundle_path = Some(bp.clone());
                }
                need_dest_refresh = st.dest_path.clone();
            }

            push_history_record(&mut st.history, completion.history);
            need_dest_refresh
        };

        refresh_all_ui(&self.inner);
        if let Some(dest) = refresh_dest_after {
            (self.inner.callbacks.on_refresh_destination)(dest);
        }
    }

    pub fn set_active_view_tab(&self, tab: BackupViewTab) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.active_tab = tab;
        }
        refresh_tabs_and_lists(&self.inner);
    }

    pub fn snapshot_row_count(&self) -> usize {
        self.inner.state.borrow().snapshots.len()
    }

    pub fn history_row_count(&self) -> usize {
        self.inner.state.borrow().history.len()
    }

    pub fn selected_snapshot_id(&self) -> Option<String> {
        let st = self.inner.state.borrow();
        selected_snapshot_ref(&st).map(|s| s.snapshot_id.clone())
    }

    pub fn select_snapshot_by_id(&self, snapshot_id: &str) -> bool {
        let idx_opt = {
            let mut st = self.inner.state.borrow_mut();
            let found = st
                .snapshots
                .iter()
                .enumerate()
                .find(|(_, s)| s.snapshot_id == snapshot_id)
                .map(|(idx, s)| (idx, s.bundle_path.clone()));
            if let Some((idx, bp)) = found {
                st.selected_bundle_path = Some(bp);
                Some(idx)
            } else {
                None
            }
        };
        if let Some(idx) = idx_opt {
            self.inner.syncing_selection.set(true);
            if let Some(slot) = self.inner.snap_slots.borrow().get(idx) {
                self.inner.snap_list_box.select_row(Some(&slot.list_row));
            }
            self.inner.syncing_selection.set(false);
            refresh_inspector_and_sensitivity(&self.inner);
            true
        } else {
            false
        }
    }

    pub fn select_snapshot_by_path(&self, bundle_path: &Path) -> bool {
        let idx_opt = {
            let mut st = self.inner.state.borrow_mut();
            let pos = st
                .snapshots
                .iter()
                .position(|s| s.bundle_path == bundle_path);
            if pos.is_some() {
                st.selected_bundle_path = Some(bundle_path.to_path_buf());
            }
            pos
        };
        if let Some(idx) = idx_opt {
            self.inner.syncing_selection.set(true);
            if let Some(slot) = self.inner.snap_slots.borrow().get(idx) {
                self.inner.snap_list_box.select_row(Some(&slot.list_row));
            }
            self.inner.syncing_selection.set(false);
            refresh_inspector_and_sensitivity(&self.inner);
            true
        } else {
            false
        }
    }

    pub fn inspector_integrity_text(&self) -> String {
        let st = self.inner.state.borrow();
        selected_snapshot_ref(&st)
            .map(|s| s.integrity.label().to_string())
            .unwrap_or_else(|| "None".to_string())
    }

    pub fn status_badge_text(&self) -> String {
        self.inner.state.borrow().status_badge_txt.clone()
    }

    pub fn status_detail_text(&self) -> String {
        self.inner.state.borrow().status_detail_txt.clone()
    }

    pub fn is_preview_backup_enabled(&self) -> bool {
        self.inner.preview_backup_btn.is_sensitive()
    }

    pub fn is_verify_enabled(&self) -> bool {
        self.inner.inspector.verify_btn.is_sensitive()
    }

    pub fn is_restore_enabled(&self) -> bool {
        self.inner.inspector.restore_btn.is_sensitive()
    }

    pub fn is_cancel_enabled(&self) -> bool {
        self.inner.cancel_btn.is_sensitive()
    }

    pub fn trigger_backup_preview_for_test(&self) {
        request_source_preview_action(&self.inner);
    }

    pub fn trigger_verify_selected_for_test(&self) {
        request_verify_selected_action(&self.inner);
    }

    pub fn trigger_restore_preview_for_test(&self) {
        request_restore_preview_action(&self.inner);
    }

    pub fn open_backup_preview_modal_for_test(
        &self,
        preview: &SourceBackupPreview,
    ) -> gtk4::Window {
        show_backup_preview_modal(&self.inner, preview)
    }

    pub fn open_restore_preview_modal_for_test(&self, preview: &RestorePreview) -> gtk4::Window {
        show_restore_preview_modal(&self.inner, preview)
    }

    pub fn open_diagnostics_modal_for_test(&self) -> gtk4::Window {
        show_diagnostics_modal(&self.inner)
    }

    pub fn confirm_backup_for_test(&self) {
        let pair = {
            let st = self.inner.state.borrow();
            st.source_path.clone().zip(st.dest_path.clone())
        };
        if let Some((src, dst)) = pair {
            (self.inner.callbacks.on_confirm_backup)(src, dst);
        }
    }

    pub fn confirm_restore_for_test(&self, policy: RestoreConflictPolicy) {
        let pair = {
            let st = self.inner.state.borrow();
            let bundle = selected_snapshot_ref(&st).map(|s| s.bundle_path.clone());
            bundle.zip(st.restore_target_path.clone())
        };
        if let Some((bundle, target)) = pair {
            (self.inner.callbacks.on_confirm_restore)(bundle, target, policy);
        }
    }
}

fn op_status_visuals(status: BackupOpStatus) -> (BadgeTone, &'static str, f64) {
    match status {
        BackupOpStatus::Completed => (BadgeTone::Success, "Completed", 1.0),
        BackupOpStatus::CompletedWithWarnings => (BadgeTone::Warning, "Warnings", 1.0),
        BackupOpStatus::PartialFailure => (BadgeTone::Danger, "Partial Failure", 1.0),
        BackupOpStatus::Cancelled => (BadgeTone::Muted, "Cancelled", 0.0),
        BackupOpStatus::Failed => (BadgeTone::Danger, "Failed", 0.0),
        BackupOpStatus::RejectedSafety => (BadgeTone::Danger, "Blocked", 0.0),
    }
}

fn integrity_visuals(status: IntegrityStatus) -> (BadgeTone, &'static str) {
    match status {
        IntegrityStatus::Verified => (BadgeTone::Success, "Verified"),
        IntegrityStatus::Unchecked => (BadgeTone::Info, "Unchecked"),
        IntegrityStatus::Incomplete => (BadgeTone::Warning, "Incomplete"),
        IntegrityStatus::Unsupported => (BadgeTone::Warning, "Unsupported"),
        IntegrityStatus::Failed => (BadgeTone::Danger, "Failed"),
    }
}

fn cancel_in_flight_preview_ui(st: &mut MutableState) -> bool {
    if st.preview_in_flight {
        st.preview_in_flight = false;
        st.progress_pulse = false;
        if !st.job_in_flight {
            st.status_tone = BadgeTone::Muted;
            st.status_badge_txt = "Idle".to_string();
            st.status_detail_txt = "Ready.".to_string();
            st.progress_fraction = 0.0;
            return true;
        }
    }
    false
}

fn selected_snapshot_ref(st: &MutableState) -> Option<&BackupSnapshotSummary> {
    let sel = st.selected_bundle_path.as_ref()?;
    st.snapshots.iter().find(|s| &s.bundle_path == sel)
}

fn build_summary_card(
    label_text: &str,
    icon: IconName,
    tone: IconTone,
    val_tone_cls: Option<&str>,
) -> (gtk4::Box, gtk4::Label, gtk4::Label) {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    card.add_css_class("surface-card");
    card.add_css_class("sm-summary-card");
    card.set_hexpand(true);

    let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let lbl = gtk4::Label::new(Some(label_text));
    lbl.add_css_class("label-md-muted");
    lbl.set_hexpand(true);
    lbl.set_halign(gtk4::Align::Start);
    top.append(&lbl);
    top.append(&icon_image(icon, tone, 16));

    let val = gtk4::Label::new(Some("—"));
    val.add_css_class("metric-value");
    val.add_css_class("tabular-nums");
    if let Some(c) = val_tone_cls {
        val.add_css_class(c);
    }
    val.set_halign(gtk4::Align::Start);
    val.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let sub = gtk4::Label::new(Some("—"));
    sub.add_css_class("mono-xs-muted");
    sub.set_halign(gtk4::Align::Start);
    sub.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

    card.append(&top);
    card.append(&val);
    card.append(&sub);
    (card, val, sub)
}

fn build_folder_selector_box(
    caption: &str,
    placeholder: &str,
    btn_label: &str,
) -> (gtk4::Box, gtk4::Label, gtk4::Button) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    row.set_hexpand(true);

    let cap = gtk4::Label::new(Some(caption));
    cap.add_css_class("label-md-muted");
    cap.set_valign(gtk4::Align::Center);

    let pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    pill.add_css_class("br-path-pill");
    pill.set_hexpand(true);

    let path_lbl = gtk4::Label::new(Some(placeholder));
    path_lbl.add_css_class("mono-xs-muted");
    path_lbl.set_hexpand(true);
    path_lbl.set_halign(gtk4::Align::Fill);
    path_lbl.set_xalign(0.0);
    path_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    pill.append(&path_lbl);

    let btn = gtk4::Button::with_label(btn_label);
    btn.add_css_class("sc-audit-btn");
    btn.set_valign(gtk4::Align::Center);

    row.append(&cap);
    row.append(&pill);
    row.append(&btn);
    (row, path_lbl, btn)
}

fn make_col_hdr(title: &str, hexpand: bool, width: i32, xalign: f32) -> gtk4::Label {
    let l = gtk4::Label::new(Some(title));
    l.add_css_class("label-md-muted");
    l.set_hexpand(hexpand);
    if width > 0 {
        l.set_size_request(width, -1);
    }
    l.set_halign(gtk4::Align::Fill);
    l.set_xalign(xalign);
    l
}

fn make_detail_kv_row(key: &str) -> (gtk4::Box, gtk4::Label) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    row.add_css_class("sm-detail-row");

    let k = gtk4::Label::new(Some(key));
    k.add_css_class("body-sm-muted");
    k.set_halign(gtk4::Align::Start);

    let v = gtk4::Label::new(Some("—"));
    v.add_css_class("mono-xs-muted");
    v.add_css_class("tabular-nums");
    v.set_hexpand(true);
    v.set_halign(gtk4::Align::Fill);
    v.set_xalign(1.0);
    v.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

    row.append(&k);
    row.append(&v);
    (row, v)
}

fn build_inspector_panel() -> (gtk4::Box, InspectorWidgets) {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    card.add_css_class("surface-card");
    card.add_css_class("sm-inspector-card");
    card.set_size_request(356, -1);
    card.set_vexpand(true);

    let sec = gtk4::Label::new(Some("SNAPSHOT & RESTORE INSPECTOR"));
    sec.add_css_class("inspector-section-label");
    sec.set_halign(gtk4::Align::Start);
    card.append(&sec);

    let hdr_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let title_lbl = gtk4::Label::new(Some("No Snapshot Selected"));
    title_lbl.add_css_class("title-md");
    title_lbl.set_hexpand(true);
    title_lbl.set_halign(gtk4::Align::Start);
    title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    let badge = StatusBadge::new(BadgeTone::Muted, true, "None");
    hdr_row.append(&title_lbl);
    hdr_row.append(badge.widget());
    card.append(&hdr_row);

    let sub_lbl = gtk4::Label::new(Some(
        "Select a backup snapshot on the left to inspect its SHA-256 manifest, verify payload integrity, or preview a non-destructive restore.",
    ));
    sub_lbl.add_css_class("body-sm-muted");
    sub_lbl.set_halign(gtk4::Align::Fill);
    sub_lbl.set_xalign(0.0);
    sub_lbl.set_wrap(true);
    card.append(&sub_lbl);

    let (r_bundle, bundle_val) = make_detail_kv_row("Bundle ID");
    let (r_scope, scope_val) = make_detail_kv_row("Payload Scope");
    let (r_cons, consistency_val) = make_detail_kv_row("Consistency");
    let (r_excl, excluded_val) = make_detail_kv_row("Excluded Items");
    let (r_seal, seal_val) = make_detail_kv_row("Manifest & Seal");

    card.append(&r_bundle);
    card.append(&r_scope);
    card.append(&r_cons);
    card.append(&r_excl);
    card.append(&r_seal);

    let notes_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    notes_box.add_css_class("sm-cmd-box");
    notes_box.set_vexpand(true);
    let notes_lbl = gtk4::Label::new(Some("No diagnostics recorded."));
    notes_lbl.add_css_class("mono-xs-muted");
    notes_lbl.set_halign(gtk4::Align::Fill);
    notes_lbl.set_valign(gtk4::Align::Start);
    notes_lbl.set_xalign(0.0);
    notes_lbl.set_wrap(true);
    notes_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    let notes_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .min_content_height(42)
        .max_content_height(88)
        .hexpand(true)
        .vexpand(true)
        .child(&notes_lbl)
        .build();
    notes_box.append(&notes_scroll);
    card.append(&notes_box);

    // Restore Target Selector inside Inspector
    let tgt_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    let tgt_cap = gtk4::Label::new(Some("Restore To:"));
    tgt_cap.add_css_class("body-sm-muted");
    let tgt_pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
    tgt_pill.add_css_class("br-path-pill");
    tgt_pill.set_hexpand(true);
    let restore_target_lbl = gtk4::Label::new(Some("Not selected"));
    restore_target_lbl.add_css_class("mono-xs-muted");
    restore_target_lbl.set_hexpand(true);
    restore_target_lbl.set_halign(gtk4::Align::Fill);
    restore_target_lbl.set_xalign(0.0);
    restore_target_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    tgt_pill.append(&restore_target_lbl);

    let choose_target_btn = gtk4::Button::with_label("Choose…");
    choose_target_btn.add_css_class("sc-audit-btn");

    tgt_row.append(&tgt_cap);
    tgt_row.append(&tgt_pill);
    tgt_row.append(&choose_target_btn);
    card.append(&tgt_row);

    let footer = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    footer.add_css_class("sm-inspector-footer");
    footer.set_homogeneous(true);

    let verify_btn = gtk4::Button::with_label("Verify Integrity");
    verify_btn.add_css_class("btn-secondary");
    verify_btn.set_sensitive(false);

    let restore_btn = gtk4::Button::with_label("Restore Snapshot…");
    restore_btn.add_css_class("btn-primary");
    restore_btn.set_sensitive(false);

    footer.append(&verify_btn);
    footer.append(&restore_btn);
    card.append(&footer);

    (
        card,
        InspectorWidgets {
            title_lbl,
            sub_lbl,
            badge,
            bundle_val,
            scope_val,
            consistency_val,
            excluded_val,
            seal_val,
            notes_lbl,
            restore_target_lbl,
            choose_target_btn,
            verify_btn,
            restore_btn,
        },
    )
}

fn create_snapshot_row_slot() -> SnapshotRowSlot {
    let list_row = gtk4::ListBoxRow::new();
    let hbox = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);

    let left = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    left.set_hexpand(true);
    let title_lbl = gtk4::Label::new(None);
    title_lbl.add_css_class("body-md");
    title_lbl.set_halign(gtk4::Align::Fill);
    title_lbl.set_xalign(0.0);
    title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

    let sub_lbl = gtk4::Label::new(None);
    sub_lbl.add_css_class("mono-xs-muted");
    sub_lbl.set_halign(gtk4::Align::Fill);
    sub_lbl.set_xalign(0.0);
    sub_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    left.append(&title_lbl);
    left.append(&sub_lbl);

    let created_lbl = gtk4::Label::new(None);
    created_lbl.add_css_class("mono-xs-muted");
    created_lbl.add_css_class("tabular-nums");
    created_lbl.set_size_request(132, -1);
    created_lbl.set_halign(gtk4::Align::Fill);
    created_lbl.set_xalign(0.0);

    let scope_lbl = gtk4::Label::new(None);
    scope_lbl.add_css_class("mono-xs-muted");
    scope_lbl.add_css_class("tabular-nums");
    scope_lbl.set_size_request(118, -1);
    scope_lbl.set_halign(gtk4::Align::Fill);
    scope_lbl.set_xalign(1.0);

    let badge_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    badge_wrap.set_size_request(96, -1);
    badge_wrap.set_halign(gtk4::Align::Center);
    let badge = StatusBadge::new(BadgeTone::Info, true, "Unchecked");
    badge_wrap.append(badge.widget());

    hbox.append(&left);
    hbox.append(&created_lbl);
    hbox.append(&scope_lbl);
    hbox.append(&badge_wrap);
    list_row.set_child(Some(&hbox));

    SnapshotRowSlot {
        list_row,
        title_lbl,
        sub_lbl,
        created_lbl,
        scope_lbl,
        badge,
        rendered: RefCell::new(None),
    }
}

fn create_history_row_slot() -> HistoryRowSlot {
    let list_row = gtk4::ListBoxRow::new();
    let hbox = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);

    let left = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    left.set_hexpand(true);
    let title_lbl = gtk4::Label::new(None);
    title_lbl.add_css_class("body-md");
    title_lbl.set_halign(gtk4::Align::Fill);
    title_lbl.set_xalign(0.0);
    title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let sub_lbl = gtk4::Label::new(None);
    sub_lbl.add_css_class("mono-xs-muted");
    sub_lbl.set_halign(gtk4::Align::Fill);
    sub_lbl.set_xalign(0.0);
    sub_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    left.append(&title_lbl);
    left.append(&sub_lbl);

    let counts_lbl = gtk4::Label::new(None);
    counts_lbl.add_css_class("mono-xs-muted");
    counts_lbl.add_css_class("tabular-nums");
    counts_lbl.set_size_request(150, -1);
    counts_lbl.set_halign(gtk4::Align::Fill);
    counts_lbl.set_xalign(1.0);

    let badge_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    badge_wrap.set_size_request(116, -1);
    badge_wrap.set_halign(gtk4::Align::Center);
    let badge = StatusBadge::new(BadgeTone::Muted, true, "Completed");
    badge_wrap.append(badge.widget());

    hbox.append(&left);
    hbox.append(&counts_lbl);
    hbox.append(&badge_wrap);
    list_row.set_child(Some(&hbox));

    HistoryRowSlot {
        list_row,
        title_lbl,
        sub_lbl,
        counts_lbl,
        badge,
        rendered: RefCell::new(None),
    }
}

fn set_label_if_changed(lbl: &gtk4::Label, next: &str) {
    if lbl.text().as_str() != next {
        lbl.set_text(next);
    }
}

fn refresh_all_ui(inner: &BackupRecoveryInner) {
    refresh_summary_cards(inner);
    refresh_tabs_and_lists(inner);
    refresh_inspector_and_sensitivity(inner);
    refresh_status_and_sensitivity(inner);
}

fn refresh_summary_cards(inner: &BackupRecoveryInner) {
    let st = inner.state.borrow();

    // Card 1: Selected Source
    if let Some(src) = &st.source_path {
        let short_name = src
            .file_name()
            .map(|n| sanitize_display_text(&n.to_string_lossy()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| st.env.abbreviate_path(src));
        set_label_if_changed(&inner.src_val_lbl, &short_name);
        let sub = if let Some(prev) = &st.last_source_preview {
            format!(
                "{} file(s) • {}",
                prev.file_count,
                format_bytes_short(prev.total_bytes)
            )
        } else {
            st.env.abbreviate_path(src)
        };
        set_label_if_changed(&inner.src_sub_lbl, &sub);
        set_label_if_changed(&inner.src_path_lbl, &st.env.abbreviate_path(src));
    } else {
        set_label_if_changed(&inner.src_val_lbl, "Not Selected");
        set_label_if_changed(&inner.src_sub_lbl, "Choose a user folder to back up");
        set_label_if_changed(&inner.src_path_lbl, "No source folder selected");
    }

    // Card 2: Destination Space
    if let Some(dst) = &st.dest_path {
        let disp = st.env.abbreviate_path(dst);
        set_label_if_changed(&inner.dst_path_lbl, &disp);
        if let Some(err) = &st.dest_error {
            set_label_if_changed(&inner.dst_val_lbl, "Unavailable");
            set_label_if_changed(&inner.dst_sub_lbl, err);
        } else if let Some(avail) = st.dest_avail_bytes {
            set_label_if_changed(
                &inner.dst_val_lbl,
                &format!("{} Free", format_bytes_short(avail)),
            );
            set_label_if_changed(&inner.dst_sub_lbl, &disp);
        } else {
            set_label_if_changed(&inner.dst_val_lbl, "Checking…");
            set_label_if_changed(&inner.dst_sub_lbl, &disp);
        }
    } else {
        set_label_if_changed(&inner.dst_val_lbl, "Not Selected");
        set_label_if_changed(&inner.dst_sub_lbl, "Choose a backup destination");
        set_label_if_changed(&inner.dst_path_lbl, "No destination folder selected");
    }

    // Card 3: Snapshots in Destination
    let total_snaps = st.snapshots.len();
    let verified_cnt = st
        .snapshots
        .iter()
        .filter(|s| s.integrity == IntegrityStatus::Verified)
        .count();
    let problem_cnt = st
        .snapshots
        .iter()
        .filter(|s| {
            matches!(
                s.integrity,
                IntegrityStatus::Failed
                    | IntegrityStatus::Incomplete
                    | IntegrityStatus::Unsupported
            )
        })
        .count();
    set_label_if_changed(
        &inner.snap_val_lbl,
        &format!(
            "{} {}",
            total_snaps,
            if total_snaps == 1 {
                "Snapshot"
            } else {
                "Snapshots"
            }
        ),
    );
    let mut snap_sub = if st.dest_path.is_none() {
        "Select destination to scan".to_string()
    } else if total_snaps == 0 {
        "No BANYUX snapshots yet".to_string()
    } else if problem_cnt > 0 {
        format!("{verified_cnt} verified • {problem_cnt} issue(s)")
    } else {
        format!("{verified_cnt} payload-verified • all seals valid")
    };
    if st.orphan_staging_count > 0 {
        snap_sub.push_str(&format!(
            " • {} unfinished staging",
            st.orphan_staging_count
        ));
    }
    set_label_if_changed(&inner.snap_sub_lbl, &snap_sub);

    // Card 4: Latest Operation
    if let Some(last) = st.history.first() {
        set_label_if_changed(&inner.op_val_lbl, last.status.label());
        set_label_if_changed(
            &inner.op_sub_lbl,
            &format!(
                "[{}] {} • {}",
                last.timestamp_hms,
                last.kind.label(),
                last.target_display
            ),
        );
        set_label_if_changed(
            &inner.bottom_summary_lbl,
            &format!(
                "Last {}: {} — {}",
                last.kind.label(),
                last.status.label(),
                last.summary_message
            ),
        );
    } else {
        set_label_if_changed(&inner.op_val_lbl, "No Runs Yet");
        set_label_if_changed(&inner.op_sub_lbl, "Session history is empty");
        set_label_if_changed(
            &inner.bottom_summary_lbl,
            "Safety policy: read-only on source • symlinks skipped • SHA-256 verified before restore",
        );
    }
}

fn refresh_tabs_and_lists(inner: &BackupRecoveryInner) {
    let (active_tab, snaps_len, hist_len, has_dest, dest_err, sel_bundle) = {
        let st = inner.state.borrow();
        (
            st.active_tab,
            st.snapshots.len(),
            st.history.len(),
            st.dest_path.is_some(),
            st.dest_error.clone(),
            st.selected_bundle_path.clone(),
        )
    };

    inner
        .tab_snapshots_btn
        .set_label(&format!("Snapshots in Destination ({snaps_len})"));
    inner
        .tab_history_btn
        .set_label(&format!("Operation History ({hist_len})"));

    match active_tab {
        BackupViewTab::Snapshots => {
            inner.tab_snapshots_btn.add_css_class("active");
            inner.tab_history_btn.remove_css_class("active");
            inner.view_stack.set_visible_child_name("snapshots");
        }
        BackupViewTab::History => {
            inner.tab_snapshots_btn.remove_css_class("active");
            inner.tab_history_btn.add_css_class("active");
            inner.view_stack.set_visible_child_name("history");
        }
    }

    // Update Snapshots list in-place (reusing row widgets while bounding hidden pool <= 64)
    if snaps_len == 0 {
        {
            let mut slots = inner.snap_slots.borrow_mut();
            while slots.len() > 64 {
                if let Some(extra) = slots.pop() {
                    inner.snap_list_box.remove(&extra.list_row);
                }
            }
        }
        let empty_msg = if let Some(err) = dest_err {
            format!("Destination unavailable:\n{err}")
        } else if !has_dest {
            "No backup destination selected yet.\nChoose a destination folder (local drive or mounted USB storage) to browse existing snapshots or create a new backup."
                .to_string()
        } else {
            "No BANYUX backup snapshots found in this destination folder.\nChoose a source folder above and click Preview & Back Up… to create your first verified snapshot."
                .to_string()
        };
        set_label_if_changed(&inner.snap_empty_lbl, &empty_msg);
        inner.snap_content_stack.set_visible_child_name("empty");
    } else {
        inner.snap_content_stack.set_visible_child_name("list");
        let st = inner.state.borrow();
        let mut slots = inner.snap_slots.borrow_mut();

        let keep_cap = st.snapshots.len().max(64);
        while slots.len() > keep_cap {
            if let Some(extra) = slots.pop() {
                inner.snap_list_box.remove(&extra.list_row);
            }
        }
        while slots.len() < st.snapshots.len() {
            let slot = create_snapshot_row_slot();
            inner.snap_list_box.append(&slot.list_row);
            slots.push(slot);
        }

        let mut selected_idx = None;
        for (idx, slot) in slots.iter().enumerate() {
            if let Some(snap) = st.snapshots.get(idx) {
                slot.list_row.set_visible(true);
                let (tone, badge_txt) = integrity_visuals(snap.integrity);
                let next = RenderedSnapshotRow {
                    title: format!("{}  —  {}", snap.source_name, snap.snapshot_id),
                    subtitle: format!(
                        "From {} • {}",
                        snap.source_display,
                        snap.consistency.label()
                    ),
                    created: snap.created_display.clone(),
                    scope_txt: format!(
                        "{} • {}f",
                        format_bytes_short(snap.total_bytes),
                        snap.file_count
                    ),
                    badge_tone: tone,
                    badge_text: badge_txt,
                };
                if slot.rendered.borrow().as_ref() != Some(&next) {
                    slot.title_lbl.set_text(&next.title);
                    slot.sub_lbl.set_text(&next.subtitle);
                    slot.created_lbl.set_text(&next.created);
                    slot.scope_lbl.set_text(&next.scope_txt);
                    slot.badge.set_state(next.badge_tone, next.badge_text);
                    *slot.rendered.borrow_mut() = Some(next);
                }
                if sel_bundle.as_deref() == Some(snap.bundle_path.as_path()) {
                    selected_idx = Some(idx);
                }
            } else {
                slot.list_row.set_visible(false);
            }
        }

        inner.syncing_selection.set(true);
        if let Some(idx) = selected_idx {
            if let Some(slot) = slots.get(idx) {
                inner.snap_list_box.select_row(Some(&slot.list_row));
            }
        } else {
            inner.snap_list_box.select_row(gtk4::ListBoxRow::NONE);
        }
        inner.syncing_selection.set(false);
    }

    // Update History list in-place
    if hist_len == 0 {
        inner.hist_content_stack.set_visible_child_name("empty");
    } else {
        inner.hist_content_stack.set_visible_child_name("list");
        let st = inner.state.borrow();
        let mut hslots = inner.hist_slots.borrow_mut();

        while hslots.len() < st.history.len() {
            let slot = create_history_row_slot();
            inner.hist_list_box.append(&slot.list_row);
            hslots.push(slot);
        }

        for (idx, slot) in hslots.iter().enumerate() {
            if let Some(rec) = st.history.get(idx) {
                slot.list_row.set_visible(true);
                let (tone, badge_txt, _) = op_status_visuals(rec.status);
                let next = RenderedHistoryRow {
                    title: format!(
                        "[{}] {} — {}",
                        rec.timestamp_hms,
                        rec.kind.label(),
                        rec.snapshot_id
                    ),
                    subtitle: rec.summary_message.clone(),
                    counts_txt: format!(
                        "{} ok • {} skip • {} fail",
                        rec.items_succeeded, rec.items_skipped, rec.items_failed
                    ),
                    badge_tone: tone,
                    badge_text: badge_txt,
                };
                if slot.rendered.borrow().as_ref() != Some(&next) {
                    slot.title_lbl.set_text(&next.title);
                    slot.sub_lbl.set_text(&next.subtitle);
                    slot.counts_lbl.set_text(&next.counts_txt);
                    slot.badge.set_state(next.badge_tone, next.badge_text);
                    *slot.rendered.borrow_mut() = Some(next);
                }
            } else {
                slot.list_row.set_visible(false);
            }
        }
    }
}

fn refresh_inspector_and_sensitivity(inner: &BackupRecoveryInner) {
    let st = inner.state.borrow();
    let insp = &inner.inspector;

    if let Some(tgt) = &st.restore_target_path {
        set_label_if_changed(&insp.restore_target_lbl, &st.env.abbreviate_path(tgt));
    } else {
        set_label_if_changed(&insp.restore_target_lbl, "Not selected");
    }

    if let Some(snap) = selected_snapshot_ref(&st) {
        let (tone, badge_txt) = integrity_visuals(snap.integrity);
        set_label_if_changed(&insp.title_lbl, &snap.source_name);
        insp.badge.set_state(tone, badge_txt);
        set_label_if_changed(
            &insp.sub_lbl,
            &format!(
                "Source {} • Created {}",
                snap.source_display, snap.created_display
            ),
        );
        set_label_if_changed(&insp.bundle_val, &snap.snapshot_id);
        set_label_if_changed(
            &insp.scope_val,
            &format!(
                "{} file(s), {} dir(s) • {}",
                snap.file_count,
                snap.dir_count,
                format_bytes_short(snap.total_bytes)
            ),
        );
        set_label_if_changed(&insp.consistency_val, snap.consistency.label());
        set_label_if_changed(
            &insp.excluded_val,
            &format!("{} excluded", snap.excluded_count),
        );
        let seal_desc = match snap.integrity {
            IntegrityStatus::Verified => "Manifest V1 + All Payload SHA-256 Verified",
            IntegrityStatus::Unchecked => "Manifest V1 Seal Valid (Payload Unchecked)",
            IntegrityStatus::Incomplete => "Incomplete Snapshot (Missing/Partial Manifest)",
            IntegrityStatus::Unsupported => "Unsupported Future Schema Version",
            IntegrityStatus::Failed => "Verification Failed (Tampered or Corrupt)",
        };
        set_label_if_changed(&insp.seal_val, seal_desc);

        let mut note_text = snap.status_note.clone();
        if !snap.issues.is_empty() {
            note_text.push_str("\n\nIssues:\n");
            for iss in snap.issues.iter().take(6) {
                note_text.push_str("• ");
                note_text.push_str(iss);
                note_text.push('\n');
            }
        }
        set_label_if_changed(&insp.notes_lbl, note_text.trim_end());

        let not_busy = !st.job_in_flight && !st.preview_in_flight && !st.cancelling;
        insp.verify_btn.set_sensitive(not_busy);

        let snapshot_restorable = matches!(
            snap.integrity,
            IntegrityStatus::Verified | IntegrityStatus::Unchecked
        );
        insp.restore_btn
            .set_sensitive(not_busy && snapshot_restorable && st.restore_target_path.is_some());
    } else {
        set_label_if_changed(&insp.title_lbl, "No Snapshot Selected");
        insp.badge.set_state(BadgeTone::Muted, "None");
        set_label_if_changed(
            &insp.sub_lbl,
            "Select a backup snapshot on the left to inspect its SHA-256 manifest, verify payload integrity, or preview a non-destructive restore.",
        );
        set_label_if_changed(&insp.bundle_val, "—");
        set_label_if_changed(&insp.scope_val, "—");
        set_label_if_changed(&insp.consistency_val, "—");
        set_label_if_changed(&insp.excluded_val, "—");
        set_label_if_changed(&insp.seal_val, "—");
        if !st.latest_diagnostics.is_empty() {
            set_label_if_changed(&insp.notes_lbl, &st.latest_diagnostics.join("\n"));
        } else {
            set_label_if_changed(
                &insp.notes_lbl,
                "Choose a Restore To folder below and select a snapshot to enable Restore Snapshot…",
            );
        }
        insp.verify_btn.set_sensitive(false);
        insp.restore_btn.set_sensitive(false);
    }
}

fn refresh_status_and_sensitivity(inner: &BackupRecoveryInner) {
    let st = inner.state.borrow();
    inner
        .status_badge
        .set_state(st.status_tone, &st.status_badge_txt);
    set_label_if_changed(&inner.status_text_lbl, &st.status_detail_txt);

    if st.progress_pulse {
        inner.progress_bar.pulse();
    } else {
        inner.progress_bar.set_fraction(st.progress_fraction);
    }

    let idle = !st.job_in_flight && !st.preview_in_flight && !st.cancelling;
    inner.choose_src_btn.set_sensitive(!st.job_in_flight);
    inner.choose_dst_btn.set_sensitive(!st.job_in_flight);
    inner
        .inspector
        .choose_target_btn
        .set_sensitive(!st.job_in_flight);

    inner.preview_backup_btn.set_sensitive(
        idle && st.source_path.is_some() && st.dest_path.is_some() && st.dest_error.is_none(),
    );
    inner
        .cancel_btn
        .set_sensitive((st.preview_in_flight || st.job_in_flight) && !st.cancelling);
}

fn request_source_preview_action(inner: &BackupRecoveryInner) {
    let pair = {
        let mut st = inner.state.borrow_mut();
        if st.job_in_flight || st.preview_in_flight || st.cancelling {
            return;
        }
        let Some(src) = st.source_path.clone() else {
            return;
        };
        let Some(dst) = st.dest_path.clone() else {
            return;
        };
        st.preview_in_flight = true;
        st.status_tone = BadgeTone::Info;
        st.status_badge_txt = "Scanning…".to_string();
        st.status_detail_txt =
            "Scanning source folder read-only to calculate payload size and exclusions…"
                .to_string();
        st.progress_pulse = true;
        (src, dst)
    };
    refresh_all_ui(inner);
    (inner.callbacks.on_request_source_preview)(pair.0, pair.1);
}

fn request_verify_selected_action(inner: &BackupRecoveryInner) {
    let bundle_opt = {
        let st = inner.state.borrow();
        if st.job_in_flight || st.preview_in_flight || st.cancelling {
            return;
        }
        selected_snapshot_ref(&st).map(|s| s.bundle_path.clone())
    };
    if let Some(bundle) = bundle_opt {
        (inner.callbacks.on_request_verify)(bundle);
    }
}

fn request_restore_preview_action(inner: &BackupRecoveryInner) {
    let pair = {
        let mut st = inner.state.borrow_mut();
        if st.job_in_flight || st.preview_in_flight || st.cancelling {
            return;
        }
        let Some(snap) = selected_snapshot_ref(&st) else {
            return;
        };
        if !matches!(
            snap.integrity,
            IntegrityStatus::Verified | IntegrityStatus::Unchecked
        ) {
            return;
        }
        let bundle = snap.bundle_path.clone();
        let Some(target) = st.restore_target_path.clone() else {
            return;
        };
        st.preview_in_flight = true;
        st.status_tone = BadgeTone::Info;
        st.status_badge_txt = "Previewing…".to_string();
        st.status_detail_txt =
            "Inspecting restore target folder for conflicts and available free space…".to_string();
        st.progress_pulse = true;
        (bundle, target)
    };
    refresh_all_ui(inner);
    (inner.callbacks.on_request_restore_preview)(pair.0, pair.1);
}

fn open_folder_chooser_dialog<F>(inner: &Rc<BackupRecoveryInner>, title: &str, on_chosen: F)
where
    F: Fn(&Rc<BackupRecoveryInner>, PathBuf) + 'static,
{
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let dialog = gtk4::FileDialog::builder().title(title).modal(true).build();
    let weak = Rc::downgrade(inner);
    dialog.select_folder(
        parent_win.as_ref(),
        gtk4::gio::Cancellable::NONE,
        move |res| {
            // Silently ignore user cancellation (`DialogError::Dismissed`)
            if let Ok(file) = res {
                if let Some(path) = file.path() {
                    if let Some(rc) = weak.upgrade() {
                        on_chosen(&rc, path);
                    }
                }
            }
        },
    );
}

fn show_backup_preview_modal(
    inner: &Rc<BackupRecoveryInner>,
    preview: &SourceBackupPreview,
) -> gtk4::Window {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title("Backup Preview & Confirmation")
        .modal(true)
        .destroy_with_parent(true)
        .default_width(640)
        .default_height(500)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    card.add_css_class("modal-card");

    let hdr = gtk4::Label::new(Some("Confirm User-Folder Backup"));
    hdr.add_css_class("headline-md");
    hdr.set_halign(gtk4::Align::Start);
    card.append(&hdr);

    // Scrollable inner body so footer buttons NEVER clip at 1280x720 even with 16+ compatibility warnings!
    let body_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);

    let summary_txt = format!(
        "Source Folder:         {} ({})\nBackup Destination:    {} ({})\nIncluded Payload:      {} file(s) across {} directory(ies)\nEstimated Size:        {}\nDestination Available: {} (requires {} incl. 64 MiB headroom)\nExcluded Items:        {} ({})",
        preview.source_display,
        preview.source_canonical.display(),
        preview.dest_display,
        preview.dest_canonical.display(),
        preview.file_count,
        preview.dir_count,
        format_bytes_short(preview.total_bytes),
        format_bytes_short(preview.dest_avail_bytes),
        format_bytes_short(preview.required_bytes_with_headroom),
        preview.exclusions.total(),
        preview.exclusions.summary_line(),
    );
    let summary_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    summary_box.add_css_class("sm-cmd-box");
    let summary_lbl = gtk4::Label::new(Some(&summary_txt));
    summary_lbl.add_css_class("mono-xs-muted");
    summary_lbl.set_halign(gtk4::Align::Fill);
    summary_lbl.set_xalign(0.0);
    summary_lbl.set_wrap(true);
    summary_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    summary_box.append(&summary_lbl);
    body_box.append(&summary_box);

    if !preview.has_sufficient_space {
        let dbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        dbox.add_css_class("br-danger-box");
        let dlbl = gtk4::Label::new(Some(
            "Insufficient free space on destination drive (payload + 64 MiB safety headroom required). Free space or choose another destination.",
        ));
        dlbl.add_css_class("br-danger-text");
        dlbl.set_halign(gtk4::Align::Fill);
        dlbl.set_xalign(0.0);
        dlbl.set_wrap(true);
        dbox.append(&dlbl);
        body_box.append(&dbox);
    } else if preview.has_fs_incompatibility {
        let wbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        wbox.add_css_class("sc-warning-box");
        let wlbl = gtk4::Label::new(Some(&format!(
            "Filesystem compatibility notice (FAT32/exFAT): {}",
            preview.compatibility_warnings.join("; ")
        )));
        wlbl.add_css_class("sc-warning-text");
        wlbl.set_halign(gtk4::Align::Fill);
        wlbl.set_xalign(0.0);
        wlbl.set_wrap(true);
        wbox.append(&wlbl);
        body_box.append(&wbox);
    }

    let mut sample_report = String::with_capacity(1024);
    sample_report.push_str("=== INCLUDED FILES SAMPLE ===\n");
    if preview.included_preview.is_empty() {
        sample_report.push_str("  (Source directory contains 0 regular files)\n");
    } else {
        for item in &preview.included_preview {
            sample_report.push_str(&format!(
                "  {:>9}  {}  [{}]\n",
                format_bytes_short(item.bytes),
                item.rel_display,
                item.note
            ));
        }
    }
    sample_report.push_str("\n=== EXCLUDED ITEMS SAMPLE ===\n");
    if preview.excluded_preview.is_empty() {
        sample_report.push_str("  (Zero excluded symlinks, special files, or mounts)\n");
    } else {
        for item in &preview.excluded_preview {
            sample_report.push_str(&format!("  {} — {}\n", item.rel_display, item.note));
        }
    }

    let buf = gtk4::TextBuffer::new(None);
    buf.set_text(&sample_report);
    let tv = gtk4::TextView::with_buffer(&buf);
    tv.set_editable(false);
    tv.set_cursor_visible(false);
    tv.set_monospace(true);
    tv.set_wrap_mode(gtk4::WrapMode::WordChar);
    tv.add_css_class("sm-source-view");

    let scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .propagate_natural_height(true)
        .min_content_height(90)
        .max_content_height(170)
        .hexpand(true)
        .vexpand(true)
        .child(&tv)
        .build();
    body_box.append(&scroller);

    let body_scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .propagate_natural_height(true)
        .min_content_height(200)
        .max_content_height(350)
        .hexpand(true)
        .vexpand(true)
        .child(&body_box)
        .build();
    card.append(&body_scroller);

    let safety_note = gtk4::Label::new(Some(
        "Read-only on source • Streams into temporary staging (.banyux-staging-*) and seals manifest.v1.banyux before atomic commit • Existing backups are never overwritten.",
    ));
    safety_note.add_css_class("body-sm-muted");
    safety_note.set_halign(gtk4::Align::Fill);
    safety_note.set_xalign(0.0);
    safety_note.set_wrap(true);
    card.append(&safety_note);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    btn_row.set_halign(gtk4::Align::End);

    let cancel_btn = gtk4::Button::with_label("Cancel");
    cancel_btn.add_css_class("btn-secondary");
    let modal_cancel = modal.downgrade();
    cancel_btn.connect_clicked(move |_| {
        if let Some(m) = modal_cancel.upgrade() {
            m.close();
        }
    });

    let start_btn = gtk4::Button::with_label(&format!(
        "Start Backup ({})",
        format_bytes_short(preview.total_bytes)
    ));
    start_btn.add_css_class("btn-primary");
    start_btn.set_sensitive(preview.has_sufficient_space);

    let modal_ok = modal.downgrade();
    let weak_inner = Rc::downgrade(inner);
    let src_p = preview.source_canonical.clone();
    let dst_p = preview.dest_canonical.clone();
    start_btn.connect_clicked(move |_| {
        if let Some(rc) = weak_inner.upgrade() {
            (rc.callbacks.on_confirm_backup)(src_p.clone(), dst_p.clone());
        }
        if let Some(m) = modal_ok.upgrade() {
            m.close();
        }
    });

    btn_row.append(&cancel_btn);
    btn_row.append(&start_btn);
    card.append(&btn_row);

    modal.set_child(Some(&card));
    modal.present();
    modal
}

fn show_restore_preview_modal(
    inner: &Rc<BackupRecoveryInner>,
    preview: &RestorePreview,
) -> gtk4::Window {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title("Restore Preview & Conflict Resolution")
        .modal(true)
        .destroy_with_parent(true)
        .default_width(660)
        .default_height(540)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let outer = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    outer.add_css_class("modal-card");

    let hdr = gtk4::Label::new(Some("Confirm Non-Destructive Restore & Conflict Policy"));
    hdr.add_css_class("headline-md");
    hdr.set_halign(gtk4::Align::Start);
    outer.append(&hdr);

    // Scrollable inner body so footer buttons NEVER clip at 1280x720!
    let body_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);

    let summary_txt = format!(
        "Snapshot ID:           {}\nSnapshot Consistency:  {}\nRestore Target:        {} ({})\nSnapshot Contents:     {} file(s), {} dir(s) ({})\nMissing in Target:     {} file(s) ({} required)\nExisting Conflicts:    {} existing file(s), {} path type/mount collision(s)\nTarget Free Space:     {} available",
        preview.snapshot_id,
        preview.consistency.label(),
        preview.target_display,
        preview.target_canonical.display(),
        preview.total_files,
        preview.total_dirs,
        format_bytes_short(preview.bytes_needed_full),
        preview.missing_files,
        format_bytes_short(preview.bytes_needed_for_missing),
        preview.existing_file_conflicts,
        preview.type_collisions,
        format_bytes_short(preview.target_avail_bytes),
    );
    let summary_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    summary_box.add_css_class("sm-cmd-box");
    let summary_lbl = gtk4::Label::new(Some(&summary_txt));
    summary_lbl.add_css_class("mono-xs-muted");
    summary_lbl.set_halign(gtk4::Align::Fill);
    summary_lbl.set_xalign(0.0);
    summary_lbl.set_wrap(true);
    summary_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    summary_box.append(&summary_lbl);
    body_box.append(&summary_box);

    if preview.consistency == SnapshotConsistency::UncertainModified {
        let wbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        wbox.add_css_class("sc-warning-box");
        let wlbl = gtk4::Label::new(Some(
            "Note: One or more files were modified while this backup was originally created. All stored payload SHA-256 digests will still be verified before restore.",
        ));
        wlbl.add_css_class("sc-warning-text");
        wlbl.set_halign(gtk4::Align::Fill);
        wlbl.set_xalign(0.0);
        wlbl.set_wrap(true);
        wbox.append(&wlbl);
        body_box.append(&wbox);
    }

    if let Some(reason) = &preview.in_place_policy_reason {
        let ibox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        ibox.add_css_class("br-info-box");
        let ilbl = gtk4::Label::new(Some(reason));
        ilbl.add_css_class("br-info-text");
        ilbl.set_halign(gtk4::Align::Fill);
        ilbl.set_xalign(0.0);
        ilbl.set_wrap(true);
        ibox.append(&ilbl);
        body_box.append(&ibox);
    }

    let pol_hdr = gtk4::Label::new(Some("CHOOSE CONFLICT RESOLUTION POLICY"));
    pol_hdr.add_css_class("inspector-section-label");
    pol_hdr.set_halign(gtk4::Align::Start);
    body_box.append(&pol_hdr);

    let initial_policy = if !preview.allow_in_place_policies || preview.type_collisions > 0 {
        RestoreConflictPolicy::RestoreIntoNewDirectory
    } else if preview.existing_file_conflicts > 0 {
        RestoreConflictPolicy::SkipExisting
    } else {
        RestoreConflictPolicy::RestoreOnlyMissing
    };
    let chosen_policy = Rc::new(Cell::new(initial_policy));

    let btn_skip = build_policy_choice_button(
        RestoreConflictPolicy::SkipExisting.label(),
        RestoreConflictPolicy::SkipExisting.description(),
    );
    let btn_missing = build_policy_choice_button(
        RestoreConflictPolicy::RestoreOnlyMissing.label(),
        RestoreConflictPolicy::RestoreOnlyMissing.description(),
    );
    let new_dir_desc = format!(
        "Creates '{}/{}' with zero conflicts and restores all {} file(s).",
        preview.target_display, preview.new_subfolder_name, preview.total_files
    );
    let btn_new_dir = build_policy_choice_button(
        RestoreConflictPolicy::RestoreIntoNewDirectory.label(),
        &new_dir_desc,
    );

    btn_skip.set_sensitive(preview.allow_in_place_policies);
    btn_missing.set_sensitive(preview.allow_in_place_policies);

    body_box.append(&btn_skip);
    body_box.append(&btn_missing);
    body_box.append(&btn_new_dir);

    if !preview.conflict_preview.is_empty() {
        let mut c_txt = String::from("=== DETECTED CONFLICTS IN TARGET (NEVER OVERWRITTEN) ===\n");
        for c in &preview.conflict_preview {
            c_txt.push_str(&format!(
                "  {:>9}  {} — {}\n",
                format_bytes_short(c.bytes),
                c.rel_display,
                c.reason
            ));
        }
        let c_buf = gtk4::TextBuffer::new(None);
        c_buf.set_text(&c_txt);
        let c_tv = gtk4::TextView::with_buffer(&c_buf);
        c_tv.set_editable(false);
        c_tv.set_cursor_visible(false);
        c_tv.set_monospace(true);
        c_tv.add_css_class("sm-source-view");
        let c_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(70)
            .max_content_height(110)
            .propagate_natural_height(true)
            .hexpand(true)
            .child(&c_tv)
            .build();
        body_box.append(&c_scroll);
    }

    let body_scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .propagate_natural_height(true)
        .min_content_height(240)
        .max_content_height(390)
        .hexpand(true)
        .vexpand(true)
        .child(&body_box)
        .build();
    outer.append(&body_scroller);

    let safety_lbl = gtk4::Label::new(Some(
        "Safety guarantee: Existing files are never overwritten or deleted • Every file's SHA-256 is verified before commit • Unsafe permission bits (setuid/setgid/world-write/.desktop +x) are stripped.",
    ));
    safety_lbl.add_css_class("body-sm-muted");
    safety_lbl.set_halign(gtk4::Align::Fill);
    safety_lbl.set_xalign(0.0);
    safety_lbl.set_wrap(true);
    outer.append(&safety_lbl);

    let confirm_btn = gtk4::Button::with_label("Confirm Restore");
    confirm_btn.add_css_class("btn-primary");

    let space_missing = preview.has_space_for_missing;
    let space_new = preview.has_space_for_new_dir;

    let sync_policy_ui: Rc<dyn Fn(RestoreConflictPolicy)> = {
        let bs = btn_skip.downgrade();
        let bm = btn_missing.downgrade();
        let bn = btn_new_dir.downgrade();
        let cb = confirm_btn.downgrade();
        let cp = chosen_policy.clone();
        Rc::new(move |pol| {
            cp.set(pol);
            if let Some(b) = bs.upgrade() {
                b.remove_css_class("active");
            }
            if let Some(b) = bm.upgrade() {
                b.remove_css_class("active");
            }
            if let Some(b) = bn.upgrade() {
                b.remove_css_class("active");
            }
            match pol {
                RestoreConflictPolicy::SkipExisting => {
                    if let Some(b) = bs.upgrade() {
                        b.add_css_class("active");
                    }
                    if let Some(c) = cb.upgrade() {
                        c.set_sensitive(space_missing);
                    }
                }
                RestoreConflictPolicy::RestoreOnlyMissing => {
                    if let Some(b) = bm.upgrade() {
                        b.add_css_class("active");
                    }
                    if let Some(c) = cb.upgrade() {
                        c.set_sensitive(space_missing);
                    }
                }
                RestoreConflictPolicy::RestoreIntoNewDirectory => {
                    if let Some(b) = bn.upgrade() {
                        b.add_css_class("active");
                    }
                    if let Some(c) = cb.upgrade() {
                        c.set_sensitive(space_new);
                    }
                }
            }
        })
    };
    sync_policy_ui(initial_policy);

    {
        let s = sync_policy_ui.clone();
        btn_skip.connect_clicked(move |_| s(RestoreConflictPolicy::SkipExisting));
    }
    {
        let s = sync_policy_ui.clone();
        btn_missing.connect_clicked(move |_| s(RestoreConflictPolicy::RestoreOnlyMissing));
    }
    {
        let s = sync_policy_ui;
        btn_new_dir.connect_clicked(move |_| s(RestoreConflictPolicy::RestoreIntoNewDirectory));
    }

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    btn_row.set_halign(gtk4::Align::End);

    let cancel_btn = gtk4::Button::with_label("Cancel");
    cancel_btn.add_css_class("btn-secondary");
    let modal_cancel = modal.downgrade();
    cancel_btn.connect_clicked(move |_| {
        if let Some(m) = modal_cancel.upgrade() {
            m.close();
        }
    });

    let modal_ok = modal.downgrade();
    let weak_inner = Rc::downgrade(inner);
    let bundle_p = preview.bundle_canonical.clone();
    let target_p = preview.target_canonical.clone();
    let pol_cell = chosen_policy;
    confirm_btn.connect_clicked(move |_| {
        if let Some(rc) = weak_inner.upgrade() {
            (rc.callbacks.on_confirm_restore)(bundle_p.clone(), target_p.clone(), pol_cell.get());
        }
        if let Some(m) = modal_ok.upgrade() {
            m.close();
        }
    });

    btn_row.append(&cancel_btn);
    btn_row.append(&confirm_btn);
    outer.append(&btn_row);

    modal.set_child(Some(&outer));
    modal.present();
    modal
}

fn build_policy_choice_button(title: &str, desc: &str) -> gtk4::Button {
    let btn = gtk4::Button::new();
    btn.add_css_class("br-policy-btn");
    btn.set_hexpand(true);

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    let t = gtk4::Label::new(Some(title));
    t.add_css_class("body-md");
    t.set_halign(gtk4::Align::Start);

    let d = gtk4::Label::new(Some(desc));
    d.add_css_class("mono-xs-muted");
    d.set_halign(gtk4::Align::Fill);
    d.set_xalign(0.0);
    d.set_wrap(true);

    vbox.append(&t);
    vbox.append(&d);
    btn.set_child(Some(&vbox));
    btn
}

fn show_diagnostics_modal(inner: &BackupRecoveryInner) -> gtk4::Window {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title("Backup & Recovery — Operation Diagnostics & Session Log")
        .modal(true)
        .destroy_with_parent(true)
        .default_width(660)
        .default_height(420)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("modal-card");

    let report_txt = {
        let st = inner.state.borrow();
        let mut out = String::with_capacity(2048);
        out.push_str(&format!(
            "Current Status: {} — {}\n\n",
            st.status_badge_txt, st.status_detail_txt
        ));

        if !st.latest_diagnostics.is_empty() {
            out.push_str("=== LATEST WARNINGS & DIAGNOSTICS ===\n");
            for d in &st.latest_diagnostics {
                out.push_str("  • ");
                out.push_str(d);
                out.push('\n');
            }
            out.push('\n');
        }

        out.push_str("=== SESSION OPERATION HISTORY ===\n");
        if st.history.is_empty() {
            out.push_str("  (No operations run yet in this session)\n");
        } else {
            for rec in &st.history {
                out.push_str(&format!(
                    "[{}] {} — {} ({})\n  Target: {}\n  Succeeded: {} • Skipped: {} • Failed: {} • Bytes: {} • {} ms\n  Summary: {}\n",
                    rec.timestamp_hms,
                    rec.kind.label(),
                    rec.status.label(),
                    rec.snapshot_id,
                    rec.target_display,
                    rec.items_succeeded,
                    rec.items_skipped,
                    rec.items_failed,
                    format_bytes_short(rec.bytes_processed),
                    rec.duration_ms,
                    rec.summary_message
                ));
                for diag in rec.diagnostics.iter().take(8) {
                    out.push_str(&format!("    - {diag}\n"));
                }
                out.push('\n');
            }
        }
        out
    };

    let buf = gtk4::TextBuffer::new(None);
    buf.set_text(&report_txt);
    let tv = gtk4::TextView::with_buffer(&buf);
    tv.set_editable(false);
    tv.set_cursor_visible(false);
    tv.set_monospace(true);
    tv.set_wrap_mode(gtk4::WrapMode::WordChar);
    tv.add_css_class("sm-source-view");

    let scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .hexpand(true)
        .vexpand(true)
        .child(&tv)
        .build();
    card.append(&scroller);

    let close_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    close_row.set_halign(gtk4::Align::End);
    let close_btn = gtk4::Button::with_label("Close");
    close_btn.add_css_class("btn-secondary");
    let modal_close = modal.downgrade();
    close_btn.connect_clicked(move |_| {
        if let Some(m) = modal_close.upgrade() {
            m.close();
        }
    });
    close_row.append(&close_btn);
    card.append(&close_row);

    modal.set_child(Some(&card));
    modal.present();
    modal
}

fn apply_chosen_folder(rc: &Rc<BackupRecoveryInner>, role: &'static str, chosen: &Path) {
    match role {
        "source" => {
            let cancel_prev = {
                let mut st = rc.state.borrow_mut();
                st.source_path = Some(chosen.to_path_buf());
                st.last_source_preview = None;
                cancel_in_flight_preview_ui(&mut st)
            };
            refresh_all_ui(rc);
            if cancel_prev {
                (rc.callbacks.on_cancel_active)();
            }
        }
        "dest" => {
            let (cancel_prev, should_refresh) = {
                let mut st = rc.state.borrow_mut();
                st.dest_path = Some(chosen.to_path_buf());
                st.dest_error = None;
                st.orphan_staging_count = 0;
                let cp = cancel_in_flight_preview_ui(&mut st);
                (cp, !st.job_in_flight)
            };
            refresh_all_ui(rc);
            if cancel_prev {
                (rc.callbacks.on_cancel_active)();
            }
            if should_refresh {
                rc.header.set_refreshing(true);
                (rc.callbacks.on_refresh_destination)(chosen.to_path_buf());
            }
        }
        "restore_target" => {
            let cancel_prev = {
                let mut st = rc.state.borrow_mut();
                st.restore_target_path = Some(chosen.to_path_buf());
                cancel_in_flight_preview_ui(&mut st)
            };
            refresh_all_ui(rc);
            if cancel_prev {
                (rc.callbacks.on_cancel_active)();
            }
        }
        _ => {}
    }
}

fn wire_controls(inner: &Rc<BackupRecoveryInner>) {
    {
        let weak = Rc::downgrade(inner);
        inner.choose_src_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                open_folder_chooser_dialog(&rc, "Select User Folder to Back Up", |rc_in, p| {
                    apply_chosen_folder(rc_in, "source", &p);
                });
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.choose_dst_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                open_folder_chooser_dialog(&rc, "Select Backup Destination Folder", |rc_in, p| {
                    apply_chosen_folder(rc_in, "dest", &p);
                });
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.inspector.choose_target_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                open_folder_chooser_dialog(&rc, "Select Restore Target Folder", |rc_in, p| {
                    apply_chosen_folder(rc_in, "restore_target", &p);
                });
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.preview_backup_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                request_source_preview_action(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.cancel_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    if st.job_in_flight {
                        st.cancelling = true;
                        st.status_tone = BadgeTone::Warning;
                        st.status_badge_txt = "Cancelling…".to_string();
                        st.status_detail_txt =
                            "Stopping active operation safely and cleaning temporary files…"
                                .to_string();
                    } else if st.preview_in_flight {
                        st.preview_in_flight = false;
                        st.progress_pulse = false;
                        st.status_tone = BadgeTone::Muted;
                        st.status_badge_txt = "Cancelled".to_string();
                        st.status_detail_txt = "Preview cancelled.".to_string();
                    }
                }
                refresh_all_ui(&rc);
                (rc.callbacks.on_cancel_active)();
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.tab_snapshots_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                rc.state.borrow_mut().active_tab = BackupViewTab::Snapshots;
                refresh_tabs_and_lists(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.tab_history_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                rc.state.borrow_mut().active_tab = BackupViewTab::History;
                refresh_tabs_and_lists(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.snap_list_box.connect_row_selected(move |_, row_opt| {
            let Some(rc) = weak.upgrade() else {
                return;
            };
            if rc.syncing_selection.get() {
                return;
            }
            if let Some(row) = row_opt {
                let idx = row.index();
                if idx >= 0 {
                    let mut st = rc.state.borrow_mut();
                    if let Some(snap) = st.snapshots.get(idx as usize) {
                        st.selected_bundle_path = Some(snap.bundle_path.clone());
                    }
                }
                refresh_inspector_and_sensitivity(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.inspector.verify_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                request_verify_selected_action(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.inspector.restore_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                request_restore_preview_action(&rc);
            }
        });
    }

    {
        let weak = Rc::downgrade(inner);
        inner.view_diag_btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                let _ = show_diagnostics_modal(&rc);
            }
        });
    }
}
