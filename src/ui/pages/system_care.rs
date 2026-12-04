// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::system_care::{
    CareCategoryId, CareCategoryReport, CategoryStatus, CleanupAuditRecord, CleanupOutcome,
    CleanupResultStatus, ScanConfidence, ScanProgressInfo, SystemCareSnapshot, MAX_AUDIT_RECORDS,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use crate::utils::format::format_bytes_short;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

#[derive(Clone, PartialEq, Eq)]
struct RenderedCategoryRow {
    title: &'static str,
    subtitle: String,
    measured_txt: String,
    reclaim_txt: String,
    reclaim_highlight: bool,
    badge_tone: BadgeTone,
    badge_text: &'static str,
}

struct CategoryRowSlot {
    id: CareCategoryId,
    list_row: gtk4::ListBoxRow,
    title_lbl: gtk4::Label,
    sub_lbl: gtk4::Label,
    measured_lbl: gtk4::Label,
    reclaim_lbl: gtk4::Label,
    badge: StatusBadge,
    rendered: RefCell<Option<RenderedCategoryRow>>,
}

struct InspectorWidgets {
    title_lbl: gtk4::Label,
    desc_lbl: gtk4::Label,
    badge: StatusBadge,
    path_val: gtk4::Label,
    measured_val: gtk4::Label,
    reclaim_val: gtk4::Label,
    excluded_val: gtk4::Label,
    confidence_val: gtk4::Label,
    reason_lbl: gtk4::Label,
    safety_lbl: gtk4::Label,
    feedback_lbl: gtk4::Label,
    preview_btn: gtk4::Button,
    clean_btn: gtk4::Button,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FeedbackTone {
    Neutral,
    Success,
    Warning,
    Danger,
}

struct MutableState {
    snapshot: Option<SystemCareSnapshot>,
    selected_category: CareCategoryId,
    user_selected_category: bool,
    scanning: bool,
    cleanup_in_flight: bool,
    feedback: Option<(FeedbackTone, String)>,
    audit_log: VecDeque<CleanupAuditRecord>,
}

struct SystemCareInner {
    root_weak: glib::WeakRef<gtk4::Box>,
    header: PageHeader,
    // 4 Summary Cards
    temp_val_lbl: gtk4::Label,
    temp_sub_lbl: gtk4::Label,
    cache_val_lbl: gtk4::Label,
    cache_sub_lbl: gtk4::Label,
    trash_val_lbl: gtk4::Label,
    trash_sub_lbl: gtk4::Label,
    apt_val_lbl: gtk4::Label,
    apt_sub_lbl: gtk4::Label,
    // Scan Status & Confidence Bar
    status_badge: StatusBadge,
    status_text_lbl: gtk4::Label,
    scan_btn: gtk4::Button,
    cancel_btn: gtk4::Button,
    // Category List & Session Audit Strip
    list_box: gtk4::ListBox,
    row_slots: Vec<CategoryRowSlot>,
    syncing_selection: Cell<bool>,
    audit_summary_lbl: gtk4::Label,
    audit_view_btn: gtk4::Button,
    // Details Inspector & Callbacks
    inspector: InspectorWidgets,
    state: RefCell<MutableState>,
    on_request_scan: Rc<dyn Fn()>,
    on_cancel_scan: Rc<dyn Fn()>,
    on_confirm_cleanup: Rc<dyn Fn(CareCategoryId)>,
}

#[derive(Clone)]
pub struct SystemCarePage {
    root: gtk4::Box,
    inner: Rc<SystemCareInner>,
}

impl SystemCarePage {
    pub fn new(
        on_request_scan: Rc<dyn Fn()>,
        on_cancel_scan: Rc<dyn Fn()>,
        on_confirm_cleanup: Rc<dyn Fn(CareCategoryId)>,
    ) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        root.set_margin_top(12);
        root.set_margin_bottom(12);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let hdr_inner_slot: Rc<RefCell<Option<Weak<SystemCareInner>>>> =
            Rc::new(RefCell::new(None));
        let hdr_slot_cb = hdr_inner_slot.clone();
        let header = PageHeader::new_with_refresh(
            "System Care",
            "Inspect temporary files, user caches, Trash, and read-only package cache opportunities",
            move || {
                if let Some(weak) = hdr_slot_cb.borrow().as_ref() {
                    if let Some(rc) = weak.upgrade() {
                        let st = rc.state.borrow();
                        if st.scanning || st.cleanup_in_flight {
                            return;
                        }
                        drop(st);
                        (rc.on_request_scan)();
                    }
                }
            },
        );
        root.append(header.widget());

        // 1. Four Meaningfully Scoped Summary Cards
        let cards_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        cards_row.set_homogeneous(true);
        cards_row.set_hexpand(true);

        let (c1, temp_val_lbl, temp_sub_lbl) = build_summary_card(
            "Temporary Files",
            IconName::Build,
            IconTone::Primary,
            Some("tone-primary"),
        );
        let (c2, cache_val_lbl, cache_sub_lbl) = build_summary_card(
            "User Caches",
            IconName::DeveloperBoard,
            IconTone::Primary,
            Some("tone-primary"),
        );
        let (c3, trash_val_lbl, trash_sub_lbl) =
            build_summary_card("User Trash", IconName::HardDrive, IconTone::Muted, None);
        let (c4, apt_val_lbl, apt_sub_lbl) =
            build_summary_card("Package Cache", IconName::Update, IconTone::Muted, None);

        cards_row.append(&c1);
        cards_row.append(&c2);
        cards_row.append(&c3);
        cards_row.append(&c4);
        root.append(&cards_row);

        // 2. Scan Status, Last Scan Time & Confidence Bar (no one-click cleanup!)
        let status_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        status_bar.add_css_class("surface-card");
        status_bar.add_css_class("sm-filter-bar");
        status_bar.set_hexpand(true);

        let status_badge = StatusBadge::new(BadgeTone::Muted, true, "Not Scanned");
        let status_text_lbl = gtk4::Label::new(Some(
            "Read-only scan has not run yet. Select Scan Categories to inspect cleanup opportunities.",
        ));
        status_text_lbl.add_css_class("mono-xs-muted");
        status_text_lbl.add_css_class("tabular-nums");
        status_text_lbl.set_hexpand(true);
        status_text_lbl.set_halign(gtk4::Align::Fill);
        status_text_lbl.set_xalign(0.0);
        status_text_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let scan_btn = gtk4::Button::with_label("Scan Categories");
        scan_btn.add_css_class("btn-primary");
        scan_btn.set_valign(gtk4::Align::Center);

        let cancel_btn = gtk4::Button::with_label("Cancel Scan");
        cancel_btn.add_css_class("btn-secondary");
        cancel_btn.set_valign(gtk4::Align::Center);
        cancel_btn.set_sensitive(false);

        status_bar.append(status_badge.widget());
        status_bar.append(&status_text_lbl);
        status_bar.append(&scan_btn);
        status_bar.append(&cancel_btn);
        root.append(&status_bar);

        // 3. Two-Column Main Workspace
        let workspace = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        workspace.set_hexpand(true);
        workspace.set_vexpand(true);

        // Left Panel: Keyed Cleanup Categories + Session Audit Strip
        let list_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        list_panel.add_css_class("surface-panel");
        list_panel.set_hexpand(true);
        list_panel.set_vexpand(true);

        let tbl_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        tbl_hdr.add_css_class("tm-table-header");

        let hdr_cat = gtk4::Label::new(Some("Maintenance Category"));
        hdr_cat.add_css_class("label-md-muted");
        hdr_cat.set_hexpand(true);
        hdr_cat.set_halign(gtk4::Align::Fill);
        hdr_cat.set_xalign(0.0);

        let hdr_meas = gtk4::Label::new(Some("Measured"));
        hdr_meas.add_css_class("label-md-muted");
        hdr_meas.set_size_request(78, -1);
        hdr_meas.set_halign(gtk4::Align::Fill);
        hdr_meas.set_xalign(1.0);

        let hdr_rec = gtk4::Label::new(Some("Reclaimable"));
        hdr_rec.add_css_class("label-md-muted");
        hdr_rec.set_size_request(82, -1);
        hdr_rec.set_halign(gtk4::Align::Fill);
        hdr_rec.set_xalign(1.0);

        let hdr_stat = gtk4::Label::new(Some("Status"));
        hdr_stat.add_css_class("label-md-muted");
        hdr_stat.set_size_request(98, -1);
        hdr_stat.set_halign(gtk4::Align::Fill);
        hdr_stat.set_xalign(0.5);

        tbl_hdr.append(&hdr_cat);
        tbl_hdr.append(&hdr_meas);
        tbl_hdr.append(&hdr_rec);
        tbl_hdr.append(&hdr_stat);
        list_panel.append(&tbl_hdr);

        let list_box = gtk4::ListBox::new();
        list_box.set_selection_mode(gtk4::SelectionMode::Single);
        list_box.add_css_class("sc-category-list");

        let mut row_slots = Vec::with_capacity(CareCategoryId::ALL.len());
        for cat_id in CareCategoryId::ALL {
            let slot = build_category_row_slot(cat_id);
            list_box.append(&slot.list_row);
            row_slots.push(slot);
        }

        let list_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(210)
            .hexpand(true)
            .vexpand(true)
            .child(&list_box)
            .build();
        list_panel.append(&list_scroll);

        let audit_strip = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        audit_strip.add_css_class("sc-audit-strip");

        let audit_summary_lbl = gtk4::Label::new(Some(
            "Session Audit: 0 cleanup operations executed in this session",
        ));
        audit_summary_lbl.add_css_class("mono-xs-muted");
        audit_summary_lbl.set_hexpand(true);
        audit_summary_lbl.set_halign(gtk4::Align::Fill);
        audit_summary_lbl.set_xalign(0.0);
        audit_summary_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let audit_view_btn = gtk4::Button::with_label("Audit Log (0)");
        audit_view_btn.add_css_class("sc-audit-btn");
        audit_view_btn.set_sensitive(false);

        audit_strip.append(&audit_summary_lbl);
        audit_strip.append(&audit_view_btn);
        list_panel.append(&audit_strip);

        // Right Panel: Category Details Inspector & Safe Confirmed Actions
        let insp_card = gtk4::Box::new(gtk4::Orientation::Vertical, 5);
        insp_card.add_css_class("surface-card");
        insp_card.add_css_class("sm-inspector-card");
        insp_card.set_size_request(356, -1);
        insp_card.set_vexpand(true);

        let insp_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let insp_title_lbl = gtk4::Label::new(Some(CareCategoryId::UserTempFiles.title()));
        insp_title_lbl.add_css_class("title-md");
        insp_title_lbl.set_hexpand(true);
        insp_title_lbl.set_halign(gtk4::Align::Fill);
        insp_title_lbl.set_xalign(0.0);
        insp_title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let insp_badge = StatusBadge::new(BadgeTone::Muted, true, "Pending");
        insp_top.append(&insp_title_lbl);
        insp_top.append(insp_badge.widget());

        let insp_desc_lbl = gtk4::Label::new(Some(
            "Run a scan to inspect measured bytes, safe reclaimable items, and exclusions.",
        ));
        insp_desc_lbl.add_css_class("body-sm-muted");
        insp_desc_lbl.set_hexpand(true);
        insp_desc_lbl.set_halign(gtk4::Align::Fill);
        insp_desc_lbl.set_xalign(0.0);
        insp_desc_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        insp_card.append(&insp_top);
        insp_card.append(&insp_desc_lbl);

        let kv_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        let path_val = append_inspector_row(&kv_box, "Target Scope", true);
        let measured_val = append_inspector_row(&kv_box, "Measured Size", true);
        let reclaim_val = append_inspector_row(&kv_box, "Est. Reclaimable", true);
        let excluded_val = append_inspector_row(&kv_box, "Excluded Items", true);
        let confidence_val = append_inspector_row(&kv_box, "Confidence", false);
        insp_card.append(&kv_box);

        let why_hdr = gtk4::Label::new(Some("ELIGIBILITY & EXCLUSIONS"));
        why_hdr.add_css_class("inspector-section-label");
        why_hdr.set_halign(gtk4::Align::Start);
        why_hdr.set_margin_top(2);
        insp_card.append(&why_hdr);

        let why_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        why_box.add_css_class("sm-cmd-box");
        let reason_lbl = gtk4::Label::new(Some("—"));
        reason_lbl.add_css_class("body-sm-muted");
        reason_lbl.set_hexpand(true);
        reason_lbl.set_halign(gtk4::Align::Fill);
        reason_lbl.set_xalign(0.0);
        reason_lbl.set_wrap(true);
        reason_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        reason_lbl.set_lines(2);
        reason_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        why_box.append(&reason_lbl);
        insp_card.append(&why_box);

        let safety_hdr = gtk4::Label::new(Some("SAFETY POLICY"));
        safety_hdr.add_css_class("inspector-section-label");
        safety_hdr.set_halign(gtk4::Align::Start);
        safety_hdr.set_margin_top(2);
        insp_card.append(&safety_hdr);

        let safety_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        safety_box.add_css_class("sm-cmd-box");
        let safety_lbl = gtk4::Label::new(Some(
            "Never follows symlinks, crosses mounts, or deletes active/system files.",
        ));
        safety_lbl.add_css_class("body-sm-muted");
        safety_lbl.set_hexpand(true);
        safety_lbl.set_halign(gtk4::Align::Fill);
        safety_lbl.set_xalign(0.0);
        safety_lbl.set_wrap(true);
        safety_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        safety_lbl.set_lines(2);
        safety_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        safety_box.append(&safety_lbl);
        insp_card.append(&safety_box);

        let spacer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        spacer.set_vexpand(true);
        insp_card.append(&spacer);

        let footer = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        footer.add_css_class("sm-inspector-footer");

        let feedback_lbl = gtk4::Label::new(Some(
            "Preview items before cleanup. All destructive actions require explicit confirmation.",
        ));
        feedback_lbl.add_css_class("body-sm-muted");
        feedback_lbl.set_hexpand(true);
        feedback_lbl.set_halign(gtk4::Align::Fill);
        feedback_lbl.set_xalign(0.0);
        feedback_lbl.set_wrap(true);
        feedback_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        feedback_lbl.set_lines(2);
        feedback_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        footer.append(&feedback_lbl);

        let actions_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let preview_btn = gtk4::Button::with_label("Preview Items");
        preview_btn.add_css_class("btn-secondary");
        preview_btn.set_sensitive(false);

        let clean_btn = gtk4::Button::with_label("Clean Category…");
        clean_btn.add_css_class("btn-primary");
        clean_btn.set_hexpand(true);
        clean_btn.set_sensitive(false);

        actions_row.append(&preview_btn);
        actions_row.append(&clean_btn);
        footer.append(&actions_row);
        insp_card.append(&footer);

        workspace.append(&list_panel);
        workspace.append(&insp_card);
        root.append(&workspace);

        let inner = Rc::new(SystemCareInner {
            root_weak: root.downgrade(),
            header,
            temp_val_lbl,
            temp_sub_lbl,
            cache_val_lbl,
            cache_sub_lbl,
            trash_val_lbl,
            trash_sub_lbl,
            apt_val_lbl,
            apt_sub_lbl,
            status_badge,
            status_text_lbl,
            scan_btn,
            cancel_btn,
            list_box,
            row_slots,
            syncing_selection: Cell::new(false),
            audit_summary_lbl,
            audit_view_btn,
            inspector: InspectorWidgets {
                title_lbl: insp_title_lbl,
                desc_lbl: insp_desc_lbl,
                badge: insp_badge,
                path_val,
                measured_val,
                reclaim_val,
                excluded_val,
                confidence_val,
                reason_lbl,
                safety_lbl,
                feedback_lbl,
                preview_btn,
                clean_btn,
            },
            state: RefCell::new(MutableState {
                snapshot: None,
                selected_category: CareCategoryId::UserTempFiles,
                user_selected_category: false,
                scanning: false,
                cleanup_in_flight: false,
                feedback: None,
                audit_log: VecDeque::with_capacity(MAX_AUDIT_RECORDS),
            }),
            on_request_scan,
            on_cancel_scan,
            on_confirm_cleanup,
        });
        *hdr_inner_slot.borrow_mut() = Some(Rc::downgrade(&inner));

        // Select first row by default without triggering action callbacks
        inner.syncing_selection.set(true);
        if let Some(first_slot) = inner.row_slots.first() {
            inner.list_box.select_row(Some(&first_slot.list_row));
        }
        inner.syncing_selection.set(false);

        wire_controls(&inner);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn has_snapshot(&self) -> bool {
        self.inner.state.borrow().snapshot.is_some()
    }

    pub fn mark_scan_started(&self) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.scanning = true;
        }
        self.inner.header.set_refreshing(true);
        self.inner
            .status_badge
            .set_state(BadgeTone::Info, "Scanning…");
        set_text_if_changed(
            &self.inner.status_text_lbl,
            "Scanning user temporary files, allowlisted caches, Trash, and APT metadata…",
        );
        sync_action_sensitivity(&self.inner);
    }

    pub fn apply_scan_progress(&self, progress: ScanProgressInfo) {
        if !self.inner.state.borrow().scanning {
            return;
        }
        self.inner
            .status_badge
            .set_state(BadgeTone::Info, "Scanning…");
        set_text_if_changed(
            &self.inner.status_text_lbl,
            &format!(
                "Scanning {} • {} dirs, {} files inspected",
                progress.current_category, progress.dirs_scanned, progress.files_scanned
            ),
        );
    }

    pub fn mark_scan_cancelled(&self) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.scanning = false;
        }
        if !self.inner.state.borrow().cleanup_in_flight {
            self.inner.header.set_refreshing(false);
        }
        self.inner
            .status_badge
            .set_state(BadgeTone::Muted, "Scan Cancelled");
        set_text_if_changed(
            &self.inner.status_text_lbl,
            "Scan cancelled. Click Scan Categories to inspect current cleanup opportunities.",
        );
        sync_action_sensitivity(&self.inner);
    }

    pub fn apply_snapshot(&self, snapshot: SystemCareSnapshot) {
        let keep_spinning = {
            let mut st = self.inner.state.borrow_mut();
            st.scanning = false;
            // Auto-select the first Cleanable category on very first snapshot unless user already chose one
            let is_initial = st.snapshot.is_none();
            if is_initial && !st.user_selected_category {
                let cur_cleanable = snapshot
                    .categories
                    .iter()
                    .find(|c| c.id == st.selected_category)
                    .map(|c| c.status == CategoryStatus::Cleanable)
                    .unwrap_or(false);
                if !cur_cleanable {
                    if let Some(first_clean) = snapshot
                        .categories
                        .iter()
                        .find(|c| c.status == CategoryStatus::Cleanable)
                    {
                        st.selected_category = first_clean.id;
                    }
                }
            }
            st.snapshot = Some(snapshot);
            st.cleanup_in_flight
        };

        if keep_spinning {
            self.inner.header.set_refreshing(true);
        } else if let Some(snap) = self.inner.state.borrow().snapshot.as_ref() {
            self.inner.header.set_sampled_time(&snap.sampled_time_hms);
        }
        refresh_all_ui(&self.inner);
    }

    pub fn apply_cleanup_outcome(&self, outcome: CleanupOutcome) {
        let tone = match outcome.status {
            CleanupResultStatus::Completed => FeedbackTone::Success,
            CleanupResultStatus::PartialSuccess | CleanupResultStatus::NothingEligible => {
                FeedbackTone::Warning
            }
            CleanupResultStatus::RejectedSafety | CleanupResultStatus::Failed => {
                FeedbackTone::Danger
            }
        };
        let keep_scanning = {
            let mut st = self.inner.state.borrow_mut();
            st.cleanup_in_flight = false;
            st.feedback = Some((tone, outcome.message));
            if st.audit_log.len() >= MAX_AUDIT_RECORDS {
                let _ = st.audit_log.pop_front();
            }
            st.audit_log.push_back(outcome.audit);
            st.snapshot = Some(outcome.snapshot);
            st.scanning
        };
        if keep_scanning {
            self.inner.header.set_refreshing(true);
        } else if let Some(snap) = self.inner.state.borrow().snapshot.as_ref() {
            self.inner.header.set_sampled_time(&snap.sampled_time_hms);
        }
        refresh_all_ui(&self.inner);
    }

    pub fn mark_cleanup_dispatch_failed(&self, message: String) {
        let keep_scanning = {
            let mut st = self.inner.state.borrow_mut();
            st.cleanup_in_flight = false;
            st.feedback = Some((FeedbackTone::Danger, message));
            st.scanning
        };
        if !keep_scanning {
            self.inner.header.set_refreshing(false);
        }
        refresh_inspector(&self.inner);
        sync_action_sensitivity(&self.inner);
    }

    pub fn select_category(&self, id: CareCategoryId) -> bool {
        let Some(pos) = self.inner.row_slots.iter().position(|s| s.id == id) else {
            return false;
        };
        {
            let mut st = self.inner.state.borrow_mut();
            st.selected_category = id;
            st.user_selected_category = true;
            st.feedback = None;
        }
        self.inner.syncing_selection.set(true);
        self.inner
            .list_box
            .select_row(Some(&self.inner.row_slots[pos].list_row));
        self.inner.syncing_selection.set(false);
        refresh_inspector(&self.inner);
        sync_action_sensitivity(&self.inner);
        true
    }

    pub fn selected_category_id(&self) -> CareCategoryId {
        self.inner.state.borrow().selected_category
    }

    pub fn cache_card_value_text(&self) -> String {
        self.inner.cache_val_lbl.text().to_string()
    }

    pub fn category_row_count(&self) -> usize {
        self.inner.row_slots.len()
    }

    pub fn audit_record_count(&self) -> usize {
        self.inner.state.borrow().audit_log.len()
    }

    pub fn is_clean_action_enabled(&self) -> bool {
        self.inner.inspector.clean_btn.is_sensitive()
    }

    pub fn inspector_measured_text(&self) -> String {
        self.inner.inspector.measured_val.text().to_string()
    }

    pub fn inspector_reclaimable_text(&self) -> String {
        self.inner.inspector.reclaim_val.text().to_string()
    }

    pub fn inspector_reason_text(&self) -> String {
        self.inner.inspector.reason_lbl.text().to_string()
    }

    pub fn build_preview_text_for_selected(&self) -> String {
        selected_category_clone(&self.inner)
            .map(|c| format_category_preview_text(&c))
            .unwrap_or_default()
    }

    pub fn trigger_preview_button_for_test(&self) {
        self.inner
            .inspector
            .preview_btn
            .emit_by_name::<()>("clicked", &[]);
    }

    pub fn trigger_clean_button_for_test(&self) {
        self.inner
            .inspector
            .clean_btn
            .emit_by_name::<()>("clicked", &[]);
    }

    pub fn trigger_audit_button_for_test(&self) {
        self.inner.audit_view_btn.emit_by_name::<()>("clicked", &[]);
    }

    pub fn confirm_cleanup_selected_for_test(&self) {
        let Some(cat) = selected_category_clone(&self.inner) else {
            return;
        };
        if cat.status == CategoryStatus::Cleanable && cat.eligible_items > 0 {
            dispatch_confirmed_cleanup(&self.inner, cat.id);
        }
    }
}

fn build_summary_card(
    title: &str,
    icon: IconName,
    tone: IconTone,
    value_tone_class: Option<&str>,
) -> (gtk4::Box, gtk4::Label, gtk4::Label) {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
    card.add_css_class("surface-card");
    card.add_css_class("sm-summary-card");

    let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let lbl = gtk4::Label::new(Some(title));
    lbl.add_css_class("label-md-muted");
    lbl.set_hexpand(true);
    lbl.set_halign(gtk4::Align::Fill);
    lbl.set_xalign(0.0);
    lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    top.append(&lbl);
    top.append(&icon_image(icon, tone, 16));

    let val = gtk4::Label::new(Some("—"));
    val.add_css_class("headline-lg");
    val.add_css_class("tabular-nums");
    if let Some(cls) = value_tone_class {
        val.add_css_class(cls);
    }
    val.set_halign(gtk4::Align::Start);

    let sub = gtk4::Label::new(Some("Not scanned yet"));
    sub.add_css_class("mono-xs-muted");
    sub.set_hexpand(true);
    sub.set_halign(gtk4::Align::Fill);
    sub.set_xalign(0.0);
    sub.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    card.append(&top);
    card.append(&val);
    card.append(&sub);
    (card, val, sub)
}

fn build_category_row_slot(id: CareCategoryId) -> CategoryRowSlot {
    let hbox = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    hbox.set_hexpand(true);

    let left = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    left.set_hexpand(true);

    let title_lbl = gtk4::Label::new(Some(id.title()));
    title_lbl.add_css_class("title-sm");
    title_lbl.set_hexpand(true);
    title_lbl.set_halign(gtk4::Align::Fill);
    title_lbl.set_xalign(0.0);
    title_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let sub_lbl = gtk4::Label::new(Some("Waiting for scan…"));
    sub_lbl.add_css_class("mono-xs-muted");
    sub_lbl.set_hexpand(true);
    sub_lbl.set_halign(gtk4::Align::Fill);
    sub_lbl.set_xalign(0.0);
    sub_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    left.append(&title_lbl);
    left.append(&sub_lbl);

    let measured_lbl = gtk4::Label::new(Some("—"));
    measured_lbl.add_css_class("mono-xs-muted");
    measured_lbl.add_css_class("tabular-nums");
    measured_lbl.set_size_request(78, -1);
    measured_lbl.set_halign(gtk4::Align::Fill);
    measured_lbl.set_xalign(1.0);
    measured_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let reclaim_lbl = gtk4::Label::new(Some("—"));
    reclaim_lbl.add_css_class("mono-xs-muted");
    reclaim_lbl.add_css_class("tabular-nums");
    reclaim_lbl.set_size_request(82, -1);
    reclaim_lbl.set_halign(gtk4::Align::Fill);
    reclaim_lbl.set_xalign(1.0);
    reclaim_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    let badge = StatusBadge::new(BadgeTone::Muted, false, "Pending");
    badge.widget().set_size_request(98, -1);

    hbox.append(&left);
    hbox.append(&measured_lbl);
    hbox.append(&reclaim_lbl);
    hbox.append(badge.widget());

    let list_row = gtk4::ListBoxRow::new();
    list_row.set_child(Some(&hbox));

    CategoryRowSlot {
        id,
        list_row,
        title_lbl,
        sub_lbl,
        measured_lbl,
        reclaim_lbl,
        badge,
        rendered: RefCell::new(None),
    }
}

fn append_inspector_row(parent: &gtk4::Box, label: &str, with_border: bool) -> gtk4::Label {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    if with_border {
        row.add_css_class("sm-detail-row");
    } else {
        row.set_margin_top(2);
    }
    let dt = gtk4::Label::new(Some(label));
    dt.add_css_class("label-md-muted");
    dt.set_size_request(108, -1);
    dt.set_halign(gtk4::Align::Start);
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

fn set_tooltip_if_long(lbl: &gtk4::Label, text: &str, max_len: usize) {
    if text.len() > max_len {
        lbl.set_tooltip_text(Some(text));
    } else if lbl.tooltip_text().is_some() {
        lbl.set_tooltip_text(None);
    }
}

fn category_badge_spec(status: CategoryStatus) -> (BadgeTone, &'static str) {
    // Color restraint: cyan/blue for informational Cleanable, green for verified CleanZero, amber for PermissionLimited
    match status {
        CategoryStatus::Cleanable => (BadgeTone::Info, "Cleanable"),
        CategoryStatus::CleanZero => (BadgeTone::Success, "Clean"),
        CategoryStatus::ReadOnlyPolicy => (BadgeTone::Muted, "Read-Only"),
        CategoryStatus::PermissionLimited => (BadgeTone::Warning, "Perm Limited"),
        CategoryStatus::Unavailable => (BadgeTone::Muted, "Unavailable"),
    }
}

fn apply_feedback_css(lbl: &gtk4::Label, tone: FeedbackTone) {
    for cls in ["tone-success", "tone-warning", "tone-danger"] {
        lbl.remove_css_class(cls);
    }
    match tone {
        FeedbackTone::Neutral => {}
        FeedbackTone::Success => lbl.add_css_class("tone-success"),
        FeedbackTone::Warning => lbl.add_css_class("tone-warning"),
        FeedbackTone::Danger => lbl.add_css_class("tone-danger"),
    }
}

fn selected_category_clone(inner: &SystemCareInner) -> Option<CareCategoryReport> {
    let st = inner.state.borrow();
    let snap = st.snapshot.as_ref()?;
    snap.categories
        .iter()
        .find(|c| c.id == st.selected_category)
        .cloned()
}

fn refresh_all_ui(inner: &SystemCareInner) {
    let (snap_opt, selected_id, audit_len, latest_audit_opt) = {
        let st = inner.state.borrow();
        (
            st.snapshot.clone(),
            st.selected_category,
            st.audit_log.len(),
            st.audit_log.back().cloned(),
        )
    };

    if let Some(pos) = inner.row_slots.iter().position(|s| s.id == selected_id) {
        inner.syncing_selection.set(true);
        inner
            .list_box
            .select_row(Some(&inner.row_slots[pos].list_row));
        inner.syncing_selection.set(false);
    }

    if let Some(last) = latest_audit_opt {
        let audit_txt = format!(
            "Last Action ({}) • {}",
            last.timestamp_hms, last.summary_message
        );
        set_text_if_changed(&inner.audit_summary_lbl, &audit_txt);
        set_tooltip_if_long(&inner.audit_summary_lbl, &audit_txt, 64);
        inner
            .audit_view_btn
            .set_label(&format!("Audit Log ({audit_len})"));
        inner.audit_view_btn.set_sensitive(true);
    } else {
        set_text_if_changed(
            &inner.audit_summary_lbl,
            "Session Audit: 0 cleanup operations executed in this session",
        );
        inner.audit_view_btn.set_label("Audit Log (0)");
        inner.audit_view_btn.set_sensitive(false);
    }

    let Some(snap) = snap_opt else {
        sync_action_sensitivity(inner);
        return;
    };

    let s = &snap.summary;

    // 1. Update 4 Summary Cards
    let temp_cat = snap
        .categories
        .iter()
        .find(|c| c.id == CareCategoryId::UserTempFiles);
    match temp_cat.map(|c| c.status) {
        Some(CategoryStatus::Unavailable) => {
            set_text_if_changed(&inner.temp_val_lbl, "Unavailable");
            set_text_if_changed(&inner.temp_sub_lbl, "/tmp unavailable");
        }
        Some(CategoryStatus::PermissionLimited) => {
            set_text_if_changed(&inner.temp_val_lbl, "Perm Limited");
            set_text_if_changed(&inner.temp_sub_lbl, "Permission denied on /tmp");
        }
        _ => {
            set_text_if_changed(
                &inner.temp_val_lbl,
                &format_bytes_short(s.temp_reclaimable_bytes),
            );
            let ex = temp_cat.map(|c| c.exclusions.total()).unwrap_or(0);
            let meas = temp_cat.and_then(|c| c.measured_bytes).unwrap_or(0);
            set_text_if_changed(
                &inner.temp_sub_lbl,
                &format!("{} measured • {ex} excluded", format_bytes_short(meas)),
            );
        }
    }

    let thumb_cat = snap
        .categories
        .iter()
        .find(|c| c.id == CareCategoryId::ThumbnailCache);
    let tool_cat = snap
        .categories
        .iter()
        .find(|c| c.id == CareCategoryId::ToolingCaches);
    let both_cache_unavail = thumb_cat
        .map(|c| c.status == CategoryStatus::Unavailable)
        .unwrap_or(true)
        && tool_cat
            .map(|c| c.status == CategoryStatus::Unavailable)
            .unwrap_or(true);
    let any_cache_perm = thumb_cat
        .map(|c| c.status == CategoryStatus::PermissionLimited)
        .unwrap_or(false)
        || tool_cat
            .map(|c| c.status == CategoryStatus::PermissionLimited)
            .unwrap_or(false);

    if both_cache_unavail {
        set_text_if_changed(&inner.cache_val_lbl, "Unavailable");
        set_text_if_changed(&inner.cache_sub_lbl, "User cache directory absent");
    } else if s.user_cache_reclaimable_bytes == 0 && any_cache_perm {
        set_text_if_changed(&inner.cache_val_lbl, "Perm Limited");
        set_text_if_changed(&inner.cache_sub_lbl, "Permission denied in ~/.cache");
    } else {
        set_text_if_changed(
            &inner.cache_val_lbl,
            &format_bytes_short(s.user_cache_reclaimable_bytes),
        );
        set_text_if_changed(
            &inner.cache_sub_lbl,
            &format!(
                "Safe cache • {} read-only",
                format_bytes_short(s.unclassified_cache_bytes)
            ),
        );
    }

    let trash_cat = snap
        .categories
        .iter()
        .find(|c| c.id == CareCategoryId::UserTrash);
    match trash_cat.map(|c| c.status) {
        Some(CategoryStatus::Unavailable) => {
            set_text_if_changed(&inner.trash_val_lbl, "Unavailable");
            set_text_if_changed(&inner.trash_sub_lbl, "Trash directory absent");
        }
        Some(CategoryStatus::PermissionLimited) => {
            set_text_if_changed(&inner.trash_val_lbl, "Perm Limited");
            set_text_if_changed(&inner.trash_sub_lbl, "Permission denied reading Trash");
        }
        _ => {
            set_text_if_changed(
                &inner.trash_val_lbl,
                &format_bytes_short(s.trash_reclaimable_bytes),
            );
            let sub = if s.trash_items == 0 {
                "Trash is empty".to_string()
            } else {
                format!("{} eligible item(s) in Trash", s.trash_items)
            };
            set_text_if_changed(&inner.trash_sub_lbl, &sub);
        }
    }

    match (s.apt_status, s.apt_cache_bytes) {
        (CategoryStatus::Unavailable, _) => {
            set_text_if_changed(&inner.apt_val_lbl, "Unavailable");
            let upd = match s.pending_updates {
                Some((tot, _)) if tot > 0 => format!("{tot} OS update(s) • No APT cache"),
                _ => "APT archive dir not present".to_string(),
            };
            set_text_if_changed(&inner.apt_sub_lbl, &upd);
        }
        (CategoryStatus::PermissionLimited, _) => {
            set_text_if_changed(&inner.apt_val_lbl, "Perm Limited");
            set_text_if_changed(&inner.apt_sub_lbl, "Permission denied • Read-only");
        }
        (_, Some(bytes)) => {
            set_text_if_changed(&inner.apt_val_lbl, &format_bytes_short(bytes));
            let upd = match (s.pending_updates, s.reboot_required) {
                (Some((tot, sec)), true) if tot > 0 => {
                    format!("Read-only • {tot} updates ({sec} sec) • Reboot")
                }
                (Some((tot, sec)), false) if tot > 0 => {
                    format!("Read-only • {tot} updates ({sec} security)")
                }
                (_, true) => "Read-only • System restart required".to_string(),
                _ => "Read-only • /var/cache/apt/archives".to_string(),
            };
            set_text_if_changed(&inner.apt_sub_lbl, &upd);
        }
        _ => {
            set_text_if_changed(&inner.apt_val_lbl, "Unavailable");
            set_text_if_changed(&inner.apt_sub_lbl, "Read-only system package cache");
        }
    }

    // 2. Update Scan Status & Confidence Strip
    let (conf_tone, conf_lbl) = match s.overall_confidence {
        ScanConfidence::ExactVerified => (BadgeTone::Success, "Verified Exact"),
        ScanConfidence::PartialPermissions => (BadgeTone::Warning, "Partial (Permissions)"),
        ScanConfidence::UncertainReadOnly => (BadgeTone::Info, "Read-Only Scoped"),
        ScanConfidence::Unavailable => (BadgeTone::Muted, "Unavailable"),
    };
    inner.status_badge.set_state(conf_tone, conf_lbl);
    let bar_msg = format!(
        "Last scan {} ({} ms) • Reclaimable {} of {} ({} eligible, {} excluded)",
        snap.sampled_time_hms,
        snap.scan_duration_ms,
        format_bytes_short(s.total_reclaimable_bytes),
        format_bytes_short(s.total_measured_bytes),
        s.total_eligible_items,
        s.total_excluded_items
    );
    set_text_if_changed(&inner.status_text_lbl, &bar_msg);
    set_tooltip_if_long(&inner.status_text_lbl, &bar_msg, 84);

    // 3. Diff-update the 6 keyed Category Rows (zero widget churn)
    for slot in &inner.row_slots {
        let Some(cat) = snap.categories.iter().find(|c| c.id == slot.id) else {
            continue;
        };
        let measured_txt = match (cat.status, cat.measured_bytes) {
            (CategoryStatus::Unavailable, _) => "Unavailable".to_string(),
            (CategoryStatus::PermissionLimited, None) => "Perm Limited".to_string(),
            (_, Some(b)) => format_bytes_short(b),
            (_, None) => "—".to_string(),
        };
        let (reclaim_txt, reclaim_highlight) = match cat.status {
            CategoryStatus::Cleanable => (format_bytes_short(cat.reclaimable_bytes), true),
            CategoryStatus::CleanZero => ("0 B".to_string(), false),
            CategoryStatus::ReadOnlyPolicy => ("Read-only".to_string(), false),
            CategoryStatus::PermissionLimited => ("—".to_string(), false),
            CategoryStatus::Unavailable => ("—".to_string(), false),
        };
        let (badge_tone, badge_text) = category_badge_spec(cat.status);
        let next = RenderedCategoryRow {
            title: cat.title,
            subtitle: format!("{} • {}", cat.display_path, cat.eligibility_reason),
            measured_txt,
            reclaim_txt,
            reclaim_highlight,
            badge_tone,
            badge_text,
        };

        if slot.rendered.borrow().as_ref() != Some(&next) {
            set_text_if_changed(&slot.title_lbl, next.title);
            set_text_if_changed(&slot.sub_lbl, &next.subtitle);
            set_text_if_changed(&slot.measured_lbl, &next.measured_txt);
            set_text_if_changed(&slot.reclaim_lbl, &next.reclaim_txt);
            if next.reclaim_highlight {
                slot.reclaim_lbl.add_css_class("tone-primary");
            } else {
                slot.reclaim_lbl.remove_css_class("tone-primary");
            }
            slot.badge.set_state(next.badge_tone, next.badge_text);
            *slot.rendered.borrow_mut() = Some(next);
        }
    }

    refresh_inspector(inner);
    sync_action_sensitivity(inner);
}

fn refresh_inspector(inner: &SystemCareInner) {
    let feedback_opt = inner.state.borrow().feedback.clone();
    let Some(cat) = selected_category_clone(inner) else {
        apply_feedback_css(&inner.inspector.feedback_lbl, FeedbackTone::Neutral);
        return;
    };

    set_text_if_changed(&inner.inspector.title_lbl, cat.title);
    set_tooltip_if_long(&inner.inspector.title_lbl, cat.title, 30);
    set_text_if_changed(&inner.inspector.desc_lbl, cat.description);
    set_tooltip_if_long(&inner.inspector.desc_lbl, cat.description, 48);

    let (b_tone, b_txt) = category_badge_spec(cat.status);
    inner.inspector.badge.set_state(b_tone, b_txt);

    set_text_if_changed(&inner.inspector.path_val, &cat.display_path);
    let full_target = cat.target_root.display().to_string();
    inner
        .inspector
        .path_val
        .set_tooltip_text(Some(&full_target));

    let measured_str = match (cat.status, cat.measured_bytes) {
        (CategoryStatus::Unavailable, _) => "Unavailable".to_string(),
        (CategoryStatus::PermissionLimited, None) => "Permission-limited".to_string(),
        (_, Some(b)) => format!("{} ({} items)", format_bytes_short(b), cat.measured_items),
        (_, None) => "Unavailable".to_string(),
    };
    set_text_if_changed(&inner.inspector.measured_val, &measured_str);

    let reclaim_str = match cat.status {
        CategoryStatus::Cleanable => format!(
            "{} ({} items)",
            format_bytes_short(cat.reclaimable_bytes),
            cat.eligible_items
        ),
        CategoryStatus::CleanZero => "0 B (0 eligible)".to_string(),
        CategoryStatus::ReadOnlyPolicy => "0 B (Read-only)".to_string(),
        CategoryStatus::PermissionLimited => "Unavailable (Perm)".to_string(),
        CategoryStatus::Unavailable => "Unavailable".to_string(),
    };
    set_text_if_changed(&inner.inspector.reclaim_val, &reclaim_str);

    let excl_total = cat.exclusions.total();
    let excl_str = if excl_total == 0 {
        "0 items".to_string()
    } else {
        format!("{excl_total} ({})", cat.exclusions.summary_line())
    };
    set_text_if_changed(&inner.inspector.excluded_val, &excl_str);
    set_tooltip_if_long(&inner.inspector.excluded_val, &excl_str, 30);

    set_text_if_changed(&inner.inspector.confidence_val, cat.confidence.label());

    set_text_if_changed(&inner.inspector.reason_lbl, &cat.eligibility_reason);
    set_tooltip_if_long(&inner.inspector.reason_lbl, &cat.eligibility_reason, 72);

    set_text_if_changed(&inner.inspector.safety_lbl, &cat.safety_note);
    set_tooltip_if_long(&inner.inspector.safety_lbl, &cat.safety_note, 72);

    if let Some((tone, msg)) = feedback_opt {
        apply_feedback_css(&inner.inspector.feedback_lbl, tone);
        set_text_if_changed(&inner.inspector.feedback_lbl, &msg);
        set_tooltip_if_long(&inner.inspector.feedback_lbl, &msg, 72);
    } else {
        apply_feedback_css(&inner.inspector.feedback_lbl, FeedbackTone::Neutral);
        let default_fb = match cat.status {
            CategoryStatus::Cleanable => {
                "Inspect Preview Items or click Clean Category… to review confirmation details."
            }
            CategoryStatus::CleanZero => "Category is already clean; no action needed.",
            CategoryStatus::ReadOnlyPolicy => {
                "Read-only in Stage 7: automatic cleanup is disabled by safety policy."
            }
            CategoryStatus::PermissionLimited => {
                "Cleanup disabled: directory permissions prevented complete verification."
            }
            CategoryStatus::Unavailable => {
                "Cleanup unavailable: backing directory is not present on this system."
            }
        };
        set_text_if_changed(&inner.inspector.feedback_lbl, default_fb);
        inner.inspector.feedback_lbl.set_tooltip_text(None);
    }
}

fn sync_action_sensitivity(inner: &SystemCareInner) {
    let (scanning, cleanup_busy) = {
        let st = inner.state.borrow();
        (st.scanning, st.cleanup_in_flight)
    };
    inner.scan_btn.set_sensitive(!scanning && !cleanup_busy);
    inner.cancel_btn.set_sensitive(scanning && !cleanup_busy);

    let cat_opt = selected_category_clone(inner);
    let has_preview = cat_opt
        .as_ref()
        .map(|c| {
            !c.eligible_preview.is_empty()
                || !c.excluded_preview.is_empty()
                || c.measured_bytes.is_some()
        })
        .unwrap_or(false);
    inner
        .inspector
        .preview_btn
        .set_sensitive(has_preview && !cleanup_busy);

    let can_clean = !scanning
        && !cleanup_busy
        && cat_opt
            .as_ref()
            .map(|c| c.status == CategoryStatus::Cleanable && c.eligible_items > 0)
            .unwrap_or(false);
    inner.inspector.clean_btn.set_sensitive(can_clean);
    if cat_opt
        .as_ref()
        .map(|c| c.status == CategoryStatus::ReadOnlyPolicy)
        .unwrap_or(false)
    {
        inner.inspector.clean_btn.set_label("Read-Only Category");
    } else {
        inner.inspector.clean_btn.set_label("Clean Category…");
    }
}

fn dispatch_confirmed_cleanup(inner: &SystemCareInner, category: CareCategoryId) {
    {
        let mut st = inner.state.borrow_mut();
        if st.cleanup_in_flight {
            return;
        }
        st.cleanup_in_flight = true;
        st.feedback = Some((
            FeedbackTone::Neutral,
            format!(
                "Cleaning {} and verifying resulting filesystem state…",
                category.title()
            ),
        ));
    }
    inner.header.set_refreshing(true);
    refresh_inspector(inner);
    sync_action_sensitivity(inner);
    (inner.on_confirm_cleanup)(category);
}

fn format_category_preview_text(cat: &CareCategoryReport) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str(&format!(
        "Category:        {}\nTarget Scope:    {} ({})\nStatus:          {} ({})\nMeasured Total:  {}\nEst Reclaimable: {} across {} eligible item(s)\nExcluded Items:  {} ({})\n\n",
        cat.title,
        cat.display_path,
        cat.target_root.display(),
        cat.status.label(),
        cat.confidence.label(),
        cat.measured_bytes
            .map(format_bytes_short)
            .unwrap_or_else(|| "Unavailable".to_string()),
        format_bytes_short(cat.reclaimable_bytes),
        cat.eligible_items,
        cat.exclusions.total(),
        cat.exclusions.summary_line()
    ));

    out.push_str("=== ELIGIBLE ITEMS PREVIEW (LARGEST SAMPLE) ===\n");
    if cat.eligible_preview.is_empty() {
        out.push_str("  (No eligible items to delete in this category)\n");
    } else {
        for item in &cat.eligible_preview {
            out.push_str(&format!(
                "  {:>10}  {}\n",
                format_bytes_short(item.size_bytes),
                item.display_path
            ));
        }
        if cat.eligible_items > cat.eligible_preview.len() as u64 {
            out.push_str(&format!(
                "  … and {} additional smaller eligible item(s)\n",
                cat.eligible_items - cat.eligible_preview.len() as u64
            ));
        }
    }

    out.push_str("\n=== EXCLUDED / PROTECTED ITEMS SAMPLE ===\n");
    if cat.excluded_preview.is_empty() {
        out.push_str("  (No excluded items recorded)\n");
    } else {
        for item in &cat.excluded_preview {
            let reason = item
                .exclusion
                .map(|r| r.label())
                .unwrap_or("Safety exclusion");
            out.push_str(&format!(
                "  {:>10}  {}  [{}]\n",
                format_bytes_short(item.size_bytes),
                item.display_path,
                reason
            ));
        }
    }

    out
}

fn show_preview_modal(inner: &SystemCareInner, cat: &CareCategoryReport) {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title(format!("Preview Cleanup Scope — {}", cat.title))
        .modal(true)
        .destroy_with_parent(true)
        .default_width(680)
        .default_height(460)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("modal-card");

    let subtitle = gtk4::Label::new(Some(
        "Read-only preview generated from bounded scan metadata (zero file contents read).",
    ));
    subtitle.add_css_class("mono-xs-muted");
    subtitle.set_halign(gtk4::Align::Start);

    let buf = gtk4::TextBuffer::new(None);
    buf.set_text(&format_category_preview_text(cat));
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

    let close_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    close_row.set_halign(gtk4::Align::End);
    let close_btn = gtk4::Button::with_label("Close Preview");
    close_btn.add_css_class("btn-secondary");
    let modal_close = modal.downgrade();
    close_btn.connect_clicked(move |_| {
        if let Some(m) = modal_close.upgrade() {
            m.close();
        }
    });
    let key_ctrl = gtk4::EventControllerKey::new();
    let modal_esc = modal.downgrade();
    key_ctrl.connect_key_pressed(move |_, key, _, _| {
        if key == gtk4::gdk::Key::Escape {
            if let Some(m) = modal_esc.upgrade() {
                m.close();
            }
            return gtk4::glib::Propagation::Stop;
        }
        gtk4::glib::Propagation::Proceed
    });
    modal.add_controller(key_ctrl);
    close_row.append(&close_btn);

    card.append(&subtitle);
    card.append(&scroller);
    card.append(&close_row);
    modal.set_child(Some(&card));
    modal.present();
}

fn show_cleanup_confirmation_modal(inner: &Rc<SystemCareInner>, cat: &CareCategoryReport) {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title(format!("Confirm Cleanup — {}", cat.title))
        .modal(true)
        .destroy_with_parent(true)
        .resizable(false)
        .default_width(500)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("modal-card");

    let hdr = gtk4::Label::new(Some(&format!("Clean {}?", cat.title)));
    hdr.add_css_class("headline-md");
    hdr.set_halign(gtk4::Align::Start);

    let exact_scope = if cat.id == CareCategoryId::ToolingCaches {
        format!(
            "{}/{{pip,go-build,deno,npm,yarn,pnpm,matplotlib}}",
            cat.target_root.display()
        )
    } else {
        format!("{} ({})", cat.display_path, cat.target_root.display())
    };
    let details_txt = format!(
        "Category:              {}\nEligible Items:        {} item(s)\nEst. Reclaimed Space:  {}\nExact Cleanup Scope:   {}\nExcluded / Skipped:    {} ({})",
        cat.title,
        cat.eligible_items,
        format_bytes_short(cat.reclaimable_bytes),
        exact_scope,
        cat.exclusions.total(),
        cat.exclusions.summary_line()
    );
    let details_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    details_box.add_css_class("sm-cmd-box");
    let details_lbl = gtk4::Label::new(Some(&details_txt));
    details_lbl.add_css_class("mono-xs-muted");
    details_lbl.set_halign(gtk4::Align::Fill);
    details_lbl.set_xalign(0.0);
    details_lbl.set_wrap(true);
    details_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    details_box.append(&details_lbl);

    let safety_lbl = gtk4::Label::new(Some(&cat.safety_note));
    safety_lbl.add_css_class("body-sm-muted");
    safety_lbl.set_halign(gtk4::Align::Fill);
    safety_lbl.set_xalign(0.0);
    safety_lbl.set_wrap(true);

    let warn_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    warn_box.add_css_class("sc-warning-box");
    let warn_lbl = gtk4::Label::new(Some(
        "Irreversible Action: Deleted files are unlinked directly from disk without a secondary recovery bin and cannot be restored.",
    ));
    warn_lbl.add_css_class("sc-warning-text");
    warn_lbl.set_halign(gtk4::Align::Fill);
    warn_lbl.set_xalign(0.0);
    warn_lbl.set_wrap(true);
    warn_box.append(&warn_lbl);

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

    let confirm_btn = gtk4::Button::with_label(&format!(
        "Permanently Clean ({})",
        format_bytes_short(cat.reclaimable_bytes)
    ));
    confirm_btn.add_css_class("btn-primary");
    let modal_ok = modal.downgrade();
    let weak_inner: Weak<SystemCareInner> = Rc::downgrade(inner);
    let cat_id = cat.id;
    confirm_btn.connect_clicked(move |_| {
        if let Some(rc) = weak_inner.upgrade() {
            dispatch_confirmed_cleanup(&rc, cat_id);
        }
        if let Some(m) = modal_ok.upgrade() {
            m.close();
        }
    });

    let key_ctrl = gtk4::EventControllerKey::new();
    let modal_esc = modal.downgrade();
    key_ctrl.connect_key_pressed(move |_, key, _, _| {
        if key == gtk4::gdk::Key::Escape {
            if let Some(m) = modal_esc.upgrade() {
                m.close();
            }
            return gtk4::glib::Propagation::Stop;
        }
        gtk4::glib::Propagation::Proceed
    });
    modal.add_controller(key_ctrl);

    btn_row.append(&cancel_btn);
    btn_row.append(&confirm_btn);

    card.append(&hdr);
    card.append(&details_box);
    card.append(&safety_lbl);
    card.append(&warn_box);
    card.append(&btn_row);
    modal.set_child(Some(&card));
    modal.present();
}

fn show_audit_log_modal(inner: &SystemCareInner) {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title("System Care — Session Cleanup Audit Log")
        .modal(true)
        .destroy_with_parent(true)
        .default_width(660)
        .default_height(400)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("modal-card");

    let mut log_txt = String::new();
    for rec in inner.state.borrow().audit_log.iter().rev() {
        log_txt.push_str(&format!(
            "[{}] {} — {}\n  Removed: {} file(s), {} dir(s) ({})\n  Skipped: {} • Failed: {} • Verified Remaining: {}\n\n",
            rec.timestamp_hms,
            rec.category.title(),
            rec.status.label(),
            rec.files_removed,
            rec.dirs_removed,
            format_bytes_short(rec.bytes_reclaimed),
            rec.items_skipped,
            rec.failed_items,
            format_bytes_short(rec.verified_remaining_reclaimable_bytes)
        ));
    }

    let buf = gtk4::TextBuffer::new(None);
    buf.set_text(&log_txt);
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
    let key_ctrl = gtk4::EventControllerKey::new();
    let modal_esc = modal.downgrade();
    key_ctrl.connect_key_pressed(move |_, key, _, _| {
        if key == gtk4::gdk::Key::Escape {
            if let Some(m) = modal_esc.upgrade() {
                m.close();
            }
            return gtk4::glib::Propagation::Stop;
        }
        gtk4::glib::Propagation::Proceed
    });
    modal.add_controller(key_ctrl);
    close_row.append(&close_btn);

    card.append(&scroller);
    card.append(&close_row);
    modal.set_child(Some(&card));
    modal.present();
}

fn wire_controls(inner: &Rc<SystemCareInner>) {
    let weak = Rc::downgrade(inner);
    inner.scan_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            let st = rc.state.borrow();
            if !st.scanning && !st.cleanup_in_flight {
                drop(st);
                (rc.on_request_scan)();
            }
        }
    });

    let weak = Rc::downgrade(inner);
    inner.cancel_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            if rc.state.borrow().scanning && !rc.state.borrow().cleanup_in_flight {
                (rc.on_cancel_scan)();
            }
        }
    });

    let weak = Rc::downgrade(inner);
    inner.list_box.connect_row_selected(move |_, row_opt| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.syncing_selection.get() {
            return;
        };
        let Some(row) = row_opt else {
            return;
        };
        let idx = row.index();
        if idx < 0 {
            return;
        }
        if let Some(slot) = rc.row_slots.get(idx as usize) {
            {
                let mut st = rc.state.borrow_mut();
                st.selected_category = slot.id;
                st.user_selected_category = true;
                st.feedback = None;
            }
            refresh_inspector(&rc);
            sync_action_sensitivity(&rc);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.inspector.preview_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if let Some(cat) = selected_category_clone(&rc) {
            show_preview_modal(&rc, &cat);
        }
    });

    let weak = Rc::downgrade(inner);
    inner.inspector.clean_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.state.borrow().cleanup_in_flight || rc.state.borrow().scanning {
            return;
        }
        if let Some(cat) = selected_category_clone(&rc) {
            if cat.status == CategoryStatus::Cleanable && cat.eligible_items > 0 {
                show_cleanup_confirmation_modal(&rc, &cat);
            }
        }
    });

    let weak = Rc::downgrade(inner);
    inner.audit_view_btn.connect_clicked(move |_| {
        if let Some(rc) = weak.upgrade() {
            if !rc.state.borrow().audit_log.is_empty() {
                show_audit_log_modal(&rc);
            }
        }
    });
}
