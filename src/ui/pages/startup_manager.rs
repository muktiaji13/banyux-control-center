// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::startup::{
    query_startup_entries, read_source_preview, ActionEligibility, ActionOutcome, MechanismFilter,
    ScopeFilter, StartupActionRequest, StartupConfigState, StartupEntry, StartupQuery,
    StartupRuntimeState, StartupScope, StartupSnapshot, StartupSortKey, StateFilter, XdgUndoToken,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::{Rc, Weak};

#[derive(Clone, PartialEq, Eq)]
struct RenderedStartupRow {
    name: String,
    sub_cmd: String,
    mech_scope: String,
    runtime_text: String,
    runtime_running: bool,
    badge_tone: BadgeTone,
    badge_text: &'static str,
}

struct StartupRowWidgets {
    name_lbl: gtk4::Label,
    cmd_lbl: gtk4::Label,
    mech_lbl: gtk4::Label,
    runtime_lbl: gtk4::Label,
    state_badge: StatusBadge,
    rendered_key: Cell<Option<(u64, usize)>>,
    rendered: RefCell<Option<RenderedStartupRow>>,
}

struct MutableState {
    snapshot: Option<StartupSnapshot>,
    query: StartupQuery,
    filtered_indices: Vec<usize>,
    user_selected_id: Option<String>,
    selected_id: Option<String>,
    last_undo: Option<XdgUndoToken>,
    feedback_message: Option<(bool, String)>,
    action_in_flight: bool,
    view_gen: u64,
}

struct InspectorWidgets {
    name_lbl: gtk4::Label,
    desc_lbl: gtk4::Label,
    state_badge: StatusBadge,
    mech_val: gtk4::Label,
    scope_val: gtk4::Label,
    config_val: gtk4::Label,
    runtime_val: gtk4::Label,
    path_val: gtk4::Label,
    override_val: gtk4::Label,
    reason_lbl: gtk4::Label,
    cmd_lbl: gtk4::Label,
    feedback_lbl: gtk4::Label,
    toggle_btn: gtk4::Button,
    restore_btn: gtk4::Button,
    undo_btn: gtk4::Button,
    source_btn: gtk4::Button,
}

struct StartupManagerInner {
    root_weak: glib::WeakRef<gtk4::Box>,
    header: PageHeader,
    // 4 Summary Cards
    total_val_lbl: gtk4::Label,
    total_sub_lbl: gtk4::Label,
    enabled_val_lbl: gtk4::Label,
    enabled_sub_lbl: gtk4::Label,
    disabled_val_lbl: gtk4::Label,
    disabled_sub_lbl: gtk4::Label,
    running_val_lbl: gtk4::Label,
    running_sub_lbl: gtk4::Label,
    // Filter & Sort Controls
    search_entry: gtk4::SearchEntry,
    scope_all_btn: gtk4::Button,
    scope_user_btn: gtk4::Button,
    scope_sys_btn: gtk4::Button,
    mech_all_btn: gtk4::Button,
    mech_xdg_btn: gtk4::Button,
    mech_sysd_btn: gtk4::Button,
    mech_other_btn: gtk4::Button,
    state_all_btn: gtk4::Button,
    state_en_btn: gtk4::Button,
    state_dis_btn: gtk4::Button,
    sort_name_btn: gtk4::Button,
    sort_name_lbl: gtk4::Label,
    sort_state_btn: gtk4::Button,
    sort_state_lbl: gtk4::Label,
    // Virtualized List
    count_lbl: gtk4::Label,
    empty_lbl: gtk4::Label,
    list_scroll: gtk4::ScrolledWindow,
    string_list: gtk4::StringList,
    selection: gtk4::SingleSelection,
    row_pool: RefCell<HashMap<gtk4::Box, StartupRowWidgets>>,
    bound_rows: RefCell<HashMap<gtk4::Box, usize>>,
    syncing_selection: Cell<bool>,
    // Inspector & Callbacks
    inspector: InspectorWidgets,
    state: RefCell<MutableState>,
    on_action: Rc<dyn Fn(StartupActionRequest)>,
}

#[derive(Clone)]
pub struct StartupManagerPage {
    root: gtk4::Box,
    inner: Rc<StartupManagerInner>,
}

impl StartupManagerPage {
    pub fn new(
        on_manual_refresh: Rc<dyn Fn()>,
        on_action: Rc<dyn Fn(StartupActionRequest)>,
    ) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        root.set_margin_top(12);
        root.set_margin_bottom(12);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let refresh_for_hdr = on_manual_refresh.clone();
        let header = PageHeader::new_with_refresh(
            "Startup Manager",
            "Inspect login autostart apps, systemd boot services, and session startup items",
            move || refresh_for_hdr(),
        );
        root.append(header.widget());

        // 1. Four Compact Summary Cards
        let cards_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        cards_row.set_homogeneous(true);
        cards_row.set_hexpand(true);

        let (c1, total_val_lbl, total_sub_lbl) = build_summary_card(
            "Total Startup Entries",
            IconName::RocketLaunch,
            IconTone::Primary,
            None,
        );
        let (c2, enabled_val_lbl, enabled_sub_lbl) = build_summary_card(
            "Enabled at Startup",
            IconName::VerifiedUser,
            IconTone::OnSuccessContainer,
            Some("tone-primary"),
        );
        let (c3, disabled_val_lbl, disabled_sub_lbl) = build_summary_card(
            "Disabled / Static",
            IconName::Settings,
            IconTone::Muted,
            None,
        );
        let (c4, running_val_lbl, running_sub_lbl) = build_summary_card(
            "Running Right Now",
            IconName::MonitorHeart,
            IconTone::Primary,
            Some("tone-success"),
        );

        cards_row.append(&c1);
        cards_row.append(&c2);
        cards_row.append(&c3);
        cards_row.append(&c4);
        root.append(&cards_row);

        // 2. Search, Filter & Sort Toolbar
        let filter_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        filter_bar.add_css_class("surface-card");
        filter_bar.add_css_class("sm-filter-bar");
        filter_bar.set_hexpand(true);

        let search_entry = gtk4::SearchEntry::new();
        search_entry.add_css_class("tm-search-entry");
        search_entry.set_placeholder_text(Some("Search name, service, or command…"));
        search_entry.set_width_chars(10);
        search_entry.set_hexpand(true);
        filter_bar.append(&search_entry);

        let scope_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 2);
        scope_box.add_css_class("tm-scope-bar");
        scope_box.set_valign(gtk4::Align::Center);
        let scope_all_btn = build_scope_tab("All", true);
        let scope_user_btn = build_scope_tab("User", false);
        let scope_sys_btn = build_scope_tab("System", false);
        scope_box.append(&scope_all_btn);
        scope_box.append(&scope_user_btn);
        scope_box.append(&scope_sys_btn);
        filter_bar.append(&scope_box);

        let mech_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
        mech_box.set_valign(gtk4::Align::Center);
        let mech_all_btn = build_filter_pill("All Types", true);
        let mech_xdg_btn = build_filter_pill("Autostart", false);
        let mech_sysd_btn = build_filter_pill("systemd", false);
        let mech_other_btn = build_filter_pill("Other", false);
        mech_box.append(&mech_all_btn);
        mech_box.append(&mech_xdg_btn);
        mech_box.append(&mech_sysd_btn);
        mech_box.append(&mech_other_btn);
        filter_bar.append(&mech_box);

        let state_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
        state_box.set_valign(gtk4::Align::Center);
        let state_all_btn = build_filter_pill("All States", true);
        let state_en_btn = build_filter_pill("Enabled", false);
        let state_dis_btn = build_filter_pill("Disabled", false);
        state_box.append(&state_all_btn);
        state_box.append(&state_en_btn);
        state_box.append(&state_dis_btn);
        filter_bar.append(&state_box);

        root.append(&filter_bar);

        // 3. Two-Column Main Workspace
        let workspace = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        workspace.set_hexpand(true);
        workspace.set_vexpand(true);

        // Left Panel: Virtualized Startup Entry List
        let list_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        list_panel.add_css_class("surface-panel");
        list_panel.set_hexpand(true);
        list_panel.set_vexpand(true);

        let tbl_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        tbl_hdr.add_css_class("tm-table-header");

        let (sort_name_btn, sort_name_lbl) = build_sort_btn("Entry / Command", false);
        sort_name_btn.set_hexpand(true);

        let count_lbl = gtk4::Label::new(Some("Loading…"));
        count_lbl.add_css_class("mono-xs-muted");
        count_lbl.add_css_class("tabular-nums");
        count_lbl.set_valign(gtk4::Align::Center);

        let hdr_mech = gtk4::Label::new(Some("Mechanism"));
        hdr_mech.add_css_class("label-md-muted");
        hdr_mech.set_size_request(112, -1);
        hdr_mech.set_halign(gtk4::Align::Fill);
        hdr_mech.set_xalign(0.0);

        let hdr_rt = gtk4::Label::new(Some("Runtime"));
        hdr_rt.add_css_class("label-md-muted");
        hdr_rt.set_size_request(78, -1);
        hdr_rt.set_halign(gtk4::Align::Fill);
        hdr_rt.set_xalign(1.0);

        let (sort_state_btn, sort_state_lbl) = build_sort_btn("Config ↑", true);
        sort_state_btn.set_size_request(86, -1);

        tbl_hdr.append(&sort_name_btn);
        tbl_hdr.append(&count_lbl);
        tbl_hdr.append(&hdr_mech);
        tbl_hdr.append(&hdr_rt);
        tbl_hdr.append(&sort_state_btn);
        list_panel.append(&tbl_hdr);

        let empty_lbl = gtk4::Label::new(Some(
            "Collecting startup entries from XDG autostart, systemd, and cron…",
        ));
        empty_lbl.add_css_class("body-sm-muted");
        empty_lbl.set_margin_top(18);
        empty_lbl.set_margin_bottom(12);
        empty_lbl.set_halign(gtk4::Align::Center);
        list_panel.append(&empty_lbl);

        let string_list = gtk4::StringList::new(&[]);
        let selection = gtk4::SingleSelection::new(Some(string_list.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);

        let factory = gtk4::SignalListItemFactory::new();
        let list_view = gtk4::ListView::new(Some(selection.clone()), Some(factory.clone()));
        list_view.add_css_class("tm-listview");
        list_view.set_single_click_activate(false);

        let list_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .min_content_height(240)
            .hexpand(true)
            .vexpand(true)
            .child(&list_view)
            .build();
        list_panel.append(&list_scroll);

        // Right Panel: Entry Details Inspector & Safe Actions
        let insp_card = gtk4::Box::new(gtk4::Orientation::Vertical, 5);
        insp_card.add_css_class("surface-card");
        insp_card.add_css_class("sm-inspector-card");
        insp_card.set_size_request(374, -1);
        insp_card.set_vexpand(true);

        let insp_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let insp_name_lbl = gtk4::Label::new(Some("No Entry Selected"));
        insp_name_lbl.add_css_class("title-md");
        insp_name_lbl.set_hexpand(true);
        insp_name_lbl.set_halign(gtk4::Align::Fill);
        insp_name_lbl.set_xalign(0.0);
        insp_name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let insp_badge = StatusBadge::new(BadgeTone::Muted, true, "—");
        insp_top.append(&insp_name_lbl);
        insp_top.append(insp_badge.widget());

        let insp_desc_lbl = gtk4::Label::new(Some(
            "Select an entry to inspect startup configuration and runtime status.",
        ));
        insp_desc_lbl.add_css_class("body-sm-muted");
        insp_desc_lbl.set_hexpand(true);
        insp_desc_lbl.set_halign(gtk4::Align::Fill);
        insp_desc_lbl.set_xalign(0.0);
        insp_desc_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        insp_card.append(&insp_top);
        insp_card.append(&insp_desc_lbl);

        let kv_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        let mech_val = append_inspector_row(&kv_box, "Mechanism", true);
        let scope_val = append_inspector_row(&kv_box, "Startup Scope", true);
        let config_val = append_inspector_row(&kv_box, "Config State", true);
        let runtime_val = append_inspector_row(&kv_box, "Runtime State", true);
        let path_val = append_inspector_row(&kv_box, "Source Path", true);
        let override_val = append_inspector_row(&kv_box, "Overrides", false);
        insp_card.append(&kv_box);

        let why_hdr = gtk4::Label::new(Some("CLASSIFICATION REASON"));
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

        let cmd_hdr = gtk4::Label::new(Some("COMMAND / EXEC (SECRETS REDACTED)"));
        cmd_hdr.add_css_class("inspector-section-label");
        cmd_hdr.set_halign(gtk4::Align::Start);
        cmd_hdr.set_margin_top(2);
        insp_card.append(&cmd_hdr);

        let cmd_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        cmd_box.add_css_class("sm-cmd-box");
        let cmd_lbl = gtk4::Label::new(Some("—"));
        cmd_lbl.add_css_class("mono-xs-muted");
        cmd_lbl.set_hexpand(true);
        cmd_lbl.set_halign(gtk4::Align::Fill);
        cmd_lbl.set_xalign(0.0);
        cmd_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        cmd_box.append(&cmd_lbl);
        insp_card.append(&cmd_box);

        let spacer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        spacer.set_vexpand(true);
        insp_card.append(&spacer);

        let footer = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        footer.add_css_class("sm-inspector-footer");

        let feedback_lbl = gtk4::Label::new(Some(
            "Startup changes require confirmation and never modify vendor files directly.",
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

        let actions_row_1 = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        let toggle_btn = gtk4::Button::with_label("Disable at Login");
        toggle_btn.add_css_class("btn-primary");
        toggle_btn.set_hexpand(true);
        toggle_btn.set_sensitive(false);

        let restore_btn = gtk4::Button::with_label("Restore Default");
        restore_btn.add_css_class("btn-secondary");
        restore_btn.set_sensitive(false);
        actions_row_1.append(&toggle_btn);
        actions_row_1.append(&restore_btn);

        let actions_row_2 = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        let source_btn = gtk4::Button::with_label("Inspect Source");
        source_btn.add_css_class("btn-secondary");
        source_btn.set_hexpand(true);
        source_btn.set_sensitive(false);

        let undo_btn = gtk4::Button::with_label("Undo Last Override");
        undo_btn.add_css_class("btn-secondary");
        undo_btn.set_visible(false);
        actions_row_2.append(&source_btn);
        actions_row_2.append(&undo_btn);

        footer.append(&actions_row_1);
        footer.append(&actions_row_2);
        insp_card.append(&footer);

        workspace.append(&list_panel);
        workspace.append(&insp_card);
        root.append(&workspace);

        let inner = Rc::new(StartupManagerInner {
            root_weak: root.downgrade(),
            header,
            total_val_lbl,
            total_sub_lbl,
            enabled_val_lbl,
            enabled_sub_lbl,
            disabled_val_lbl,
            disabled_sub_lbl,
            running_val_lbl,
            running_sub_lbl,
            search_entry,
            scope_all_btn,
            scope_user_btn,
            scope_sys_btn,
            mech_all_btn,
            mech_xdg_btn,
            mech_sysd_btn,
            mech_other_btn,
            state_all_btn,
            state_en_btn,
            state_dis_btn,
            sort_name_btn,
            sort_name_lbl,
            sort_state_btn,
            sort_state_lbl,
            count_lbl,
            empty_lbl,
            list_scroll,
            string_list,
            selection,
            row_pool: RefCell::new(HashMap::new()),
            bound_rows: RefCell::new(HashMap::new()),
            syncing_selection: Cell::new(false),
            inspector: InspectorWidgets {
                name_lbl: insp_name_lbl,
                desc_lbl: insp_desc_lbl,
                state_badge: insp_badge,
                mech_val,
                scope_val,
                config_val,
                runtime_val,
                path_val,
                override_val,
                reason_lbl,
                cmd_lbl,
                feedback_lbl,
                toggle_btn,
                restore_btn,
                undo_btn,
                source_btn,
            },
            state: RefCell::new(MutableState {
                snapshot: None,
                query: StartupQuery::default(),
                filtered_indices: Vec::new(),
                user_selected_id: None,
                selected_id: None,
                last_undo: None,
                feedback_message: None,
                action_in_flight: false,
                view_gen: 1,
            }),
            on_action,
        });

        wire_list_factory(&factory, Rc::downgrade(&inner));
        wire_controls(&inner);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn has_snapshot(&self) -> bool {
        self.inner.state.borrow().snapshot.is_some()
    }

    pub fn set_refreshing(&self, refreshing: bool) {
        self.inner.header.set_refreshing(refreshing);
    }

    pub fn apply_snapshot(&self, snapshot: StartupSnapshot) {
        let keep_spinning = {
            let mut st = self.inner.state.borrow_mut();
            if !st.action_in_flight
                && st
                    .feedback_message
                    .as_ref()
                    .map(|(_, m)| m == "Applying startup configuration change…")
                    .unwrap_or(false)
            {
                st.feedback_message = None;
            }
            st.snapshot = Some(snapshot);
            st.action_in_flight
        };
        if keep_spinning {
            self.inner.header.set_refreshing(true);
        } else if let Some(snap) = self.inner.state.borrow().snapshot.as_ref() {
            self.inner.header.set_sampled_time(&snap.sampled_time_hms);
        }
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn apply_action_outcome(&self, outcome: ActionOutcome) {
        self.inner
            .header
            .set_sampled_time(&outcome.snapshot.sampled_time_hms);
        {
            let mut st = self.inner.state.borrow_mut();
            st.action_in_flight = false;
            if outcome.success || outcome.undo.is_some() {
                st.last_undo = outcome.undo;
            }
            st.feedback_message = Some((outcome.success, outcome.message));
            st.snapshot = Some(outcome.snapshot);
        }
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn mark_action_dispatch_failed(&self, message: String) {
        self.inner.header.set_refreshing(false);
        {
            let mut st = self.inner.state.borrow_mut();
            st.action_in_flight = false;
            st.feedback_message = Some((false, message));
        }
        refresh_inspector(&self.inner);
    }

    pub fn set_search_query(&self, text: &str) {
        self.inner.state.borrow_mut().query.search = text.to_string();
        if self.inner.search_entry.text().as_str() != text {
            self.inner.search_entry.set_text(text);
        }
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn set_scope_filter(&self, scope: ScopeFilter) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.query.scope = scope;
            st.feedback_message = None;
        }
        sync_filter_buttons(&self.inner);
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn set_mechanism_filter(&self, mech: MechanismFilter) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.query.mechanism = mech;
            st.feedback_message = None;
        }
        sync_filter_buttons(&self.inner);
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn set_state_filter(&self, state_f: StateFilter) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.query.state = state_f;
            st.feedback_message = None;
        }
        sync_filter_buttons(&self.inner);
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn set_sort_key(&self, key: StartupSortKey) {
        {
            let mut st = self.inner.state.borrow_mut();
            if st.query.sort_by == key {
                st.query.ascending = !st.query.ascending;
            } else {
                st.query.sort_by = key;
                st.query.ascending = true;
            }
        }
        sync_filter_buttons(&self.inner);
        recompute_filter_and_refresh_ui(&self.inner);
    }

    pub fn select_entry_by_id(&self, id: &str) -> bool {
        let pos = {
            let mut st = self.inner.state.borrow_mut();
            let Some(snap) = &st.snapshot else {
                return false;
            };
            let Some(vis_pos) = st
                .filtered_indices
                .iter()
                .position(|&idx| snap.entries.get(idx).map(|e| e.id == id).unwrap_or(false))
            else {
                return false;
            };
            st.user_selected_id = Some(id.to_string());
            st.selected_id = Some(id.to_string());
            st.feedback_message = None;
            vis_pos
        };

        self.inner.syncing_selection.set(true);
        self.inner.selection.set_selected(pos as u32);
        self.inner.syncing_selection.set(false);
        refresh_inspector(&self.inner);
        true
    }

    pub fn visible_entry_count(&self) -> usize {
        self.inner.state.borrow().filtered_indices.len()
    }

    pub fn selected_entry_id(&self) -> Option<String> {
        self.inner.state.borrow().selected_id.clone()
    }

    pub fn inspector_config_state_text(&self) -> String {
        self.inner.inspector.config_val.text().to_string()
    }

    pub fn inspector_runtime_state_text(&self) -> String {
        self.inner.inspector.runtime_val.text().to_string()
    }

    pub fn inspector_reason_text(&self) -> String {
        self.inner.inspector.reason_lbl.text().to_string()
    }

    pub fn is_toggle_action_enabled(&self) -> bool {
        self.inner.inspector.toggle_btn.is_sensitive()
    }

    pub fn is_restore_default_enabled(&self) -> bool {
        self.inner.inspector.restore_btn.is_sensitive()
    }

    pub fn confirm_toggle_selected_for_test(&self) {
        if let Some(req) = build_toggle_request_for_selected(&self.inner) {
            dispatch_confirmed_action(&self.inner, req);
        }
    }

    pub fn confirm_restore_default_for_test(&self) {
        if let Some((req, _, _)) = build_restore_request_for_selected(&self.inner) {
            dispatch_confirmed_action(&self.inner, req);
        }
    }

    pub fn scroll_entries_to_bottom_for_test(&self) {
        let vadj = self.inner.list_scroll.vadjustment();
        vadj.set_value((vadj.upper() - vadj.page_size()).max(0.0));
        hydrate_visible_rows(&self.inner);
    }

    pub fn bound_entry_row_names_for_test(&self) -> Vec<String> {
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

    let sub = gtk4::Label::new(Some("—"));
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

fn build_scope_tab(label: &str, active: bool) -> gtk4::Button {
    let btn = gtk4::Button::with_label(label);
    btn.add_css_class("tm-scope-tab");
    if active {
        btn.add_css_class("active");
    }
    btn
}

fn build_filter_pill(label: &str, active: bool) -> gtk4::Button {
    let btn = gtk4::Button::with_label(label);
    btn.add_css_class("sm-filter-pill");
    if active {
        btn.add_css_class("active");
    }
    btn
}

fn build_sort_btn(label: &str, active: bool) -> (gtk4::Button, gtk4::Label) {
    let lbl = gtk4::Label::new(Some(label));
    lbl.set_hexpand(true);
    lbl.set_halign(gtk4::Align::Fill);
    lbl.set_xalign(0.0);

    let btn = gtk4::Button::new();
    btn.add_css_class("tm-sort-btn");
    if active {
        btn.add_css_class("active");
    }
    btn.set_child(Some(&lbl));
    (btn, lbl)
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
    dt.set_size_request(104, -1);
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

fn config_badge_spec(state: StartupConfigState) -> (BadgeTone, &'static str) {
    match state {
        StartupConfigState::Enabled => (BadgeTone::Success, "Enabled"),
        StartupConfigState::Disabled => (BadgeTone::Muted, "Disabled"),
        StartupConfigState::Static => (BadgeTone::Info, "Static"),
        StartupConfigState::Generated => (BadgeTone::Info, "Generated"),
        StartupConfigState::Transient => (BadgeTone::Info, "Transient"),
        StartupConfigState::Masked => (BadgeTone::Danger, "Masked"),
        StartupConfigState::Informational => (BadgeTone::Warning, "Info Only"),
        StartupConfigState::Invalid => (BadgeTone::Danger, "Invalid"),
    }
}

fn sync_filter_buttons(inner: &StartupManagerInner) {
    let q = inner.state.borrow().query.clone();

    for (btn, target) in [
        (&inner.scope_all_btn, ScopeFilter::All),
        (&inner.scope_user_btn, ScopeFilter::User),
        (&inner.scope_sys_btn, ScopeFilter::System),
    ] {
        if q.scope == target {
            btn.add_css_class("active");
        } else {
            btn.remove_css_class("active");
        }
    }

    for (btn, target) in [
        (&inner.mech_all_btn, MechanismFilter::All),
        (&inner.mech_xdg_btn, MechanismFilter::XdgAutostart),
        (&inner.mech_sysd_btn, MechanismFilter::SystemdService),
        (&inner.mech_other_btn, MechanismFilter::Other),
    ] {
        if q.mechanism == target {
            btn.add_css_class("active");
        } else {
            btn.remove_css_class("active");
        }
    }

    for (btn, target) in [
        (&inner.state_all_btn, StateFilter::All),
        (&inner.state_en_btn, StateFilter::Enabled),
        (&inner.state_dis_btn, StateFilter::Disabled),
    ] {
        if q.state == target {
            btn.add_css_class("active");
        } else {
            btn.remove_css_class("active");
        }
    }

    let arrow = if q.ascending { "↑" } else { "↓" };
    match q.sort_by {
        StartupSortKey::Name => {
            inner.sort_name_btn.add_css_class("active");
            inner.sort_state_btn.remove_css_class("active");
            set_text_if_changed(&inner.sort_name_lbl, &format!("Entry / Command {arrow}"));
            set_text_if_changed(&inner.sort_state_lbl, "Config");
        }
        StartupSortKey::State => {
            inner.sort_state_btn.add_css_class("active");
            inner.sort_name_btn.remove_css_class("active");
            set_text_if_changed(&inner.sort_name_lbl, "Entry / Command");
            set_text_if_changed(&inner.sort_state_lbl, &format!("Config {arrow}"));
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

fn recompute_filter_and_refresh_ui(inner: &StartupManagerInner) {
    let (selected_pos, filtered_len, total_len, counts_opt, sd_booted) = {
        let mut st = inner.state.borrow_mut();
        let Some(snap) = &st.snapshot else {
            return;
        };
        let total = snap.entries.len();
        let counts = snap.counts;
        let booted = snap.systemd_booted;

        let filtered = query_startup_entries(&snap.entries, &st.query);
        let f_len = filtered.len();

        let keep_user = st.user_selected_id.as_ref().and_then(|uid| {
            filtered
                .iter()
                .position(|&idx| snap.entries.get(idx).map(|e| &e.id == uid).unwrap_or(false))
                .map(|pos| (uid.clone(), pos))
        });

        let (resolved_id, pos) = if let Some((id, p)) = keep_user {
            (Some(id), Some(p))
        } else if let Some(&first_idx) = filtered.first() {
            (
                snap.entries.get(first_idx).map(|e| e.id.clone()),
                Some(0usize),
            )
        } else {
            (None, None)
        };

        st.selected_id = resolved_id;
        st.filtered_indices = filtered;
        st.view_gen = st.view_gen.wrapping_add(1);
        (pos, f_len, total, Some(counts), booted)
    };

    if let Some(c) = counts_opt {
        set_text_if_changed(&inner.total_val_lbl, &c.total.to_string());
        set_text_if_changed(
            &inner.total_sub_lbl,
            &format!("{} User • {} System", c.user_count, c.system_count),
        );
        set_text_if_changed(&inner.enabled_val_lbl, &c.enabled.to_string());
        set_text_if_changed(&inner.enabled_sub_lbl, "Configured for boot or login");
        set_text_if_changed(
            &inner.disabled_val_lbl,
            &(c.disabled + c.static_or_masked).to_string(),
        );
        set_text_if_changed(
            &inner.disabled_sub_lbl,
            &format!(
                "{} Disabled • {} Static/Masked",
                c.disabled, c.static_or_masked
            ),
        );
        set_text_if_changed(&inner.running_val_lbl, &c.running_now.to_string());
        let rt_note = if sd_booted {
            "Active now • Independent of boot"
        } else {
            "User apps • PID 1 non-systemd"
        };
        set_text_if_changed(&inner.running_sub_lbl, rt_note);
    }

    set_text_if_changed(
        &inner.count_lbl,
        &format!("Showing {filtered_len} of {total_len}"),
    );

    if filtered_len == 0 {
        let msg = if total_len == 0 {
            "No startup entries discovered in XDG autostart, systemd, or cron."
        } else {
            "No startup entries match the active search or filter criteria."
        };
        set_text_if_changed(&inner.empty_lbl, msg);
        inner.empty_lbl.set_visible(true);
    } else {
        inner.empty_lbl.set_visible(false);
    }

    inner.syncing_selection.set(true);
    splice_positional_list(&inner.string_list, filtered_len);
    if let Some(pos) = selected_pos {
        inner.selection.set_selected(pos as u32);
    } else {
        inner.selection.set_selected(gtk4::INVALID_LIST_POSITION);
    }
    inner.syncing_selection.set(false);

    hydrate_visible_rows(inner);
    refresh_inspector(inner);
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

fn hydrate_visible_rows(inner: &StartupManagerInner) {
    let total = inner.state.borrow().filtered_indices.len();
    let window = visible_slot_window(&inner.list_scroll, total);
    let bound: Vec<(gtk4::Box, usize)> = inner
        .bound_rows
        .borrow()
        .iter()
        .filter(|(_, &slot)| window.contains(&slot))
        .map(|(b, &slot)| (b.clone(), slot))
        .collect();
    for (row_box, slot) in bound {
        hydrate_single_row(inner, &row_box, slot);
    }
}

fn hydrate_single_row(inner: &StartupManagerInner, row_box: &gtk4::Box, slot: usize) {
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
    let Some(&entry_idx) = st.filtered_indices.get(slot) else {
        return;
    };
    let Some(entry) = snap.entries.get(entry_idx) else {
        return;
    };

    let sub_cmd = entry
        .command_display
        .as_deref()
        .or(entry.description.as_deref())
        .unwrap_or("—")
        .to_string();

    let scope_tag = if entry.overridden_system_path.is_some() {
        "User Override"
    } else {
        entry.scope.label()
    };
    let mech_scope = format!("{} • {scope_tag}", entry.mechanism.short_label());
    let runtime_text = entry.runtime_state.short_label().to_string();
    let runtime_running = matches!(entry.runtime_state, StartupRuntimeState::Running { .. });
    let (badge_tone, badge_text) = config_badge_spec(entry.config_state);

    let next_state = RenderedStartupRow {
        name: entry.name.clone(),
        sub_cmd,
        mech_scope,
        runtime_text,
        runtime_running,
        badge_tone,
        badge_text,
    };

    w.rendered_key.set(Some((st.view_gen, slot)));
    if w.rendered.borrow().as_ref() == Some(&next_state) {
        return;
    }

    set_text_if_changed(&w.name_lbl, &next_state.name);
    set_text_if_changed(&w.cmd_lbl, &next_state.sub_cmd);
    set_text_if_changed(&w.mech_lbl, &next_state.mech_scope);
    set_text_if_changed(&w.runtime_lbl, &next_state.runtime_text);
    if next_state.runtime_running {
        w.runtime_lbl.add_css_class("tone-success");
    } else {
        w.runtime_lbl.remove_css_class("tone-success");
    }
    w.state_badge
        .set_state(next_state.badge_tone, next_state.badge_text);
    *w.rendered.borrow_mut() = Some(next_state);
}

fn selected_entry_clone(inner: &StartupManagerInner) -> Option<StartupEntry> {
    let st = inner.state.borrow();
    let snap = st.snapshot.as_ref()?;
    let sel_id = st.selected_id.as_ref()?;
    snap.entries.iter().find(|e| &e.id == sel_id).cloned()
}

fn apply_feedback_tone(lbl: &gtk4::Label, ok_opt: Option<bool>) {
    if ok_opt == Some(false) {
        lbl.add_css_class("tone-danger");
    } else {
        lbl.remove_css_class("tone-danger");
    }
}

fn refresh_inspector(inner: &StartupManagerInner) {
    let (entry_opt, has_undo, feedback_opt, in_flight) = {
        let st = inner.state.borrow();
        let ent = st.snapshot.as_ref().and_then(|snap| {
            let sid = st.selected_id.as_ref()?;
            snap.entries.iter().find(|e| &e.id == sid).cloned()
        });
        (
            ent,
            st.last_undo.is_some(),
            st.feedback_message.clone(),
            st.action_in_flight,
        )
    };

    inner.inspector.undo_btn.set_visible(has_undo);
    inner
        .inspector
        .undo_btn
        .set_sensitive(has_undo && !in_flight);
    apply_feedback_tone(
        &inner.inspector.feedback_lbl,
        feedback_opt.as_ref().map(|(ok, _)| *ok),
    );

    let Some(entry) = entry_opt else {
        set_text_if_changed(&inner.inspector.name_lbl, "No Entry Selected");
        inner.inspector.name_lbl.set_tooltip_text(None);
        set_text_if_changed(
            &inner.inspector.desc_lbl,
            "Select an application or service to inspect its configuration and runtime state.",
        );
        inner.inspector.state_badge.set_state(BadgeTone::Muted, "—");
        for lbl in [
            &inner.inspector.mech_val,
            &inner.inspector.scope_val,
            &inner.inspector.config_val,
            &inner.inspector.runtime_val,
            &inner.inspector.path_val,
            &inner.inspector.override_val,
            &inner.inspector.reason_lbl,
            &inner.inspector.cmd_lbl,
        ] {
            set_text_if_changed(lbl, "—");
            lbl.set_tooltip_text(None);
        }
        inner.inspector.toggle_btn.set_sensitive(false);
        inner.inspector.restore_btn.set_sensitive(false);
        inner.inspector.source_btn.set_sensitive(false);
        if let Some((_, msg)) = feedback_opt {
            set_text_if_changed(&inner.inspector.feedback_lbl, &msg);
        } else {
            set_text_if_changed(
                &inner.inspector.feedback_lbl,
                "Startup changes require confirmation and never modify vendor files directly.",
            );
        }
        return;
    };

    set_text_if_changed(&inner.inspector.name_lbl, &entry.name);
    set_tooltip_if_long(&inner.inspector.name_lbl, &entry.name, 28);

    let desc_txt = entry
        .description
        .as_deref()
        .unwrap_or("No description provided in configuration metadata.");
    set_text_if_changed(&inner.inspector.desc_lbl, desc_txt);
    set_tooltip_if_long(&inner.inspector.desc_lbl, desc_txt, 46);

    let (b_tone, b_txt) = config_badge_spec(entry.config_state);
    inner.inspector.state_badge.set_state(b_tone, b_txt);

    set_text_if_changed(&inner.inspector.mech_val, entry.mechanism.label());
    let scope_detail = match (&entry.scope, entry.overridden_system_path.is_some()) {
        (StartupScope::User, true) => "User (overrides system entry)",
        (StartupScope::User, false) => "User session",
        (StartupScope::System, _) => "System-wide",
    };
    set_text_if_changed(&inner.inspector.scope_val, scope_detail);
    set_text_if_changed(&inner.inspector.config_val, entry.config_state.label());

    let rt_str = entry.runtime_state.label();
    set_text_if_changed(&inner.inspector.runtime_val, &rt_str);

    let src_str = entry.source_path.display().to_string();
    set_text_if_changed(&inner.inspector.path_val, &src_str);
    set_tooltip_if_long(&inner.inspector.path_val, &src_str, 30);

    let ov_str = entry
        .overridden_system_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "None".to_string());
    set_text_if_changed(&inner.inspector.override_val, &ov_str);
    set_tooltip_if_long(&inner.inspector.override_val, &ov_str, 30);

    set_text_if_changed(&inner.inspector.reason_lbl, &entry.state_reason);
    set_tooltip_if_long(&inner.inspector.reason_lbl, &entry.state_reason, 72);

    let cmd_str = entry
        .command_display
        .as_deref()
        .unwrap_or("No executable command specified");
    set_text_if_changed(&inner.inspector.cmd_lbl, cmd_str);
    set_tooltip_if_long(&inner.inspector.cmd_lbl, cmd_str, 38);

    inner
        .inspector
        .source_btn
        .set_sensitive(entry.source_readable);

    let can_restore = !in_flight && entry.overridden_system_path.is_some();
    inner.inspector.restore_btn.set_sensitive(can_restore);

    match &entry.eligibility {
        ActionEligibility::XdgToggle { target_enable, .. } => {
            inner.inspector.toggle_btn.set_label(if *target_enable {
                "Enable at Login"
            } else {
                "Disable at Login"
            });
            inner.inspector.toggle_btn.set_sensitive(!in_flight);
            let default_note = if *target_enable {
                "Will set Hidden=false in ~/.config/autostart after confirmation."
            } else if entry.scope == StartupScope::System {
                "Will create a reversible Hidden=true override in ~/.config/autostart (vendor file untouched)."
            } else {
                "Will set Hidden=true in ~/.config/autostart after confirmation."
            };
            let fb = feedback_opt
                .as_ref()
                .map(|(_, m)| m.as_str())
                .unwrap_or(default_note);
            set_text_if_changed(&inner.inspector.feedback_lbl, fb);
        }
        ActionEligibility::SystemdUserToggle { target_enable, .. } => {
            inner.inspector.toggle_btn.set_label(if *target_enable {
                "Enable User Service"
            } else {
                "Disable User Service"
            });
            inner.inspector.toggle_btn.set_sensitive(!in_flight);
            let fb = feedback_opt.as_ref().map(|(_, m)| m.as_str()).unwrap_or(
                "Will run systemctl --user after confirmation without affecting current running processes.",
            );
            set_text_if_changed(&inner.inspector.feedback_lbl, fb);
        }
        ActionEligibility::ReadOnly { reason } => {
            inner.inspector.toggle_btn.set_label("Read-Only Entry");
            inner.inspector.toggle_btn.set_sensitive(false);
            let fb = feedback_opt
                .as_ref()
                .map(|(_, m)| m.as_str())
                .unwrap_or(reason.as_str());
            set_text_if_changed(&inner.inspector.feedback_lbl, fb);
        }
    }
}

fn build_toggle_request_for_selected(inner: &StartupManagerInner) -> Option<StartupActionRequest> {
    let entry = selected_entry_clone(inner)?;
    match entry.eligibility {
        ActionEligibility::XdgToggle {
            desktop_id,
            target_enable,
            ..
        } => Some(StartupActionRequest::SetXdgEnabled {
            desktop_id,
            enable: target_enable,
        }),
        ActionEligibility::SystemdUserToggle {
            unit_name,
            target_enable,
        } => Some(StartupActionRequest::SetSystemdUserEnabled {
            unit_name,
            enable: target_enable,
        }),
        ActionEligibility::ReadOnly { .. } => None,
    }
}

fn build_restore_request_for_selected(
    inner: &StartupManagerInner,
) -> Option<(StartupActionRequest, PathBuf, PathBuf)> {
    let entry = selected_entry_clone(inner)?;
    let vendor = entry.overridden_system_path?;
    if entry.mechanism != crate::system::startup::StartupMechanism::XdgAutostart {
        return None;
    }
    Some((
        StartupActionRequest::RestoreXdgDefault {
            desktop_id: entry.desktop_or_unit_id,
        },
        entry.source_path,
        vendor,
    ))
}

fn dispatch_confirmed_action(inner: &StartupManagerInner, req: StartupActionRequest) {
    {
        let mut st = inner.state.borrow_mut();
        st.action_in_flight = true;
        st.feedback_message = Some((true, "Applying startup configuration change…".to_string()));
    }
    inner.header.set_refreshing(true);
    refresh_inspector(inner);
    (inner.on_action)(req);
}

fn show_action_confirmation_modal(
    inner: &Rc<StartupManagerInner>,
    title: &str,
    summary: &str,
    detail_path_note: &str,
    confirm_label: &str,
    req: StartupActionRequest,
) {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title(title)
        .modal(true)
        .destroy_with_parent(true)
        .resizable(false)
        .default_width(460)
        .build();
    modal.add_css_class("banyux-modal");
    if let Some(p) = &parent_win {
        modal.set_transient_for(Some(p));
    }

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    card.add_css_class("modal-card");

    let hdr = gtk4::Label::new(Some(title));
    hdr.add_css_class("headline-md");
    hdr.set_halign(gtk4::Align::Start);

    let body = gtk4::Label::new(Some(summary));
    body.add_css_class("body-md");
    body.set_halign(gtk4::Align::Fill);
    body.set_xalign(0.0);
    body.set_wrap(true);

    let path_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    path_box.add_css_class("tm-cmd-box");
    let path_lbl = gtk4::Label::new(Some(detail_path_note));
    path_lbl.add_css_class("mono-xs-muted");
    path_lbl.set_halign(gtk4::Align::Fill);
    path_lbl.set_xalign(0.0);
    path_lbl.set_wrap(true);
    path_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    path_box.append(&path_lbl);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    btn_row.set_halign(gtk4::Align::End);

    let cancel_btn = gtk4::Button::with_label("Cancel");
    cancel_btn.add_css_class("btn-secondary");

    let confirm_btn = gtk4::Button::with_label(confirm_label);
    confirm_btn.add_css_class("btn-primary");

    let modal_cancel = modal.downgrade();
    cancel_btn.connect_clicked(move |_| {
        if let Some(m) = modal_cancel.upgrade() {
            m.close();
        }
    });

    let modal_ok = modal.downgrade();
    let weak_inner = Rc::downgrade(inner);
    confirm_btn.connect_clicked(move |_| {
        if let Some(rc) = weak_inner.upgrade() {
            if !rc.state.borrow().action_in_flight {
                dispatch_confirmed_action(&rc, req.clone());
            }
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
    card.append(&body);
    card.append(&path_box);
    card.append(&btn_row);
    modal.set_child(Some(&card));
    modal.present();
}

fn show_source_preview_modal(inner: &StartupManagerInner, entry: &StartupEntry) {
    let parent_win = inner
        .root_weak
        .upgrade()
        .and_then(|r| r.root())
        .and_downcast::<gtk4::Window>();

    let modal = gtk4::Window::builder()
        .title(format!("Source Configuration — {}", entry.name))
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

    let path_lbl = gtk4::Label::new(Some(&format!(
        "Read-only preview (secrets redacted): {}",
        entry.source_path.display()
    )));
    path_lbl.add_css_class("mono-xs-muted");
    path_lbl.set_halign(gtk4::Align::Fill);
    path_lbl.set_xalign(0.0);
    path_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

    let preview_text = match read_source_preview(&entry.source_path) {
        Ok(txt) => txt,
        Err(err) => err,
    };

    let text_buf = gtk4::TextBuffer::new(None);
    text_buf.set_text(&preview_text);
    let text_view = gtk4::TextView::with_buffer(&text_buf);
    text_view.set_editable(false);
    text_view.set_cursor_visible(false);
    text_view.set_monospace(true);
    text_view.set_wrap_mode(gtk4::WrapMode::WordChar);
    text_view.add_css_class("sm-source-view");

    let scroller = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .hexpand(true)
        .vexpand(true)
        .child(&text_view)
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

    card.append(&path_lbl);
    card.append(&scroller);
    card.append(&close_row);
    modal.set_child(Some(&card));
    modal.present();
}

fn wire_list_factory(factory: &gtk4::SignalListItemFactory, weak: Weak<StartupManagerInner>) {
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
        name_lbl.add_css_class("title-sm");
        name_lbl.set_hexpand(true);
        name_lbl.set_halign(gtk4::Align::Fill);
        name_lbl.set_xalign(0.0);
        name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let cmd_lbl = gtk4::Label::new(None);
        cmd_lbl.add_css_class("mono-xs-muted");
        cmd_lbl.set_hexpand(true);
        cmd_lbl.set_halign(gtk4::Align::Fill);
        cmd_lbl.set_xalign(0.0);
        cmd_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        left.append(&name_lbl);
        left.append(&cmd_lbl);

        let mech_lbl = gtk4::Label::new(None);
        mech_lbl.add_css_class("mono-xs-muted");
        mech_lbl.set_size_request(112, -1);
        mech_lbl.set_halign(gtk4::Align::Fill);
        mech_lbl.set_xalign(0.0);
        mech_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let runtime_lbl = gtk4::Label::new(None);
        runtime_lbl.add_css_class("mono-xs-muted");
        runtime_lbl.set_size_request(78, -1);
        runtime_lbl.set_halign(gtk4::Align::Fill);
        runtime_lbl.set_xalign(1.0);
        runtime_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        let state_badge = StatusBadge::new(BadgeTone::Muted, false, "—");
        state_badge.widget().set_size_request(78, -1);

        row.append(&left);
        row.append(&mech_lbl);
        row.append(&runtime_lbl);
        row.append(state_badge.widget());
        list_item.set_child(Some(&row));

        if let Some(rc) = weak_setup.upgrade() {
            rc.row_pool.borrow_mut().insert(
                row,
                StartupRowWidgets {
                    name_lbl,
                    cmd_lbl,
                    mech_lbl,
                    runtime_lbl,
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
            hydrate_single_row(&rc, &row_box, slot);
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

fn wire_controls(inner: &Rc<StartupManagerInner>) {
    let weak = Rc::downgrade(inner);
    inner.search_entry.connect_search_changed(move |entry| {
        if let Some(rc) = weak.upgrade() {
            let next = entry.text().to_string();
            if rc.state.borrow().query.search != next {
                rc.state.borrow_mut().query.search = next;
                recompute_filter_and_refresh_ui(&rc);
            }
        }
    });

    for (btn, scope) in [
        (&inner.scope_all_btn, ScopeFilter::All),
        (&inner.scope_user_btn, ScopeFilter::User),
        (&inner.scope_sys_btn, ScopeFilter::System),
    ] {
        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    st.query.scope = scope;
                    st.feedback_message = None;
                }
                sync_filter_buttons(&rc);
                recompute_filter_and_refresh_ui(&rc);
            }
        });
    }

    for (btn, mech) in [
        (&inner.mech_all_btn, MechanismFilter::All),
        (&inner.mech_xdg_btn, MechanismFilter::XdgAutostart),
        (&inner.mech_sysd_btn, MechanismFilter::SystemdService),
        (&inner.mech_other_btn, MechanismFilter::Other),
    ] {
        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    st.query.mechanism = mech;
                    st.feedback_message = None;
                }
                sync_filter_buttons(&rc);
                recompute_filter_and_refresh_ui(&rc);
            }
        });
    }

    for (btn, st_f) in [
        (&inner.state_all_btn, StateFilter::All),
        (&inner.state_en_btn, StateFilter::Enabled),
        (&inner.state_dis_btn, StateFilter::Disabled),
    ] {
        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    st.query.state = st_f;
                    st.feedback_message = None;
                }
                sync_filter_buttons(&rc);
                recompute_filter_and_refresh_ui(&rc);
            }
        });
    }

    for (btn, sort_k) in [
        (&inner.sort_name_btn, StartupSortKey::Name),
        (&inner.sort_state_btn, StartupSortKey::State),
    ] {
        let weak = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = weak.upgrade() {
                {
                    let mut st = rc.state.borrow_mut();
                    if st.query.sort_by == sort_k {
                        st.query.ascending = !st.query.ascending;
                    } else {
                        st.query.sort_by = sort_k;
                        st.query.ascending = true;
                    }
                }
                sync_filter_buttons(&rc);
                recompute_filter_and_refresh_ui(&rc);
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
        let chosen_id = {
            let st = rc.state.borrow();
            st.snapshot.as_ref().and_then(|snap| {
                let &idx = st.filtered_indices.get(pos as usize)?;
                snap.entries.get(idx).map(|e| e.id.clone())
            })
        };
        if let Some(id) = chosen_id {
            {
                let mut st = rc.state.borrow_mut();
                st.user_selected_id = Some(id.clone());
                st.selected_id = Some(id);
                st.feedback_message = None;
            }
            refresh_inspector(&rc);
        }
    });

    // Toggle Button -> Confirmation Modal
    let weak = Rc::downgrade(inner);
    inner.inspector.toggle_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.state.borrow().action_in_flight {
            return;
        }
        let Some(entry) = selected_entry_clone(&rc) else {
            return;
        };
        match &entry.eligibility {
            ActionEligibility::XdgToggle {
                desktop_id,
                target_enable,
                user_override_path,
            } => {
                let verb = if *target_enable { "Enable" } else { "Disable" };
                let title = format!("{verb} Startup Application");
                let summary = format!(
                    "Confirm updating '{}' ({desktop_id}) so it is {} on future desktop logins? Currently running processes will not be terminated.",
                    entry.name,
                    if *target_enable { "enabled" } else { "disabled" }
                );
                let path_note = format!(
                    "Target file: {}\nChange: Set Hidden={} (vendor files under /etc/xdg remain untouched and reversible).",
                    user_override_path.display(),
                    if *target_enable { "false" } else { "true" }
                );
                show_action_confirmation_modal(
                    &rc,
                    &title,
                    &summary,
                    &path_note,
                    &format!("{verb} at Login"),
                    StartupActionRequest::SetXdgEnabled {
                        desktop_id: desktop_id.clone(),
                        enable: *target_enable,
                    },
                );
            }
            ActionEligibility::SystemdUserToggle {
                unit_name,
                target_enable,
            } => {
                let verb = if *target_enable { "Enable" } else { "Disable" };
                let title = format!("{verb} User systemd Service");
                let summary = format!(
                    "Confirm running `systemctl --user {} {}`? This updates login startup links without stopping active processes.",
                    if *target_enable { "enable" } else { "disable" },
                    unit_name
                );
                let path_note = format!(
                    "Scope: User systemd unit ({unit_name})\nSource: {}",
                    entry.source_path.display()
                );
                show_action_confirmation_modal(
                    &rc,
                    &title,
                    &summary,
                    &path_note,
                    &format!("{verb} Service"),
                    StartupActionRequest::SetSystemdUserEnabled {
                        unit_name: unit_name.clone(),
                        enable: *target_enable,
                    },
                );
            }
            ActionEligibility::ReadOnly { .. } => {}
        }
    });

    // Restore Default Button -> Confirmation Modal
    let weak = Rc::downgrade(inner);
    inner.inspector.restore_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.state.borrow().action_in_flight {
            return;
        }
        let Some((req, user_override, vendor_path)) = build_restore_request_for_selected(&rc)
        else {
            return;
        };
        let detail = format!(
            "Remove user override: {}\nFallback vendor entry: {}",
            user_override.display(),
            vendor_path.display()
        );
        show_action_confirmation_modal(
            &rc,
            "Restore Vendor Startup Default",
            "Remove your user-level autostart override and revert this entry to its system vendor configuration?",
            &detail,
            "Restore Default",
            req,
        );
    });

    // Undo Last Override Button (executed asynchronously via StartupWorker)
    let weak = Rc::downgrade(inner);
    inner.inspector.undo_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if rc.state.borrow().action_in_flight {
            return;
        }
        let tok = rc.state.borrow_mut().last_undo.take();
        if let Some(undo) = tok {
            dispatch_confirmed_action(&rc, StartupActionRequest::UndoXdgOverride(undo));
        }
    });

    // Inspect Source Button -> Read-only Source Viewer Modal
    let weak = Rc::downgrade(inner);
    inner.inspector.source_btn.connect_clicked(move |_| {
        let Some(rc) = weak.upgrade() else {
            return;
        };
        if let Some(entry) = selected_entry_clone(&rc) {
            show_source_preview_modal(&rc, &entry);
        }
    });

    let vadj = inner.list_scroll.vadjustment();
    let weak = Rc::downgrade(inner);
    vadj.connect_value_changed(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    vadj.connect_page_size_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_rows(&rc);
        }
    });
    let weak = Rc::downgrade(inner);
    vadj.connect_upper_notify(move |_| {
        if let Some(rc) = weak.upgrade() {
            hydrate_visible_rows(&rc);
        }
    });
}
