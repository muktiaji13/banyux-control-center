// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::process::{
    check_termination_eligibility, current_effective_uid, query_processes, read_process_cmdline,
    terminate_process_sigterm, ProcessEntry, ProcessScope, ProcessSortColumn, ProcessState,
    SortOrder, TaskManagerQuery, TaskManagerSnapshot, TerminateOutcome,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::{icon_image, IconName, IconTone};
use crate::utils::format::{format_cpu_time_hms, format_percent, format_process_memory};
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::rc::{Rc, Weak};
use std::time::Duration;

const COL_PID_WIDTH: i32 = 68;
const COL_USER_WIDTH: i32 = 88;
const COL_CPU_WIDTH: i32 = 72;
const COL_MEM_WIDTH: i32 = 92;
const COL_STATE_WIDTH: i32 = 92;

#[derive(Clone)]
struct RowWidgets {
    name_lbl: gtk4::Label,
    pid_lbl: gtk4::Label,
    user_lbl: gtk4::Label,
    cpu_lbl: gtk4::Label,
    mem_lbl: gtk4::Label,
    state_badge: StatusBadge,
}

struct MutableState {
    snapshot: Option<TaskManagerSnapshot>,
    by_pid: HashMap<u32, usize>,
    query: TaskManagerQuery,
    displayed_pids: Vec<u32>,
    selected_pid: Option<u32>,
    action_feedback: Option<String>,
}

struct TaskManagerInner {
    header: PageHeader,
    search_entry: gtk4::SearchEntry,
    count_label: gtk4::Label,
    tab_all_btn: gtk4::Button,
    tab_user_btn: gtk4::Button,
    hdr_name_btn: gtk4::Button,
    hdr_name_lbl: gtk4::Label,
    hdr_pid_btn: gtk4::Button,
    hdr_pid_lbl: gtk4::Label,
    hdr_cpu_btn: gtk4::Button,
    hdr_cpu_lbl: gtk4::Label,
    hdr_mem_btn: gtk4::Button,
    hdr_mem_lbl: gtk4::Label,
    table_stack: gtk4::Stack,
    empty_label: gtk4::Label,
    table_scroll: gtk4::ScrolledWindow,
    string_list: gtk4::StringList,
    selection: gtk4::SingleSelection,
    row_pool: RefCell<HashMap<gtk4::Box, RowWidgets>>,
    bound_rows: RefCell<HashMap<gtk4::Box, u32>>,
    insp_name_lbl: gtk4::Label,
    insp_meta_lbl: gtk4::Label,
    insp_badge: StatusBadge,
    insp_cpu_pct_val: gtk4::Label,
    insp_cpu_time_val: gtk4::Label,
    insp_mem_val: gtk4::Label,
    insp_threads_val: gtk4::Label,
    insp_nice_val: gtk4::Label,
    insp_cmd_val: gtk4::Label,
    insp_feedback_lbl: gtk4::Label,
    end_proc_btn: gtk4::Button,
    state: RefCell<MutableState>,
    syncing_model: Cell<bool>,
    syncing_search: Cell<bool>,
    current_uid: u32,
    self_pid: u32,
    on_manual_refresh: Rc<dyn Fn()>,
}

pub struct TaskManagerPage {
    root: gtk4::Box,
    inner: Rc<TaskManagerInner>,
}

impl TaskManagerPage {
    pub fn new(on_manual_refresh: Rc<dyn Fn()>) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
        root.set_margin_top(20);
        root.set_margin_bottom(20);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let refresh_for_hdr = on_manual_refresh.clone();
        let header = PageHeader::new_with_refresh(
            "Task Manager",
            "View active processes, sort by resource usage, and safely terminate unresponsive applications",
            move || refresh_for_hdr(),
        );
        root.append(header.widget());

        // Toolbar: SearchEntry + Process Counter + Scope Tabs
        let toolbar = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        toolbar.set_hexpand(true);

        let search_entry = gtk4::SearchEntry::new();
        search_entry.add_css_class("tm-search-entry");
        search_entry.set_placeholder_text(Some("Filter by process name or PID…"));
        search_entry.set_width_request(300);
        toolbar.append(&search_entry);

        let count_label = gtk4::Label::new(Some("0 processes"));
        count_label.add_css_class("mono-sm-muted");
        count_label.add_css_class("tabular-nums");
        count_label.set_halign(gtk4::Align::Start);
        count_label.set_hexpand(true);
        toolbar.append(&count_label);

        let scope_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
        scope_bar.add_css_class("tm-scope-bar");

        let tab_all_btn = gtk4::Button::with_label("All System");
        tab_all_btn.add_css_class("tm-scope-tab");
        tab_all_btn.add_css_class("active");

        let tab_user_btn = gtk4::Button::with_label("User Processes");
        tab_user_btn.add_css_class("tm-scope-tab");

        scope_bar.append(&tab_all_btn);
        scope_bar.append(&tab_user_btn);
        toolbar.append(&scope_bar);
        root.append(&toolbar);

        // Main Split: Left Process Table + Right Selected Process Details
        let split = gtk4::Box::new(gtk4::Orientation::Horizontal, 16);
        split.set_hexpand(true);
        split.set_vexpand(true);

        let table_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        table_panel.add_css_class("surface-panel");
        table_panel.set_hexpand(true);
        table_panel.set_vexpand(true);

        let header_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        header_row.add_css_class("tm-table-header");

        let (hdr_name_btn, hdr_name_lbl) =
            build_sort_button("Process", gtk4::Align::Start, true, -1);
        let (hdr_pid_btn, hdr_pid_lbl) =
            build_sort_button("PID", gtk4::Align::End, false, COL_PID_WIDTH);

        let hdr_user_lbl = gtk4::Label::new(Some("User"));
        hdr_user_lbl.add_css_class("label-md-muted");
        hdr_user_lbl.set_xalign(0.0);
        hdr_user_lbl.set_width_request(COL_USER_WIDTH);

        let (hdr_cpu_btn, hdr_cpu_lbl) =
            build_sort_button("CPU ↓", gtk4::Align::End, false, COL_CPU_WIDTH);
        hdr_cpu_btn.add_css_class("active");

        let (hdr_mem_btn, hdr_mem_lbl) =
            build_sort_button("Memory", gtk4::Align::End, false, COL_MEM_WIDTH);

        let hdr_state_lbl = gtk4::Label::new(Some("State"));
        hdr_state_lbl.add_css_class("label-md-muted");
        hdr_state_lbl.set_xalign(0.0);
        hdr_state_lbl.set_width_request(COL_STATE_WIDTH);

        let pid_sg = gtk4::SizeGroup::new(gtk4::SizeGroupMode::Horizontal);
        let user_sg = gtk4::SizeGroup::new(gtk4::SizeGroupMode::Horizontal);
        let cpu_sg = gtk4::SizeGroup::new(gtk4::SizeGroupMode::Horizontal);
        let mem_sg = gtk4::SizeGroup::new(gtk4::SizeGroupMode::Horizontal);
        let state_sg = gtk4::SizeGroup::new(gtk4::SizeGroupMode::Horizontal);
        pid_sg.add_widget(&hdr_pid_btn);
        user_sg.add_widget(&hdr_user_lbl);
        cpu_sg.add_widget(&hdr_cpu_btn);
        mem_sg.add_widget(&hdr_mem_btn);
        state_sg.add_widget(&hdr_state_lbl);

        header_row.append(&hdr_name_btn);
        header_row.append(&hdr_pid_btn);
        header_row.append(&hdr_user_lbl);
        header_row.append(&hdr_cpu_btn);
        header_row.append(&hdr_mem_btn);
        header_row.append(&hdr_state_lbl);
        table_panel.append(&header_row);

        let string_list = gtk4::StringList::new(&[]);
        let selection = gtk4::SingleSelection::new(Some(string_list.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);

        let factory = gtk4::SignalListItemFactory::new();
        let list_view = gtk4::ListView::new(Some(selection.clone()), Some(factory.clone()));
        list_view.add_css_class("tm-listview");
        list_view.set_hexpand(true);
        list_view.set_vexpand(true);

        let table_scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Automatic)
            .propagate_natural_height(false)
            .min_content_height(420)
            .hexpand(true)
            .vexpand(true)
            .child(&list_view)
            .build();

        let empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        empty_box.set_valign(gtk4::Align::Center);
        empty_box.set_halign(gtk4::Align::Center);
        empty_box.set_margin_top(48);
        empty_box.set_margin_bottom(48);
        let empty_label = gtk4::Label::new(Some("No matching processes found."));
        empty_label.add_css_class("body-sm-muted");
        empty_box.append(&empty_label);

        let table_stack = gtk4::Stack::new();
        table_stack.set_hexpand(true);
        table_stack.set_vexpand(true);
        table_stack.add_named(&table_scroll, Some("list"));
        table_stack.add_named(&empty_box, Some("empty"));
        table_stack.set_visible_child_name("list");
        table_panel.append(&table_stack);

        // Right Selected Process Details Inspector
        let inspector = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        inspector.add_css_class("surface-card");
        inspector.set_width_request(316);
        inspector.set_hexpand(false);
        inspector.set_vexpand(false);
        inspector.set_valign(gtk4::Align::Start);

        let insp_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        insp_hdr.add_css_class("subsystem-card-header");

        let insp_title_col = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        insp_title_col.set_hexpand(true);

        let insp_name_lbl = gtk4::Label::new(Some("No Process Selected"));
        insp_name_lbl.add_css_class("headline-md");
        insp_name_lbl.set_halign(gtk4::Align::Start);
        insp_name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        insp_name_lbl.set_max_width_chars(20);

        let insp_meta_lbl = gtk4::Label::new(Some("Select a process row to inspect"));
        insp_meta_lbl.add_css_class("mono-sm-muted");
        insp_meta_lbl.add_css_class("tabular-nums");
        insp_meta_lbl.set_halign(gtk4::Align::Start);
        insp_meta_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

        insp_title_col.append(&insp_name_lbl);
        insp_title_col.append(&insp_meta_lbl);

        let insp_badge = StatusBadge::new(BadgeTone::Muted, false, "Idle");
        insp_hdr.append(&insp_title_col);
        insp_hdr.append(insp_badge.widget());
        inspector.append(&insp_hdr);

        let kv_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        let insp_cpu_pct_val = append_kv_row(&kv_box, "CPU Usage");
        let insp_cpu_time_val = append_kv_row(&kv_box, "CPU Time");
        let insp_mem_val = append_kv_row(&kv_box, "Resident Memory");
        let insp_threads_val = append_kv_row(&kv_box, "Threads");
        let insp_nice_val = append_kv_row(&kv_box, "Priority (Nice)");
        inspector.append(&kv_box);

        let cmd_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        cmd_box.add_css_class("tm-cmd-box");
        let cmd_title = gtk4::Label::new(Some("Command Line"));
        cmd_title.add_css_class("label-sm-muted");
        cmd_title.set_halign(gtk4::Align::Start);

        let insp_cmd_val = gtk4::Label::new(Some("—"));
        insp_cmd_val.add_css_class("mono-sm");
        insp_cmd_val.set_halign(gtk4::Align::Start);
        insp_cmd_val.set_xalign(0.0);
        insp_cmd_val.set_wrap(true);
        insp_cmd_val.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        insp_cmd_val.set_lines(3);
        insp_cmd_val.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        insp_cmd_val.set_max_width_chars(34);

        cmd_box.append(&cmd_title);
        cmd_box.append(&insp_cmd_val);
        inspector.append(&cmd_box);

        let insp_feedback_lbl = gtk4::Label::new(Some(
            "Only user-owned processes may be ended via graceful SIGTERM.",
        ));
        insp_feedback_lbl.add_css_class("body-sm-muted");
        insp_feedback_lbl.set_halign(gtk4::Align::Start);
        insp_feedback_lbl.set_xalign(0.0);
        insp_feedback_lbl.set_wrap(true);
        insp_feedback_lbl.set_max_width_chars(36);
        inspector.append(&insp_feedback_lbl);

        let footer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        footer.add_css_class("tm-inspector-footer");
        let end_btn_content = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        end_btn_content.set_halign(gtk4::Align::Center);
        end_btn_content.append(&icon_image(IconName::Warning, IconTone::Danger, 16));
        let end_btn_lbl = gtk4::Label::new(Some("End Process (SIGTERM)"));
        end_btn_content.append(&end_btn_lbl);

        let end_proc_btn = gtk4::Button::new();
        end_proc_btn.add_css_class("btn-danger");
        end_proc_btn.set_hexpand(true);
        end_proc_btn.set_sensitive(false);
        end_proc_btn.set_child(Some(&end_btn_content));
        footer.append(&end_proc_btn);
        inspector.append(&footer);

        split.append(&table_panel);
        split.append(&inspector);
        root.append(&split);

        let inner = Rc::new(TaskManagerInner {
            header,
            search_entry: search_entry.clone(),
            count_label,
            tab_all_btn: tab_all_btn.clone(),
            tab_user_btn: tab_user_btn.clone(),
            hdr_name_btn: hdr_name_btn.clone(),
            hdr_name_lbl,
            hdr_pid_btn: hdr_pid_btn.clone(),
            hdr_pid_lbl,
            hdr_cpu_btn: hdr_cpu_btn.clone(),
            hdr_cpu_lbl,
            hdr_mem_btn: hdr_mem_btn.clone(),
            hdr_mem_lbl,
            table_stack,
            empty_label,
            table_scroll,
            string_list,
            selection: selection.clone(),
            row_pool: RefCell::new(HashMap::new()),
            bound_rows: RefCell::new(HashMap::new()),
            insp_name_lbl,
            insp_meta_lbl,
            insp_badge,
            insp_cpu_pct_val,
            insp_cpu_time_val,
            insp_mem_val,
            insp_threads_val,
            insp_nice_val,
            insp_cmd_val,
            insp_feedback_lbl,
            end_proc_btn: end_proc_btn.clone(),
            state: RefCell::new(MutableState {
                snapshot: None,
                by_pid: HashMap::new(),
                query: TaskManagerQuery::default(),
                displayed_pids: Vec::new(),
                selected_pid: None,
                action_feedback: None,
            }),
            syncing_model: Cell::new(false),
            syncing_search: Cell::new(false),
            current_uid: current_effective_uid(),
            self_pid: std::process::id(),
            on_manual_refresh,
        });

        wire_factory(
            &factory,
            Rc::downgrade(&inner),
            pid_sg,
            user_sg,
            cpu_sg,
            mem_sg,
            state_sg,
        );
        wire_controls(
            &inner,
            &search_entry,
            &tab_all_btn,
            &tab_user_btn,
            &hdr_name_btn,
            &hdr_pid_btn,
            &hdr_cpu_btn,
            &hdr_mem_btn,
            &selection,
            &end_proc_btn,
        );

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn apply_snapshot(&self, snap: TaskManagerSnapshot) {
        self.inner.header.set_sampled_time(&snap.sampled_time_hms);
        {
            let mut st = self.inner.state.borrow_mut();
            st.by_pid.clear();
            for (idx, proc_entry) in snap.processes.iter().enumerate() {
                st.by_pid.insert(proc_entry.pid, idx);
            }
            st.snapshot = Some(snap);
        }
        self.inner.recompute_view(false);
    }

    pub fn set_search_query(&self, text: &str) {
        if self.inner.search_entry.text().as_str() != text {
            self.inner.syncing_search.set(true);
            self.inner.search_entry.set_text(text);
            self.inner.syncing_search.set(false);
        }
        {
            let mut st = self.inner.state.borrow_mut();
            st.query.search = text.to_string();
            st.action_feedback = None;
        }
        self.inner.recompute_view(true);
    }

    pub fn set_sort(&self, col: ProcessSortColumn) {
        self.inner.apply_sort_click(col);
    }

    pub fn set_scope(&self, scope: ProcessScope) {
        self.inner.apply_scope(scope);
    }

    pub fn displayed_count(&self) -> usize {
        self.inner.state.borrow().displayed_pids.len()
    }

    pub fn displayed_pids(&self) -> Vec<u32> {
        self.inner.state.borrow().displayed_pids.clone()
    }

    pub fn selected_pid(&self) -> Option<u32> {
        self.inner.state.borrow().selected_pid
    }

    pub fn visual_selected_pid(&self) -> Option<u32> {
        self.inner
            .selection
            .selected_item()
            .and_downcast::<gtk4::StringObject>()
            .and_then(|s| s.string().parse::<u32>().ok())
    }

    pub fn unselect_all(&self) {
        self.inner
            .selection
            .set_selected(gtk4::INVALID_LIST_POSITION);
    }

    pub fn terminate_selected_for_proc_root(&self, proc_root: &Path) -> Option<String> {
        self.inner.execute_terminate_selected(proc_root)
    }

    pub fn inspector_title(&self) -> String {
        self.inner.insp_name_lbl.text().to_string()
    }

    pub fn inspector_feedback_text(&self) -> String {
        self.inner.insp_feedback_lbl.text().to_string()
    }
}

impl TaskManagerInner {
    fn apply_sort_click(&self, col: ProcessSortColumn) {
        {
            let mut st = self.state.borrow_mut();
            if st.query.sort_by == col {
                st.query.sort_order = st.query.sort_order.toggle();
            } else {
                st.query.sort_by = col;
                st.query.sort_order = col.default_order();
            }
        }
        self.update_sort_headers();
        self.recompute_view(true);
    }

    fn apply_scope(&self, scope: ProcessScope) {
        {
            let mut st = self.state.borrow_mut();
            st.query.scope = scope;
            st.action_feedback = None;
        }
        match scope {
            ProcessScope::AllSystem => {
                self.tab_all_btn.add_css_class("active");
                self.tab_user_btn.remove_css_class("active");
            }
            ProcessScope::UserProcesses => {
                self.tab_user_btn.add_css_class("active");
                self.tab_all_btn.remove_css_class("active");
            }
        }
        self.recompute_view(true);
    }

    fn update_sort_headers(&self) {
        let st = self.state.borrow();
        let arrow = match st.query.sort_order {
            SortOrder::Ascending => "↑",
            SortOrder::Descending => "↓",
        };

        let items = [
            (
                ProcessSortColumn::Name,
                &self.hdr_name_btn,
                &self.hdr_name_lbl,
                "Process",
            ),
            (
                ProcessSortColumn::Pid,
                &self.hdr_pid_btn,
                &self.hdr_pid_lbl,
                "PID",
            ),
            (
                ProcessSortColumn::Cpu,
                &self.hdr_cpu_btn,
                &self.hdr_cpu_lbl,
                "CPU",
            ),
            (
                ProcessSortColumn::Memory,
                &self.hdr_mem_btn,
                &self.hdr_mem_lbl,
                "Memory",
            ),
        ];

        for (col, btn, lbl, base) in items {
            if st.query.sort_by == col {
                btn.add_css_class("active");
                lbl.set_text(&format!("{base} {arrow}"));
            } else {
                btn.remove_css_class("active");
                lbl.set_text(base);
            }
        }
    }

    fn recompute_view(&self, reset_scroll: bool) {
        let (total_count, next_pids, next_selected, same_order, empty_msg) = {
            let mut st = self.state.borrow_mut();
            let Some(snap) = st.snapshot.as_ref() else {
                return;
            };
            let total_processes = snap.total_processes;
            let indices = query_processes(&snap.processes, &st.query, self.current_uid);
            let next_pids: Vec<u32> = indices.iter().map(|&i| snap.processes[i].pid).collect();
            let same_order = st.displayed_pids == next_pids;

            let next_selected = match st.selected_pid {
                Some(sel) if next_pids.contains(&sel) => Some(sel),
                _ => next_pids.first().copied(),
            };
            st.displayed_pids = next_pids.clone();
            st.selected_pid = next_selected;

            let trimmed_q = st.query.search.trim();
            let empty_msg = if !trimmed_q.is_empty() {
                format!("No processes match \"{trimmed_q}\".")
            } else {
                "No processes in this view.".to_string()
            };
            (
                total_processes,
                next_pids,
                next_selected,
                same_order,
                empty_msg,
            )
        };

        if next_pids.len() == total_count {
            self.count_label
                .set_text(&format!("{total_count} processes"));
        } else {
            self.count_label.set_text(&format!(
                "Showing {} of {} processes",
                next_pids.len(),
                total_count
            ));
        }

        if next_pids.is_empty() {
            self.syncing_model.set(true);
            self.string_list.splice(0, self.string_list.n_items(), &[]);
            self.selection.set_selected(gtk4::INVALID_LIST_POSITION);
            self.syncing_model.set(false);
            self.empty_label.set_text(&empty_msg);
            self.table_stack.set_visible_child_name("empty");
            self.update_inspector();
            return;
        }

        self.table_stack.set_visible_child_name("list");

        if same_order && self.string_list.n_items() as usize == next_pids.len() {
            self.refresh_bound_rows_in_place();
            let desired_pos = next_selected
                .and_then(|sel_pid| next_pids.iter().position(|&p| p == sel_pid))
                .map(|p| p as u32)
                .unwrap_or(gtk4::INVALID_LIST_POSITION);
            if self.selection.selected() != desired_pos {
                self.syncing_model.set(true);
                self.selection.set_selected(desired_pos);
                self.syncing_model.set(false);
            }
        } else {
            let vadj = self.table_scroll.vadjustment();
            let saved_scroll = vadj.value();
            let strs: Vec<String> = next_pids.iter().map(u32::to_string).collect();
            let str_refs: Vec<&str> = strs.iter().map(String::as_str).collect();

            self.syncing_model.set(true);
            self.string_list
                .splice(0, self.string_list.n_items(), &str_refs);

            if let Some(sel_pid) = next_selected {
                if let Some(pos) = next_pids.iter().position(|&p| p == sel_pid) {
                    self.selection.set_selected(pos as u32);
                }
            } else {
                self.selection.set_selected(gtk4::INVALID_LIST_POSITION);
            }
            self.syncing_model.set(false);

            if reset_scroll {
                vadj.set_value(0.0);
            } else {
                let max_val = (vadj.upper() - vadj.page_size()).max(0.0);
                vadj.set_value(saved_scroll.min(max_val));
            }
        }

        self.update_inspector();
    }

    fn refresh_bound_rows_in_place(&self) {
        let st = self.state.borrow();
        let Some(snap) = st.snapshot.as_ref() else {
            return;
        };
        let pool = self.row_pool.borrow();
        let bound = self.bound_rows.borrow();
        for (row_box, &pid) in bound.iter() {
            if let (Some(widgets), Some(&idx)) = (pool.get(row_box), st.by_pid.get(&pid)) {
                populate_row_widgets(widgets, &snap.processes[idx], snap.cpu_calibrated);
            }
        }
    }

    fn populate_single_row(&self, row_box: &gtk4::Box, pid: u32) {
        let st = self.state.borrow();
        let Some(snap) = st.snapshot.as_ref() else {
            return;
        };
        let pool = self.row_pool.borrow();
        if let (Some(widgets), Some(&idx)) = (pool.get(row_box), st.by_pid.get(&pid)) {
            populate_row_widgets(widgets, &snap.processes[idx], snap.cpu_calibrated);
        }
    }

    fn update_inspector(&self) {
        let (selected_entry, feedback_override) = {
            let st = self.state.borrow();
            let entry = match (st.snapshot.as_ref(), st.selected_pid) {
                (Some(snap), Some(pid)) => st
                    .by_pid
                    .get(&pid)
                    .map(|&idx| (snap.cpu_calibrated, snap.processes[idx].clone())),
                _ => None,
            };
            (entry, st.action_feedback.clone())
        };

        let Some((cpu_calibrated, proc_entry)) = selected_entry else {
            self.insp_name_lbl.set_text("No Process Selected");
            self.insp_name_lbl.set_tooltip_text(None);
            self.insp_meta_lbl
                .set_text("No matching process in current view");
            self.insp_badge.set_state(BadgeTone::Muted, "None");
            for lbl in [
                &self.insp_cpu_pct_val,
                &self.insp_cpu_time_val,
                &self.insp_mem_val,
                &self.insp_threads_val,
                &self.insp_nice_val,
                &self.insp_cmd_val,
            ] {
                lbl.set_text("—");
            }
            self.insp_cmd_val.set_tooltip_text(None);
            if let Some(msg) = feedback_override {
                self.insp_feedback_lbl.set_text(&msg);
            } else {
                self.insp_feedback_lbl
                    .set_text("Select a user-owned process to inspect or end.");
            }
            self.end_proc_btn.set_sensitive(false);
            return;
        };

        self.insp_name_lbl.set_text(&proc_entry.name);
        self.insp_name_lbl.set_tooltip_text(Some(&proc_entry.name));

        let owner_str = proc_entry.owner.as_deref().unwrap_or("Unavailable");
        self.insp_meta_lbl
            .set_text(&format!("PID {} • User: {}", proc_entry.pid, owner_str));
        self.insp_badge.set_state(
            state_to_badge_tone(proc_entry.state),
            proc_entry.state.label(),
        );

        if cpu_calibrated {
            self.insp_cpu_pct_val
                .set_text(&format_percent(proc_entry.cpu_percent));
        } else {
            self.insp_cpu_pct_val.set_text("Measuring…");
        }
        self.insp_cpu_time_val
            .set_text(&format_cpu_time_hms(proc_entry.cpu_time_secs));
        self.insp_mem_val
            .set_text(&format_process_memory(proc_entry.memory_bytes));
        self.insp_threads_val
            .set_text(&proc_entry.num_threads.to_string());
        self.insp_nice_val.set_text(&proc_entry.nice.to_string());

        let cmd_state = read_process_cmdline(
            Path::new("/proc"),
            proc_entry.pid,
            proc_entry.is_kernel_thread,
        );
        let cmd_text = cmd_state.display_text();
        self.insp_cmd_val.set_text(&cmd_text);
        self.insp_cmd_val.set_tooltip_text(Some(&cmd_text));

        match check_termination_eligibility(&proc_entry, self.current_uid, self.self_pid) {
            Ok(()) => {
                self.end_proc_btn.set_sensitive(true);
                if let Some(msg) = feedback_override {
                    self.insp_feedback_lbl.set_text(&msg);
                } else {
                    self.insp_feedback_lbl.set_text(
                        "Eligible for graceful SIGTERM (confirmation required before signaling).",
                    );
                }
            }
            Err(reason) => {
                self.end_proc_btn.set_sensitive(false);
                if let Some(msg) = feedback_override {
                    self.insp_feedback_lbl.set_text(&msg);
                } else {
                    self.insp_feedback_lbl.set_text(reason.message());
                }
            }
        }
    }

    fn execute_terminate_selected(self: &Rc<Self>, proc_root: &Path) -> Option<String> {
        let target = {
            let st = self.state.borrow();
            match (st.snapshot.as_ref(), st.selected_pid) {
                (Some(snap), Some(pid)) => st.by_pid.get(&pid).map(|&i| snap.processes[i].clone()),
                _ => None,
            }
        }?;

        let outcome =
            terminate_process_sigterm(proc_root, &target, self.current_uid, self.self_pid);
        let msg = outcome.message(target.pid, &target.name);
        self.state.borrow_mut().action_feedback = Some(msg.clone());
        self.insp_feedback_lbl.set_text(&msg);

        if matches!(
            outcome,
            TerminateOutcome::Sent | TerminateOutcome::AlreadyExited
        ) {
            (self.on_manual_refresh)();
            let inner_delayed = Rc::downgrade(self);
            glib::timeout_add_local_once(Duration::from_millis(220), move || {
                if let Some(rc) = inner_delayed.upgrade() {
                    (rc.on_manual_refresh)();
                }
            });
        }
        Some(msg)
    }

    fn prompt_confirm_terminate(self: &Rc<Self>) {
        let target = {
            let st = self.state.borrow();
            match (st.snapshot.as_ref(), st.selected_pid) {
                (Some(snap), Some(pid)) => st.by_pid.get(&pid).map(|&i| snap.processes[i].clone()),
                _ => None,
            }
        };
        let Some(proc_entry) = target else {
            return;
        };

        if let Err(reason) =
            check_termination_eligibility(&proc_entry, self.current_uid, self.self_pid)
        {
            self.insp_feedback_lbl.set_text(reason.message());
            self.end_proc_btn.set_sensitive(false);
            return;
        }

        let dialog = gtk4::Window::builder()
            .title("Confirm End Process")
            .modal(true)
            .resizable(false)
            .default_width(420)
            .build();
        dialog.add_css_class("banyux-modal");

        if let Some(parent_win) = self
            .end_proc_btn
            .root()
            .and_then(|r| r.downcast::<gtk4::Window>().ok())
        {
            dialog.set_transient_for(Some(&parent_win));
        }

        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        card.add_css_class("modal-card");

        let hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        hdr.append(&icon_image(IconName::Warning, IconTone::Danger, 22));

        let hdr_text = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        let title_lbl = gtk4::Label::new(Some(&format!("End process \"{}\"?", proc_entry.name)));
        title_lbl.add_css_class("headline-md");
        title_lbl.set_halign(gtk4::Align::Start);
        title_lbl.set_wrap(true);

        let sub_lbl = gtk4::Label::new(Some(&format!(
            "PID {} • {} RAM",
            proc_entry.pid,
            format_process_memory(proc_entry.memory_bytes)
        )));
        sub_lbl.add_css_class("mono-sm-muted");
        sub_lbl.add_css_class("tabular-nums");
        sub_lbl.set_halign(gtk4::Align::Start);

        hdr_text.append(&title_lbl);
        hdr_text.append(&sub_lbl);
        hdr.append(&hdr_text);
        card.append(&hdr);

        let body_lbl = gtk4::Label::new(Some(
            "Ending this process sends graceful SIGTERM immediately. Unsaved work in open windows may be lost.",
        ));
        body_lbl.add_css_class("body-sm-muted");
        body_lbl.set_halign(gtk4::Align::Start);
        body_lbl.set_xalign(0.0);
        body_lbl.set_wrap(true);
        body_lbl.set_max_width_chars(46);
        card.append(&body_lbl);

        let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        btn_row.set_halign(gtk4::Align::End);

        let cancel_btn = gtk4::Button::with_label("Cancel");
        cancel_btn.add_css_class("btn-secondary");

        let confirm_btn = gtk4::Button::with_label("End Process");
        confirm_btn.add_css_class("btn-danger");

        btn_row.append(&cancel_btn);
        btn_row.append(&confirm_btn);
        card.append(&btn_row);
        dialog.set_child(Some(&card));

        let dlg_cancel = dialog.downgrade();
        cancel_btn.connect_clicked(move |_| {
            if let Some(d) = dlg_cancel.upgrade() {
                d.close();
            }
        });

        let esc = gtk4::EventControllerKey::new();
        let dlg_esc = dialog.downgrade();
        esc.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                if let Some(d) = dlg_esc.upgrade() {
                    d.close();
                }
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
        dialog.add_controller(esc);

        let inner_weak = Rc::downgrade(self);
        let dlg_confirm = dialog.downgrade();
        confirm_btn.connect_clicked(move |_| {
            if let Some(d) = dlg_confirm.upgrade() {
                d.close();
            }
            if let Some(inner) = inner_weak.upgrade() {
                let _ = inner.execute_terminate_selected(Path::new("/proc"));
            }
        });

        dialog.present();
    }
}

fn wire_factory(
    factory: &gtk4::SignalListItemFactory,
    inner_weak: Weak<TaskManagerInner>,
    pid_sg: gtk4::SizeGroup,
    user_sg: gtk4::SizeGroup,
    cpu_sg: gtk4::SizeGroup,
    mem_sg: gtk4::SizeGroup,
    state_sg: gtk4::SizeGroup,
) {
    let weak_setup = inner_weak.clone();
    factory.connect_setup(move |_, obj| {
        let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        row.set_hexpand(true);

        let name_lbl = gtk4::Label::new(None);
        name_lbl.add_css_class("title-sm");
        name_lbl.set_xalign(0.0);
        name_lbl.set_hexpand(true);
        name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        name_lbl.set_width_chars(14);

        let pid_lbl = gtk4::Label::new(None);
        pid_lbl.add_css_class("mono-sm-muted");
        pid_lbl.add_css_class("tabular-nums");
        pid_lbl.set_xalign(1.0);
        pid_lbl.set_width_request(COL_PID_WIDTH);

        let user_lbl = gtk4::Label::new(None);
        user_lbl.add_css_class("body-sm-muted");
        user_lbl.set_xalign(0.0);
        user_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        user_lbl.set_max_width_chars(10);
        user_lbl.set_width_request(COL_USER_WIDTH);

        let cpu_lbl = gtk4::Label::new(None);
        cpu_lbl.add_css_class("mono-sm");
        cpu_lbl.add_css_class("tabular-nums");
        cpu_lbl.set_xalign(1.0);
        cpu_lbl.set_width_request(COL_CPU_WIDTH);

        let mem_lbl = gtk4::Label::new(None);
        mem_lbl.add_css_class("mono-sm");
        mem_lbl.add_css_class("tabular-nums");
        mem_lbl.set_xalign(1.0);
        mem_lbl.set_width_request(COL_MEM_WIDTH);

        let state_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        state_wrap.set_width_request(COL_STATE_WIDTH);
        state_wrap.set_halign(gtk4::Align::Start);
        let state_badge = StatusBadge::new(BadgeTone::Muted, false, "Sleeping");
        state_wrap.append(state_badge.widget());

        pid_sg.add_widget(&pid_lbl);
        user_sg.add_widget(&user_lbl);
        cpu_sg.add_widget(&cpu_lbl);
        mem_sg.add_widget(&mem_lbl);
        state_sg.add_widget(&state_wrap);

        row.append(&name_lbl);
        row.append(&pid_lbl);
        row.append(&user_lbl);
        row.append(&cpu_lbl);
        row.append(&mem_lbl);
        row.append(&state_wrap);
        list_item.set_child(Some(&row));

        if let Some(inner) = weak_setup.upgrade() {
            inner.row_pool.borrow_mut().insert(
                row,
                RowWidgets {
                    name_lbl,
                    pid_lbl,
                    user_lbl,
                    cpu_lbl,
                    mem_lbl,
                    state_badge,
                },
            );
        }
    });

    let weak_bind = inner_weak.clone();
    factory.connect_bind(move |_, obj| {
        let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() else {
            return;
        };
        let Some(str_obj) = list_item.item().and_downcast::<gtk4::StringObject>() else {
            return;
        };
        let Ok(pid) = str_obj.string().parse::<u32>() else {
            return;
        };
        if let Some(inner) = weak_bind.upgrade() {
            inner.bound_rows.borrow_mut().insert(row_box.clone(), pid);
            inner.populate_single_row(&row_box, pid);
        }
    });

    let weak_unbind = inner_weak.clone();
    factory.connect_unbind(move |_, obj| {
        let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() else {
            return;
        };
        if let Some(inner) = weak_unbind.upgrade() {
            inner.bound_rows.borrow_mut().remove(&row_box);
        }
    });

    factory.connect_teardown(move |_, obj| {
        let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
            return;
        };
        if let Some(row_box) = list_item.child().and_downcast::<gtk4::Box>() {
            if let Some(inner) = inner_weak.upgrade() {
                inner.bound_rows.borrow_mut().remove(&row_box);
                inner.row_pool.borrow_mut().remove(&row_box);
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn wire_controls(
    inner: &Rc<TaskManagerInner>,
    search_entry: &gtk4::SearchEntry,
    tab_all_btn: &gtk4::Button,
    tab_user_btn: &gtk4::Button,
    hdr_name_btn: &gtk4::Button,
    hdr_pid_btn: &gtk4::Button,
    hdr_cpu_btn: &gtk4::Button,
    hdr_mem_btn: &gtk4::Button,
    selection: &gtk4::SingleSelection,
    end_proc_btn: &gtk4::Button,
) {
    let w = Rc::downgrade(inner);
    search_entry.connect_search_changed(move |entry| {
        let Some(rc) = w.upgrade() else {
            return;
        };
        if rc.syncing_search.get() {
            return;
        }
        {
            let mut st = rc.state.borrow_mut();
            st.query.search = entry.text().to_string();
            st.action_feedback = None;
        }
        rc.recompute_view(true);
    });

    let w = Rc::downgrade(inner);
    tab_all_btn.connect_clicked(move |_| {
        if let Some(rc) = w.upgrade() {
            rc.apply_scope(ProcessScope::AllSystem);
        }
    });

    let w = Rc::downgrade(inner);
    tab_user_btn.connect_clicked(move |_| {
        if let Some(rc) = w.upgrade() {
            rc.apply_scope(ProcessScope::UserProcesses);
        }
    });

    for (btn, col) in [
        (hdr_name_btn, ProcessSortColumn::Name),
        (hdr_pid_btn, ProcessSortColumn::Pid),
        (hdr_cpu_btn, ProcessSortColumn::Cpu),
        (hdr_mem_btn, ProcessSortColumn::Memory),
    ] {
        let w = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            if let Some(rc) = w.upgrade() {
                rc.apply_sort_click(col);
            }
        });
    }

    let w = Rc::downgrade(inner);
    selection.connect_selected_notify(move |sel| {
        let Some(rc) = w.upgrade() else {
            return;
        };
        if rc.syncing_model.get() {
            return;
        }
        let next_pid = sel
            .selected_item()
            .and_downcast::<gtk4::StringObject>()
            .and_then(|s| s.string().parse::<u32>().ok());
        {
            let mut st = rc.state.borrow_mut();
            if st.selected_pid != next_pid {
                st.action_feedback = None;
            }
            st.selected_pid = next_pid;
        }
        rc.update_inspector();
    });

    let w = Rc::downgrade(inner);
    end_proc_btn.connect_clicked(move |_| {
        if let Some(rc) = w.upgrade() {
            rc.prompt_confirm_terminate();
        }
    });
}

fn populate_row_widgets(widgets: &RowWidgets, proc_entry: &ProcessEntry, cpu_calibrated: bool) {
    widgets.name_lbl.set_text(&proc_entry.name);
    widgets.name_lbl.set_tooltip_text(Some(&proc_entry.name));
    widgets.pid_lbl.set_text(&proc_entry.pid.to_string());
    widgets
        .user_lbl
        .set_text(proc_entry.owner.as_deref().unwrap_or("Unavailable"));

    widgets.cpu_lbl.remove_css_class("tone-warning");
    widgets.cpu_lbl.remove_css_class("tone-danger");
    widgets.cpu_lbl.remove_css_class("tone-muted");
    if !cpu_calibrated {
        widgets.cpu_lbl.add_css_class("tone-muted");
        widgets.cpu_lbl.set_text("—");
    } else {
        if proc_entry.cpu_percent >= 50.0 {
            widgets.cpu_lbl.add_css_class("tone-danger");
        } else if proc_entry.cpu_percent >= 20.0 {
            widgets.cpu_lbl.add_css_class("tone-warning");
        }
        widgets
            .cpu_lbl
            .set_text(&format_percent(proc_entry.cpu_percent));
    }

    widgets
        .mem_lbl
        .set_text(&format_process_memory(proc_entry.memory_bytes));
    widgets.state_badge.set_state(
        state_to_badge_tone(proc_entry.state),
        proc_entry.state.label(),
    );
}

fn state_to_badge_tone(state: ProcessState) -> BadgeTone {
    match state {
        ProcessState::Running => BadgeTone::Success,
        ProcessState::Sleeping | ProcessState::Idle | ProcessState::Other(_) => BadgeTone::Muted,
        ProcessState::DiskSleep | ProcessState::Stopped => BadgeTone::Warning,
        ProcessState::Zombie => BadgeTone::Danger,
    }
}

fn build_sort_button(
    text: &str,
    align: gtk4::Align,
    hexpand: bool,
    width_req: i32,
) -> (gtk4::Button, gtk4::Label) {
    let lbl = gtk4::Label::new(Some(text));
    lbl.set_xalign(if matches!(align, gtk4::Align::End) {
        1.0
    } else {
        0.0
    });
    lbl.set_hexpand(true);

    let btn = gtk4::Button::new();
    btn.add_css_class("tm-sort-btn");
    btn.set_hexpand(hexpand);
    if width_req > 0 {
        btn.set_width_request(width_req);
    }
    btn.set_child(Some(&lbl));
    (btn, lbl)
}

fn append_kv_row(parent: &gtk4::Box, key: &str) -> gtk4::Label {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    let dt = gtk4::Label::new(Some(key));
    dt.add_css_class("body-sm-muted");
    dt.set_halign(gtk4::Align::Start);

    let dd = gtk4::Label::new(Some("—"));
    dd.add_css_class("mono-sm");
    dd.add_css_class("tabular-nums");
    dd.set_halign(gtk4::Align::End);
    dd.set_hexpand(true);
    dd.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    row.append(&dt);
    row.append(&dd);
    parent.append(&row);
    dd
}
