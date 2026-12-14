// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::process::{
    check_termination_eligibility, classify_process_memory, current_effective_uid, query_processes,
    read_process_cmdline, terminate_process_sigterm, ProcessEntry, ProcessMemoryTier, ProcessScope,
    ProcessSortColumn, ProcessState, SortOrder, TaskManagerQuery, TaskManagerSnapshot,
    TerminateOutcome,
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
use std::sync::Arc;
use std::time::Duration;

const COL_PID_WIDTH: i32 = 64;
const COL_USER_WIDTH: i32 = 86;
const COL_CPU_WIDTH: i32 = 72;
const COL_MEM_WIDTH: i32 = 138;
const COL_STATE_WIDTH: i32 = 86;

#[derive(Clone, PartialEq, Eq)]
struct RenderedRowState {
    pid: u32,
    name: Arc<str>,
    name_tooltip: bool,
    owner: Option<Arc<str>>,
    owner_tooltip: bool,
    cpu_calibrated: bool,
    cpu_tenths: i32,
    cpu_tone: u8,
    memory_bytes: u64,
    mem_pct_tenths: u16,
    mem_tier: ProcessMemoryTier,
    state: ProcessState,
}

struct RowWidgets {
    name_lbl: gtk4::Label,
    pid_lbl: gtk4::Label,
    user_lbl: gtk4::Label,
    cpu_lbl: gtk4::Label,
    mem_pct_lbl: gtk4::Label,
    mem_lbl: gtk4::Label,
    mem_bar: gtk4::ProgressBar,
    state_badge: StatusBadge,
    rendered_gen: Cell<u64>,
    rendered: RefCell<Option<RenderedRowState>>,
}

struct MutableState {
    snapshot: Option<TaskManagerSnapshot>,
    view_gen: u64,
    by_pid: HashMap<u32, usize>,
    query: TaskManagerQuery,
    displayed_pids: Vec<u32>,
    selected_pid: Option<u32>,
    action_feedback: Option<String>,
    cached_cmdline: Option<((u32, u64), String)>,
}

struct TaskManagerInner {
    header: PageHeader,
    search_entry: gtk4::SearchEntry,
    count_label: gtk4::Label,
    top_mem_lbl: gtk4::Label,
    quick_mem_btn: gtk4::Button,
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
    bound_rows: RefCell<HashMap<gtk4::Box, usize>>,
    insp_name_lbl: gtk4::Label,
    insp_meta_lbl: gtk4::Label,
    insp_badge: StatusBadge,
    insp_cpu_pct_val: gtk4::Label,
    insp_cpu_bar: gtk4::ProgressBar,
    insp_mem_val: gtk4::Label,
    insp_mem_bar: gtk4::ProgressBar,
    insp_cpu_time_val: gtk4::Label,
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
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        root.set_margin_top(20);
        root.set_margin_bottom(20);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let refresh_for_hdr = on_manual_refresh.clone();
        let header = PageHeader::new_with_refresh(
            "Task Manager",
            "View active processes, identify memory consumers, and safely end unresponsive applications",
            move || refresh_for_hdr(),
        );
        root.append(header.widget());

        // Toolbar: SearchEntry + Process Counter + Top RAM Pill + Quick Memory Sort + Scope Tabs
        let toolbar = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        toolbar.set_hexpand(true);

        let search_entry = gtk4::SearchEntry::new();
        search_entry.add_css_class("tm-search-entry");
        search_entry.set_placeholder_text(Some("Filter by name or PID…"));
        search_entry.set_width_request(236);
        toolbar.append(&search_entry);

        let count_label = gtk4::Label::new(Some("0 processes"));
        count_label.add_css_class("mono-sm-muted");
        count_label.add_css_class("tabular-nums");
        count_label.set_halign(gtk4::Align::Start);
        toolbar.append(&count_label);

        let top_mem_pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        top_mem_pill.add_css_class("tm-top-mem-pill");
        top_mem_pill.set_valign(gtk4::Align::Center);
        let top_mem_lbl = gtk4::Label::new(Some("Top RAM: —"));
        top_mem_lbl.add_css_class("mono-xs-muted");
        top_mem_lbl.add_css_class("tabular-nums");
        top_mem_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        top_mem_lbl.set_max_width_chars(28);
        top_mem_pill.append(&top_mem_lbl);
        toolbar.append(&top_mem_pill);

        let spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        toolbar.append(&spacer);

        let quick_mem_btn = gtk4::Button::with_label("Top Memory ↓");
        quick_mem_btn.add_css_class("tm-quick-sort-btn");
        quick_mem_btn.set_tooltip_text(Some("Sort processes by largest memory usage first"));
        toolbar.append(&quick_mem_btn);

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
        hdr_user_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        hdr_user_lbl.set_max_width_chars(1);
        hdr_user_lbl.set_size_request(COL_USER_WIDTH, -1);

        let (hdr_cpu_btn, hdr_cpu_lbl) =
            build_sort_button("CPU ↓", gtk4::Align::End, false, COL_CPU_WIDTH);
        hdr_cpu_btn.add_css_class("active");

        let (hdr_mem_btn, hdr_mem_lbl) =
            build_sort_button("Memory", gtk4::Align::End, false, COL_MEM_WIDTH);
        hdr_mem_btn.set_margin_start(10);

        let hdr_state_lbl = gtk4::Label::new(Some("State"));
        hdr_state_lbl.add_css_class("label-md-muted");
        hdr_state_lbl.set_xalign(0.0);
        hdr_state_lbl.set_size_request(COL_STATE_WIDTH, -1);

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
            .min_content_height(412)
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
        table_stack.set_hhomogeneous(false);
        table_stack.set_vhomogeneous(false);
        table_stack.set_hexpand(true);
        table_stack.set_vexpand(true);
        table_stack.add_named(&table_scroll, Some("list"));
        table_stack.add_named(&empty_box, Some("empty"));
        table_stack.set_visible_child_name("list");
        table_panel.append(&table_stack);

        // Right Selected Process Details Inspector
        let inspector = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        inspector.add_css_class("surface-card");
        inspector.set_width_request(312);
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

        let res_sec_lbl = gtk4::Label::new(Some("RESOURCE USAGE"));
        res_sec_lbl.add_css_class("inspector-section-label");
        res_sec_lbl.set_halign(gtk4::Align::Start);
        inspector.append(&res_sec_lbl);

        let kv_box = gtk4::Box::new(gtk4::Orientation::Vertical, 5);
        let insp_cpu_pct_val = append_kv_row(&kv_box, "CPU Usage");
        let insp_cpu_bar = gtk4::ProgressBar::new();
        insp_cpu_bar.add_css_class("metric-bar");
        insp_cpu_bar.set_margin_bottom(2);
        kv_box.append(&insp_cpu_bar);

        let insp_mem_val = append_kv_row(&kv_box, "Resident Memory");
        let insp_mem_bar = gtk4::ProgressBar::new();
        insp_mem_bar.add_css_class("tm-mem-bar");
        insp_mem_bar.set_margin_bottom(2);
        kv_box.append(&insp_mem_bar);

        let insp_cpu_time_val = append_kv_row(&kv_box, "CPU Time");
        let insp_threads_val = append_kv_row(&kv_box, "Threads");
        let insp_nice_val = append_kv_row(&kv_box, "Priority (Nice)");
        inspector.append(&kv_box);

        let cmd_sec_lbl = gtk4::Label::new(Some("COMMAND LINE"));
        cmd_sec_lbl.add_css_class("inspector-section-label");
        cmd_sec_lbl.set_halign(gtk4::Align::Start);
        inspector.append(&cmd_sec_lbl);

        let cmd_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        cmd_box.add_css_class("tm-cmd-box");

        let insp_cmd_val = gtk4::Label::new(Some("—"));
        insp_cmd_val.add_css_class("mono-sm");
        insp_cmd_val.set_halign(gtk4::Align::Start);
        insp_cmd_val.set_xalign(0.0);
        insp_cmd_val.set_wrap(true);
        insp_cmd_val.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        insp_cmd_val.set_lines(3);
        insp_cmd_val.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        insp_cmd_val.set_max_width_chars(34);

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
            top_mem_lbl,
            quick_mem_btn: quick_mem_btn.clone(),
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
            insp_cpu_bar,
            insp_mem_val,
            insp_mem_bar,
            insp_cpu_time_val,
            insp_threads_val,
            insp_nice_val,
            insp_cmd_val,
            insp_feedback_lbl,
            end_proc_btn: end_proc_btn.clone(),
            state: RefCell::new(MutableState {
                snapshot: None,
                view_gen: 0,
                by_pid: HashMap::new(),
                query: TaskManagerQuery::default(),
                displayed_pids: Vec::new(),
                selected_pid: None,
                action_feedback: None,
                cached_cmdline: None,
            }),
            syncing_model: Cell::new(false),
            syncing_search: Cell::new(false),
            current_uid: current_effective_uid(),
            self_pid: std::process::id(),
            on_manual_refresh,
        });

        wire_factory(&factory, Rc::downgrade(&inner));
        wire_controls(
            &inner,
            &search_entry,
            &quick_mem_btn,
            &tab_all_btn,
            &tab_user_btn,
            &hdr_name_btn,
            &hdr_pid_btn,
            &hdr_cpu_btn,
            &hdr_mem_btn,
            &selection,
            &end_proc_btn,
            &inner.table_scroll,
        );

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_refreshing(&self, refreshing: bool) {
        self.inner.header.set_refreshing(refreshing);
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

    pub fn sort_by_memory_desc(&self) {
        self.inner.apply_memory_desc_shortcut();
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
        let pos = self.inner.selection.selected();
        if pos == gtk4::INVALID_LIST_POSITION {
            return None;
        }
        self.inner
            .state
            .borrow()
            .displayed_pids
            .get(pos as usize)
            .copied()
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

    pub fn top_memory_summary_text(&self) -> String {
        self.inner.top_mem_lbl.text().to_string()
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

    fn apply_memory_desc_shortcut(&self) {
        {
            let mut st = self.state.borrow_mut();
            st.query.sort_by = ProcessSortColumn::Memory;
            st.query.sort_order = SortOrder::Descending;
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

        if st.query.sort_by == ProcessSortColumn::Memory
            && st.query.sort_order == SortOrder::Descending
        {
            self.quick_mem_btn.add_css_class("active");
        } else {
            self.quick_mem_btn.remove_css_class("active");
        }
    }

    fn recompute_view(&self, reset_scroll: bool) {
        let (total_count, next_len, desired_pos, empty_msg, top_mem_info) = {
            let mut st = self.state.borrow_mut();
            let Some(snap) = st.snapshot.as_ref() else {
                return;
            };
            let total_processes = snap.total_processes;
            let total_mem = snap.total_memory_bytes;
            let indices = query_processes(&snap.processes, &st.query, self.current_uid);

            let top_mem_info = indices
                .iter()
                .map(|&i| &snap.processes[i])
                .max_by_key(|p| p.memory_bytes)
                .map(|p| {
                    let (_, tier) = classify_process_memory(p.memory_bytes, total_mem);
                    (
                        format!(
                            "Top RAM: {} ({})",
                            p.name,
                            format_process_memory(p.memory_bytes)
                        ),
                        tier,
                    )
                });

            let next_pids: Vec<u32> = indices.iter().map(|&i| snap.processes[i].pid).collect();
            let next_selected = match st.selected_pid {
                Some(sel) if next_pids.contains(&sel) => Some(sel),
                _ => next_pids.first().copied(),
            };
            let desired_pos = next_selected
                .and_then(|sel_pid| next_pids.iter().position(|&p| p == sel_pid))
                .map(|p| p as u32)
                .unwrap_or(gtk4::INVALID_LIST_POSITION);

            st.displayed_pids = next_pids;
            st.selected_pid = next_selected;
            st.view_gen = st.view_gen.wrapping_add(1);
            let next_len = st.displayed_pids.len();

            let trimmed_q = st.query.search.trim();
            let empty_msg = if !trimmed_q.is_empty() {
                format!("No processes match \"{trimmed_q}\".")
            } else {
                "No processes in this view.".to_string()
            };
            (
                total_processes,
                next_len,
                desired_pos,
                empty_msg,
                top_mem_info,
            )
        };

        let count_str = if next_len == total_count {
            format!("{total_count} processes")
        } else {
            format!("{next_len} / {total_count} processes")
        };
        if self.count_label.text().as_str() != count_str {
            self.count_label.set_text(&count_str);
        }

        match top_mem_info {
            Some((txt, tier)) => {
                if self.top_mem_lbl.text().as_str() != txt {
                    self.top_mem_lbl.set_text(&txt);
                }
                if tier == ProcessMemoryTier::High {
                    self.top_mem_lbl.add_css_class("tone-warning");
                } else {
                    self.top_mem_lbl.remove_css_class("tone-warning");
                }
            }
            None => {
                self.top_mem_lbl.remove_css_class("tone-warning");
                if self.top_mem_lbl.text().as_str() != "Top RAM: —" {
                    self.top_mem_lbl.set_text("Top RAM: —");
                }
            }
        }

        if next_len == 0 {
            let cur_items = self.string_list.n_items();
            if cur_items > 0 {
                self.syncing_model.set(true);
                self.string_list.splice(0, cur_items, &[]);
                self.selection.set_selected(gtk4::INVALID_LIST_POSITION);
                self.syncing_model.set(false);
            }
            if self.empty_label.text().as_str() != empty_msg {
                self.empty_label.set_text(&empty_msg);
            }
            self.table_stack.set_visible_child_name("empty");
            self.update_inspector();
            return;
        }

        self.table_stack.set_visible_child_name("list");

        // Positional StringList delta splice: ONLY add or remove tail slot indices!
        let old_len = self.string_list.n_items() as usize;
        if next_len != old_len {
            self.syncing_model.set(true);
            if next_len > old_len {
                let tail_owned: Vec<String> = (old_len..next_len).map(|i| i.to_string()).collect();
                let tail_refs: Vec<&str> = tail_owned.iter().map(String::as_str).collect();
                self.string_list.splice(old_len as u32, 0, &tail_refs);
            } else {
                self.string_list
                    .splice(next_len as u32, (old_len - next_len) as u32, &[]);
            }
            self.syncing_model.set(false);
        }

        if self.selection.selected() != desired_pos {
            self.syncing_model.set(true);
            self.selection.set_selected(desired_pos);
            self.syncing_model.set(false);
        }

        if reset_scroll {
            self.table_scroll.vadjustment().set_value(0.0);
        }

        self.refresh_bound_rows_in_place();

        self.update_inspector();
    }

    fn visible_slot_window(&self, total_len: usize) -> std::ops::Range<usize> {
        if total_len <= 64 {
            return 0..total_len;
        }
        let vadj = self.table_scroll.vadjustment();
        let upper = vadj.upper();
        let page = vadj.page_size();
        if upper <= 1.0 || page <= 1.0 {
            return 0..total_len.min(64);
        }
        let val = vadj.value().max(0.0);
        let first = ((val / upper) * (total_len as f64)).floor() as usize;
        let span = (((page / upper) * (total_len as f64)).ceil() as usize).max(20);
        let start = first.saturating_sub(14);
        let end = (first + span + 22).min(total_len);
        start..end
    }

    fn refresh_bound_rows_in_place(&self) {
        let st = self.state.borrow();
        let Some(snap) = st.snapshot.as_ref() else {
            return;
        };
        let cur_gen = st.view_gen;
        let win = self.visible_slot_window(st.displayed_pids.len());
        let pool = self.row_pool.borrow();
        let bound = self.bound_rows.borrow();
        for (row_box, &slot_idx) in bound.iter() {
            if !win.contains(&slot_idx) {
                continue;
            }
            let Some(&pid) = st.displayed_pids.get(slot_idx) else {
                continue;
            };
            if let (Some(widgets), Some(&idx)) = (pool.get(row_box), st.by_pid.get(&pid)) {
                if widgets.rendered_gen.get() == cur_gen {
                    continue;
                }
                populate_row_widgets(
                    widgets,
                    &snap.processes[idx],
                    snap.cpu_calibrated,
                    snap.total_memory_bytes,
                );
                widgets.rendered_gen.set(cur_gen);
            }
        }
    }

    fn populate_slot_row(&self, row_box: &gtk4::Box, slot_idx: usize) {
        let st = self.state.borrow();
        let Some(snap) = st.snapshot.as_ref() else {
            return;
        };
        let Some(&pid) = st.displayed_pids.get(slot_idx) else {
            return;
        };
        let pool = self.row_pool.borrow();
        if let (Some(widgets), Some(&idx)) = (pool.get(row_box), st.by_pid.get(&pid)) {
            populate_row_widgets(
                widgets,
                &snap.processes[idx],
                snap.cpu_calibrated,
                snap.total_memory_bytes,
            );
            widgets.rendered_gen.set(st.view_gen);
        }
    }

    fn update_inspector(&self) {
        let (selected_entry, total_mem, feedback_override, cached_cmd) = {
            let st = self.state.borrow();
            let (entry, tot_m) = match (st.snapshot.as_ref(), st.selected_pid) {
                (Some(snap), Some(pid)) => (
                    st.by_pid
                        .get(&pid)
                        .map(|&idx| (snap.cpu_calibrated, snap.processes[idx].clone())),
                    snap.total_memory_bytes,
                ),
                _ => (None, 0),
            };
            (
                entry,
                tot_m,
                st.action_feedback.clone(),
                st.cached_cmdline.clone(),
            )
        };

        let Some((cpu_calibrated, proc_entry)) = selected_entry else {
            self.insp_name_lbl.set_text("No Process Selected");
            self.insp_name_lbl.set_tooltip_text(None);
            self.insp_meta_lbl
                .set_text("No matching process in current view");
            self.insp_badge.set_state(BadgeTone::Muted, "None");
            for lbl in [
                &self.insp_cpu_pct_val,
                &self.insp_mem_val,
                &self.insp_cpu_time_val,
                &self.insp_threads_val,
                &self.insp_nice_val,
                &self.insp_cmd_val,
            ] {
                lbl.set_text("—");
            }
            self.insp_cpu_bar.set_fraction(0.0);
            self.insp_mem_bar.set_fraction(0.0);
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

        if self.insp_name_lbl.text().as_str() != proc_entry.name.as_ref() {
            self.insp_name_lbl.set_text(&proc_entry.name);
            self.insp_name_lbl.set_tooltip_text(Some(&proc_entry.name));
        }

        let owner_str = proc_entry.owner.as_deref().unwrap_or("Unavailable");
        let meta_str = format!("PID {} • User: {}", proc_entry.pid, owner_str);
        if self.insp_meta_lbl.text().as_str() != meta_str {
            self.insp_meta_lbl.set_text(&meta_str);
        }
        self.insp_badge.set_state(
            state_to_badge_tone(proc_entry.state),
            proc_entry.state.label(),
        );

        self.insp_cpu_bar.remove_css_class("bar-warning");
        self.insp_cpu_bar.remove_css_class("bar-danger");
        if cpu_calibrated {
            let cpu_txt = format_percent(proc_entry.cpu_percent);
            if self.insp_cpu_pct_val.text().as_str() != cpu_txt {
                self.insp_cpu_pct_val.set_text(&cpu_txt);
            }
            if proc_entry.cpu_percent >= 50.0 {
                self.insp_cpu_bar.add_css_class("bar-danger");
            } else if proc_entry.cpu_percent >= 25.0 {
                self.insp_cpu_bar.add_css_class("bar-warning");
            }
            self.insp_cpu_bar
                .set_fraction(((proc_entry.cpu_percent / 100.0) as f64).clamp(0.0, 1.0));
        } else {
            self.insp_cpu_pct_val.set_text("Measuring…");
            self.insp_cpu_bar.set_fraction(0.0);
        }

        let (mem_pct, mem_tier) = classify_process_memory(proc_entry.memory_bytes, total_mem);
        let mem_txt = if total_mem > 0 {
            format!(
                "{} ({})",
                format_process_memory(proc_entry.memory_bytes),
                format_percent(mem_pct)
            )
        } else {
            format_process_memory(proc_entry.memory_bytes)
        };
        if self.insp_mem_val.text().as_str() != mem_txt {
            self.insp_mem_val.set_text(&mem_txt);
        }
        apply_mem_bar_style(
            &self.insp_mem_bar,
            proc_entry.memory_bytes,
            mem_pct,
            mem_tier,
        );

        let cpu_time_txt = format_cpu_time_hms(proc_entry.cpu_time_secs);
        if self.insp_cpu_time_val.text().as_str() != cpu_time_txt {
            self.insp_cpu_time_val.set_text(&cpu_time_txt);
        }
        let threads_txt = proc_entry.num_threads.to_string();
        if self.insp_threads_val.text().as_str() != threads_txt {
            self.insp_threads_val.set_text(&threads_txt);
        }
        let nice_txt = proc_entry.nice.to_string();
        if self.insp_nice_val.text().as_str() != nice_txt {
            self.insp_nice_val.set_text(&nice_txt);
        }

        let cmd_key = (proc_entry.pid, proc_entry.starttime_ticks);
        let cmd_text = match cached_cmd {
            Some((k, text)) if k == cmd_key => text,
            _ => {
                let text = read_process_cmdline(
                    Path::new("/proc"),
                    proc_entry.pid,
                    proc_entry.is_kernel_thread,
                )
                .display_text();
                self.state.borrow_mut().cached_cmdline = Some((cmd_key, text.clone()));
                text
            }
        };
        if self.insp_cmd_val.text().as_str() != cmd_text {
            self.insp_cmd_val.set_text(&cmd_text);
            self.insp_cmd_val.set_tooltip_text(Some(&cmd_text));
        }

        match check_termination_eligibility(&proc_entry, self.current_uid, self.self_pid) {
            Ok(()) => {
                self.end_proc_btn.set_sensitive(true);
                let fb = feedback_override.as_deref().unwrap_or(
                    "Eligible for graceful SIGTERM (confirmation required before signaling).",
                );
                if self.insp_feedback_lbl.text().as_str() != fb {
                    self.insp_feedback_lbl.set_text(fb);
                }
            }
            Err(reason) => {
                self.end_proc_btn.set_sensitive(false);
                let fb = feedback_override.as_deref().unwrap_or(reason.message());
                if self.insp_feedback_lbl.text().as_str() != fb {
                    self.insp_feedback_lbl.set_text(fb);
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
            .destroy_with_parent(true)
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

fn wire_factory(factory: &gtk4::SignalListItemFactory, inner_weak: Weak<TaskManagerInner>) {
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
        name_lbl.set_valign(gtk4::Align::Center);
        name_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        name_lbl.set_width_chars(12);

        let pid_lbl = gtk4::Label::new(None);
        pid_lbl.add_css_class("mono-sm-muted");
        pid_lbl.add_css_class("tabular-nums");
        pid_lbl.set_xalign(1.0);
        pid_lbl.set_valign(gtk4::Align::Center);
        pid_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        pid_lbl.set_max_width_chars(1);
        pid_lbl.set_size_request(COL_PID_WIDTH, -1);

        let user_lbl = gtk4::Label::new(None);
        user_lbl.add_css_class("body-sm-muted");
        user_lbl.set_xalign(0.0);
        user_lbl.set_valign(gtk4::Align::Center);
        user_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        user_lbl.set_max_width_chars(1);
        user_lbl.set_size_request(COL_USER_WIDTH, -1);

        let cpu_lbl = gtk4::Label::new(None);
        cpu_lbl.add_css_class("mono-sm");
        cpu_lbl.add_css_class("tabular-nums");
        cpu_lbl.set_xalign(1.0);
        cpu_lbl.set_valign(gtk4::Align::Center);
        cpu_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        cpu_lbl.set_max_width_chars(1);
        cpu_lbl.set_size_request(COL_CPU_WIDTH, -1);

        let mem_cell = gtk4::Box::new(gtk4::Orientation::Vertical, 3);
        mem_cell.set_size_request(COL_MEM_WIDTH, -1);
        mem_cell.set_margin_start(10);
        mem_cell.set_valign(gtk4::Align::Center);

        let mem_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
        let mem_pct_lbl = gtk4::Label::new(None);
        mem_pct_lbl.add_css_class("mono-xs-muted");
        mem_pct_lbl.add_css_class("tabular-nums");
        mem_pct_lbl.set_xalign(0.0);

        let mem_lbl = gtk4::Label::new(None);
        mem_lbl.add_css_class("mono-sm");
        mem_lbl.add_css_class("tabular-nums");
        mem_lbl.set_xalign(1.0);
        mem_lbl.set_hexpand(true);
        mem_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        mem_lbl.set_max_width_chars(1);

        mem_top.append(&mem_pct_lbl);
        mem_top.append(&mem_lbl);

        let mem_bar = gtk4::ProgressBar::new();
        mem_bar.add_css_class("tm-mem-bar");
        mem_cell.append(&mem_top);
        mem_cell.append(&mem_bar);

        let state_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
        state_wrap.set_size_request(COL_STATE_WIDTH, -1);
        state_wrap.set_halign(gtk4::Align::Start);
        state_wrap.set_valign(gtk4::Align::Center);
        let state_badge = StatusBadge::new(BadgeTone::Muted, false, "Sleeping");
        state_wrap.append(state_badge.widget());

        row.append(&name_lbl);
        row.append(&pid_lbl);
        row.append(&user_lbl);
        row.append(&cpu_lbl);
        row.append(&mem_cell);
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
                    mem_pct_lbl,
                    mem_lbl,
                    mem_bar,
                    state_badge,
                    rendered_gen: Cell::new(0),
                    rendered: RefCell::new(None),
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
        let Ok(slot_idx) = str_obj.string().parse::<usize>() else {
            return;
        };
        if let Some(inner) = weak_bind.upgrade() {
            inner
                .bound_rows
                .borrow_mut()
                .insert(row_box.clone(), slot_idx);
            inner.populate_slot_row(&row_box, slot_idx);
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
    quick_mem_btn: &gtk4::Button,
    tab_all_btn: &gtk4::Button,
    tab_user_btn: &gtk4::Button,
    hdr_name_btn: &gtk4::Button,
    hdr_pid_btn: &gtk4::Button,
    hdr_cpu_btn: &gtk4::Button,
    hdr_mem_btn: &gtk4::Button,
    selection: &gtk4::SingleSelection,
    end_proc_btn: &gtk4::Button,
    table_scroll: &gtk4::ScrolledWindow,
) {
    let vadj = table_scroll.vadjustment();
    let w = Rc::downgrade(inner);
    vadj.connect_value_changed(move |_| {
        if let Some(rc) = w.upgrade() {
            if !rc.syncing_model.get() {
                rc.refresh_bound_rows_in_place();
            }
        }
    });
    let w = Rc::downgrade(inner);
    vadj.connect_page_size_notify(move |_| {
        if let Some(rc) = w.upgrade() {
            if !rc.syncing_model.get() {
                rc.refresh_bound_rows_in_place();
            }
        }
    });
    let w = Rc::downgrade(inner);
    vadj.connect_upper_notify(move |_| {
        if let Some(rc) = w.upgrade() {
            if !rc.syncing_model.get() {
                rc.refresh_bound_rows_in_place();
            }
        }
    });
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
    quick_mem_btn.connect_clicked(move |_| {
        if let Some(rc) = w.upgrade() {
            rc.apply_memory_desc_shortcut();
        }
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
        let pos = sel.selected();
        let next_pid = {
            let mut st = rc.state.borrow_mut();
            let pid = if pos == gtk4::INVALID_LIST_POSITION {
                None
            } else {
                st.displayed_pids.get(pos as usize).copied()
            };
            if st.selected_pid != pid {
                st.action_feedback = None;
            }
            st.selected_pid = pid;
            pid
        };
        let _ = next_pid;
        rc.update_inspector();
    });

    let w = Rc::downgrade(inner);
    end_proc_btn.connect_clicked(move |_| {
        if let Some(rc) = w.upgrade() {
            rc.prompt_confirm_terminate();
        }
    });
}

fn populate_row_widgets(
    widgets: &RowWidgets,
    proc_entry: &ProcessEntry,
    cpu_calibrated: bool,
    total_memory_bytes: u64,
) {
    let cpu_tenths = if cpu_calibrated {
        (proc_entry.cpu_percent * 10.0).round() as i32
    } else {
        -1
    };
    let cpu_tone = if !cpu_calibrated || cpu_tenths <= 0 {
        0u8
    } else if cpu_tenths >= 250 {
        2u8
    } else if cpu_tenths >= 50 {
        1u8
    } else {
        3u8
    };

    let (mem_pct, mem_tier) = classify_process_memory(proc_entry.memory_bytes, total_memory_bytes);
    let mem_pct_tenths = (mem_pct * 10.0).round() as u16;
    let memory_bytes = proc_entry.memory_bytes;

    let mut cache = widgets.rendered.borrow_mut();
    let prev = cache.as_ref();

    let name_needs_tip = proc_entry.name.len() > 20;
    let owner_txt = proc_entry.owner.as_deref().unwrap_or("Unavailable");
    let owner_needs_tip = owner_txt.len() > 11;

    if prev.map_or(true, |p| p.name != proc_entry.name) {
        widgets.name_lbl.set_text(&proc_entry.name);
        if name_needs_tip {
            widgets.name_lbl.set_tooltip_text(Some(&proc_entry.name));
        } else if prev.is_some_and(|p| p.name_tooltip) {
            widgets.name_lbl.set_tooltip_text(None);
        }
    }

    if prev.map_or(true, |p| p.pid != proc_entry.pid) {
        widgets.pid_lbl.set_text(&proc_entry.pid.to_string());
    }

    if prev.map_or(true, |p| p.owner != proc_entry.owner) {
        widgets.user_lbl.set_text(owner_txt);
        if owner_needs_tip {
            widgets.user_lbl.set_tooltip_text(Some(owner_txt));
        } else if prev.is_some_and(|p| p.owner_tooltip) {
            widgets.user_lbl.set_tooltip_text(None);
        }
    }

    if prev.map_or(true, |p| p.cpu_tone != cpu_tone) {
        widgets.cpu_lbl.remove_css_class("tone-muted");
        widgets.cpu_lbl.remove_css_class("tone-primary");
        widgets.cpu_lbl.remove_css_class("tone-warning");
        match cpu_tone {
            0 => widgets.cpu_lbl.add_css_class("tone-muted"),
            1 => widgets.cpu_lbl.add_css_class("tone-primary"),
            2 => widgets.cpu_lbl.add_css_class("tone-warning"),
            _ => {}
        }
    }

    if prev.map_or(true, |p| {
        p.cpu_tenths != cpu_tenths || p.cpu_calibrated != cpu_calibrated
    }) {
        if !cpu_calibrated {
            widgets.cpu_lbl.set_text("—");
        } else {
            widgets
                .cpu_lbl
                .set_text(&format_percent(proc_entry.cpu_percent));
        }
    }

    if prev.map_or(true, |p| p.mem_tier != mem_tier) {
        if mem_tier == ProcessMemoryTier::High {
            widgets.mem_lbl.add_css_class("tone-warning");
            widgets.mem_pct_lbl.add_css_class("tone-warning");
        } else {
            widgets.mem_lbl.remove_css_class("tone-warning");
            widgets.mem_pct_lbl.remove_css_class("tone-warning");
        }
    }

    if prev.map_or(true, |p| {
        p.memory_bytes != memory_bytes
            || p.mem_pct_tenths != mem_pct_tenths
            || p.mem_tier != mem_tier
    }) {
        widgets
            .mem_lbl
            .set_text(&format_process_memory(proc_entry.memory_bytes));
        if total_memory_bytes > 0 && proc_entry.memory_bytes > 0 {
            widgets.mem_pct_lbl.set_text(&format!("{mem_pct:.1}%"));
        } else {
            widgets.mem_pct_lbl.set_text("");
        }
        apply_mem_bar_style(&widgets.mem_bar, proc_entry.memory_bytes, mem_pct, mem_tier);
    }

    if prev.map_or(true, |p| p.state != proc_entry.state) {
        widgets.state_badge.set_state(
            state_to_badge_tone(proc_entry.state),
            proc_entry.state.label(),
        );
    }

    *cache = Some(RenderedRowState {
        pid: proc_entry.pid,
        name: Arc::clone(&proc_entry.name),
        name_tooltip: name_needs_tip,
        owner: proc_entry.owner.clone(),
        owner_tooltip: owner_needs_tip,
        cpu_calibrated,
        cpu_tenths,
        cpu_tone,
        memory_bytes,
        mem_pct_tenths,
        mem_tier,
        state: proc_entry.state,
    });
}

fn apply_mem_bar_style(
    bar: &gtk4::ProgressBar,
    memory_bytes: u64,
    mem_pct: f32,
    tier: ProcessMemoryTier,
) {
    bar.remove_css_class("mem-moderate");
    bar.remove_css_class("mem-high");
    match tier {
        ProcessMemoryTier::High => bar.add_css_class("mem-high"),
        ProcessMemoryTier::Moderate => bar.add_css_class("mem-moderate"),
        ProcessMemoryTier::Low => {}
    }

    let fraction = if memory_bytes == 0 {
        0.0
    } else if mem_pct > 0.0 {
        // Scale 0..25% of system RAM across the full bar width so 4-20% consumers are immediately legible
        ((mem_pct as f64) / 25.0).clamp(0.03, 1.0)
    } else {
        ((memory_bytes as f64) / (2.0 * 1024.0 * 1024.0 * 1024.0)).clamp(0.03, 1.0)
    };
    bar.set_fraction(fraction);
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
        btn.set_size_request(width_req, -1);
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
