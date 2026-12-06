// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::tuner_worker::{TunerUiSnapshot, TunerWorkerEvent};
use crate::ui::components::metric_card::{BarTone, MetricTagTone, ProgressMetricCard};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::icons::IconName;
use crate::utils::format::format_bytes_short;
use banyux_tuner::analyzer::{BottleneckClass, DiagnosticSeverity};
use banyux_tuner::benchmark::{BenchmarkComparison, BenchmarkSnapshot};
use banyux_tuner::planner::TuningPlan;
use banyux_tuner::profiles::ProfileEvaluation;
use banyux_tuner::recommender::{Recommendation, RequiredPrivilege};
use banyux_tuner::rollback::RollbackStatus;
use banyux_tuner::transaction::{TransactionRecord, TransactionState};
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Clone)]
pub struct TunerPageCallbacks {
    pub on_refresh: Rc<dyn Fn()>,
    pub on_request_plan: Rc<dyn Fn(String)>,
    pub on_confirm_apply: Rc<dyn Fn(String)>,
    pub on_confirm_rollback: Rc<dyn Fn(String)>,
    pub on_capture_baseline: Rc<dyn Fn()>,
    pub on_compare_benchmark: Rc<dyn Fn(BenchmarkSnapshot)>,
}

struct TunerInnerState {
    latest_snapshot: Option<Box<TunerUiSnapshot>>,
    pending_plan: Option<TuningPlan>,
    baseline: Option<BenchmarkSnapshot>,
    comparison: Option<BenchmarkComparison>,
    open_modal: Option<glib::WeakRef<gtk4::Window>>,
}

#[derive(Clone)]
pub struct SystemTunerPage {
    root: gtk4::Box,
    header: PageHeader,
    status_badge: StatusBadge,
    headline_label: gtk4::Label,
    summary_label: gtk4::Label,
    feedback_label: gtk4::Label,
    cpu_card: ProgressMetricCard,
    mem_card: ProgressMetricCard,
    swap_card: ProgressMetricCard,
    power_card: ProgressMetricCard,
    tab_stack: gtk4::Stack,
    tab_buttons: [gtk4::Button; 4],
    diagnostics_box: gtk4::Box,
    recommendations_box: gtk4::Box,
    profiles_box: gtk4::Box,
    preview_box: gtk4::Box,
    benchmark_status_label: gtk4::Label,
    compare_btn: gtk4::Button,
    benchmark_box: gtk4::Box,
    history_box: gtk4::Box,
    callbacks: TunerPageCallbacks,
    state: Rc<RefCell<TunerInnerState>>,
}

const TAB_NAMES: [(&str, &str); 4] = [
    ("diagnostics", "Diagnostics & Recommendations"),
    ("profiles", "Profiles & Optimization Preview"),
    ("benchmark", "Benchmark"),
    ("history", "History & Rollback"),
];

impl SystemTunerPage {
    pub fn new(callbacks: TunerPageCallbacks) -> Self {
        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 20);
        root.set_margin_top(24);
        root.set_margin_bottom(24);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);

        let refresh_cb = callbacks.on_refresh.clone();
        let header = PageHeader::new_with_refresh(
            "System Tuner",
            "Hardware-aware bottleneck analysis, reversible tuning transactions, and measurable benchmarks",
            move || refresh_cb(),
        );
        root.append(header.widget());

        let state = Rc::new(RefCell::new(TunerInnerState {
            latest_snapshot: None,
            pending_plan: None,
            baseline: None,
            comparison: None,
            open_modal: None,
        }));

        // Status & Action Banner
        let banner = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        banner.add_css_class("surface-card");
        banner.set_hexpand(true);

        let top_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        let headline_label = gtk4::Label::new(Some("Inspecting Hardware & Kernel Interfaces…"));
        headline_label.add_css_class("title-md");
        headline_label.set_halign(gtk4::Align::Start);
        headline_label.set_hexpand(true);
        let status_badge = StatusBadge::new(BadgeTone::Info, true, "Analyzing");
        top_row.append(&headline_label);
        top_row.append(status_badge.widget());

        let summary_label = gtk4::Label::new(Some(
            "Running read-only on-demand inspection without root privileges…",
        ));
        summary_label.add_css_class("body-sm-muted");
        summary_label.set_halign(gtk4::Align::Start);
        summary_label.set_wrap(true);

        let feedback_label = gtk4::Label::new(Some(""));
        feedback_label.add_css_class("mono-sm");
        feedback_label.add_css_class("tone-primary");
        feedback_label.set_halign(gtk4::Align::Start);
        feedback_label.set_wrap(true);
        feedback_label.set_visible(false);

        banner.append(&top_row);
        banner.append(&summary_label);
        banner.append(&feedback_label);
        root.append(&banner);

        // 4 Summary Cards
        let grid = gtk4::FlowBox::new();
        grid.add_css_class("metrics-grid");
        grid.set_max_children_per_line(4);
        grid.set_min_children_per_line(1);
        grid.set_homogeneous(true);
        grid.set_column_spacing(16);
        grid.set_row_spacing(16);
        grid.set_selection_mode(gtk4::SelectionMode::None);
        grid.set_hexpand(true);

        let cpu_card = ProgressMetricCard::new(IconName::DeveloperBoard, "CPU & Governor");
        let mem_card = ProgressMetricCard::new(IconName::Memory, "Memory & PSI");
        let swap_card = ProgressMetricCard::new(IconName::HardDrive, "Swap & ZRAM");
        let power_card = ProgressMetricCard::new(IconName::Build, "Power & Transactions");

        grid.insert(cpu_card.widget(), -1);
        grid.insert(mem_card.widget(), -1);
        grid.insert(swap_card.widget(), -1);
        grid.insert(power_card.widget(), -1);
        root.append(&grid);

        // Sub-navigation Tab Bar
        let tab_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let tab_stack = gtk4::Stack::new();
        tab_stack.set_vhomogeneous(false);
        tab_stack.set_hhomogeneous(false);
        tab_stack.set_hexpand(true);

        let tab_buttons: [gtk4::Button; 4] = std::array::from_fn(|idx| {
            let (_, label_txt) = TAB_NAMES[idx];
            let btn = gtk4::Button::with_label(label_txt);
            btn.add_css_class("st-theme-btn");
            if idx == 0 {
                btn.add_css_class("active");
            }
            tab_bar.append(&btn);
            btn
        });
        root.append(&tab_bar);

        // Tab 1: Diagnostics & Recommendations
        let diag_tab = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
        let diag_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        diag_panel.add_css_class("surface-panel");
        let diag_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        diag_hdr.add_css_class("panel-header");
        let diag_title = gtk4::Label::new(Some("Deterministic Diagnostic Findings"));
        diag_title.add_css_class("headline-md");
        diag_title.set_halign(gtk4::Align::Start);
        diag_hdr.append(&diag_title);
        let diagnostics_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        diag_panel.append(&diag_hdr);
        diag_panel.append(&diagnostics_box);

        let rec_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        rec_panel.add_css_class("surface-panel");
        let rec_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        rec_hdr.add_css_class("panel-header");
        let rec_title = gtk4::Label::new(Some("Evidence-Based Optimization Recommendations"));
        rec_title.add_css_class("headline-md");
        rec_title.set_halign(gtk4::Align::Start);
        rec_hdr.append(&rec_title);
        let recommendations_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        rec_panel.append(&rec_hdr);
        rec_panel.append(&recommendations_box);

        diag_tab.append(&diag_panel);
        diag_tab.append(&rec_panel);
        tab_stack.add_named(&diag_tab, Some("diagnostics"));

        // Tab 2: Profiles & Optimization Preview
        let prof_tab = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
        let preview_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        preview_panel.add_css_class("surface-panel");
        let prev_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        prev_hdr.add_css_class("panel-header");
        let prev_title = gtk4::Label::new(Some("Optimization Plan Preview & Safe Apply"));
        prev_title.add_css_class("headline-md");
        prev_title.set_halign(gtk4::Align::Start);
        prev_hdr.append(&prev_title);
        let preview_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        preview_box.set_margin_top(12);
        preview_box.set_margin_bottom(12);
        preview_box.set_margin_start(16);
        preview_box.set_margin_end(16);
        let empty_prev = gtk4::Label::new(Some(
            "Select 'Preview Plan' on any Optimization Profile or Recommendation to inspect exact changes before applying.",
        ));
        empty_prev.add_css_class("body-sm-muted");
        empty_prev.set_halign(gtk4::Align::Start);
        empty_prev.set_wrap(true);
        preview_box.append(&empty_prev);
        preview_panel.append(&prev_hdr);
        preview_panel.append(&preview_box);

        let profiles_box = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        prof_tab.append(&preview_panel);
        prof_tab.append(&profiles_box);
        tab_stack.add_named(&prof_tab, Some("profiles"));

        // Tab 3: Benchmark
        let bench_tab = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
        let bench_ctrl = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        bench_ctrl.add_css_class("surface-card");
        let benchmark_status_label = gtk4::Label::new(Some(
            "Capture a baseline snapshot before applying configuration changes, then compare measurable system & workload metrics.",
        ));
        benchmark_status_label.add_css_class("body-sm-muted");
        benchmark_status_label.set_halign(gtk4::Align::Start);
        benchmark_status_label.set_hexpand(true);
        benchmark_status_label.set_wrap(true);

        let cap_btn = gtk4::Button::with_label("Capture Baseline");
        cap_btn.add_css_class("btn-secondary");
        let compare_btn = gtk4::Button::with_label("Compare Current vs Baseline");
        compare_btn.add_css_class("btn-primary");
        compare_btn.set_sensitive(false);

        bench_ctrl.append(&benchmark_status_label);
        bench_ctrl.append(&cap_btn);
        bench_ctrl.append(&compare_btn);

        let benchmark_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        benchmark_box.add_css_class("surface-panel");
        bench_tab.append(&bench_ctrl);
        bench_tab.append(&benchmark_box);
        tab_stack.add_named(&bench_tab, Some("benchmark"));

        // Tab 4: History & Rollback
        let hist_panel = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        hist_panel.add_css_class("surface-panel");
        let hist_hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        hist_hdr.add_css_class("panel-header");
        let hist_title =
            gtk4::Label::new(Some("Tuning Transaction History & Conflict-Safe Rollback"));
        hist_title.add_css_class("headline-md");
        hist_title.set_halign(gtk4::Align::Start);
        hist_hdr.append(&hist_title);
        let history_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        hist_panel.append(&hist_hdr);
        hist_panel.append(&history_box);
        tab_stack.add_named(&hist_panel, Some("history"));

        root.append(&tab_stack);

        let page = Self {
            root,
            header,
            status_badge,
            headline_label,
            summary_label,
            feedback_label,
            cpu_card,
            mem_card,
            swap_card,
            power_card,
            tab_stack,
            tab_buttons,
            diagnostics_box,
            recommendations_box,
            profiles_box,
            preview_box,
            benchmark_status_label,
            compare_btn: compare_btn.clone(),
            benchmark_box,
            history_box,
            callbacks: callbacks.clone(),
            state: state.clone(),
        };

        // Wire tab buttons
        for (idx, &(name, _)) in TAB_NAMES.iter().enumerate() {
            let p_clone = page.clone();
            page.tab_buttons[idx].connect_clicked(move |_| {
                p_clone.select_tab(name);
            });
        }

        // Wire benchmark buttons
        let p_cap = page.clone();
        cap_btn.connect_clicked(move |_| {
            p_cap.capture_baseline();
        });

        let p_cmp = page.clone();
        compare_btn.connect_clicked(move |_| {
            p_cmp.compare_benchmark();
        });

        page
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn set_refreshing(&self, refreshing: bool) {
        self.header.set_refreshing(refreshing);
    }

    pub fn cancel_open_dialogs(&self) {
        if let Some(weak) = self.state.borrow_mut().open_modal.take() {
            if let Some(win) = weak.upgrade() {
                win.close();
            }
        }
    }

    pub fn select_tab(&self, tab_name: &str) {
        self.tab_stack.set_visible_child_name(tab_name);
        for (idx, (name, _)) in TAB_NAMES.iter().enumerate() {
            if *name == tab_name {
                self.tab_buttons[idx].add_css_class("active");
            } else {
                self.tab_buttons[idx].remove_css_class("active");
            }
        }
    }

    fn set_feedback(&self, text: &str) {
        if text.is_empty() {
            self.feedback_label.set_visible(false);
        } else {
            self.feedback_label.set_text(text);
            self.feedback_label.set_visible(true);
        }
    }

    pub fn handle_worker_event(&self, event: TunerWorkerEvent) {
        self.header.set_refreshing(false);
        match event {
            TunerWorkerEvent::SnapshotReady(Ok(snap)) => {
                self.apply_snapshot(snap);
            }
            TunerWorkerEvent::SnapshotReady(Err(err)) => {
                self.status_badge.set_state(BadgeTone::Danger, "Error");
                self.set_feedback(&format!("Inspection failed: {err}"));
            }
            TunerWorkerEvent::PlanReady(Ok(plan)) => {
                let id = plan.plan_id.clone();
                self.render_plan_preview(&plan);
                self.state.borrow_mut().pending_plan = Some(plan);
                self.select_tab("profiles");
                self.set_feedback(&format!(
                    "Prepared dry-run plan {id} — review preview below."
                ));
            }
            TunerWorkerEvent::PlanReady(Err(err)) => {
                self.set_feedback(&format!("Could not prepare tuning plan: {err}"));
            }
            TunerWorkerEvent::ApplyFinished(Ok((tx, snap))) => {
                self.state.borrow_mut().pending_plan = None;
                self.apply_snapshot(snap);
                self.clear_plan_preview_after_apply(&tx);
                self.set_feedback(&format!(
                    "Applied & verified transaction {} ({} change(s)).",
                    tx.tx_id,
                    tx.entries.len()
                ));
            }
            TunerWorkerEvent::ApplyFinished(Err(err)) => {
                self.status_badge
                    .set_state(BadgeTone::Warning, "Apply Rolled Back / Failed");
                self.set_feedback(&format!("Tuning apply failed safely: {err}"));
            }
            TunerWorkerEvent::RollbackFinished(Ok((rb, snap))) => {
                self.apply_snapshot(snap);
                let msg = match rb.status {
                    RollbackStatus::CompletedClean => {
                        format!("Rolled back transaction {} cleanly.", rb.tx_id)
                    }
                    RollbackStatus::PartialConflictBlocked => format!(
                        "Partially rolled back {}; external edits were preserved safely.",
                        rb.tx_id
                    ),
                    RollbackStatus::AllConflictBlocked => format!(
                        "Rollback {} blocked: target files were modified externally.",
                        rb.tx_id
                    ),
                };
                self.set_feedback(&msg);
            }
            TunerWorkerEvent::RollbackFinished(Err(err)) => {
                self.set_feedback(&format!("Rollback failed: {err}"));
            }
            TunerWorkerEvent::BaselineCaptured(Ok(snap)) => {
                self.benchmark_status_label.set_text(&format!(
                    "Baseline captured (CPU {:.1}%, load {:.2}, governor={}, swappiness={}). Apply changes if desired, then click Compare.",
                    snap.cpu_busy_pct,
                    snap.cpu_loadavg_1m,
                    snap.scaling_governor,
                    snap.swappiness
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "n/a".to_string())
                ));
                self.compare_btn.set_sensitive(true);
                self.state.borrow_mut().baseline = Some(snap);
                self.set_feedback("Captured benchmark baseline snapshot.");
            }
            TunerWorkerEvent::BaselineCaptured(Err(err)) => {
                self.set_feedback(&format!("Baseline capture failed: {err}"));
            }
            TunerWorkerEvent::BenchmarkCompared(Ok(cmp)) => {
                self.render_benchmark_comparison(&cmp);
                self.state.borrow_mut().comparison = Some(cmp);
                self.select_tab("benchmark");
                self.set_feedback("Updated before/after benchmark comparison.");
            }
            TunerWorkerEvent::BenchmarkCompared(Err(err)) => {
                self.set_feedback(&format!("Benchmark comparison failed: {err}"));
            }
        }
    }

    fn apply_snapshot(&self, snap: Box<TunerUiSnapshot>) {
        self.header.set_sampled_time(&snap.sampled_time_hms);

        let (tone, badge_txt) = match snap.analysis.primary_class {
            BottleneckClass::NormalUtilization => (BadgeTone::Success, "Healthy"),
            BottleneckClass::TransientSpike => (BadgeTone::Info, "Transient Spike"),
            BottleneckClass::ConfigurationSuboptimal => (BadgeTone::Warning, "Tunable"),
            BottleneckClass::SustainedPressure => (BadgeTone::Danger, "Sustained Pressure"),
            BottleneckClass::HardwareLimitation => (BadgeTone::Warning, "Hardware Ceiling"),
            BottleneckClass::UnsupportedCondition | BottleneckClass::InsufficientEvidence => {
                (BadgeTone::Muted, "Limited Telemetry")
            }
        };
        self.status_badge.set_state(tone, badge_txt);
        self.headline_label
            .set_text(snap.analysis.primary_class.label());
        self.summary_label
            .set_text(&snap.analysis.summary_explanation);

        // Update 4 Metric Cards
        let cpu_pct = snap.analysis.metrics_summary.avg_cpu_busy_pct;
        self.cpu_card.set_tag(
            snap.profile
                .cpu
                .scaling_governor
                .as_deref()
                .unwrap_or("no-cpufreq"),
            MetricTagTone::Success,
        );
        self.cpu_card.set_primary_value(&format!("{cpu_pct:.1}%"));
        self.cpu_card.set_secondary_label(&format!(
            "{}C/{}T",
            snap.profile.cpu.physical_cores, snap.profile.cpu.logical_threads
        ));
        self.cpu_card.set_progress(
            cpu_pct / 100.0,
            if cpu_pct >= 90.0 {
                BarTone::Danger
            } else if cpu_pct >= 75.0 {
                BarTone::Warning
            } else {
                BarTone::Normal
            },
        );

        let mem_total = snap.profile.memory.total_bytes;
        let mem_avail = snap.profile.memory.available_bytes;
        let mem_used_frac = if mem_total > 0 {
            (mem_total.saturating_sub(mem_avail) as f64 / mem_total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let psi_tag = snap
            .profile
            .memory
            .psi
            .as_ref()
            .map(|p| format!("PSI {:.1}%", p.some_avg10))
            .unwrap_or_else(|| "PSI n/a".to_string());
        self.mem_card.set_tag(&psi_tag, MetricTagTone::Muted);
        self.mem_card
            .set_primary_value(&format!("{} avail", format_bytes_short(mem_avail)));
        self.mem_card.set_secondary_label(&format!(
            "swp={}",
            snap.profile
                .memory
                .swappiness
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string())
        ));
        self.mem_card.set_progress(
            mem_used_frac,
            if mem_used_frac >= 0.90 {
                BarTone::Danger
            } else if mem_used_frac >= 0.80 {
                BarTone::Warning
            } else {
                BarTone::Normal
            },
        );

        let zram_count = snap.profile.swap.zram_devices.len();
        self.swap_card.set_tag(
            if zram_count > 0 { "ZRAM ON" } else { "No ZRAM" },
            if zram_count > 0 {
                MetricTagTone::Success
            } else {
                MetricTagTone::Warning
            },
        );
        self.swap_card
            .set_primary_value(&format_bytes_short(snap.profile.swap.swap_total_bytes));
        let swap_frac = if snap.profile.swap.swap_total_bytes > 0 {
            snap.profile.swap.swap_used_bytes as f64 / snap.profile.swap.swap_total_bytes as f64
        } else {
            0.0
        };
        self.swap_card.set_secondary_label(&format!(
            "used {}",
            format_bytes_short(snap.profile.swap.swap_used_bytes)
        ));
        self.swap_card.set_progress(swap_frac, BarTone::Normal);

        self.power_card
            .set_tag(snap.profile.power.source.as_str(), MetricTagTone::Success);
        self.power_card.set_primary_value(
            snap.profile
                .power
                .active_profile
                .as_deref()
                .unwrap_or("Standard"),
        );
        self.power_card
            .set_secondary_label(&format!("{} tx", snap.transactions.len()));
        self.power_card.set_progress(0.0, BarTone::Normal);

        self.render_diagnostics(&snap.analysis.findings);
        self.render_recommendations(&snap.recommendations.recommendations);
        self.render_profiles(&snap.profiles);
        self.render_history(&snap.transactions);

        self.state.borrow_mut().latest_snapshot = Some(snap);
    }

    fn render_diagnostics(&self, findings: &[banyux_tuner::analyzer::DiagnosticFinding]) {
        clear_box(&self.diagnostics_box);
        if findings.is_empty() {
            let lbl = gtk4::Label::new(Some(
                "No performance bottlenecks or misconfigurations detected across current samples.",
            ));
            lbl.add_css_class("body-sm-muted");
            lbl.add_css_class("alert-row-last");
            lbl.set_halign(gtk4::Align::Start);
            self.diagnostics_box.append(&lbl);
            return;
        }

        for (i, f) in findings.iter().enumerate() {
            let row = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            row.add_css_class(if i + 1 == findings.len() {
                "alert-row-last"
            } else {
                "alert-row"
            });

            let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let tone = match f.severity {
                DiagnosticSeverity::Critical => BadgeTone::Danger,
                DiagnosticSeverity::Warning => BadgeTone::Warning,
                DiagnosticSeverity::Info => BadgeTone::Info,
            };
            let badge = StatusBadge::new(tone, false, &f.rule_id);
            let title = gtk4::Label::new(Some(&f.title));
            title.add_css_class("title-sm");
            title.set_halign(gtk4::Align::Start);
            title.set_hexpand(true);
            top.append(badge.widget());
            top.append(&title);

            let exp = gtk4::Label::new(Some(&f.explanation));
            exp.add_css_class("body-sm-muted");
            exp.set_halign(gtk4::Align::Start);
            exp.set_wrap(true);

            let ev = gtk4::Label::new(Some(&format!("Evidence: {}", f.evidence.join(" • "))));
            ev.add_css_class("mono-sm-muted");
            ev.set_halign(gtk4::Align::Start);
            ev.set_wrap(true);

            row.append(&top);
            row.append(&exp);
            row.append(&ev);
            self.diagnostics_box.append(&row);
        }
    }

    fn render_recommendations(&self, recs: &[Recommendation]) {
        clear_box(&self.recommendations_box);
        if recs.is_empty() {
            let lbl = gtk4::Label::new(Some("No configuration adjustments needed right now."));
            lbl.add_css_class("body-sm-muted");
            lbl.add_css_class("alert-row-last");
            lbl.set_halign(gtk4::Align::Start);
            self.recommendations_box.append(&lbl);
            return;
        }

        for (i, r) in recs.iter().enumerate() {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class(if i + 1 == recs.len() {
                "alert-row-last"
            } else {
                "alert-row"
            });

            let col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            col.set_hexpand(true);

            let title = gtk4::Label::new(Some(&format!("[{}] {}", r.id, r.title)));
            title.add_css_class("title-sm");
            title.set_halign(gtk4::Align::Start);
            title.set_wrap(true);

            let ben = gtk4::Label::new(Some(&format!(
                "Benefit: {} | Privilege: {} | Reversibility: {}",
                r.expected_benefit,
                r.required_privilege.as_str(),
                r.reversibility.as_str()
            )));
            ben.add_css_class("body-sm-muted");
            ben.set_halign(gtk4::Align::Start);
            ben.set_wrap(true);

            col.append(&title);
            col.append(&ben);
            row.append(&col);

            if !r.proposed_changes.is_empty()
                && r.compatibility.is_supported()
                && r.required_privilege != RequiredPrivilege::AdvisoryOnly
            {
                let btn = gtk4::Button::with_label("Preview Plan");
                btn.add_css_class("btn-secondary");
                btn.set_valign(gtk4::Align::Center);
                let cb = self.callbacks.on_request_plan.clone();
                let rec_id = r.id.clone();
                btn.connect_clicked(move |_| cb(rec_id.clone()));
                row.append(&btn);
            }

            self.recommendations_box.append(&row);
        }
    }

    fn render_profiles(&self, profiles: &[ProfileEvaluation]) {
        clear_box(&self.profiles_box);
        for ev in profiles {
            let card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
            card.add_css_class("surface-card");

            let hdr = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
            let title = gtk4::Label::new(Some(&ev.title));
            title.add_css_class("headline-md");
            title.set_halign(gtk4::Align::Start);
            title.set_hexpand(true);

            let badge = StatusBadge::new(
                if ev.compatible {
                    BadgeTone::Success
                } else {
                    BadgeTone::Muted
                },
                false,
                &format!(
                    "{} applicable • {} skipped",
                    ev.applicable_changes.len(),
                    ev.skipped_changes.len()
                ),
            );

            let preview_btn = gtk4::Button::with_label("Preview Profile Plan");
            preview_btn.add_css_class("btn-secondary");
            preview_btn.set_sensitive(ev.compatible);
            let cb = self.callbacks.on_request_plan.clone();
            let slug = ev.id.slug().to_string();
            preview_btn.connect_clicked(move |_| cb(slug.clone()));

            hdr.append(&title);
            hdr.append(badge.widget());
            hdr.append(&preview_btn);

            let purp = gtk4::Label::new(Some(&ev.purpose));
            purp.add_css_class("body-sm-muted");
            purp.set_halign(gtk4::Align::Start);
            purp.set_wrap(true);

            card.append(&hdr);
            card.append(&purp);

            for ch in &ev.applicable_changes {
                let line = gtk4::Label::new(Some(&format!(
                    "  + {} : {} -> {}",
                    ch.target_label, ch.current_value, ch.proposed_value
                )));
                line.add_css_class("mono-sm");
                line.set_halign(gtk4::Align::Start);
                line.set_wrap(true);
                card.append(&line);
            }
            for sk in &ev.skipped_changes {
                let line = gtk4::Label::new(Some(&format!(
                    "  - [Skipped] {} : {}",
                    sk.target_label, sk.reason
                )));
                line.add_css_class("mono-sm-muted");
                line.set_halign(gtk4::Align::Start);
                line.set_wrap(true);
                card.append(&line);
            }

            self.profiles_box.append(&card);
        }
    }

    fn render_plan_preview(&self, plan: &TuningPlan) {
        clear_box(&self.preview_box);

        let meta = gtk4::Label::new(Some(&format!(
            "Plan ID: {} | Source: {} | Requires Elevated Helper: {}",
            plan.plan_id, plan.source_label, plan.requires_root
        )));
        meta.add_css_class("mono-sm");
        meta.set_halign(gtk4::Align::Start);
        self.preview_box.append(&meta);

        if plan.planned_changes.is_empty() {
            let none_lbl = gtk4::Label::new(Some(
                "All compatible settings for this selection are already active (no changes required).",
            ));
            none_lbl.add_css_class("body-sm-muted");
            none_lbl.set_halign(gtk4::Align::Start);
            self.preview_box.append(&none_lbl);
            return;
        }

        for ch in &plan.planned_changes {
            let row = gtk4::Label::new(Some(&format!(
                "• {} : {} -> {} ({})",
                ch.target_label, ch.current_value, ch.proposed_value, ch.persistence_note
            )));
            row.add_css_class("body-md");
            row.set_halign(gtk4::Align::Start);
            row.set_wrap(true);
            self.preview_box.append(&row);
        }

        let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let apply_btn = gtk4::Button::with_label("Apply Plan With Backup & Verification…");
        apply_btn.add_css_class("btn-primary");
        let page_clone = self.clone();
        let pid = plan.plan_id.clone();
        let count = plan.planned_changes.len();
        apply_btn.connect_clicked(move |_| {
            page_clone.open_apply_confirmation_modal(&pid, count);
        });
        btn_row.append(&apply_btn);
        self.preview_box.append(&btn_row);
    }

    fn clear_plan_preview_after_apply(&self, tx: &TransactionRecord) {
        clear_box(&self.preview_box);
        let ok_lbl = gtk4::Label::new(Some(&format!(
            "Transaction {} applied and verified ({} change(s)). View 'History & Rollback' to revert anytime.",
            tx.tx_id,
            tx.entries.len()
        )));
        ok_lbl.add_css_class("body-md");
        ok_lbl.set_halign(gtk4::Align::Start);
        ok_lbl.set_wrap(true);
        self.preview_box.append(&ok_lbl);
    }

    fn render_benchmark_comparison(&self, cmp: &BenchmarkComparison) {
        clear_box(&self.benchmark_box);
        let hdr = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        hdr.add_css_class("panel-header");
        let t = gtk4::Label::new(Some("Before / After Measurable Condition Report"));
        t.add_css_class("headline-md");
        t.set_halign(gtk4::Align::Start);
        let sub = gtk4::Label::new(Some(&format!(
            "Baseline: {} | Current: {}",
            cmp.baseline_config_summary, cmp.candidate_config_summary
        )));
        sub.add_css_class("mono-sm-muted");
        sub.set_halign(gtk4::Align::Start);
        sub.set_wrap(true);
        hdr.append(&t);
        hdr.append(&sub);
        self.benchmark_box.append(&hdr);

        for w in &cmp.condition_warnings {
            let wl = gtk4::Label::new(Some(&format!("Warning: {w}")));
            wl.add_css_class("tone-warning");
            wl.add_css_class("alert-row");
            wl.set_halign(gtk4::Align::Start);
            wl.set_wrap(true);
            self.benchmark_box.append(&wl);
        }

        for (i, d) in cmp.deltas.iter().enumerate() {
            let r = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
            r.add_css_class(if i + 1 == cmp.deltas.len() {
                "alert-row-last"
            } else {
                "alert-row"
            });
            let line = gtk4::Label::new(Some(&format!(
                "{} : {} -> {} ({})",
                d.metric, d.baseline_value, d.new_value, d.difference
            )));
            line.add_css_class("mono-sm");
            line.set_halign(gtk4::Align::Start);
            let note = gtk4::Label::new(Some(&d.reliability_note));
            note.add_css_class("body-sm-muted");
            note.set_halign(gtk4::Align::Start);
            note.set_wrap(true);
            r.append(&line);
            r.append(&note);
            self.benchmark_box.append(&r);
        }
    }

    fn render_history(&self, txs: &[TransactionRecord]) {
        clear_box(&self.history_box);
        if txs.is_empty() {
            let lbl = gtk4::Label::new(Some("No tuning transactions have been applied yet."));
            lbl.add_css_class("body-sm-muted");
            lbl.add_css_class("alert-row-last");
            lbl.set_halign(gtk4::Align::Start);
            self.history_box.append(&lbl);
            return;
        }

        for (i, tx) in txs.iter().enumerate() {
            let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            row.add_css_class(if i + 1 == txs.len() {
                "alert-row-last"
            } else {
                "alert-row"
            });

            let col = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            col.set_hexpand(true);
            let title = gtk4::Label::new(Some(&format!(
                "{} — source: {} ({})",
                tx.tx_id,
                tx.source_label,
                tx.state.as_str()
            )));
            title.add_css_class("title-sm");
            title.set_halign(gtk4::Align::Start);

            let changes_txt: Vec<String> = tx
                .entries
                .iter()
                .map(|e| {
                    format!(
                        "{} [{} -> {}]",
                        e.target_spec, e.previous_value, e.applied_value
                    )
                })
                .collect();
            let sub = gtk4::Label::new(Some(&changes_txt.join(", ")));
            sub.add_css_class("mono-sm-muted");
            sub.set_halign(gtk4::Align::Start);
            sub.set_wrap(true);

            col.append(&title);
            col.append(&sub);
            row.append(&col);

            if matches!(
                tx.state,
                TransactionState::AppliedVerified | TransactionState::PartiallyRolledBack
            ) {
                let rb_btn = gtk4::Button::with_label("Rollback…");
                rb_btn.add_css_class("btn-secondary");
                rb_btn.set_valign(gtk4::Align::Center);
                let p_clone = self.clone();
                let tid = tx.tx_id.clone();
                rb_btn.connect_clicked(move |_| {
                    p_clone.open_rollback_confirmation_modal(&tid);
                });
                row.append(&rb_btn);
            }

            self.history_box.append(&row);
        }
    }

    fn open_apply_confirmation_modal(&self, plan_id: &str, change_count: usize) {
        self.cancel_open_dialogs();
        let modal = gtk4::Window::builder()
            .title("Confirm System Tuning Plan")
            .modal(true)
            .default_width(480)
            .build();
        modal.add_css_class("banyux-modal");
        if let Some(win) = self.root.root().and_downcast::<gtk4::Window>() {
            modal.set_transient_for(Some(&win));
        }

        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        card.add_css_class("modal-card");
        card.set_margin_top(20);
        card.set_margin_bottom(20);
        card.set_margin_start(20);
        card.set_margin_end(20);

        let title = gtk4::Label::new(Some("Apply Validated Configuration Changes?"));
        title.add_css_class("headline-md");
        title.set_halign(gtk4::Align::Start);

        let desc = gtk4::Label::new(Some(&format!(
            "Plan '{plan_id}' will back up {change_count} configuration target(s), apply the changes, and verify the resulting kernel/user state (automatically rolling back if verification fails)."
        )));
        desc.add_css_class("body-sm-muted");
        desc.set_halign(gtk4::Align::Start);
        desc.set_wrap(true);

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        actions.set_halign(gtk4::Align::End);
        let cancel_btn = gtk4::Button::with_label("Cancel");
        cancel_btn.add_css_class("btn-secondary");
        let confirm_btn = gtk4::Button::with_label("Confirm & Apply");
        confirm_btn.add_css_class("btn-primary");

        let modal_weak = modal.downgrade();
        let m_cancel = modal_weak.clone();
        cancel_btn.connect_clicked(move |_| {
            if let Some(m) = m_cancel.upgrade() {
                m.close();
            }
        });

        let m_confirm = modal_weak.clone();
        let cb = self.callbacks.on_confirm_apply.clone();
        let pid_owned = plan_id.to_string();
        confirm_btn.connect_clicked(move |_| {
            if let Some(m) = m_confirm.upgrade() {
                m.close();
            }
            cb(pid_owned.clone());
        });

        let key_ctrl = gtk4::EventControllerKey::new();
        let m_esc = modal_weak.clone();
        key_ctrl.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                if let Some(m) = m_esc.upgrade() {
                    m.close();
                }
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        modal.add_controller(key_ctrl);

        actions.append(&cancel_btn);
        actions.append(&confirm_btn);
        card.append(&title);
        card.append(&desc);
        card.append(&actions);
        modal.set_child(Some(&card));

        self.state.borrow_mut().open_modal = Some(modal_weak);
        modal.present();
    }

    fn open_rollback_confirmation_modal(&self, tx_id: &str) {
        self.cancel_open_dialogs();
        let modal = gtk4::Window::builder()
            .title("Confirm Transaction Rollback")
            .modal(true)
            .default_width(460)
            .build();
        modal.add_css_class("banyux-modal");
        if let Some(win) = self.root.root().and_downcast::<gtk4::Window>() {
            modal.set_transient_for(Some(&win));
        }

        let card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
        card.add_css_class("modal-card");
        card.set_margin_top(20);
        card.set_margin_bottom(20);
        card.set_margin_start(20);
        card.set_margin_end(20);

        let title = gtk4::Label::new(Some("Roll Back Tuning Transaction?"));
        title.add_css_class("headline-md");
        title.set_halign(gtk4::Align::Start);

        let desc = gtk4::Label::new(Some(&format!(
            "Transaction '{tx_id}' will restore pre-tuning configuration entries while checking for concurrent external edits first."
        )));
        desc.add_css_class("body-sm-muted");
        desc.set_halign(gtk4::Align::Start);
        desc.set_wrap(true);

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        actions.set_halign(gtk4::Align::End);
        let cancel_btn = gtk4::Button::with_label("Cancel");
        cancel_btn.add_css_class("btn-secondary");
        let confirm_btn = gtk4::Button::with_label("Confirm Rollback");
        confirm_btn.add_css_class("btn-primary");

        let modal_weak = modal.downgrade();
        let m_cancel = modal_weak.clone();
        cancel_btn.connect_clicked(move |_| {
            if let Some(m) = m_cancel.upgrade() {
                m.close();
            }
        });

        let m_confirm = modal_weak.clone();
        let cb = self.callbacks.on_confirm_rollback.clone();
        let tid_owned = tx_id.to_string();
        confirm_btn.connect_clicked(move |_| {
            if let Some(m) = m_confirm.upgrade() {
                m.close();
            }
            cb(tid_owned.clone());
        });

        actions.append(&cancel_btn);
        actions.append(&confirm_btn);
        card.append(&title);
        card.append(&desc);
        card.append(&actions);
        modal.set_child(Some(&card));

        self.state.borrow_mut().open_modal = Some(modal_weak);
        modal.present();
    }

    pub fn capture_baseline(&self) {
        self.header.set_refreshing(true);
        (self.callbacks.on_capture_baseline)();
    }

    pub fn compare_benchmark(&self) {
        let maybe_base = self.state.borrow().baseline.clone();
        if let Some(b) = maybe_base {
            self.header.set_refreshing(true);
            (self.callbacks.on_compare_benchmark)(b);
        }
    }

    // --- Automated GTK4 Integration Test Helpers ---

    pub fn has_snapshot_for_test(&self) -> bool {
        self.state.borrow().latest_snapshot.is_some()
    }

    pub fn diagnostic_count_for_test(&self) -> usize {
        self.state
            .borrow()
            .latest_snapshot
            .as_ref()
            .map(|s| s.analysis.findings.len())
            .unwrap_or(0)
    }

    pub fn request_plan_for_test(&self, selector: &str) {
        (self.callbacks.on_request_plan)(selector.to_string());
    }

    pub fn pending_plan_id_for_test(&self) -> Option<String> {
        self.state
            .borrow()
            .pending_plan
            .as_ref()
            .map(|p| p.plan_id.clone())
    }

    pub fn confirm_apply_pending_plan_for_test(&self) {
        let maybe_id = self.pending_plan_id_for_test();
        if let Some(id) = maybe_id {
            (self.callbacks.on_confirm_apply)(id);
        }
    }

    pub fn transaction_count_for_test(&self) -> usize {
        self.state
            .borrow()
            .latest_snapshot
            .as_ref()
            .map(|s| s.transactions.len())
            .unwrap_or(0)
    }

    pub fn latest_tx_id_for_test(&self) -> Option<String> {
        self.state
            .borrow()
            .latest_snapshot
            .as_ref()
            .and_then(|s| s.transactions.first())
            .map(|t| t.tx_id.clone())
    }

    pub fn confirm_rollback_tx_for_test(&self, tx_id: &str) {
        (self.callbacks.on_confirm_rollback)(tx_id.to_string());
    }

    pub fn capture_baseline_for_test(&self) {
        self.capture_baseline();
    }

    pub fn has_baseline_for_test(&self) -> bool {
        self.state.borrow().baseline.is_some()
    }

    pub fn compare_benchmark_for_test(&self) {
        self.compare_benchmark();
    }

    pub fn has_benchmark_comparison_for_test(&self) -> bool {
        self.state.borrow().comparison.is_some()
    }
}

fn clear_box(container: &gtk4::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}
