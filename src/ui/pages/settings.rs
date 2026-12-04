// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::{
    normalize_general_interval_secs, normalize_network_interval_secs, AppConfig, ConfigLoadReport,
    ConfigLoadStatus, ThemePreference, APP_ID, APP_NAME, APP_VERSION, DEVELOPER, DEVELOPER_DOMAIN,
    MAX_POLL_INTERVAL_SECS, MIN_POLL_INTERVAL_SECS, SECURITY_CONTACT, SUPPORT_CONTACT,
};
use crate::ui::components::page_header::PageHeader;
use crate::ui::components::status_badge::{BadgeTone, StatusBadge};
use crate::ui::theme::ResolvedTheme;
use crate::utils::format::sanitize_display_text;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

pub struct SettingsPageCallbacks {
    pub on_preview_theme: Rc<dyn Fn(ThemePreference) -> ResolvedTheme>,
    pub on_apply_and_save: Rc<dyn Fn(AppConfig, bool) -> Result<PathBuf, String>>,
    pub on_discard_to_saved: Rc<dyn Fn(AppConfig)>,
}

struct GeneralIntervalRow {
    dec_btn: gtk4::Button,
    val_lbl: gtk4::Label,
    inc_btn: gtk4::Button,
    presets: Vec<(u32, gtk4::Button)>,
}

struct MutableSettingsState {
    disk_saved: AppConfig,
    draft: AppConfig,
    preserve_existing_on_next_save: bool,
    startup_warnings: Vec<String>,
    resolved_theme: ResolvedTheme,
    status_tone: BadgeTone,
    status_badge_txt: String,
    status_msg_txt: String,
    has_save_error: bool,
}

struct SettingsInner {
    notice_box: gtk4::Box,
    notice_lbl: gtk4::Label,
    dash_row: GeneralIntervalRow,
    dh_row: GeneralIntervalRow,
    tm_row: GeneralIntervalRow,
    nm_1s_btn: gtk4::Button,
    nm_2s_btn: gtk4::Button,
    nm_5s_btn: gtk4::Button,
    theme_active_badge: StatusBadge,
    theme_system_btn: gtk4::Button,
    theme_dark_btn: gtk4::Button,
    theme_light_btn: gtk4::Button,
    cfg_path_lbl: gtk4::Label,
    status_badge: StatusBadge,
    status_msg_lbl: gtk4::Label,
    reset_btn: gtk4::Button,
    discard_btn: gtk4::Button,
    save_btn: gtk4::Button,
    syncing: Cell<bool>,
    state: RefCell<MutableSettingsState>,
    callbacks: SettingsPageCallbacks,
}

#[derive(Clone)]
pub struct SettingsPage {
    root: gtk4::Box,
    inner: Rc<SettingsInner>,
}

impl SettingsPage {
    pub fn new(
        startup_report: ConfigLoadReport,
        disk_saved_config: AppConfig,
        live_config: AppConfig,
        config_path_display: String,
        resolved_theme: ResolvedTheme,
        callbacks: SettingsPageCallbacks,
    ) -> Self {
        let (disk_saved, _) = disk_saved_config.sanitized();
        let (draft, _) = live_config.sanitized();

        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        root.set_margin_top(14);
        root.set_margin_bottom(14);
        root.set_margin_start(24);
        root.set_margin_end(24);
        root.set_hexpand(true);
        root.set_vexpand(true);

        let header = PageHeader::new_simple(
            "Settings",
            "Application preferences, live refresh intervals, theme mode, and BANYUX Control Center metadata",
        );
        root.append(header.widget());

        // Conditional Startup Recovery / Validation Notice Banner (capped to 2 lines so height stays <= 720px)
        let notice_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        notice_box.add_css_class("sc-warning-box");
        let notice_lbl = gtk4::Label::new(None);
        notice_lbl.add_css_class("sc-warning-text");
        notice_lbl.set_halign(gtk4::Align::Fill);
        notice_lbl.set_xalign(0.0);
        notice_lbl.set_wrap(true);
        notice_lbl.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
        notice_box.append(&notice_lbl);
        root.append(&notice_box);

        // Two-Column Workspace
        let workspace = gtk4::Box::new(gtk4::Orientation::Horizontal, 14);
        workspace.set_hexpand(true);
        workspace.set_vexpand(false);

        // Left Column: Live Monitoring Refresh Intervals
        let left_card = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
        left_card.add_css_class("surface-card");
        left_card.add_css_class("st-card");
        left_card.set_hexpand(true);
        left_card.set_valign(gtk4::Align::Start);

        let iv_hdr = gtk4::Label::new(Some("LIVE MONITORING REFRESH INTERVALS"));
        iv_hdr.add_css_class("inspector-section-label");
        iv_hdr.set_halign(gtk4::Align::Start);
        left_card.append(&iv_hdr);

        let iv_sub = gtk4::Label::new(Some(
            "Applies to active page-scoped timers without restarting. Inactive pages always use 0% CPU.",
        ));
        iv_sub.add_css_class("body-sm-muted");
        iv_sub.set_halign(gtk4::Align::Fill);
        iv_sub.set_xalign(0.0);
        iv_sub.set_wrap(true);
        left_card.append(&iv_sub);

        let (dash_box, dash_row) = build_general_interval_row(
            "Dashboard",
            "CPU, RAM, root (/), network throughput & advisories • Default 4s (2s–30s)",
            &[2, 4, 10, 15],
            false,
        );
        let (dh_box, dh_row) = build_general_interval_row(
            "Device Health",
            "Processor thermals, memory/swap & storage health • Default 4s (2s–30s)",
            &[2, 4, 10, 15],
            false,
        );
        let (tm_box, tm_row) = build_general_interval_row(
            "Task Manager",
            "Off-thread /proc process list & CPU% deltas • Default 5s (2s–30s)",
            &[2, 5, 10, 15],
            false,
        );
        let (nm_box, nm_1s_btn, nm_2s_btn, nm_5s_btn) = build_network_interval_row();

        left_card.append(&dash_box);
        left_card.append(&dh_box);
        left_card.append(&tm_box);
        left_card.append(&nm_box);

        let ev_note_box = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
        ev_note_box.add_css_class("sm-cmd-box");
        let ev_note_lbl = gtk4::Label::new(Some(
            "Event-driven modules: Storage Analyzer, Startup Manager, System Care, and Backup & Recovery run strictly on demand with zero background polling timers.",
        ));
        ev_note_lbl.add_css_class("mono-xs-muted");
        ev_note_lbl.set_halign(gtk4::Align::Fill);
        ev_note_lbl.set_xalign(0.0);
        ev_note_lbl.set_wrap(true);
        ev_note_box.append(&ev_note_lbl);
        left_card.append(&ev_note_box);

        // Right Column: Theme Card + About & Storage Card
        let right_col = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        right_col.set_size_request(380, -1);
        right_col.set_hexpand(false);
        right_col.set_valign(gtk4::Align::Start);

        // Card R1: Appearance & Theme
        let theme_card = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        theme_card.add_css_class("surface-card");
        theme_card.add_css_class("st-card");

        let theme_top = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        let theme_hdr = gtk4::Label::new(Some("APPEARANCE & THEME"));
        theme_hdr.add_css_class("inspector-section-label");
        theme_hdr.set_hexpand(true);
        theme_hdr.set_halign(gtk4::Align::Start);
        let theme_active_badge = StatusBadge::new(
            BadgeTone::Info,
            true,
            &format!("Active: {}", resolved_theme.label()),
        );
        theme_top.append(&theme_hdr);
        theme_top.append(theme_active_badge.widget());
        theme_card.append(&theme_top);

        let theme_system_btn = build_theme_option_button(ThemePreference::System);
        let theme_dark_btn = build_theme_option_button(ThemePreference::Dark);
        let theme_light_btn = build_theme_option_button(ThemePreference::Light);
        theme_card.append(&theme_system_btn);
        theme_card.append(&theme_dark_btn);
        theme_card.append(&theme_light_btn);
        right_col.append(&theme_card);

        // Card R2: Application Metadata & Config File
        let about_card = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        about_card.add_css_class("surface-card");
        about_card.add_css_class("st-card");

        let about_hdr = gtk4::Label::new(Some("APPLICATION & CONFIGURATION"));
        about_hdr.add_css_class("inspector-section-label");
        about_hdr.set_halign(gtk4::Align::Start);
        about_card.append(&about_hdr);

        about_card
            .append(&make_kv_row("Application", &format!("{APP_NAME} v{APP_VERSION}"), false).0);
        about_card.append(&make_kv_row("App ID", APP_ID, false).0);
        about_card.append(
            &make_kv_row(
                "Developer",
                &format!("{DEVELOPER} ({DEVELOPER_DOMAIN})"),
                false,
            )
            .0,
        );
        about_card.append(
            &make_kv_row(
                "Contacts",
                &format!("{SUPPORT_CONTACT} • {SECURITY_CONTACT}"),
                false,
            )
            .0,
        );
        about_card.append(&make_kv_row("License", "GPL-3.0-or-later", false).0);
        let clean_path_disp = sanitize_display_text(&config_path_display);
        let (cfg_row, cfg_path_lbl) = make_kv_row("Config File", &clean_path_disp, true);
        cfg_path_lbl.set_tooltip_text(Some(&clean_path_disp));
        about_card.append(&cfg_row);
        right_col.append(&about_card);

        workspace.append(&left_card);
        workspace.append(&right_col);
        root.append(&workspace);

        // Bottom Action & Feedback Bar
        let action_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        action_bar.add_css_class("surface-card");
        action_bar.add_css_class("st-action-bar");
        action_bar.set_hexpand(true);

        let status_badge = StatusBadge::new(BadgeTone::Success, true, "Saved");
        let status_msg_lbl = gtk4::Label::new(None);
        status_msg_lbl.add_css_class("mono-xs-muted");
        status_msg_lbl.set_hexpand(true);
        status_msg_lbl.set_halign(gtk4::Align::Fill);
        status_msg_lbl.set_xalign(0.0);
        status_msg_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);

        let reset_btn = gtk4::Button::with_label("Reset to Defaults");
        reset_btn.add_css_class("btn-secondary");

        let discard_btn = gtk4::Button::with_label("Discard Changes");
        discard_btn.add_css_class("btn-secondary");

        let save_btn = gtk4::Button::with_label("Save & Apply");
        save_btn.add_css_class("btn-primary");

        action_bar.append(status_badge.widget());
        action_bar.append(&status_msg_lbl);
        action_bar.append(&reset_btn);
        action_bar.append(&discard_btn);
        action_bar.append(&save_btn);
        root.append(&action_bar);

        let startup_warnings: Vec<String> = startup_report
            .warnings
            .iter()
            .map(|w| sanitize_display_text(w))
            .collect();
        let initial_dirty = draft != disk_saved;
        let (init_tone, init_badge, init_msg) = if matches!(
            startup_report.status,
            ConfigLoadStatus::LoadedWithWarnings | ConfigLoadStatus::RecoveredDefaults
        ) {
            (
                BadgeTone::Warning,
                "Recovery Notice".to_string(),
                "Recovered safe defaults for invalid settings; click Save & Apply to persist clean config."
                    .to_string(),
            )
        } else if initial_dirty {
            (
                BadgeTone::Info,
                "Unsaved".to_string(),
                "Live session interval differs from saved configuration; click Save & Apply to persist."
                    .to_string(),
            )
        } else {
            (
                BadgeTone::Success,
                "Saved".to_string(),
                format!("Preferences synced with {clean_path_disp}"),
            )
        };

        let inner = Rc::new(SettingsInner {
            notice_box,
            notice_lbl,
            dash_row,
            dh_row,
            tm_row,
            nm_1s_btn,
            nm_2s_btn,
            nm_5s_btn,
            theme_active_badge,
            theme_system_btn,
            theme_dark_btn,
            theme_light_btn,
            cfg_path_lbl,
            status_badge,
            status_msg_lbl,
            reset_btn,
            discard_btn,
            save_btn,
            syncing: Cell::new(false),
            state: RefCell::new(MutableSettingsState {
                disk_saved,
                draft,
                preserve_existing_on_next_save: startup_report.preserve_existing_on_next_save,
                startup_warnings,
                resolved_theme,
                status_tone: init_tone,
                status_badge_txt: init_badge,
                status_msg_txt: init_msg,
                has_save_error: false,
            }),
            callbacks,
        });

        wire_settings_controls(&inner);
        refresh_settings_ui(&inner);

        Self { root, inner }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn draft_config(&self) -> AppConfig {
        self.inner.state.borrow().draft.clone()
    }

    pub fn saved_config(&self) -> AppConfig {
        self.inner.state.borrow().disk_saved.clone()
    }

    pub fn is_dirty(&self) -> bool {
        let st = self.inner.state.borrow();
        st.draft != st.disk_saved
    }

    pub fn is_save_enabled(&self) -> bool {
        self.inner.save_btn.is_sensitive()
    }

    pub fn is_discard_enabled(&self) -> bool {
        self.inner.discard_btn.is_sensitive()
    }

    pub fn is_startup_notice_visible(&self) -> bool {
        self.inner.notice_box.is_visible()
    }

    pub fn startup_notice_text(&self) -> String {
        self.inner.notice_lbl.text().to_string()
    }

    pub fn status_badge_text(&self) -> String {
        self.inner.state.borrow().status_badge_txt.clone()
    }

    pub fn status_message_text(&self) -> String {
        self.inner.state.borrow().status_msg_txt.clone()
    }

    pub fn status_message_tooltip_for_test(&self) -> Option<String> {
        self.inner
            .status_msg_lbl
            .tooltip_text()
            .map(|g| g.to_string())
    }

    pub fn config_path_text(&self) -> String {
        self.inner.cfg_path_lbl.text().to_string()
    }

    pub fn sync_external_network_interval(&self, secs: u32) {
        let clamped = normalize_network_interval_secs(secs);
        {
            let mut st = self.inner.state.borrow_mut();
            if st.draft.refresh.network_monitor_secs == clamped {
                return;
            }
            st.draft.refresh.network_monitor_secs = clamped;
            mark_draft_changed(&mut st);
        }
        refresh_settings_ui(&self.inner);
    }

    pub fn sync_applied_config(&self, applied: &AppConfig, resolved_theme: ResolvedTheme) {
        let (clean, _) = applied.sanitized();
        {
            let mut st = self.inner.state.borrow_mut();
            st.draft = clean.clone();
            st.resolved_theme = resolved_theme;
            mark_draft_changed(&mut st);
        }
        refresh_settings_ui(&self.inner);
    }

    pub fn sync_resolved_theme_badge(&self, resolved: ResolvedTheme) {
        {
            let mut st = self.inner.state.borrow_mut();
            st.resolved_theme = resolved;
        }
        self.inner
            .theme_active_badge
            .set_state(BadgeTone::Info, &format!("Active: {}", resolved.label()));
    }

    pub fn set_dashboard_interval_for_test(&self, secs: u32) {
        update_general_field(&self.inner, "dashboard", secs);
    }

    pub fn set_device_health_interval_for_test(&self, secs: u32) {
        update_general_field(&self.inner, "device_health", secs);
    }

    pub fn set_task_manager_interval_for_test(&self, secs: u32) {
        update_general_field(&self.inner, "task_manager", secs);
    }

    pub fn set_network_interval_for_test(&self, secs: u32) {
        update_network_field(&self.inner, secs);
    }

    pub fn select_theme_for_test(&self, pref: ThemePreference) {
        select_theme_action(&self.inner, pref);
    }

    pub fn trigger_save_for_test(&self) {
        save_and_apply_action(&self.inner);
    }

    pub fn trigger_discard_for_test(&self) {
        discard_changes_action(&self.inner);
    }

    pub fn trigger_reset_defaults_for_test(&self) {
        reset_defaults_action(&self.inner);
    }
}

fn mark_draft_changed(st: &mut MutableSettingsState) {
    st.has_save_error = false;
    if st.draft != st.disk_saved {
        st.status_tone = BadgeTone::Info;
        st.status_badge_txt = "Unsaved".to_string();
        st.status_msg_txt =
            "Unsaved changes — click Save & Apply to apply intervals and persist to disk."
                .to_string();
    } else if st.preserve_existing_on_next_save || !st.startup_warnings.is_empty() {
        st.status_tone = BadgeTone::Warning;
        st.status_badge_txt = "Recovery Notice".to_string();
        st.status_msg_txt = if st.preserve_existing_on_next_save {
            "Click Save & Apply to write a clean configuration (previous file backed up to .bak)."
                .to_string()
        } else {
            "Recovered safe defaults; click Save & Apply to write a clean configuration."
                .to_string()
        };
    } else {
        st.status_tone = BadgeTone::Success;
        st.status_badge_txt = "Saved".to_string();
        st.status_msg_txt = "All settings match saved configuration.".to_string();
    }
}

fn update_general_field(inner: &SettingsInner, which: &str, raw_secs: u32) {
    let clamped = normalize_general_interval_secs(raw_secs);
    {
        let mut st = inner.state.borrow_mut();
        match which {
            "dashboard" => st.draft.refresh.dashboard_secs = clamped,
            "device_health" => st.draft.refresh.device_health_secs = clamped,
            "task_manager" => st.draft.refresh.task_manager_secs = clamped,
            _ => {}
        }
        mark_draft_changed(&mut st);
    }
    refresh_settings_ui(inner);
}

fn step_general_field(inner: &SettingsInner, which: &str, delta: i32) {
    let next = {
        let st = inner.state.borrow();
        let cur = match which {
            "dashboard" => st.draft.refresh.dashboard_secs,
            "device_health" => st.draft.refresh.device_health_secs,
            _ => st.draft.refresh.task_manager_secs,
        };
        let signed = (cur as i32).saturating_add(delta);
        signed.clamp(MIN_POLL_INTERVAL_SECS as i32, MAX_POLL_INTERVAL_SECS as i32) as u32
    };
    update_general_field(inner, which, next);
}

fn update_network_field(inner: &SettingsInner, raw_secs: u32) {
    let clamped = normalize_network_interval_secs(raw_secs);
    {
        let mut st = inner.state.borrow_mut();
        st.draft.refresh.network_monitor_secs = clamped;
        mark_draft_changed(&mut st);
    }
    refresh_settings_ui(inner);
}

fn select_theme_action(inner: &SettingsInner, pref: ThemePreference) {
    {
        let mut st = inner.state.borrow_mut();
        st.draft.theme = pref;
        mark_draft_changed(&mut st);
    }
    // Drop RefCell borrow BEFORE invoking callback so theme listeners never hit BorrowMutError!
    let resolved = (inner.callbacks.on_preview_theme)(pref);
    {
        let mut st = inner.state.borrow_mut();
        st.resolved_theme = resolved;
    }
    refresh_settings_ui(inner);
}

fn save_and_apply_action(inner: &SettingsInner) {
    let (candidate, preserve_bak) = {
        let st = inner.state.borrow();
        (st.draft.clone(), st.preserve_existing_on_next_save)
    };
    let (validated, _) = candidate.sanitized();

    let res = (inner.callbacks.on_apply_and_save)(validated.clone(), preserve_bak);
    match res {
        Ok(saved_path) => {
            let clean_disp = sanitize_display_text(&saved_path.display().to_string());
            inner.cfg_path_lbl.set_text(&clean_disp);
            inner.cfg_path_lbl.set_tooltip_text(Some(&clean_disp));
            let mut st = inner.state.borrow_mut();
            st.disk_saved = validated.clone();
            st.draft = validated;
            st.preserve_existing_on_next_save = false;
            st.startup_warnings.clear();
            st.has_save_error = false;
            st.status_tone = BadgeTone::Success;
            st.status_badge_txt = "Saved".to_string();
            st.status_msg_txt = format!("Settings applied and saved to {clean_disp}");
        }
        Err(err) => {
            let clean_err = sanitize_display_text(&err);
            let mut st = inner.state.borrow_mut();
            st.has_save_error = true;
            st.status_tone = BadgeTone::Danger;
            st.status_badge_txt = "Save Error".to_string();
            st.status_msg_txt = clean_err;
        }
    }
    refresh_settings_ui(inner);
}

fn discard_changes_action(inner: &SettingsInner) {
    let saved_copy = {
        let mut st = inner.state.borrow_mut();
        let s = st.disk_saved.clone();
        st.draft = s.clone();
        mark_draft_changed(&mut st);
        s
    };
    let resolved = (inner.callbacks.on_preview_theme)(saved_copy.theme);
    (inner.callbacks.on_discard_to_saved)(saved_copy);
    {
        let mut st = inner.state.borrow_mut();
        st.resolved_theme = resolved;
    }
    refresh_settings_ui(inner);
}

fn reset_defaults_action(inner: &SettingsInner) {
    let defaults = AppConfig::default();
    let preserve_bak = inner.state.borrow().preserve_existing_on_next_save;

    // Persist and apply atomically FIRST so a failed save never mutates live theme or wipes user's draft!
    let res = (inner.callbacks.on_apply_and_save)(defaults.clone(), preserve_bak);
    match res {
        Ok(saved_path) => {
            let resolved = (inner.callbacks.on_preview_theme)(defaults.theme);
            let clean_disp = sanitize_display_text(&saved_path.display().to_string());
            inner.cfg_path_lbl.set_text(&clean_disp);
            inner.cfg_path_lbl.set_tooltip_text(Some(&clean_disp));
            let mut st = inner.state.borrow_mut();
            st.disk_saved = defaults.clone();
            st.draft = defaults;
            st.resolved_theme = resolved;
            st.preserve_existing_on_next_save = false;
            st.startup_warnings.clear();
            st.has_save_error = false;
            st.status_tone = BadgeTone::Success;
            st.status_badge_txt = "Defaults Restored".to_string();
            st.status_msg_txt = format!("Default preferences restored and saved to {clean_disp}");
        }
        Err(err) => {
            let clean_err = sanitize_display_text(&err);
            let mut st = inner.state.borrow_mut();
            st.has_save_error = true;
            st.status_tone = BadgeTone::Danger;
            st.status_badge_txt = "Save Error".to_string();
            st.status_msg_txt = clean_err;
        }
    }
    refresh_settings_ui(inner);
}

fn refresh_settings_ui(inner: &SettingsInner) {
    inner.syncing.set(true);
    let (draft, saved, preserve_bak, has_err, warnings, resolved, tone, btxt, mtxt) = {
        let st = inner.state.borrow();
        (
            st.draft.clone(),
            st.disk_saved.clone(),
            st.preserve_existing_on_next_save,
            st.has_save_error,
            st.startup_warnings.clone(),
            st.resolved_theme,
            st.status_tone,
            st.status_badge_txt.clone(),
            st.status_msg_txt.clone(),
        )
    };

    if warnings.is_empty() {
        inner.notice_box.set_visible(false);
    } else {
        let mut msg = String::from("Configuration notice: ");
        let shown: Vec<&str> = warnings.iter().take(2).map(String::as_str).collect();
        msg.push_str(&shown.join(" • "));
        if warnings.len() > 2 {
            msg.push_str(&format!(" (+{} more)", warnings.len() - 2));
        }
        if preserve_bak {
            msg.push_str(" — Saving preserves the previous file as settings.conf.bak.");
        }
        inner.notice_lbl.set_text(&msg);
        inner.notice_box.set_visible(true);
    }

    sync_general_row(&inner.dash_row, draft.refresh.dashboard_secs);
    sync_general_row(&inner.dh_row, draft.refresh.device_health_secs);
    sync_general_row(&inner.tm_row, draft.refresh.task_manager_secs);

    set_active_cls(&inner.nm_1s_btn, draft.refresh.network_monitor_secs == 1);
    set_active_cls(&inner.nm_2s_btn, draft.refresh.network_monitor_secs == 2);
    set_active_cls(&inner.nm_5s_btn, draft.refresh.network_monitor_secs == 5);

    inner
        .theme_active_badge
        .set_state(BadgeTone::Info, &format!("Active: {}", resolved.label()));
    set_active_cls(
        &inner.theme_system_btn,
        draft.theme == ThemePreference::System,
    );
    set_active_cls(&inner.theme_dark_btn, draft.theme == ThemePreference::Dark);
    set_active_cls(
        &inner.theme_light_btn,
        draft.theme == ThemePreference::Light,
    );

    inner.status_badge.set_state(tone, &btxt);
    inner.status_msg_lbl.set_text(&mtxt);
    inner
        .status_msg_lbl
        .set_tooltip_text((!mtxt.is_empty()).then_some(mtxt.as_str()));

    let dirty = draft != saved;
    let defaults = AppConfig::default();
    inner
        .save_btn
        .set_sensitive(dirty || preserve_bak || !warnings.is_empty() || has_err);
    inner.discard_btn.set_sensitive(dirty);
    inner.reset_btn.set_sensitive(
        draft != defaults || saved != defaults || preserve_bak || !warnings.is_empty(),
    );

    inner.syncing.set(false);
}

fn sync_general_row(row: &GeneralIntervalRow, val: u32) {
    row.val_lbl.set_text(&format!("{val}s"));
    row.dec_btn.set_sensitive(val > MIN_POLL_INTERVAL_SECS);
    row.inc_btn.set_sensitive(val < MAX_POLL_INTERVAL_SECS);
    for (p_secs, btn) in &row.presets {
        set_active_cls(btn, *p_secs == val);
    }
}

fn set_active_cls(btn: &gtk4::Button, active: bool) {
    if active {
        btn.add_css_class("active");
    } else {
        btn.remove_css_class("active");
    }
}

fn wire_settings_controls(inner: &Rc<SettingsInner>) {
    wire_general_row(inner, &inner.dash_row, "dashboard");
    wire_general_row(inner, &inner.dh_row, "device_health");
    wire_general_row(inner, &inner.tm_row, "task_manager");

    for (secs, btn) in [
        (1u32, &inner.nm_1s_btn),
        (2u32, &inner.nm_2s_btn),
        (5u32, &inner.nm_5s_btn),
    ] {
        let wk = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            let Some(rc) = wk.upgrade() else {
                return;
            };
            if rc.syncing.get() {
                return;
            }
            update_network_field(&rc, secs);
        });
    }

    for (pref, btn) in [
        (ThemePreference::System, &inner.theme_system_btn),
        (ThemePreference::Dark, &inner.theme_dark_btn),
        (ThemePreference::Light, &inner.theme_light_btn),
    ] {
        let wk = Rc::downgrade(inner);
        btn.connect_clicked(move |_| {
            let Some(rc) = wk.upgrade() else {
                return;
            };
            if rc.syncing.get() {
                return;
            }
            select_theme_action(&rc, pref);
        });
    }

    {
        let wk = Rc::downgrade(inner);
        inner.save_btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    save_and_apply_action(&rc);
                }
            }
        });
    }
    {
        let wk = Rc::downgrade(inner);
        inner.discard_btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    discard_changes_action(&rc);
                }
            }
        });
    }
    {
        let wk = Rc::downgrade(inner);
        inner.reset_btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    reset_defaults_action(&rc);
                }
            }
        });
    }
}

fn wire_general_row(inner: &Rc<SettingsInner>, row: &GeneralIntervalRow, which: &'static str) {
    {
        let wk = Rc::downgrade(inner);
        row.dec_btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    step_general_field(&rc, which, -1);
                }
            }
        });
    }
    {
        let wk = Rc::downgrade(inner);
        row.inc_btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    step_general_field(&rc, which, 1);
                }
            }
        });
    }
    for (p_secs, btn) in &row.presets {
        let wk = Rc::downgrade(inner);
        let secs = *p_secs;
        btn.connect_clicked(move |_| {
            if let Some(rc) = wk.upgrade() {
                if !rc.syncing.get() {
                    update_general_field(&rc, which, secs);
                }
            }
        });
    }
}

fn build_general_interval_row(
    title: &str,
    subtitle: &str,
    presets_secs: &[u32],
    is_last: bool,
) -> (gtk4::Box, GeneralIntervalRow) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    row.add_css_class(if is_last {
        "st-interval-row-last"
    } else {
        "st-interval-row"
    });
    row.set_hexpand(true);

    let meta = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    meta.set_hexpand(true);
    meta.set_valign(gtk4::Align::Center);
    let t = gtk4::Label::new(Some(title));
    t.add_css_class("title-sm");
    t.set_halign(gtk4::Align::Start);
    let s = gtk4::Label::new(Some(subtitle));
    s.add_css_class("mono-xs-muted");
    s.set_halign(gtk4::Align::Fill);
    s.set_xalign(0.0);
    s.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    meta.append(&t);
    meta.append(&s);

    let ctrls = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
    ctrls.set_valign(gtk4::Align::Center);

    let mut presets = Vec::with_capacity(presets_secs.len());
    for &p in presets_secs {
        let b = gtk4::Button::with_label(&format!("{p}s"));
        b.add_css_class("sm-filter-pill");
        ctrls.append(&b);
        presets.push((p, b));
    }

    let step_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 4);
    step_box.set_margin_start(4);
    let dec_btn = gtk4::Button::with_label("−");
    dec_btn.add_css_class("st-step-btn");
    let val_lbl = gtk4::Label::new(Some("4s"));
    val_lbl.add_css_class("st-val-pill");
    val_lbl.add_css_class("tabular-nums");
    val_lbl.set_xalign(0.5);
    let inc_btn = gtk4::Button::with_label("+");
    inc_btn.add_css_class("st-step-btn");

    step_box.append(&dec_btn);
    step_box.append(&val_lbl);
    step_box.append(&inc_btn);
    ctrls.append(&step_box);

    row.append(&meta);
    row.append(&ctrls);

    (
        row,
        GeneralIntervalRow {
            dec_btn,
            val_lbl,
            inc_btn,
            presets,
        },
    )
}

fn build_network_interval_row() -> (gtk4::Box, gtk4::Button, gtk4::Button, gtk4::Button) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    row.add_css_class("st-interval-row-last");
    row.set_hexpand(true);

    let meta = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    meta.set_hexpand(true);
    meta.set_valign(gtk4::Align::Center);
    let t = gtk4::Label::new(Some("Network Monitor"));
    t.add_css_class("title-sm");
    t.set_halign(gtk4::Align::Start);
    let s = gtk4::Label::new(Some(
        "Live interface RX/TX rolling chart & link state • Default 2s (synced with page selector)",
    ));
    s.add_css_class("mono-xs-muted");
    s.set_halign(gtk4::Align::Fill);
    s.set_xalign(0.0);
    s.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    meta.append(&t);
    meta.append(&s);

    let seg = gtk4::Box::new(gtk4::Orientation::Horizontal, 2);
    seg.add_css_class("tm-scope-bar");
    seg.set_valign(gtk4::Align::Center);
    let b1 = gtk4::Button::with_label("1s");
    b1.add_css_class("tm-scope-tab");
    let b2 = gtk4::Button::with_label("2s");
    b2.add_css_class("tm-scope-tab");
    let b5 = gtk4::Button::with_label("5s");
    b5.add_css_class("tm-scope-tab");
    seg.append(&b1);
    seg.append(&b2);
    seg.append(&b5);

    row.append(&meta);
    row.append(&seg);
    (row, b1, b2, b5)
}

fn build_theme_option_button(pref: ThemePreference) -> gtk4::Button {
    let btn = gtk4::Button::new();
    btn.add_css_class("st-theme-btn");
    btn.set_hexpand(true);

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 1);
    let t = gtk4::Label::new(Some(pref.label()));
    t.add_css_class("title-sm");
    t.set_halign(gtk4::Align::Start);
    let d = gtk4::Label::new(Some(pref.description()));
    d.add_css_class("mono-xs-muted");
    d.set_halign(gtk4::Align::Fill);
    d.set_xalign(0.0);
    d.set_ellipsize(gtk4::pango::EllipsizeMode::End);
    vbox.append(&t);
    vbox.append(&d);
    btn.set_child(Some(&vbox));
    btn
}

fn make_kv_row(key: &str, value: &str, is_path: bool) -> (gtk4::Box, gtk4::Label) {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    row.add_css_class("sm-detail-row");

    let k = gtk4::Label::new(Some(key));
    k.add_css_class("body-sm-muted");
    k.set_halign(gtk4::Align::Start);

    let v = gtk4::Label::new(Some(value));
    v.add_css_class("mono-xs-muted");
    v.set_hexpand(true);
    v.set_halign(gtk4::Align::Fill);
    v.set_xalign(1.0);
    v.set_ellipsize(if is_path {
        gtk4::pango::EllipsizeMode::Middle
    } else {
        gtk4::pango::EllipsizeMode::End
    });

    row.append(&k);
    row.append(&v);
    (row, v)
}
