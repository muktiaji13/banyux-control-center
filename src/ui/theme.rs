// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::config::ThemePreference;
use crate::ui::icons::apply_resolved_theme_to_icons;
use crate::ui::load_css_provider;
use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedTheme {
    Dark,
    Light,
}

impl ResolvedTheme {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

pub fn load_light_css_provider() -> gtk4::CssProvider {
    let provider = gtk4::CssProvider::new();
    #[allow(deprecated)]
    provider.load_from_data(include_str!("../../resources/style_light.css"));
    provider
}

fn theme_name_indicates_dark(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.ends_with("-dark")
        || lower.ends_with(":dark")
        || lower.contains("-dark-")
        || lower == "dark"
}

pub fn resolve_theme_from_system_values(
    color_scheme: Option<&str>,
    gtk_theme: Option<&str>,
    env_gtk_theme: Option<&str>,
) -> ResolvedTheme {
    resolve_theme_from_system_values_with_hint(color_scheme, gtk_theme, env_gtk_theme, None)
}

pub fn resolve_theme_from_system_values_with_hint(
    color_scheme: Option<&str>,
    gtk_theme: Option<&str>,
    env_gtk_theme: Option<&str>,
    gtk_prefers_dark: Option<bool>,
) -> ResolvedTheme {
    if let Some(env_t) = env_gtk_theme {
        let trimmed = env_t.trim();
        if !trimmed.is_empty() {
            if theme_name_indicates_dark(trimmed) {
                return ResolvedTheme::Dark;
            }
            if trimmed.to_ascii_lowercase().ends_with(":light") {
                return ResolvedTheme::Light;
            }
        }
    }

    match color_scheme.map(|s| s.trim()) {
        Some("prefer-dark") => ResolvedTheme::Dark,
        Some("prefer-light") => ResolvedTheme::Light,
        Some(_) => {
            if gtk_theme.map(theme_name_indicates_dark).unwrap_or(false)
                || gtk_prefers_dark == Some(true)
            {
                ResolvedTheme::Dark
            } else {
                ResolvedTheme::Light
            }
        }
        None => {
            if let Some(gt) = gtk_theme {
                if theme_name_indicates_dark(gt) {
                    return ResolvedTheme::Dark;
                }
            }
            if let Some(pref_dark) = gtk_prefers_dark {
                return if pref_dark {
                    ResolvedTheme::Dark
                } else {
                    ResolvedTheme::Light
                };
            }
            // Fallback to signature BANYUX Dark when no desktop color-scheme schema exists
            ResolvedTheme::Dark
        }
    }
}

fn capture_initial_gtk_dark_hint() -> Option<bool> {
    let gtk_settings = gtk4::Settings::default()?;
    if let Some(pspec) = gtk_settings.find_property("gtk-interface-color-scheme") {
        if let Some(enum_class) = glib::EnumClass::with_type(pspec.value_type()) {
            let cur_val = gtk_settings.property_value("gtk-interface-color-scheme");
            if let Ok(raw_int) = cur_val.get::<i32>() {
                if let Some(eval) = enum_class.value(raw_int) {
                    if eval.nick() == "dark" {
                        return Some(true);
                    }
                    if eval.nick() == "light" {
                        return Some(false);
                    }
                }
            }
        }
    }
    if gtk_settings.is_gtk_application_prefer_dark_theme() {
        return Some(true);
    }
    if let Some(theme_name) = gtk_settings.gtk_theme_name() {
        if theme_name_indicates_dark(theme_name.as_str()) {
            return Some(true);
        }
    }
    None
}

fn ensure_initial_gtk_dark_hint_captured() -> Option<bool> {
    INITIAL_GTK_DARK_HINT.with(|cell| {
        if let Some(cached) = cell.get() {
            cached
        } else {
            let probed = capture_initial_gtk_dark_hint();
            cell.set(Some(probed));
            probed
        }
    })
}

fn lookup_desktop_interface_settings() -> Option<(gio::Settings, bool, bool)> {
    let source = gio::SettingsSchemaSource::default()?;
    let schema = source.lookup("org.gnome.desktop.interface", true)?;
    let has_cs = schema.has_key("color-scheme");
    let has_gt = schema.has_key("gtk-theme");
    if !has_cs && !has_gt {
        return None;
    }
    let settings = gio::Settings::new_full(&schema, None::<&gio::SettingsBackend>, None);
    Some((settings, has_cs, has_gt))
}

pub fn resolve_theme_preference(pref: ThemePreference) -> ResolvedTheme {
    match pref {
        ThemePreference::Dark => ResolvedTheme::Dark,
        ThemePreference::Light => ResolvedTheme::Light,
        ThemePreference::System => {
            let env_gt = std::env::var("GTK_THEME").ok();
            let initial_dark = ensure_initial_gtk_dark_hint_captured();
            if let Some((gset, has_cs, has_gt)) = lookup_desktop_interface_settings() {
                let cs = has_cs.then(|| gset.string("color-scheme").to_string());
                let gt = has_gt.then(|| gset.string("gtk-theme").to_string());
                resolve_theme_from_system_values_with_hint(
                    cs.as_deref(),
                    gt.as_deref(),
                    env_gt.as_deref(),
                    initial_dark,
                )
            } else {
                resolve_theme_from_system_values_with_hint(
                    None,
                    None,
                    env_gt.as_deref(),
                    initial_dark,
                )
            }
        }
    }
}

type ThemeListenerFn = Rc<dyn Fn(ResolvedTheme)>;

struct SystemGSettingsWatch {
    settings: gio::Settings,
    handlers: Vec<glib::SignalHandlerId>,
}

struct ThemeRuntimeState {
    base_css_installed: bool,
    light_provider: Option<gtk4::CssProvider>,
    light_css_attached: bool,
    preference: ThemePreference,
    resolved: ResolvedTheme,
    system_watch: Option<SystemGSettingsWatch>,
}

thread_local! {
    static THEME_STATE: RefCell<ThemeRuntimeState> = const {
        RefCell::new(ThemeRuntimeState {
            base_css_installed: false,
            light_provider: None,
            light_css_attached: false,
            preference: ThemePreference::Dark,
            resolved: ResolvedTheme::Dark,
            system_watch: None,
        })
    };
    static THEME_APPLIED_ONCE: Cell<bool> = const { Cell::new(false) };
    static INITIAL_GTK_DARK_HINT: Cell<Option<Option<bool>>> = const { Cell::new(None) };
    static THEME_LISTENERS: RefCell<HashMap<u64, ThemeListenerFn>> =
        RefCell::new(HashMap::new());
}

pub struct ThemeListenerGuard(u64);

impl Drop for ThemeListenerGuard {
    fn drop(&mut self) {
        let became_empty = THEME_LISTENERS.with(|map| {
            let mut m = map.borrow_mut();
            m.remove(&self.0);
            m.is_empty()
        });
        if became_empty {
            disconnect_system_watch();
        }
    }
}

fn disconnect_system_watch() {
    let old = THEME_STATE.with(|st| st.borrow_mut().system_watch.take());
    if let Some(watch) = old {
        for h in watch.handlers {
            watch.settings.disconnect(h);
        }
    }
}

fn ensure_system_watch_synced(pref: ThemePreference) {
    let has_listeners = THEME_LISTENERS.with(|m| !m.borrow().is_empty());
    if pref != ThemePreference::System || !has_listeners {
        disconnect_system_watch();
        return;
    }

    let already_watching = THEME_STATE.with(|st| st.borrow().system_watch.is_some());
    if already_watching {
        return;
    }

    let Some((settings, has_cs, has_gt)) = lookup_desktop_interface_settings() else {
        return;
    };
    let mut handlers = Vec::with_capacity(2);
    if has_cs {
        handlers.push(settings.connect_changed(Some("color-scheme"), |_, _| {
            let cur_pref = current_theme_preference();
            if cur_pref == ThemePreference::System {
                let _ = apply_theme_preference(ThemePreference::System);
            }
        }));
    }
    if has_gt {
        handlers.push(settings.connect_changed(Some("gtk-theme"), |_, _| {
            let cur_pref = current_theme_preference();
            if cur_pref == ThemePreference::System {
                let _ = apply_theme_preference(ThemePreference::System);
            }
        }));
    }

    THEME_STATE.with(|st| {
        st.borrow_mut().system_watch = Some(SystemGSettingsWatch { settings, handlers });
    });
}

pub fn current_theme_preference() -> ThemePreference {
    THEME_STATE.with(|st| st.borrow().preference)
}

pub fn current_resolved_theme() -> ResolvedTheme {
    THEME_STATE.with(|st| st.borrow().resolved)
}

pub fn register_theme_listener(cb: ThemeListenerFn) -> ThemeListenerGuard {
    static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
    THEME_LISTENERS.with(|map| {
        map.borrow_mut().insert(id, cb);
    });
    let pref = current_theme_preference();
    ensure_system_watch_synced(pref);
    ThemeListenerGuard(id)
}

fn apply_gtk_settings_color_scheme(gtk_settings: &gtk4::Settings, is_dark: bool) {
    if let Some(pspec) = gtk_settings.find_property("gtk-interface-color-scheme") {
        if pspec.flags().contains(glib::ParamFlags::WRITABLE) {
            if let Some(enum_class) = glib::EnumClass::with_type(pspec.value_type()) {
                let nick = if is_dark { "dark" } else { "light" };
                if let Some(val) = enum_class.to_value_by_nick(nick) {
                    gtk_settings.set_property_from_value("gtk-interface-color-scheme", &val);
                    return;
                }
            }
        }
    }
    gtk_settings.set_gtk_application_prefer_dark_theme(is_dark);
}

pub fn apply_theme_preference(pref: ThemePreference) -> ResolvedTheme {
    let _ = ensure_initial_gtk_dark_hint_captured();
    let next_resolved = resolve_theme_preference(pref);

    let display_opt = gdk::Display::default();
    let mut resolved_changed = false;

    THEME_STATE.with(|st_cell| {
        let mut st = st_cell.borrow_mut();
        let first_run = !THEME_APPLIED_ONCE.get();
        resolved_changed = first_run || st.resolved != next_resolved;
        st.preference = pref;
        st.resolved = next_resolved;

        if let Some(display) = &display_opt {
            if !st.base_css_installed {
                let base_provider = load_css_provider();
                gtk4::style_context_add_provider_for_display(
                    display,
                    &base_provider,
                    gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
                );
                st.base_css_installed = true;
                resolved_changed = true;
            }

            if resolved_changed {
                if let Some(gtk_settings) = gtk4::Settings::default() {
                    apply_gtk_settings_color_scheme(
                        &gtk_settings,
                        next_resolved == ResolvedTheme::Dark,
                    );
                }

                match next_resolved {
                    ResolvedTheme::Light => {
                        if !st.light_css_attached {
                            let lp = st
                                .light_provider
                                .get_or_insert_with(load_light_css_provider)
                                .clone();
                            gtk4::style_context_add_provider_for_display(
                                display,
                                &lp,
                                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
                            );
                            st.light_css_attached = true;
                        }
                    }
                    ResolvedTheme::Dark => {
                        if st.light_css_attached {
                            if let Some(lp) = &st.light_provider {
                                gtk4::style_context_remove_provider_for_display(display, lp);
                            }
                            st.light_css_attached = false;
                        }
                    }
                }
            }
        }
        THEME_APPLIED_ONCE.set(true);
    });

    ensure_system_watch_synced(pref);

    if resolved_changed {
        apply_resolved_theme_to_icons(next_resolved);
        let listeners: Vec<ThemeListenerFn> =
            THEME_LISTENERS.with(|map| map.borrow().values().cloned().collect());
        for cb in listeners {
            cb(next_resolved);
        }
    }

    next_resolved
}
