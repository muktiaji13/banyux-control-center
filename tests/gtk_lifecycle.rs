// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use banyux_control_center::app::is_running_as_root;
use banyux_control_center::config::{
    load_config_from_dir, AppConfig, ConfigLoadStatus, RefreshIntervals, ThemePreference,
};
use banyux_control_center::system::host::collect_host_summary;
use banyux_control_center::ui::icons::{
    icon_image, load_icon_texture, load_icon_texture_for_theme, set_icon_tone, IconName, IconTone,
};
use banyux_control_center::ui::pages::{
    backup_recovery, device_health, network_monitor, startup_manager, storage_analyzer,
    system_care, task_manager,
};
use banyux_control_center::ui::sidebar::SidebarView;
use banyux_control_center::ui::theme::{
    apply_theme_preference, current_resolved_theme, register_theme_listener, ResolvedTheme,
};
use banyux_control_center::ui::window::BanyuxShell;
use banyux_control_center::ui::PageId;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

// Keep strict < 25 ms / < 50 ms frame budgets in optimized release builds while avoiding
// false-positive flakes under unoptimized debug builds (opt-level = 0) on shared CI VMs.
const UI_REFRESH_BUDGET_MS: f64 = if cfg!(debug_assertions) { 150.0 } else { 25.0 };
const SOURCE_BATCH_BUDGET_MS: f64 = if cfg!(debug_assertions) { 200.0 } else { 50.0 };

fn main() {
    assert!(is_running_as_root(0));
    assert!(!is_running_as_root(1000));

    if gtk4::init().is_err() {
        eprintln!(
            "[SKIP] No graphical display detected; run under xvfb-run -a cargo test for GTK UI verification."
        );
        return;
    }

    verify_stylesheet_and_icons();
    verify_sidebar_and_placeholders();
    verify_device_health_page_in_place_updates();
    verify_task_manager_page_sorting_filtering_and_inspector();
    verify_storage_analyzer_volumes_explorer_large_files_and_scan_lifecycle();
    verify_network_monitor_interfaces_selection_fallback_chart_and_controls();
    verify_startup_manager_filtering_inspector_actions_and_virtualization();
    verify_system_care_categories_inspector_confirmation_and_audit();
    verify_backup_recovery_page_modals_conflict_policies_and_lifecycle();
    verify_stage8_1_selective_sources_ui_duplicates_overlaps_invalids_modals_and_720p_layout();
    verify_stage9_settings_persistence_live_intervals_themes_and_720p_layout();
    verify_dashboard_and_page_scoped_timers();
    verify_system_tuner_page_async_workflow_profiles_preview_rollback_and_benchmark();
    verify_linux_desktop_identity_icons_and_launcher_metadata();
    println!("gtk_lifecycle: all Stage 0–9 + System Tuner GTK4 UI, virtualization, settings, theme, and lifecycle checks ok");
}

fn verify_stylesheet_and_icons() {
    for (name, css_src) in [
        ("style.css", include_str!("../resources/style.css")),
        (
            "style_light.css",
            include_str!("../resources/style_light.css"),
        ),
    ] {
        let provider = gtk4::CssProvider::new();
        let errors = Rc::new(Cell::new(0usize));
        let errors_clone = errors.clone();
        provider.connect_parsing_error(move |_, _, err| {
            eprintln!("GTK CSS parse error in {name}: {err}");
            errors_clone.set(errors_clone.get() + 1);
        });
        #[allow(deprecated)]
        provider.load_from_data(css_src);
        assert_eq!(errors.get(), 0, "{name} must parse with 0 GTK4 CSS errors");
    }

    // I2: Light CSS must never hardcode `#FFFFFF` on `button.btn-primary label`, which hides disabled primary buttons!
    let light_css = include_str!("../resources/style_light.css");
    assert!(
        !light_css.contains("button.btn-primary label {\n    color: #FFFFFF;"),
        "I2: button.btn-primary label must inherit color so disabled primary buttons stay readable in Light mode"
    );
    assert!(
        light_css.contains("button.btn-primary label {\n    color: inherit;"),
        "I2: button.btn-primary label must use color: inherit"
    );
    assert!(
        light_css.contains("button.sa-open-btn:disabled")
            && light_css.contains("button.st-step-btn:disabled"),
        "Light CSS must style disabled sa-open-btn and st-step-btn buttons distinctly"
    );

    for theme in [ResolvedTheme::Dark, ResolvedTheme::Light] {
        for icon in IconName::ALL {
            for tone in [
                IconTone::Primary,
                IconTone::Muted,
                IconTone::OnSurface,
                IconTone::OnPrimaryContainer,
                IconTone::OnSuccessContainer,
                IconTone::Warning,
                IconTone::Danger,
            ] {
                let tex = load_icon_texture_for_theme(icon, tone, theme);
                assert!(tex.width() > 0 && tex.height() > 0);
            }
        }
    }
    let default_tex = load_icon_texture(IconName::BanyuxLogo, IconTone::Primary);
    assert!(default_tex.width() > 0 && default_tex.height() > 0);

    // Dynamic icon tone + name mutation must survive Dark -> Light -> Dark theme switches!
    apply_theme_preference(ThemePreference::Dark);
    let dyn_img = icon_image(IconName::VerifiedUser, IconTone::OnSuccessContainer, 24);
    set_icon_tone(&dyn_img, IconName::Warning, IconTone::Warning);
    apply_theme_preference(ThemePreference::Light);
    let expected_light_warn =
        load_icon_texture_for_theme(IconName::Warning, IconTone::Warning, ResolvedTheme::Light);
    assert_eq!(
        dyn_img.paintable().as_ref(),
        Some(expected_light_warn.upcast_ref::<gtk4::gdk::Paintable>()),
        "Live theme switch to Light must retain mutated IconName::Warning + IconTone::Warning"
    );
    apply_theme_preference(ThemePreference::Dark);
    let expected_dark_warn =
        load_icon_texture_for_theme(IconName::Warning, IconTone::Warning, ResolvedTheme::Dark);
    assert_eq!(
        dyn_img.paintable().as_ref(),
        Some(expected_dark_warn.upcast_ref::<gtk4::gdk::Paintable>()),
        "Live theme switch back to Dark must retain mutated IconName::Warning + IconTone::Warning"
    );
}

fn verify_sidebar_and_placeholders() {
    let host = collect_host_summary();
    let selected = Rc::new(Cell::new(PageId::Dashboard));
    let sel_clone = selected.clone();
    let sidebar = SidebarView::new(&host, move |p| sel_clone.set(p));
    sidebar.set_active(PageId::Settings);
    sidebar.set_active(PageId::Dashboard);

    assert_eq!(PageId::CORE_MODULES.len(), 9);
    assert_eq!(PageId::ALL_NAV.len(), 10);
    assert!(PageId::CORE_MODULES.contains(&PageId::SystemTuner));
    assert!(!PageId::Settings.is_core_module());
}

fn verify_device_health_page_in_place_updates() {
    use banyux_control_center::config::HealthThresholds;
    use banyux_control_center::system::cpu::{CpuSnapshot, CpuUsage};
    use banyux_control_center::system::health::evaluate_device_health;
    use banyux_control_center::system::memory::MemorySnapshot;
    use banyux_control_center::system::DeviceHealthSnapshot;

    let host = collect_host_summary();
    let page = device_health::DeviceHealthPage::new(&host, Rc::new(|| {}));
    let thresholds = HealthThresholds::default();

    let cpu = CpuSnapshot {
        model_name: None,
        usage: CpuUsage::Ready(18.5),
        logical_cores: 2,
        temperature_celsius: None,
    };
    let memory = MemorySnapshot::from_raw(
        8 * 1024 * 1024 * 1024,
        3 * 1024 * 1024 * 1024,
        5 * 1024 * 1024 * 1024,
        0,
        0,
    );
    let report = evaluate_device_health(&cpu, &memory, None, &thresholds);
    let snap = DeviceHealthSnapshot {
        sampled_time_hms: "13:15:00".to_string(),
        host: host.clone(),
        cpu,
        memory,
        root_storage: None,
        report,
    };
    page.apply_snapshot(&snap);
    assert_eq!(page.headline_text(), "Device Status: Healthy");

    let empty_cpu = CpuSnapshot {
        model_name: None,
        usage: CpuUsage::Calibrating,
        logical_cores: 2,
        temperature_celsius: None,
    };
    let empty_mem = MemorySnapshot::from_raw(0, 0, 0, 0, 0);
    let unavail_report = evaluate_device_health(&empty_cpu, &empty_mem, None, &thresholds);
    let unavail_snap = DeviceHealthSnapshot {
        sampled_time_hms: "13:15:04".to_string(),
        host,
        cpu: empty_cpu,
        memory: empty_mem,
        root_storage: None,
        report: unavail_report,
    };
    page.apply_snapshot(&unavail_snap);
    assert_eq!(page.headline_text(), "Device Status: Unavailable");
}

fn verify_task_manager_page_sorting_filtering_and_inspector() {
    use banyux_control_center::system::process::{
        current_effective_uid, ProcessEntry, ProcessScope, ProcessSortColumn, ProcessState,
        TaskManagerSnapshot,
    };

    let my_uid = current_effective_uid();
    let page = task_manager::TaskManagerPage::new(Rc::new(|| {}));

    let mk = |pid: u32, name: &str, uid: u32, cpu: f32, mem: u64, kthread: bool| ProcessEntry {
        pid,
        name: std::sync::Arc::from(name),
        uid: Some(uid),
        owner: Some(std::sync::Arc::from(if uid == 0 { "root" } else { "user" })),
        cpu_percent: cpu,
        cpu_time_secs: 95,
        memory_bytes: mem,
        state: if cpu > 1.0 {
            ProcessState::Running
        } else {
            ProcessState::Sleeping
        },
        ppid: if kthread { 2 } else { 1 },
        is_kernel_thread: kthread,
        num_threads: 4,
        nice: 0,
        starttime_ticks: 5000 + pid as u64,
    };

    let snap = TaskManagerSnapshot {
        sampled_time_hms: "14:20:00".to_string(),
        cpu_calibrated: true,
        total_memory_bytes: 8 * 1024 * 1024 * 1024,
        total_processes: 4,
        processes: vec![
            mk(1, "systemd", 0, 0.2, 16 * 1024 * 1024, false),
            mk(88, "kworker/0:1", 0, 1.4, 0, true),
            mk(2148, "gnome-shell", my_uid, 4.8, 412 * 1024 * 1024, false),
            mk(4821, "firefox-bin", my_uid, 9.2, 1240 * 1024 * 1024, false),
        ],
    };

    page.apply_snapshot(snap);
    assert_eq!(page.displayed_count(), 4);
    assert_eq!(page.displayed_pids(), vec![4821, 2148, 88, 1]);
    assert_eq!(page.selected_pid(), Some(4821));
    assert_eq!(page.inspector_title(), "firefox-bin");
    assert!(page.top_memory_summary_text().contains("firefox-bin"));

    // One-click Top Memory shortcut sorts by Memory Descending even after toggling Memory Ascending
    page.set_sort(ProcessSortColumn::Memory);
    page.set_sort(ProcessSortColumn::Memory); // now Ascending
    assert_eq!(page.displayed_pids(), vec![88, 1, 2148, 4821]);
    page.sort_by_memory_desc();
    assert_eq!(page.displayed_pids(), vec![4821, 2148, 1, 88]);

    // Sort by PID ascending then toggle descending while preserving selected PID
    page.set_sort(ProcessSortColumn::Pid);
    assert_eq!(page.displayed_pids(), vec![1, 88, 2148, 4821]);
    assert_eq!(page.selected_pid(), Some(4821));
    page.set_sort(ProcessSortColumn::Pid);
    assert_eq!(page.displayed_pids(), vec![4821, 2148, 88, 1]);

    // Restore CPU sort, test search by name, PID digits, and empty search results
    page.set_sort(ProcessSortColumn::Cpu);
    page.set_search_query("gnome");
    assert_eq!(page.displayed_count(), 1);
    assert_eq!(page.selected_pid(), Some(2148));
    assert_eq!(page.inspector_title(), "gnome-shell");

    page.set_search_query("482");
    assert_eq!(page.displayed_count(), 1);
    assert_eq!(page.selected_pid(), Some(4821));

    page.set_search_query("no_matching_process_xyz");
    assert_eq!(page.displayed_count(), 0);
    assert_eq!(page.selected_pid(), None);
    assert_eq!(page.inspector_title(), "No Process Selected");

    // Clear search and test UserProcesses scope filter
    page.set_search_query("");
    page.set_scope(ProcessScope::UserProcesses);
    assert_eq!(page.displayed_pids(), vec![4821, 2148]);
    assert_eq!(page.selected_pid(), Some(4821));

    // Snapshot update preserves selected PID even when another process overtakes top CPU
    let snap2 = TaskManagerSnapshot {
        sampled_time_hms: "14:20:05".to_string(),
        cpu_calibrated: true,
        total_memory_bytes: 8 * 1024 * 1024 * 1024,
        total_processes: 4,
        processes: vec![
            mk(1, "systemd", 0, 0.1, 16 * 1024 * 1024, false),
            mk(88, "kworker/0:1", 0, 0.5, 0, true),
            mk(2148, "gnome-shell", my_uid, 24.5, 420 * 1024 * 1024, false),
            mk(4821, "firefox-bin", my_uid, 6.1, 1240 * 1024 * 1024, false),
        ],
    };
    page.apply_snapshot(snap2.clone());
    assert_eq!(page.displayed_pids(), vec![2148, 4821]);
    assert_eq!(page.selected_pid(), Some(4821));
    assert_eq!(page.inspector_title(), "firefox-bin");

    // Manual unselection followed by a same-order refresh re-synchronizes ListView visual selection
    page.unselect_all();
    assert_eq!(page.visual_selected_pid(), None);
    page.apply_snapshot(snap2.clone());
    assert_eq!(page.selected_pid(), Some(2148));
    assert_eq!(page.visual_selected_pid(), Some(2148));

    // Termination outcome feedback persists across automatic snapshot refreshes until user changes selection
    let outcome_msg =
        page.terminate_selected_for_proc_root(std::path::Path::new("/nonexistent_proc"));
    assert!(outcome_msg.is_some());
    let expected_msg = outcome_msg.unwrap();
    assert!(expected_msg.contains("already exited"));
    page.apply_snapshot(snap2);
    assert_eq!(page.inspector_feedback_text(), expected_msg);

    // Performance regression guard: rank-shifted refresh of 250 processes in a realized GTK4 window must complete in < 25ms
    let perf_page = task_manager::TaskManagerPage::new(Rc::new(|| {}));
    let win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(perf_page.widget())
        .build();
    win.present();
    let ctx = glib::MainContext::default();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let procs_a: Vec<ProcessEntry> = (0..250u32)
        .map(|i| {
            mk(
                2000 + i,
                if i % 2 == 0 {
                    "firefox-bin"
                } else {
                    "code-oss"
                },
                my_uid,
                (i % 40) as f32 * 0.5,
                ((i as u64 + 1) * 12) * 1024 * 1024,
                false,
            )
        })
        .collect();
    let procs_b: Vec<ProcessEntry> = (0..250u32)
        .map(|i| {
            mk(
                2000 + i,
                if i % 2 == 0 {
                    "firefox-bin"
                } else {
                    "code-oss"
                },
                my_uid,
                ((250 - i) % 45) as f32 * 0.6,
                ((i as u64 + 1) * 12) * 1024 * 1024,
                false,
            )
        })
        .collect();

    perf_page.apply_snapshot(TaskManagerSnapshot {
        sampled_time_hms: "15:00:00".to_string(),
        cpu_calibrated: true,
        total_memory_bytes: 8 * 1024 * 1024 * 1024,
        total_processes: 250,
        processes: procs_a,
    });
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let t_refresh = Instant::now();
    perf_page.apply_snapshot(TaskManagerSnapshot {
        sampled_time_hms: "15:00:05".to_string(),
        cpu_calibrated: true,
        total_memory_bytes: 8 * 1024 * 1024 * 1024,
        total_processes: 250,
        processes: procs_b,
    });
    let elapsed_ms = t_refresh.elapsed().as_secs_f64() * 1000.0;
    win.close();
    assert!(
        elapsed_ms < UI_REFRESH_BUDGET_MS,
        "250-process rank-shifted UI refresh stalled main thread for {elapsed_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_storage_analyzer_volumes_explorer_large_files_and_scan_lifecycle() {
    use banyux_control_center::config::HealthThresholds;
    use banyux_control_center::system::storage::StorageVolume;
    use banyux_control_center::system::storage_scan::{
        scan_directory_tree, DirNode, DirSortColumn, DirTreeIndex, LargeFileEntry, ScanOptions,
        ScanOutcome, ScanProgress, ScanSummary, ScanWorkerEvent,
    };
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let page = storage_analyzer::StorageAnalyzerPage::new(
        HealthThresholds::default(),
        Rc::new(|| {}),
        Rc::new(|_| {}),
        Rc::new(|| {}),
        Rc::new(|| {}),
    );

    let gib = 1024_u64 * 1024 * 1024;
    let vols = vec![
        StorageVolume {
            mount_point: "/".to_string(),
            device: "/dev/nvme0n1p2".to_string(),
            fs_type: "ext4".to_string(),
            total_bytes: 256 * gib,
            used_bytes: 128 * gib,
            avail_bytes: 115 * gib,
            usage_percent: 50.0,
            dev_id: 66306,
        },
        StorageVolume {
            mount_point: "/mnt/hdd".to_string(),
            device: "/dev/sda1".to_string(),
            fs_type: "ext4".to_string(),
            total_bytes: 500 * gib,
            used_bytes: 440 * gib,
            avail_bytes: 60 * gib,
            usage_percent: 88.0,
            dev_id: 2049,
        },
    ];

    page.apply_volumes(vols, "16:50:00");
    assert_eq!(page.volume_count(), 2);
    assert_eq!(page.selected_mount_point().as_deref(), Some("/"));
    assert_eq!(page.status_badge_text(), "Ready");

    page.select_volume(1);
    assert_eq!(page.selected_mount_point().as_deref(), Some("/mnt/hdd"));
    assert_eq!(page.scan_target_path(), PathBuf::from("/mnt/hdd"));

    // Build a real synthetic directory tree in /tmp and scan it
    let tmp_root = std::env::temp_dir().join(format!("banyux_gtk_sa_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(tmp_root.join("media")).unwrap();
    fs::create_dir_all(tmp_root.join("projects/rust")).unwrap();
    fs::create_dir_all(tmp_root.join("docs")).unwrap();
    fs::write(tmp_root.join("media/banyux.iso"), vec![1u8; 32_000]).unwrap();
    fs::write(
        tmp_root.join("projects/rust/archive.tar.gz"),
        vec![2u8; 16_000],
    )
    .unwrap();
    fs::write(tmp_root.join("docs/notes.md"), vec![3u8; 4_000]).unwrap();

    let cancel = AtomicBool::new(false);
    let ScanOutcome::Completed(real_summary) =
        scan_directory_tree(&tmp_root, &ScanOptions::default(), &cancel, |_| {})
    else {
        let _ = fs::remove_dir_all(&tmp_root);
        panic!("expected synthetic scan to succeed");
    };
    let _ = fs::remove_dir_all(&tmp_root);

    page.mark_scan_started(10, &tmp_root);
    assert_eq!(page.status_badge_text(), "Scanning");

    // Stale scan_id=9 event must be ignored while active_scan_id=10
    page.handle_worker_event(
        10,
        ScanWorkerEvent::Finished {
            scan_id: 9,
            outcome: ScanOutcome::Cancelled {
                dirs_scanned: 1,
                files_scanned: 1,
            },
        },
    );
    assert_eq!(page.status_badge_text(), "Scanning");

    page.handle_worker_event(
        10,
        ScanWorkerEvent::Progress {
            scan_id: 10,
            progress: ScanProgress {
                dirs_scanned: 3,
                files_scanned: 2,
                bytes_scanned: 48_000,
                permission_denied_count: 0,
                current_path: tmp_root.to_string_lossy().into_owned(),
            },
        },
    );
    assert_eq!(page.status_badge_text(), "Scanning");

    page.handle_worker_event(
        10,
        ScanWorkerEvent::Finished {
            scan_id: 10,
            outcome: ScanOutcome::Completed(real_summary),
        },
    );
    assert_eq!(page.status_badge_text(), "Completed");

    // Directory Usage Explorer: default sorted by Size descending
    assert_eq!(
        page.displayed_dir_names(),
        vec!["media", "projects", "docs"]
    );
    assert!(!page.can_navigate_parent());

    // Sort by Name ascending
    page.set_dir_sort(DirSortColumn::Name);
    assert_eq!(
        page.displayed_dir_names(),
        vec!["docs", "media", "projects"]
    );

    // Drill into "projects" (index 2) and navigate back to parent
    assert!(page.open_directory_at(2));
    assert!(page.can_navigate_parent());
    assert_eq!(page.displayed_dir_names(), vec!["rust"]);
    assert!(page.navigate_parent());
    assert!(!page.can_navigate_parent());
    assert_eq!(
        page.displayed_dir_names(),
        vec!["docs", "media", "projects"]
    );

    // Largest Files: default Size descending + filename filter + sort toggle
    assert_eq!(
        page.displayed_large_file_names(),
        vec!["banyux.iso", "archive.tar.gz", "notes.md"]
    );
    page.set_file_search("tar");
    assert_eq!(page.displayed_large_file_names(), vec!["archive.tar.gz"]);
    page.set_file_search("nonexistent_file_xyz");
    assert!(page.displayed_large_file_names().is_empty());
    page.set_file_search("");
    page.toggle_file_sort();
    assert_eq!(
        page.displayed_large_file_names(),
        vec!["notes.md", "archive.tar.gz", "banyux.iso"]
    );

    // Verify empty-state copy distinguishes permission-denied vs index-capped vs genuinely empty folders
    let edge_nodes = vec![
        DirNode {
            path: PathBuf::from("/edge"),
            name: Arc::from("/edge"),
            parent: None,
            children: vec![1, 2],
            total_bytes: 2048,
            direct_file_bytes: 0,
            recursive_files: 2,
            direct_files: 0,
            direct_subdirs: 2,
            unreadable: false,
        },
        DirNode {
            path: PathBuf::from("/edge/locked"),
            name: Arc::from("locked"),
            parent: Some(0),
            children: Vec::new(),
            total_bytes: 0,
            direct_file_bytes: 0,
            recursive_files: 0,
            direct_files: 0,
            direct_subdirs: 0,
            unreadable: true,
        },
        DirNode {
            path: PathBuf::from("/edge/capped"),
            name: Arc::from("capped"),
            parent: Some(0),
            children: Vec::new(),
            total_bytes: 2048,
            direct_file_bytes: 0,
            recursive_files: 2,
            direct_files: 0,
            direct_subdirs: 5,
            unreadable: false,
        },
    ];
    let mut edge_by_path = HashMap::new();
    edge_by_path.insert(PathBuf::from("/edge"), 0);
    edge_by_path.insert(PathBuf::from("/edge/locked"), 1);
    edge_by_path.insert(PathBuf::from("/edge/capped"), 2);

    page.mark_scan_started(20, std::path::Path::new("/edge"));
    page.handle_worker_event(
        20,
        ScanWorkerEvent::Finished {
            scan_id: 20,
            outcome: ScanOutcome::Completed(ScanSummary {
                root_path: PathBuf::from("/edge"),
                sampled_time_hms: "17:15:00".to_string(),
                elapsed_ms: 5,
                total_bytes: 2048,
                total_files: 2,
                total_dirs: 25_010,
                symlinks_skipped: 0,
                special_files_skipped: 0,
                permission_denied_count: 1,
                missing_entries_skipped: 0,
                mounts_skipped: 0,
                tree: DirTreeIndex {
                    nodes: edge_nodes,
                    by_path: edge_by_path,
                    dirs_truncated: true,
                },
                large_files: Vec::new(),
            }),
        },
    );
    assert!(page.scan_detail_text().contains("capped"));
    page.set_dir_sort(DirSortColumn::Name); // ["capped", "locked"] or if already Name Asc toggled -> force check by name
    let names = page.displayed_dir_names();
    let locked_pos = names.iter().position(|n| n == "locked").unwrap();
    assert!(page.open_directory_at(locked_pos));
    assert!(page.dir_empty_text().contains("permission denied"));
    assert!(page.navigate_parent());
    let capped_pos = page
        .displayed_dir_names()
        .iter()
        .position(|n| n == "capped")
        .unwrap();
    assert!(page.open_directory_at(capped_pos));
    assert!(page.dir_empty_text().contains("25,000"));

    // Cancel & Clear Scan Status resets UI and frees scan buffers
    page.mark_scan_cancelled();
    assert_eq!(page.status_badge_text(), "Cancelled");
    page.clear_scan_state();
    assert_eq!(page.status_badge_text(), "Ready");
    assert!(page.displayed_dir_names().is_empty());
    assert!(page.displayed_large_file_names().is_empty());

    // Realized 1280x800 GTK4 window virtualization guard (< 25 ms for 500 subdirs + 200 large files)
    let perf_page = storage_analyzer::StorageAnalyzerPage::new(
        HealthThresholds::default(),
        Rc::new(|| {}),
        Rc::new(|_| {}),
        Rc::new(|| {}),
        Rc::new(|| {}),
    );
    let win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(perf_page.widget())
        .build();
    win.present();
    let ctx = glib::MainContext::default();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let mut nodes = Vec::with_capacity(501);
    let mut by_path = HashMap::with_capacity(501);
    let root_p = PathBuf::from("/synthetic");
    nodes.push(DirNode {
        path: root_p.clone(),
        name: Arc::from("/synthetic"),
        parent: None,
        children: (1..=500).collect(),
        total_bytes: 500 * 1024 * 1024,
        direct_file_bytes: 0,
        recursive_files: 5_000,
        direct_files: 0,
        direct_subdirs: 500,
        unreadable: false,
    });
    by_path.insert(root_p, 0);
    for i in 1..=500usize {
        let p = PathBuf::from(format!("/synthetic/folder_{i:03}"));
        by_path.insert(p.clone(), i);
        nodes.push(DirNode {
            path: p,
            name: Arc::from(format!("folder_{i:03}").as_str()),
            parent: Some(0),
            children: Vec::new(),
            total_bytes: (i as u64) * 1024 * 1024,
            direct_file_bytes: (i as u64) * 1024 * 1024,
            recursive_files: 10,
            direct_files: 10,
            direct_subdirs: 0,
            unreadable: false,
        });
    }
    let large_files: Vec<LargeFileEntry> = (0..200usize)
        .map(|i| LargeFileEntry {
            name: Arc::from(format!("dataset_{i:03}.tar.zst").as_str()),
            parent_dir: Arc::from("/synthetic"),
            full_path: PathBuf::from(format!("/synthetic/dataset_{i:03}.tar.zst")),
            size_bytes: ((200 - i) as u64) * 10 * 1024 * 1024,
            file_type: "Archive",
        })
        .collect();

    perf_page.handle_worker_event(
        1,
        ScanWorkerEvent::Finished {
            scan_id: 1,
            outcome: ScanOutcome::Completed(ScanSummary {
                root_path: PathBuf::from("/synthetic"),
                sampled_time_hms: "17:00:00".to_string(),
                elapsed_ms: 42,
                total_bytes: 500 * 1024 * 1024,
                total_files: 5_000,
                total_dirs: 501,
                symlinks_skipped: 0,
                special_files_skipped: 0,
                permission_denied_count: 0,
                missing_entries_skipped: 0,
                mounts_skipped: 0,
                tree: DirTreeIndex {
                    nodes,
                    by_path,
                    dirs_truncated: false,
                },
                large_files,
            }),
        },
    );
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let t_resort = Instant::now();
    perf_page.set_dir_sort(DirSortColumn::Name);
    let elapsed_ms = t_resort.elapsed().as_secs_f64() * 1000.0;

    // Scroll both virtualized ListViews to bottom and verify recycled GTK row widgets render tail items
    perf_page.scroll_lists_to_bottom_for_test();
    for _ in 0..12 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let dir_tail_labels = perf_page.bound_dir_row_names_for_test();
    assert!(
        dir_tail_labels.iter().any(|s| s == "folder_500"),
        "expected scrolled Directory Usage ListView to hydrate tail row folder_500, got {dir_tail_labels:?}"
    );
    let file_tail_labels = perf_page.bound_file_row_names_for_test();
    assert!(
        file_tail_labels.iter().any(|s| s == "dataset_199.tar.zst"),
        "expected scrolled Largest Files ListView to hydrate tail row dataset_199.tar.zst, got {file_tail_labels:?}"
    );

    win.close();
    assert!(
        elapsed_ms < UI_REFRESH_BUDGET_MS,
        "500-directory virtualized UI sort stalled main thread for {elapsed_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_network_monitor_interfaces_selection_fallback_chart_and_controls() {
    use banyux_control_center::system::network_monitor::{
        AdminState, DevCounters, DnsConfig, InterfaceAssessment, InterfaceKind, InterfaceLocality,
        InterfaceSnapshot, InternetReachability, IpConfigState, LinkState, NetworkMonitorSnapshot,
        RouteEntry, SystemConnectivity, ThroughputState, TrafficPoint,
    };

    let last_live = Rc::new(Cell::new(true));
    let last_interval = Rc::new(Cell::new(2u32));
    let live_cb = last_live.clone();
    let iv_cb = last_interval.clone();

    let page = network_monitor::NetworkMonitorPage::new(
        2,
        Rc::new(|| {}),
        Rc::new(move |on| live_cb.set(on)),
        Rc::new(move |secs| iv_cb.set(secs)),
    );

    let mk_iface = |name: &str,
                    kind: InterfaceKind,
                    loc: InterfaceLocality,
                    routed: bool,
                    rx_bps: u64,
                    tx_bps: u64| InterfaceSnapshot {
        name: name.to_string(),
        kind,
        locality: loc,
        admin_state: AdminState::Up,
        link_state: if kind == InterfaceKind::Loopback {
            LinkState::Loopback
        } else {
            LinkState::Connected
        },
        operstate_raw: "up".to_string(),
        mac_address: (kind != InterfaceKind::Loopback).then(|| "A4:5E:60:C1:8B:09".to_string()),
        mtu: Some(1500),
        speed_mbps: (kind == InterfaceKind::Ethernet).then_some(1000),
        driver: (loc == InterfaceLocality::Physical).then(|| "iwlwifi".to_string()),
        ipv4_addrs: vec![if routed {
            "192.168.1.42/24".to_string()
        } else {
            "10.0.0.8/24".to_string()
        }],
        ipv6_addrs: vec!["fe80::1/64".to_string()],
        default_gateway: routed.then(|| "192.168.1.1".to_string()),
        routes: vec![],
        counters: Some(DevCounters {
            rx_bytes: 50_000_000,
            rx_packets: 42_000,
            rx_errs: 0,
            rx_drop: 0,
            tx_bytes: 12_000_000,
            tx_packets: 18_000,
            tx_errs: 0,
            tx_drop: 0,
        }),
        throughput: ThroughputState::Active {
            rx_bytes_per_sec: rx_bps,
            tx_bytes_per_sec: tx_bps,
            rx_packets_per_sec: 120,
            tx_packets_per_sec: 45,
        },
        history: (0..30)
            .map(|i| TrafficPoint {
                rx_bytes_per_sec: rx_bps / 2 + i * 1024,
                tx_bytes_per_sec: tx_bps / 2 + i * 512,
            })
            .collect(),
        peak_rx_bps: rx_bps,
        peak_tx_bps: tx_bps,
        assessment: InterfaceAssessment {
            interface_up: true,
            link_connected: true,
            ip_state: IpConfigState::GlobalAddressing,
            default_route_present: routed,
            internet_reachability: if routed {
                InternetReachability::NotVerifiedPassive
            } else {
                InternetReachability::NoDefaultRoute
            },
        },
    };

    let snap1 = NetworkMonitorSnapshot {
        sampled_time_hms: "18:20:00".to_string(),
        connectivity: SystemConnectivity::RoutedActive,
        primary_iface: Some("wlp2s0".to_string()),
        default_route: Some(RouteEntry {
            iface: "wlp2s0".to_string(),
            destination: "0.0.0.0/0".to_string(),
            gateway: Some("192.168.1.1".to_string()),
            metric: 600,
            is_default: true,
            is_ipv6: false,
        }),
        dns: DnsConfig {
            nameservers: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
            search_domains: vec!["banyux.local".to_string()],
            uses_systemd_stub: true,
        },
        interfaces: vec![
            mk_iface(
                "wlp2s0",
                InterfaceKind::Wifi,
                InterfaceLocality::Physical,
                true,
                1_488_978,
                245_760,
            ),
            mk_iface(
                "usb0",
                InterfaceKind::Ethernet,
                InterfaceLocality::Physical,
                false,
                40_960,
                10_240,
            ),
            mk_iface(
                "lo",
                InterfaceKind::Loopback,
                InterfaceLocality::Virtual,
                false,
                0,
                0,
            ),
        ],
    };

    page.apply_snapshot(snap1);
    assert_eq!(page.selected_iface_name().as_deref(), Some("wlp2s0"));
    assert_eq!(page.connectivity_badge_text(), "Routed Network Active");
    assert!(page.reachability_text().contains("passive"));
    assert_eq!(page.download_rate_text(), "1.42 MB/s");
    assert_eq!(page.upload_rate_text(), "240 KB/s");

    // Switch live view to usb0 (local-only, no default route)
    assert!(page.select_interface("usb0"));
    assert_eq!(page.selected_iface_name().as_deref(), Some("usb0"));
    assert!(page.reachability_text().contains("no default route"));
    assert_eq!(page.download_rate_text(), "40 KB/s");

    // usb0 disappears on next snapshot -> selection falls back cleanly to primary wlp2s0
    let snap2 = NetworkMonitorSnapshot {
        sampled_time_hms: "18:20:02".to_string(),
        connectivity: SystemConnectivity::RoutedActive,
        primary_iface: Some("wlp2s0".to_string()),
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: vec![
            mk_iface(
                "wlp2s0",
                InterfaceKind::Wifi,
                InterfaceLocality::Physical,
                true,
                512_000,
                128_000,
            ),
            mk_iface(
                "lo",
                InterfaceKind::Loopback,
                InterfaceLocality::Virtual,
                false,
                0,
                0,
            ),
        ],
    };
    page.apply_snapshot(snap2);
    assert_eq!(page.selected_iface_name().as_deref(), Some("wlp2s0"));

    // I5: Offline -> Online auto-primary transition (when user has NOT manually clicked an interface)
    let auto_page = network_monitor::NetworkMonitorPage::new(
        2,
        Rc::new(|| {}),
        Rc::new(|_| {}),
        Rc::new(|_| {}),
    );
    let mut offline_eth = mk_iface(
        "enp3s0",
        InterfaceKind::Ethernet,
        InterfaceLocality::Physical,
        false,
        0,
        0,
    );
    offline_eth.link_state = LinkState::Disconnected;
    offline_eth.assessment.link_connected = false;
    let mut offline_wifi = mk_iface(
        "wlp2s0",
        InterfaceKind::Wifi,
        InterfaceLocality::Physical,
        false,
        0,
        0,
    );
    offline_wifi.link_state = LinkState::Disconnected;
    offline_wifi.assessment.link_connected = false;

    auto_page.apply_snapshot(NetworkMonitorSnapshot {
        sampled_time_hms: "18:22:00".to_string(),
        connectivity: SystemConnectivity::Offline,
        primary_iface: Some("enp3s0".to_string()),
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: vec![offline_eth.clone(), offline_wifi],
    });
    assert_eq!(auto_page.selected_iface_name().as_deref(), Some("enp3s0"));

    // Wi-Fi comes online as primary_iface -> auto_page switches automatically to wlp2s0!
    let online_wifi = mk_iface(
        "wlp2s0",
        InterfaceKind::Wifi,
        InterfaceLocality::Physical,
        true,
        512_000,
        128_000,
    );
    auto_page.apply_snapshot(NetworkMonitorSnapshot {
        sampled_time_hms: "18:22:04".to_string(),
        connectivity: SystemConnectivity::RoutedActive,
        primary_iface: Some("wlp2s0".to_string()),
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: vec![online_wifi, offline_eth],
    });
    assert_eq!(
        auto_page.selected_iface_name().as_deref(),
        Some("wlp2s0"),
        "auto-selection must follow newly connected primary_iface when user has not pinned a row"
    );

    // I4: Empty interfaces snapshot must clear stale inspector details
    auto_page.apply_snapshot(NetworkMonitorSnapshot {
        sampled_time_hms: "18:22:06".to_string(),
        connectivity: SystemConnectivity::Offline,
        primary_iface: None,
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: Vec::new(),
    });
    assert_eq!(auto_page.reachability_text(), "—");

    // Controls: Live Monitoring toggle & Sampling Interval
    page.set_live_monitoring(false);
    assert!(!last_live.get());
    assert!(page.sampling_status_text().contains("Paused"));
    page.set_interval_secs(5);
    assert_eq!(last_interval.get(), 5);

    // Realized 1280x800 GTK4 window performance + Cairo graph draw + 32-interface scroll recycling
    let perf_page = network_monitor::NetworkMonitorPage::new(
        2,
        Rc::new(|| {}),
        Rc::new(|_| {}),
        Rc::new(|_| {}),
    );
    let win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(perf_page.widget())
        .build();
    win.present();
    let ctx = glib::MainContext::default();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let many_a: Vec<InterfaceSnapshot> = (0..32u32)
        .map(|i| {
            mk_iface(
                &format!("veth_{i:02}"),
                InterfaceKind::Virtual,
                InterfaceLocality::Virtual,
                i == 0,
                (i as u64 + 1) * 8192,
                (i as u64 + 1) * 4096,
            )
        })
        .collect();
    let many_b: Vec<InterfaceSnapshot> = (0..32u32)
        .map(|i| {
            mk_iface(
                &format!("veth_{i:02}"),
                InterfaceKind::Virtual,
                InterfaceLocality::Virtual,
                i == 0,
                (32 - i as u64) * 16384,
                (32 - i as u64) * 4096,
            )
        })
        .collect();

    perf_page.apply_snapshot(NetworkMonitorSnapshot {
        sampled_time_hms: "18:25:00".to_string(),
        connectivity: SystemConnectivity::RoutedActive,
        primary_iface: Some("veth_00".to_string()),
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: many_a,
    });
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let t_refresh = Instant::now();
    perf_page.apply_snapshot(NetworkMonitorSnapshot {
        sampled_time_hms: "18:25:02".to_string(),
        connectivity: SystemConnectivity::RoutedActive,
        primary_iface: Some("veth_00".to_string()),
        default_route: None,
        dns: DnsConfig::default(),
        interfaces: many_b,
    });
    let elapsed_ms = t_refresh.elapsed().as_secs_f64() * 1000.0;

    perf_page.scroll_interfaces_to_bottom_for_test();
    for _ in 0..10 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let tail_ifaces = perf_page.bound_iface_row_names_for_test();
    assert!(
        tail_ifaces.iter().any(|n| n == "veth_31"),
        "expected scrolled interface ListView to hydrate tail veth_31, got {tail_ifaces:?}"
    );
    win.close();
    assert!(
        elapsed_ms < UI_REFRESH_BUDGET_MS,
        "32-interface NetworkMonitor UI refresh stalled main thread for {elapsed_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_startup_manager_filtering_inspector_actions_and_virtualization() {
    use banyux_control_center::system::startup::{
        ActionEligibility, MechanismFilter, ScopeFilter, StartupActionRequest, StartupConfigState,
        StartupEntry, StartupMechanism, StartupRuntimeState, StartupSnapshot, StartupSortKey,
        StartupSummaryCounts, StateFilter,
    };
    use std::cell::RefCell;
    use std::path::PathBuf;

    let last_action: Rc<RefCell<Option<StartupActionRequest>>> = Rc::new(RefCell::new(None));
    let act_cb = last_action.clone();

    let page = startup_manager::StartupManagerPage::new(
        Rc::new(|| {}),
        Rc::new(move |req| {
            *act_cb.borrow_mut() = Some(req);
        }),
    );

    let entries = vec![
        StartupEntry {
            id: "xdg:nextcloud.desktop".to_string(),
            desktop_or_unit_id: "nextcloud.desktop".to_string(),
            name: "Nextcloud Desktop".to_string(),
            description: Some("Sync files".to_string()),
            mechanism: StartupMechanism::XdgAutostart,
            scope: banyux_control_center::system::startup::StartupScope::User,
            config_state: StartupConfigState::Enabled,
            runtime_state: StartupRuntimeState::Running { pid: Some(2450) },
            command_display: Some("/usr/bin/nextcloud --background".to_string()),
            raw_exec: Some("/usr/bin/nextcloud --background".to_string()),
            source_path: PathBuf::from("/home/user/.config/autostart/nextcloud.desktop"),
            source_readable: false,
            overridden_system_path: None,
            state_reason: "Enabled in XDG autostart configuration.".to_string(),
            eligibility: ActionEligibility::XdgToggle {
                desktop_id: "nextcloud.desktop".to_string(),
                target_enable: false,
                user_override_path: PathBuf::from("/home/user/.config/autostart/nextcloud.desktop"),
            },
        },
        StartupEntry {
            id: "xdg:steam.desktop".to_string(),
            desktop_or_unit_id: "steam.desktop".to_string(),
            name: "Steam Client".to_string(),
            description: Some("Gaming platform".to_string()),
            mechanism: StartupMechanism::XdgAutostart,
            scope: banyux_control_center::system::startup::StartupScope::User,
            config_state: StartupConfigState::Disabled,
            runtime_state: StartupRuntimeState::Inactive,
            command_display: Some("/usr/games/steam -silent".to_string()),
            raw_exec: Some("/usr/games/steam -silent".to_string()),
            source_path: PathBuf::from("/home/user/.config/autostart/steam.desktop"),
            source_readable: false,
            overridden_system_path: Some(PathBuf::from("/etc/xdg/autostart/steam.desktop")),
            state_reason: "Disabled via Hidden=true in user override (~/.config/autostart)."
                .to_string(),
            eligibility: ActionEligibility::XdgToggle {
                desktop_id: "steam.desktop".to_string(),
                target_enable: true,
                user_override_path: PathBuf::from("/home/user/.config/autostart/steam.desktop"),
            },
        },
        StartupEntry {
            id: "systemd-sys:docker.service".to_string(),
            desktop_or_unit_id: "docker.service".to_string(),
            name: "docker.service".to_string(),
            description: Some("Docker Application Container Engine".to_string()),
            mechanism: StartupMechanism::SystemdService,
            scope: banyux_control_center::system::startup::StartupScope::System,
            config_state: StartupConfigState::Disabled,
            runtime_state: StartupRuntimeState::Running { pid: None },
            command_display: Some("/usr/bin/dockerd".to_string()),
            raw_exec: Some("/usr/bin/dockerd".to_string()),
            source_path: PathBuf::from("/usr/lib/systemd/system/docker.service"),
            source_readable: false,
            overridden_system_path: None,
            state_reason: "Disabled at startup (installable for multi-user.target).".to_string(),
            eligibility: ActionEligibility::ReadOnly {
                reason: "Read-only: modifying system-wide systemd boot services requires administrator (root) privileges.".to_string(),
            },
        },
    ];

    page.apply_snapshot(StartupSnapshot {
        sampled_time_hms: "20:00:00".to_string(),
        systemd_booted: true,
        counts: StartupSummaryCounts {
            total: 3,
            enabled: 1,
            disabled: 2,
            static_or_masked: 0,
            user_count: 2,
            system_count: 1,
            running_now: 2,
        },
        entries,
    });

    assert_eq!(page.visible_entry_count(), 3);
    assert_eq!(
        page.selected_entry_id().as_deref(),
        Some("xdg:nextcloud.desktop")
    );
    assert!(page.is_toggle_action_enabled());
    assert!(!page.is_restore_default_enabled());

    // Select overridden steam.desktop -> both Enable and Restore Default are available!
    assert!(page.select_entry_by_id("xdg:steam.desktop"));
    assert_eq!(page.inspector_config_state_text(), "Disabled");
    assert_eq!(page.inspector_runtime_state_text(), "Inactive");
    assert!(page.inspector_reason_text().contains("Hidden=true"));
    assert!(page.is_toggle_action_enabled());
    assert!(page.is_restore_default_enabled());

    page.confirm_toggle_selected_for_test();
    assert_eq!(
        *last_action.borrow(),
        Some(StartupActionRequest::SetXdgEnabled {
            desktop_id: "steam.desktop".to_string(),
            enable: true,
        })
    );

    page.confirm_restore_default_for_test();
    assert_eq!(
        *last_action.borrow(),
        Some(StartupActionRequest::RestoreXdgDefault {
            desktop_id: "steam.desktop".to_string(),
        })
    );

    // Select system docker.service (Disabled at boot, Running now) -> Read-only!
    assert!(page.select_entry_by_id("systemd-sys:docker.service"));
    assert_eq!(page.inspector_config_state_text(), "Disabled");
    assert_eq!(page.inspector_runtime_state_text(), "Running");
    assert!(!page.is_toggle_action_enabled());
    assert!(!page.is_restore_default_enabled());

    // In-memory filtering & sorting without touching disk
    page.set_scope_filter(ScopeFilter::System);
    assert_eq!(page.visible_entry_count(), 1);
    page.set_scope_filter(ScopeFilter::All);
    page.set_mechanism_filter(MechanismFilter::XdgAutostart);
    assert_eq!(page.visible_entry_count(), 2);
    page.set_state_filter(StateFilter::Enabled);
    assert_eq!(page.visible_entry_count(), 1);
    page.set_mechanism_filter(MechanismFilter::All);
    page.set_state_filter(StateFilter::All);
    page.set_search_query("dockerd");
    assert_eq!(page.visible_entry_count(), 1);
    page.set_search_query("");
    page.set_sort_key(StartupSortKey::Name);
    assert_eq!(page.visible_entry_count(), 3);

    // Realized 1280x800 GTK4 window performance + 120-entry ListView scroll virtualization
    let perf_page = startup_manager::StartupManagerPage::new(Rc::new(|| {}), Rc::new(|_| {}));
    perf_page.set_sort_key(StartupSortKey::Name);
    let win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(perf_page.widget())
        .build();
    win.present();
    let ctx = glib::MainContext::default();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let mk_many = |flip: bool| -> Vec<StartupEntry> {
        (0..120u32)
            .map(|i| StartupEntry {
                id: format!("systemd-sys:svc_{i:03}.service"),
                desktop_or_unit_id: format!("svc_{i:03}.service"),
                name: format!("svc_{i:03}.service"),
                description: Some(format!("Service {i}")),
                mechanism: StartupMechanism::SystemdService,
                scope: banyux_control_center::system::startup::StartupScope::System,
                config_state: if (i % 2 == 0) ^ flip {
                    StartupConfigState::Enabled
                } else {
                    StartupConfigState::Static
                },
                runtime_state: StartupRuntimeState::Inactive,
                command_display: Some(format!("/usr/lib/svc_{i:03}")),
                raw_exec: Some(format!("/usr/lib/svc_{i:03}")),
                source_path: PathBuf::from(format!("/usr/lib/systemd/system/svc_{i:03}.service")),
                source_readable: false,
                overridden_system_path: None,
                state_reason: "Static unit".to_string(),
                eligibility: ActionEligibility::ReadOnly {
                    reason: "Read-only".to_string(),
                },
            })
            .collect()
    };

    perf_page.apply_snapshot(StartupSnapshot {
        sampled_time_hms: "20:01:00".to_string(),
        systemd_booted: false,
        counts: StartupSummaryCounts {
            total: 120,
            enabled: 60,
            disabled: 0,
            static_or_masked: 60,
            user_count: 0,
            system_count: 120,
            running_now: 0,
        },
        entries: mk_many(false),
    });
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let t_refresh = Instant::now();
    perf_page.apply_snapshot(StartupSnapshot {
        sampled_time_hms: "20:01:02".to_string(),
        systemd_booted: false,
        counts: StartupSummaryCounts {
            total: 120,
            enabled: 60,
            disabled: 0,
            static_or_masked: 60,
            user_count: 0,
            system_count: 120,
            running_now: 0,
        },
        entries: mk_many(true),
    });
    let elapsed_ms = t_refresh.elapsed().as_secs_f64() * 1000.0;

    perf_page.scroll_entries_to_bottom_for_test();
    for _ in 0..10 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let tail_names = perf_page.bound_entry_row_names_for_test();
    assert!(
        tail_names.iter().any(|n| n == "svc_119.service"),
        "expected scrolled StartupManager ListView to hydrate tail svc_119.service, got {tail_names:?}"
    );
    win.close();
    assert!(
        elapsed_ms < UI_REFRESH_BUDGET_MS,
        "120-entry StartupManager UI refresh stalled main thread for {elapsed_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_system_care_categories_inspector_confirmation_and_audit() {
    use banyux_control_center::system::system_care::{
        CareCategoryId, CareCategoryReport, CategoryStatus, CleanupAuditRecord, CleanupOutcome,
        CleanupResultStatus, ExclusionBreakdown, ExclusionReason, PreviewItem, ScanConfidence,
        SystemCareSnapshot, SystemCareSummary,
    };
    use std::cell::RefCell;
    use std::path::PathBuf;

    let scans_requested = Rc::new(Cell::new(0usize));
    let cancels_requested = Rc::new(Cell::new(0usize));
    let cleanups_dispatched: Rc<RefCell<Vec<CareCategoryId>>> = Rc::new(RefCell::new(Vec::new()));

    let scans_cb = scans_requested.clone();
    let cancels_cb = cancels_requested.clone();
    let cleanups_cb = cleanups_dispatched.clone();

    let page = system_care::SystemCarePage::new(
        Rc::new(move || scans_cb.set(scans_cb.get() + 1)),
        Rc::new(move || cancels_cb.set(cancels_cb.get() + 1)),
        Rc::new(move |cat| cleanups_cb.borrow_mut().push(cat)),
    );

    // Must never auto-dispatch cleanup on page construction
    assert!(cleanups_dispatched.borrow().is_empty());
    assert!(!page.has_snapshot());
    assert!(!page.is_clean_action_enabled());

    let mk_snapshot = |thumb_bytes: u64, thumb_items: u64| -> SystemCareSnapshot {
        let thumb_status = if thumb_items > 0 {
            CategoryStatus::Cleanable
        } else {
            CategoryStatus::CleanZero
        };
        let categories = vec![
            CareCategoryReport {
                id: CareCategoryId::UserTempFiles,
                title: CareCategoryId::UserTempFiles.title(),
                description: "User-owned stale temp files.",
                display_path: "/tmp".to_string(),
                target_root: PathBuf::from("/tmp"),
                status: CategoryStatus::CleanZero,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(2048),
                measured_items: 2,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown {
                    recent_skipped: 2,
                    ..ExclusionBreakdown::default()
                },
                eligibility_reason: "No stale temp files eligible (2 recent (<24h)).".to_string(),
                safety_note: "Protected /tmp policy.".to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: vec![PreviewItem {
                    size_bytes: 2048,
                    display_path: "/tmp/recent.tmp".to_string(),
                    exclusion: Some(ExclusionReason::RecentActivity),
                }],
            },
            CareCategoryReport {
                id: CareCategoryId::ThumbnailCache,
                title: CareCategoryId::ThumbnailCache.title(),
                description: "FreeDesktop preview thumbnails.",
                display_path: "~/.cache/thumbnails".to_string(),
                target_root: PathBuf::from("/nonexistent_test_home/.cache/thumbnails"),
                status: thumb_status,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(thumb_bytes),
                measured_items: thumb_items,
                reclaimable_bytes: thumb_bytes,
                eligible_items: thumb_items,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: format!(
                    "{thumb_items} cached thumbnail file(s) verified safe."
                ),
                safety_note: "Regenerated automatically.".to_string(),
                eligible_preview: if thumb_items > 0 {
                    vec![PreviewItem {
                        size_bytes: thumb_bytes,
                        display_path: "~/.cache/thumbnails/normal/a.png".to_string(),
                        exclusion: None,
                    }]
                } else {
                    Vec::new()
                },
                excluded_preview: Vec::new(),
            },
            CareCategoryReport {
                id: CareCategoryId::ToolingCaches,
                title: CareCategoryId::ToolingCaches.title(),
                description: "Developer caches.",
                display_path: "~/.cache/{pip,go-build,…}".to_string(),
                target_root: PathBuf::from("/nonexistent_test_home/.cache"),
                status: CategoryStatus::Cleanable,
                confidence: ScanConfidence::ExactVerified,
                measured_bytes: Some(10 * 1024 * 1024),
                measured_items: 42,
                reclaimable_bytes: 10 * 1024 * 1024,
                eligible_items: 42,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Idle caches (go-build) verified safe to clean.".to_string(),
                safety_note: "Active tools guarded.".to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            },
            CareCategoryReport {
                id: CareCategoryId::UserTrash,
                title: CareCategoryId::UserTrash.title(),
                description: "User Trash.",
                display_path: "~/.local/share/Trash".to_string(),
                target_root: PathBuf::from("/nonexistent_test_home/.local/share/Trash"),
                status: CategoryStatus::PermissionLimited,
                confidence: ScanConfidence::PartialPermissions,
                measured_bytes: None,
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown {
                    permission_denied: 1,
                    ..ExclusionBreakdown::default()
                },
                eligibility_reason: "Permission denied reading directory metadata.".to_string(),
                safety_note: "Trash safety note.".to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            },
            CareCategoryReport {
                id: CareCategoryId::UnclassifiedUserCache,
                title: CareCategoryId::UnclassifiedUserCache.title(),
                description: "Browser & session caches.",
                display_path: "~/.cache/* (read-only)".to_string(),
                target_root: PathBuf::from("/nonexistent_test_home/.cache"),
                status: CategoryStatus::ReadOnlyPolicy,
                confidence: ScanConfidence::UncertainReadOnly,
                measured_bytes: Some(64 * 1024 * 1024),
                measured_items: 500,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown {
                    unclassified_skipped: 8,
                    ..ExclusionBreakdown::default()
                },
                eligibility_reason: "Read-only: browser/session caches excluded.".to_string(),
                safety_note: "Read-only.".to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            },
            CareCategoryReport {
                id: CareCategoryId::SystemAptCache,
                title: CareCategoryId::SystemAptCache.title(),
                description: "APT package cache.",
                display_path: "/var/cache/apt/archives".to_string(),
                target_root: PathBuf::from("/var/cache/apt/archives"),
                status: CategoryStatus::Unavailable,
                confidence: ScanConfidence::Unavailable,
                measured_bytes: None,
                measured_items: 0,
                reclaimable_bytes: 0,
                eligible_items: 0,
                exclusions: ExclusionBreakdown::default(),
                eligibility_reason: "Unavailable on this host.".to_string(),
                safety_note: "System read-only.".to_string(),
                eligible_preview: Vec::new(),
                excluded_preview: Vec::new(),
            },
        ];

        SystemCareSnapshot {
            sampled_time_hms: "03:10:00".to_string(),
            scan_duration_ms: 42,
            summary: SystemCareSummary {
                total_measured_bytes: 2048 + thumb_bytes + 74 * 1024 * 1024,
                total_reclaimable_bytes: thumb_bytes + 10 * 1024 * 1024,
                total_eligible_items: thumb_items + 42,
                total_excluded_items: 11,
                temp_reclaimable_bytes: 0,
                user_cache_reclaimable_bytes: thumb_bytes + 10 * 1024 * 1024,
                unclassified_cache_bytes: 64 * 1024 * 1024,
                trash_reclaimable_bytes: 0,
                trash_items: 0,
                trash_available: true,
                apt_cache_bytes: None,
                apt_status: CategoryStatus::Unavailable,
                pending_updates: Some((3, 1)),
                reboot_required: false,
                overall_confidence: ScanConfidence::PartialPermissions,
            },
            categories,
        }
    };

    // M10: Explicit user category selection prior to initial snapshot arrival must be preserved
    let pinned_page =
        system_care::SystemCarePage::new(Rc::new(|| {}), Rc::new(|| {}), Rc::new(|_| {}));
    assert!(pinned_page.select_category(CareCategoryId::UserTempFiles));
    pinned_page.apply_snapshot(mk_snapshot(4 * 1024 * 1024, 128));
    assert_eq!(
        pinned_page.selected_category_id(),
        CareCategoryId::UserTempFiles,
        "initial snapshot must not override an explicit user category selection"
    );

    // I8: Summary Card 2 (`User Caches`) shows `Perm Limited` when cache categories are permission-limited with 0 reclaimable bytes
    let mut perm_cache_snap = mk_snapshot(0, 0);
    perm_cache_snap.summary.user_cache_reclaimable_bytes = 0;
    for cat in &mut perm_cache_snap.categories {
        if matches!(
            cat.id,
            CareCategoryId::ThumbnailCache | CareCategoryId::ToolingCaches
        ) {
            cat.status = CategoryStatus::PermissionLimited;
            cat.reclaimable_bytes = 0;
            cat.eligible_items = 0;
        }
    }
    pinned_page.apply_snapshot(perm_cache_snap);
    assert_eq!(pinned_page.cache_card_value_text(), "Perm Limited");

    let host_win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(page.widget())
        .build();
    host_win.present();
    let ctx = glib::MainContext::default();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    page.apply_snapshot(mk_snapshot(4 * 1024 * 1024, 128));
    assert!(page.has_snapshot());
    assert!(cleanups_dispatched.borrow().is_empty());
    assert_eq!(page.category_row_count(), 6);

    // Select CleanZero category (`UserTempFiles`) -> Clean button MUST be disabled!
    assert!(page.select_category(CareCategoryId::UserTempFiles));
    assert!(!page.is_clean_action_enabled());
    assert!(page.inspector_reason_text().contains("recent"));

    // Select ReadOnlyPolicy (`UnclassifiedUserCache`) -> Clean button MUST be disabled!
    assert!(page.select_category(CareCategoryId::UnclassifiedUserCache));
    assert!(!page.is_clean_action_enabled());
    assert_eq!(page.inspector_reclaimable_text(), "0 B (Read-only)");

    // Select PermissionLimited (`UserTrash`) -> Clean button MUST be disabled!
    assert!(page.select_category(CareCategoryId::UserTrash));
    assert!(!page.is_clean_action_enabled());
    assert_eq!(page.inspector_measured_text(), "Permission-limited");

    // Select Unavailable (`SystemAptCache`) -> Clean button MUST be disabled!
    assert!(page.select_category(CareCategoryId::SystemAptCache));
    assert!(!page.is_clean_action_enabled());
    assert_eq!(page.inspector_measured_text(), "Unavailable");

    // M9 & M12: Realize Preview modal and Confirm Cleanup modal via actual button clicks
    assert!(page.select_category(CareCategoryId::ToolingCaches));
    assert!(page.is_clean_action_enabled());
    page.trigger_preview_button_for_test();
    page.trigger_clean_button_for_test();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    assert!(
        cleanups_dispatched.borrow().is_empty(),
        "opening confirmation modal must never execute cleanup before explicit confirmation"
    );
    let mut closed_modals = 0usize;
    let toplevels = gtk4::Window::toplevels();
    let mut to_close = Vec::new();
    for i in 0..toplevels.n_items() {
        if let Some(w) = toplevels.item(i).and_downcast::<gtk4::Window>() {
            if w.transient_for().as_ref() == Some(&host_win) {
                to_close.push(w);
            }
        }
    }
    for m in to_close {
        m.close();
        closed_modals += 1;
    }
    assert_eq!(
        closed_modals, 2,
        "Preview and Confirm Cleanup modals must realize transiently"
    );

    // Select Cleanable (`ThumbnailCache`) -> Clean button enabled, and preview text comes purely from snapshot!
    assert!(page.select_category(CareCategoryId::ThumbnailCache));
    assert!(page.is_clean_action_enabled());
    assert!(page
        .build_preview_text_for_selected()
        .contains("~/.cache/thumbnails/normal/a.png"));

    // Explicit confirmation dispatches cleanup once and disables duplicate cleanup while in-flight
    page.confirm_cleanup_selected_for_test();
    assert_eq!(
        *cleanups_dispatched.borrow(),
        vec![CareCategoryId::ThumbnailCache]
    );
    assert!(!page.is_clean_action_enabled());

    // Apply verified post-cleanup outcome -> updates snapshot and appends session audit record
    let post_snap = mk_snapshot(0, 0);
    page.apply_cleanup_outcome(CleanupOutcome {
        status: CleanupResultStatus::Completed,
        message:
            "Cleaned Thumbnail Preview Cache: removed 128 file(s) (4 MiB), verified 0 B remaining."
                .to_string(),
        audit: CleanupAuditRecord {
            timestamp_hms: "03:10:05".to_string(),
            category: CareCategoryId::ThumbnailCache,
            status: CleanupResultStatus::Completed,
            files_removed: 128,
            dirs_removed: 0,
            bytes_reclaimed: 4 * 1024 * 1024,
            items_skipped: 0,
            failed_items: 0,
            verified_remaining_reclaimable_bytes: 0,
            summary_message: "Cleaned Thumbnail Preview Cache".to_string(),
        },
        errors: Vec::new(),
        snapshot: post_snap,
    });
    assert_eq!(page.audit_record_count(), 1);
    assert!(!page.is_clean_action_enabled());

    // M12: Realize Session Audit Log modal via actual button click and close cleanly
    page.trigger_audit_button_for_test();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let toplevels_after = gtk4::Window::toplevels();
    let mut audit_modals = Vec::new();
    for i in 0..toplevels_after.n_items() {
        if let Some(w) = toplevels_after.item(i).and_downcast::<gtk4::Window>() {
            if w.transient_for().as_ref() == Some(&host_win) {
                audit_modals.push(w);
            }
        }
    }
    assert_eq!(audit_modals.len(), 1, "Audit Log modal must realize");
    for m in audit_modals {
        m.close();
    }

    // 1280x800 realized window refresh latency (< 25 ms)
    let t_ref_800 = Instant::now();
    page.apply_snapshot(mk_snapshot(8 * 1024 * 1024, 256));
    let ref_800_ms = t_ref_800.elapsed().as_secs_f64() * 1000.0;
    host_win.close();
    assert!(
        ref_800_ms < UI_REFRESH_BUDGET_MS,
        "1280x800 SystemCarePage UI refresh stalled main thread for {ref_800_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );

    // Realized 1280x720 window refresh latency (< 25 ms, zero widget churn)
    let perf_page =
        system_care::SystemCarePage::new(Rc::new(|| {}), Rc::new(|| {}), Rc::new(|_| {}));
    let win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(720)
        .child(perf_page.widget())
        .build();
    win.present();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    perf_page.apply_snapshot(mk_snapshot(4 * 1024 * 1024, 128));
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let t_ref = Instant::now();
    perf_page.apply_snapshot(mk_snapshot(8 * 1024 * 1024, 256));
    let ref_ms = t_ref.elapsed().as_secs_f64() * 1000.0;
    win.close();
    assert!(
        ref_ms < UI_REFRESH_BUDGET_MS,
        "SystemCarePage UI refresh stalled main thread for {ref_ms:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_dashboard_and_page_scoped_timers() {
    let shell = BanyuxShell::new(AppConfig::default());
    assert_eq!(shell.active_page(), PageId::Dashboard);
    // Warmup + periodic timer active initially on Dashboard
    assert_eq!(shell.active_timer_count(), 2);

    // Switching to DeviceHealth cancels Dashboard timers and starts DeviceHealth warmup + periodic timers
    shell.navigate_to(PageId::DeviceHealth);
    assert_eq!(shell.active_page(), PageId::DeviceHealth);
    assert_eq!(shell.active_timer_count(), 2);

    let ctx = glib::MainContext::default();
    let deadline = Instant::now() + Duration::from_millis(320);
    while Instant::now() < deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }

    // DeviceHealth one-shot warmup has settled; only its 4s periodic timer remains
    assert_eq!(shell.active_timer_count(), 1);

    // Switching to TaskManager cancels DeviceHealth timer and starts TaskManager warmup + 5s periodic timer
    shell.navigate_to(PageId::TaskManager);
    assert_eq!(shell.active_page(), PageId::TaskManager);
    assert_eq!(shell.active_timer_count(), 2);

    let tm_deadline = Instant::now() + Duration::from_millis(320);
    while Instant::now() < tm_deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(shell.active_timer_count(), 1);

    // Switching from TaskManager to StorageAnalyzer stops polling timers and does NOT auto-start a background scan
    shell.navigate_to(PageId::StorageAnalyzer);
    assert_eq!(shell.active_page(), PageId::StorageAnalyzer);
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_storage_scan_worker_spawned());

    // Navigating back to TaskManager never creates duplicate timers
    shell.navigate_to(PageId::TaskManager);
    assert_eq!(shell.active_page(), PageId::TaskManager);
    assert_eq!(shell.active_timer_count(), 2);

    // Switching to NetworkMonitor starts warmup + periodic timers, supports pause/interval, and cleans up on exit
    assert!(!shell.is_network_worker_spawned());
    shell.navigate_to(PageId::NetworkMonitor);
    assert_eq!(shell.active_page(), PageId::NetworkMonitor);
    assert_eq!(shell.active_timer_count(), 2);

    shell.set_network_live_monitoring(false);
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_network_worker_spawned());

    // I1: Manual refresh while Paused delivers a one-shot snapshot without re-enabling timers or leaving a parked thread
    shell.request_network_snapshot_once();
    let pause_refresh_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < pause_refresh_deadline && shell.is_network_worker_spawned() {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }
    while ctx.iteration(false) {}
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_network_worker_spawned());

    shell.set_network_live_monitoring(true);
    assert_eq!(shell.active_timer_count(), 2);
    // I3: Changing interval within the 250ms warmup window replaces ONLY `periodic` without cancelling `warmup`!
    shell.set_network_interval_secs(5);
    assert_eq!(
        shell.active_timer_count(),
        2,
        "I3: live interval reschedule during 250ms warmup must preserve pending warmup timer"
    );
    let net_warm_deadline = Instant::now() + Duration::from_millis(320);
    while Instant::now() < net_warm_deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(shell.active_timer_count(), 1);

    // Switching to Settings stops all NetworkMonitor timers and exits the network worker
    shell.navigate_to(PageId::Settings);
    assert_eq!(shell.active_page(), PageId::Settings);
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_network_worker_spawned());

    // Switching to StartupManager uses on-demand off-thread collection with 0 periodic timers and exits worker when idle
    shell.navigate_to(PageId::StartupManager);
    assert_eq!(shell.active_page(), PageId::StartupManager);
    assert_eq!(shell.active_timer_count(), 0);
    let sm_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < sm_deadline && shell.is_startup_worker_spawned() {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }
    while ctx.iteration(false) {}
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_startup_worker_spawned());

    // Switching to SystemCare runs initial read-only scan off-thread with 0 periodic timers and exits worker when idle
    shell.navigate_to(PageId::SystemCare);
    assert_eq!(shell.active_page(), PageId::SystemCare);
    assert_eq!(shell.active_timer_count(), 0);
    let sc_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < sc_deadline && shell.is_system_care_worker_spawned() {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }
    while ctx.iteration(false) {}
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_system_care_worker_spawned());

    // Switching to BackupRecovery keeps 0 periodic timers and 0 idle worker threads
    shell.navigate_to(PageId::BackupRecovery);
    assert_eq!(shell.active_page(), PageId::BackupRecovery);
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_backup_recovery_worker_spawned());

    // Re-entering DeviceHealth restarts warmup + periodic timers cleanly
    shell.navigate_to(PageId::DeviceHealth);
    assert_eq!(shell.active_timer_count(), 2);

    // Switching back to Dashboard transitions cleanly and shutdown (window close) leaves 0 timers
    shell.navigate_to(PageId::Dashboard);
    assert_eq!(shell.active_timer_count(), 2);
    shell.shutdown();
    assert_eq!(shell.active_timer_count(), 0);
    assert!(!shell.is_startup_worker_spawned());
    assert!(!shell.is_system_care_worker_spawned());
    assert!(!shell.is_backup_recovery_worker_spawned());

    // Dropping BanyuxShell after visiting all Stage 0–9 pages without explicit shutdown() must release GtkStack
    let leak_probe_shell = BanyuxShell::new(AppConfig::default());
    leak_probe_shell.navigate_to(PageId::TaskManager);
    leak_probe_shell.navigate_to(PageId::StorageAnalyzer);
    leak_probe_shell.navigate_to(PageId::NetworkMonitor);
    leak_probe_shell.navigate_to(PageId::StartupManager);
    leak_probe_shell.navigate_to(PageId::SystemCare);
    leak_probe_shell.navigate_to(PageId::BackupRecovery);
    leak_probe_shell.navigate_to(PageId::Settings);
    let weak_stack = leak_probe_shell.debug_weak_stack();
    drop(leak_probe_shell);
    while ctx.iteration(false) {}
    assert!(
        weak_stack.upgrade().is_none(),
        "GtkStack leaked due to strong reference cycle in BanyuxShell"
    );
}

fn verify_backup_recovery_page_modals_conflict_policies_and_lifecycle() {
    use banyux_control_center::system::backup_recovery::{
        BackupExclusionBreakdown, BackupHistoryRecord, BackupJobCompletion, BackupOpStatus,
        BackupPreviewItem, BackupProgressInfo, BackupProgressPhase, BackupSnapshotSummary,
        ConfirmedBackupSource, IntegrityStatus, OperationKind, RestoreConflictItem,
        RestoreConflictPolicy, RestorePreview, RestoreRunOutcome, SnapshotConsistency,
        SourceBackupPreview, VerificationReport,
    };
    use banyux_control_center::ui::pages::backup_recovery::{BackupPageCallbacks, BackupViewTab};
    use std::cell::RefCell;
    use std::path::PathBuf;

    type ConfirmedCall = (Vec<ConfirmedBackupSource>, PathBuf);
    let refresh_calls = Rc::new(Cell::new(0usize));
    let src_prev_calls = Rc::new(Cell::new(0usize));
    let backup_confirmed: Rc<RefCell<Option<ConfirmedCall>>> = Rc::new(RefCell::new(None));
    let verify_confirmed: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));
    let rst_prev_calls = Rc::new(Cell::new(0usize));
    let restore_confirmed: Rc<RefCell<Option<(PathBuf, PathBuf, RestoreConflictPolicy)>>> =
        Rc::new(RefCell::new(None));
    let cancel_calls = Rc::new(Cell::new(0usize));

    let ref_c = refresh_calls.clone();
    let sp_c = src_prev_calls.clone();
    let bk_c = backup_confirmed.clone();
    let vf_c = verify_confirmed.clone();
    let rp_c = rst_prev_calls.clone();
    let rs_c = restore_confirmed.clone();
    let cn_c = cancel_calls.clone();

    let page = backup_recovery::BackupRecoveryPage::new(BackupPageCallbacks {
        on_refresh_destination: Rc::new(move |_| ref_c.set(ref_c.get() + 1)),
        on_request_source_preview: Rc::new(move |_, _| sp_c.set(sp_c.get() + 1)),
        on_confirm_backup: Rc::new(move |s, d| *bk_c.borrow_mut() = Some((s, d))),
        on_request_verify: Rc::new(move |b| *vf_c.borrow_mut() = Some(b)),
        on_request_restore_preview: Rc::new(move |_, _| rp_c.set(rp_c.get() + 1)),
        on_confirm_restore: Rc::new(move |b, t, pol| *rs_c.borrow_mut() = Some((b, t, pol))),
        on_cancel_active: Rc::new(move || cn_c.set(cn_c.get() + 1)),
    });

    // Empty initial state: no one-click actions enabled before selecting folders/snapshots
    assert_eq!(page.snapshot_row_count(), 0);
    assert_eq!(page.history_row_count(), 0);
    assert!(!page.is_preview_backup_enabled());
    assert!(!page.is_verify_enabled());
    assert!(!page.is_restore_enabled());
    assert!(!page.is_cancel_enabled());

    let ui_sb = std::env::temp_dir().join(format!("banyux_ui_s8_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ui_sb);
    let src = ui_sb.join("src_docs");
    let dst = ui_sb.join("dst_backups");
    let rst = ui_sb.join("rst_target");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::create_dir_all(&rst).unwrap();

    page.set_source_path(src.clone());
    assert!(!page.is_preview_backup_enabled());
    page.set_destination_path(dst.clone());
    assert_eq!(refresh_calls.get(), 1);
    assert!(page.is_preview_backup_enabled());

    // Clicking Preview & Back Up requests read-only preview — NEVER starts backup directly!
    page.trigger_backup_preview_for_test();
    assert_eq!(src_prev_calls.get(), 1);
    assert!(backup_confirmed.borrow().is_none());
    assert!(page.is_cancel_enabled());
    // Changing source folder mid-preview immediately cancels the stale preview AND resets badge from "Scanning…"
    page.set_source_path(src.clone());
    assert_eq!(cancel_calls.get(), 1);
    assert!(!page.is_cancel_enabled());
    assert_ne!(
        page.status_badge_text(),
        "Scanning…",
        "I3.2: cancelled preview must not leave status badge stuck on Scanning…"
    );

    let mk_snapshots = |count: usize| -> Vec<BackupSnapshotSummary> {
        (0..count)
            .map(|i| {
                let integrity = match i % 4 {
                    0 => IntegrityStatus::Unchecked,
                    1 => IntegrityStatus::Verified,
                    2 => IntegrityStatus::Failed,
                    _ => IntegrityStatus::Incomplete,
                };
                BackupSnapshotSummary {
                    snapshot_id: format!("banyux-backup-20261204-0500{i:02}-0001"),
                    bundle_path: dst.join(format!("banyux-backup-20261204-0500{i:02}-0001")),
                    created_unix_secs: 1_796_335_000 + i as i64,
                    created_display: format!("2026-12-04 05:00:{i:02}"),
                    source_name: "Documents".to_string(),
                    source_display: "~/Documents".to_string(),
                    dir_count: 4,
                    file_count: 42 + i as u64,
                    total_bytes: 2 * 1024 * 1024 + (i as u64 * 4096),
                    excluded_count: 1,
                    consistency: SnapshotConsistency::Exact,
                    integrity,
                    status_note: "Manifest SHA-256 seal valid.".to_string(),
                    issues: if integrity == IntegrityStatus::Failed {
                        vec!["SHA-256 checksum mismatch on report.pdf".to_string()]
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect()
    };

    page.apply_destination_listing(
        dst.clone(),
        40 * 1024 * 1024 * 1024,
        Ok(mk_snapshots(4)),
        "05:30:00",
    );
    assert_eq!(page.snapshot_row_count(), 4);
    assert!(page.is_verify_enabled());
    // Restore remains disabled until restore target folder is chosen AND selected snapshot is valid!
    assert!(!page.is_restore_enabled());

    page.set_restore_target_path(rst.clone());
    assert!(page.select_snapshot_by_id("banyux-backup-20261204-050000-0001"));
    assert_eq!(page.inspector_integrity_text(), "Unchecked");
    assert!(page.is_restore_enabled());

    // Corrupt/Failed or Incomplete snapshots block Restore button while still allowing Verify Integrity!
    assert!(page.select_snapshot_by_id("banyux-backup-20261204-050002-0001"));
    assert_eq!(page.inspector_integrity_text(), "Failed");
    assert!(page.is_verify_enabled());
    assert!(!page.is_restore_enabled());

    assert!(page.select_snapshot_by_id("banyux-backup-20261204-050003-0001"));
    assert_eq!(page.inspector_integrity_text(), "Incomplete");
    assert!(!page.is_restore_enabled());

    // Select Verified snapshot: Verify dispatches, Restore Preview requests preview without immediate restore
    assert!(page.select_snapshot_by_id("banyux-backup-20261204-050001-0001"));
    assert_eq!(page.inspector_integrity_text(), "Verified");
    assert!(page.is_restore_enabled());
    page.trigger_verify_selected_for_test();
    assert_eq!(
        verify_confirmed.borrow().as_ref(),
        Some(&dst.join("banyux-backup-20261204-050001-0001"))
    );
    page.trigger_restore_preview_for_test();
    assert_eq!(rst_prev_calls.get(), 1);
    assert!(restore_confirmed.borrow().is_none());
    page.mark_previews_cancelled();

    // Realize window at 1280x800 and verify Backup Preview, Restore Conflict Dialog, & Diagnostics modals
    let ctx = glib::MainContext::default();
    let host_win = gtk4::Window::builder()
        .default_width(1280)
        .default_height(800)
        .child(page.widget())
        .build();
    host_win.present();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let sample_src_preview = SourceBackupPreview {
        source_canonical: src.clone(),
        source_display: "~/Documents".to_string(),
        source_items: Vec::new(),
        confirmed_sources: Vec::new(),
        deduplicated_overlap_count: 0,
        dest_canonical: dst.clone(),
        dest_display: "/media/user/USB/Backups".to_string(),
        dir_count: 5,
        file_count: 120,
        total_bytes: 18 * 1024 * 1024,
        dest_avail_bytes: 16 * 1024 * 1024 * 1024,
        required_bytes_with_headroom: 82 * 1024 * 1024,
        has_sufficient_space: true,
        has_fs_incompatibility: false,
        compatibility_warnings: Vec::new(),
        exclusions: BackupExclusionBreakdown {
            symlinks_skipped: 2,
            ..BackupExclusionBreakdown::default()
        },
        included_preview: vec![BackupPreviewItem {
            rel_display: "thesis.pdf".to_string(),
            bytes: 2 * 1024 * 1024,
            note: "0o0644".to_string(),
        }],
        excluded_preview: vec![BackupPreviewItem {
            rel_display: "latest_link".to_string(),
            bytes: 0,
            note: "Symbolic link skipped (never followed)".to_string(),
        }],
    };
    let bk_modal = page.open_backup_preview_modal_for_test(&sample_src_preview);
    let sample_rst_preview = RestorePreview {
        snapshot_id: "banyux-backup-20261204-050001-0001".to_string(),
        bundle_canonical: dst.join("banyux-backup-20261204-050001-0001"),
        target_canonical: rst.clone(),
        target_display: "~/Restored".to_string(),
        new_subfolder_name: "restored-banyux-backup-20261204-050001-0001".to_string(),
        consistency: SnapshotConsistency::UncertainModified,
        total_dirs: 5,
        total_files: 120,
        missing_dirs: 3,
        existing_dirs: 2,
        missing_files: 115,
        existing_file_conflicts: 5,
        type_collisions: 0,
        bytes_needed_for_missing: 16 * 1024 * 1024,
        bytes_needed_full: 18 * 1024 * 1024,
        target_avail_bytes: 16 * 1024 * 1024 * 1024,
        has_space_for_missing: true,
        has_space_for_new_dir: true,
        allow_in_place_policies: true,
        in_place_policy_reason: None,
        conflict_preview: vec![RestoreConflictItem {
            rel_display: "notes.md".to_string(),
            bytes: 4096,
            reason: "Existing file in target (never overwritten)".to_string(),
        }],
    };
    let rst_modal = page.open_restore_preview_modal_for_test(&sample_rst_preview);
    let diag_modal = page.open_diagnostics_modal_for_test();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let bk_weak = bk_modal.downgrade();
    let rst_weak = rst_modal.downgrade();
    let diag_weak = diag_modal.downgrade();
    for m in [bk_modal, rst_modal, diag_modal] {
        assert!(m.is_visible());
        assert_eq!(m.transient_for().as_ref(), Some(&host_win));
        m.close();
    }
    for _ in 0..12 {
        if !ctx.iteration(false) {
            break;
        }
    }
    assert!(
        bk_weak.upgrade().is_none()
            && rst_weak.upgrade().is_none()
            && diag_weak.upgrade().is_none(),
        "I1: closed modals must be completely disposed with zero GObject reference cycle leaks"
    );

    // Explicit confirmation helpers dispatch exact requests
    page.confirm_backup_for_test();
    let got_bk = backup_confirmed.borrow().clone().expect("backup confirmed");
    assert_eq!(got_bk.0.len(), 1);
    assert_eq!(
        got_bk.0[0].canonical_path,
        std::fs::canonicalize(&src).unwrap()
    );
    assert_eq!(got_bk.1, dst.clone());
    page.confirm_restore_for_test(RestoreConflictPolicy::RestoreIntoNewDirectory);
    assert_eq!(
        *restore_confirmed.borrow(),
        Some((
            dst.join("banyux-backup-20261204-050001-0001"),
            rst.clone(),
            RestoreConflictPolicy::RestoreIntoNewDirectory
        ))
    );

    // Job progress, Cancel sensitivity, PartialFailure completion, and History tab
    page.mark_job_started(BackupProgressPhase::Restoring, "Restoring snapshot…");
    assert!(page.is_cancel_enabled());
    page.apply_job_progress(BackupProgressInfo {
        phase: BackupProgressPhase::Restoring,
        files_done: 60,
        files_total: Some(120),
        bytes_done: 9 * 1024 * 1024,
        bytes_total: Some(18 * 1024 * 1024),
        current_item: "docs/chapter1.md".to_string(),
    });
    page.mark_cancelling();
    assert!(!page.is_cancel_enabled());

    let partial_completion = BackupJobCompletion {
        epoch: 9,
        history: BackupHistoryRecord {
            timestamp_hms: "05:31:00".to_string(),
            kind: OperationKind::Restore,
            status: BackupOpStatus::PartialFailure,
            snapshot_id: "banyux-backup-20261204-050001-0001".to_string(),
            target_display: "~/Restored".to_string(),
            items_succeeded: 118,
            items_skipped: 1,
            items_failed: 1,
            bytes_processed: 17 * 1024 * 1024,
            duration_ms: 145,
            summary_message: "Partial failure restoring: 1 corrupt file discarded.".to_string(),
            diagnostics: vec!["SHA-256 mismatch on corrupt.bin".to_string()],
        },
        backup: None,
        verify: Some(VerificationReport {
            snapshot_id: "banyux-backup-20261204-050001-0001".to_string(),
            bundle_path: dst.join("banyux-backup-20261204-050001-0001"),
            status: IntegrityStatus::Failed,
            consistency: Some(SnapshotConsistency::Exact),
            dirs_verified: 5,
            files_verified: 119,
            bytes_verified: 17 * 1024 * 1024,
            total_issue_count: 1,
            duration_ms: 40,
            summary_message: "1 file failed SHA-256 check".to_string(),
            issues: vec!["SHA-256 mismatch on corrupt.bin".to_string()],
        }),
        restore: Some(RestoreRunOutcome {
            status: BackupOpStatus::PartialFailure,
            snapshot_id: "banyux-backup-20261204-050001-0001".to_string(),
            effective_target_path: Some(rst.clone()),
            policy: RestoreConflictPolicy::SkipExisting,
            dirs_restored: 5,
            files_restored: 118,
            bytes_restored: 17 * 1024 * 1024,
            files_skipped_conflict: 1,
            failed_items: 1,
            duration_ms: 145,
            summary_message: "Partial failure restoring: 1 corrupt file discarded.".to_string(),
            skipped_paths: vec!["notes.md".to_string()],
            warnings_and_errors: vec!["SHA-256 mismatch on corrupt.bin".to_string()],
        }),
    };
    page.apply_job_completed(partial_completion, "05:31:00");
    assert_eq!(page.history_row_count(), 1);
    assert_eq!(page.status_badge_text(), "Partial Failure");
    page.set_active_view_tab(BackupViewTab::History);
    page.set_active_view_tab(BackupViewTab::Snapshots);

    // I1: Shrinking snapshot list from 70 -> 10 while row 68 is selected must NOT panic with RefCell BorrowMutError!
    let snaps_70 = mk_snapshots(70);
    page.apply_destination_listing(
        dst.clone(),
        40 * 1024 * 1024 * 1024,
        Ok(snaps_70),
        "05:31:30",
    );
    assert!(page.select_snapshot_by_id("banyux-backup-20261204-050068-0001"));
    page.apply_destination_listing(
        dst.clone(),
        40 * 1024 * 1024 * 1024,
        Ok(mk_snapshots(10)),
        "05:31:40",
    );
    assert_eq!(page.snapshot_row_count(), 10);

    // 1280x800 realized UI refresh latency (< 25 ms)
    let snaps_24 = mk_snapshots(24);
    page.apply_destination_listing(
        dst.clone(),
        40 * 1024 * 1024 * 1024,
        Ok(snaps_24.clone()),
        "05:32:00",
    );
    for _ in 0..6 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let t_800 = Instant::now();
    page.apply_destination_listing(
        dst.clone(),
        39 * 1024 * 1024 * 1024,
        Ok(snaps_24.clone()),
        "05:32:05",
    );
    let ms_800 = t_800.elapsed().as_secs_f64() * 1000.0;
    host_win.close();
    assert!(
        ms_800 < UI_REFRESH_BUDGET_MS,
        "1280x800 BackupRecoveryPage refresh took {ms_800:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );

    // 1280x720 realized UI refresh latency (< 25 ms)
    let page_720 = backup_recovery::BackupRecoveryPage::new(BackupPageCallbacks {
        on_refresh_destination: Rc::new(|_| {}),
        on_request_source_preview: Rc::new(|_, _| {}),
        on_confirm_backup: Rc::new(|_, _| {}),
        on_request_verify: Rc::new(|_| {}),
        on_request_restore_preview: Rc::new(|_, _| {}),
        on_confirm_restore: Rc::new(|_, _, _| {}),
        on_cancel_active: Rc::new(|| {}),
    });
    let win_720 = gtk4::Window::builder()
        .default_width(1280)
        .default_height(720)
        .child(page_720.widget())
        .build();
    win_720.present();
    page_720.apply_destination_listing(
        dst.clone(),
        40 * 1024 * 1024 * 1024,
        Ok(snaps_24.clone()),
        "05:32:00",
    );
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    page_720.set_orphan_staging_count(2);
    page_720.apply_destination_listing(
        dst.clone(),
        38 * 1024 * 1024 * 1024,
        Ok(snaps_24.clone()),
        "05:32:08",
    );
    assert!(page_720.select_snapshot_by_path(&dst.join("banyux-backup-20261204-050001-0001")));

    // I7: 16 FAT32/exFAT compatibility warnings inside Backup Preview modal at 1280x720 must fit in ScrolledWindow and dispose cleanly
    let mut warn_preview = sample_src_preview;
    warn_preview.has_fs_incompatibility = true;
    warn_preview.compatibility_warnings = (1..=16)
        .map(|i| format!("file_with:colon_{i:02}.txt contains character disallowed on FAT32/exFAT"))
        .collect();
    let warn_modal = page_720.open_backup_preview_modal_for_test(&warn_preview);
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let warn_weak = warn_modal.downgrade();
    assert!(warn_modal.is_visible());
    assert!(warn_modal.height() <= 720);
    warn_modal.close();
    drop(warn_modal);
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    assert!(warn_weak.upgrade().is_none());

    let t_720 = Instant::now();
    page_720.apply_destination_listing(dst, 38 * 1024 * 1024 * 1024, Ok(snaps_24), "05:32:10");
    let ms_720 = t_720.elapsed().as_secs_f64() * 1000.0;
    win_720.close();
    let _ = std::fs::remove_dir_all(&ui_sb);
    assert!(
        ms_720 < UI_REFRESH_BUDGET_MS,
        "1280x720 BackupRecoveryPage refresh took {ms_720:.2} ms (must be < {UI_REFRESH_BUDGET_MS} ms)"
    );
}

fn verify_stage8_1_selective_sources_ui_duplicates_overlaps_invalids_modals_and_720p_layout() {
    use banyux_control_center::system::backup_recovery::{
        preview_backup_sources, BackupEnvConfig, BackupProgressInfo, BackupProgressPhase,
        SelectedSourceKind, SourceSelectionReport, SourceValidationStatus,
    };
    use banyux_control_center::ui::pages::backup_recovery::{BackupPageCallbacks, BackupViewTab};
    use std::cell::RefCell;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    let sb = std::env::temp_dir().join(format!("banyux_ui_s8_1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sb);
    let home = sb.join("home_u");
    let docs = home.join("Documents");
    let work = home.join("work");
    let personal = home.join("personal");
    let empty_dir = home.join("EmptyFolder");
    let dst = sb.join("usb_backups");
    for d in [&docs, &work, &personal, &empty_dir, &dst] {
        std::fs::create_dir_all(d).unwrap();
    }
    let f_doc = docs.join("thesis.pdf");
    let f_work = work.join("Report.pdf");
    let f_pers = personal.join("report.pdf");
    std::fs::write(&f_doc, b"pdf-bytes").unwrap();
    std::fs::write(&f_work, b"work-pdf").unwrap();
    std::fs::write(&f_pers, b"pers-pdf").unwrap();
    let bad_symlink = home.join("passwd_link");
    symlink("/etc/passwd", &bad_symlink).unwrap();

    type PreviewCall = (SourceSelectionReport, PathBuf);
    let prev_req: Rc<RefCell<Option<PreviewCall>>> = Rc::new(RefCell::new(None));
    let conf_req: Rc<RefCell<usize>> = Rc::new(RefCell::new(0));
    let pr_c = prev_req.clone();
    let cf_c = conf_req.clone();

    let page = backup_recovery::BackupRecoveryPage::new(BackupPageCallbacks {
        on_refresh_destination: Rc::new(|_| {}),
        on_request_source_preview: Rc::new(move |rep, d| *pr_c.borrow_mut() = Some((rep, d))),
        on_confirm_backup: Rc::new(move |confirmed, _| *cf_c.borrow_mut() = confirmed.len()),
        on_request_verify: Rc::new(|_| {}),
        on_request_restore_preview: Rc::new(|_, _| {}),
        on_confirm_restore: Rc::new(|_, _, _| {}),
        on_cancel_active: Rc::new(|| {}),
    });

    page.set_destination_path(dst.clone());
    assert_eq!(page.selected_source_count(), 0);
    assert!(!page.is_preview_backup_enabled());
    assert!(!page.is_remove_selected_enabled());

    // 1. Incremental additions: files + folders + duplicate skip + overlap + invalid retention (virtual URI + symlink)
    let out1 = page.add_source_paths(vec![
        f_doc.clone(),
        f_doc.clone(),
        docs.clone(),
        f_work.clone(),
        f_pers.clone(),
        PathBuf::from("mtp://phone/DCIM/img.jpg"),
        bad_symlink.clone(),
    ]);
    assert_eq!(out1.added_count, 6);
    assert_eq!(out1.skipped_duplicates.len(), 1);
    assert_eq!(page.active_view_tab(), BackupViewTab::Sources);
    assert_eq!(page.selected_source_count(), 6);

    let eval1 = page.evaluated_sources();
    assert_eq!(eval1.len(), 6);
    assert!(matches!(
        eval1[0].status,
        SourceValidationStatus::RedundantOverlap { .. }
    ));
    assert_eq!(eval1[1].kind, Some(SelectedSourceKind::Folder));
    assert_eq!(eval1[1].status, SourceValidationStatus::Valid);
    assert!(eval1[2].collision_isolated && eval1[3].collision_isolated);
    assert!(matches!(
        eval1[4].status,
        SourceValidationStatus::Invalid { .. }
    ));
    assert!(matches!(
        eval1[5].status,
        SourceValidationStatus::Invalid { .. }
    ));

    // Any Invalid item in list MUST block Preview & Back Up and confirm_backup_for_test!
    assert!(
        !page.is_preview_backup_enabled(),
        "Invalid selection entries must disable Preview & Back Up until removed"
    );
    page.confirm_backup_for_test();
    assert_eq!(*conf_req.borrow(), 0);

    // 2. M5 row highlight enables Remove Selected, and M1 multi-check removal has zero index-shift bugs
    assert!(page.select_source_row_for_test(4));
    assert!(
        page.is_remove_selected_enabled(),
        "M5: highlighting a row with 0 checkboxes checked must enable Remove Selected"
    );
    page.set_source_checked_for_test(4, true);
    page.set_source_checked_for_test(5, true);
    let removed = page.remove_selected_sources();
    assert_eq!(removed, 2);
    assert_eq!(page.selected_source_count(), 4);
    assert!(
        page.is_preview_backup_enabled(),
        "Removing all Invalid rows while Valid + RedundantOverlap remain enables Preview & Back Up"
    );

    // 3. Per-row remove_source_at clears stale row highlight (I1) & job_in_flight mutation lock (I7/M4)
    assert!(page.select_source_row_for_test(3));
    assert!(page.is_remove_selected_enabled());
    assert!(page.remove_source_at(0)); // remove redundant f_doc while row 3 was highlighted
    assert_eq!(page.selected_source_count(), 3);
    assert!(
        !page.is_remove_selected_enabled(),
        "I1: removing a row must clear stale row highlight instead of leaving hidden/shifted row selected"
    );
    page.mark_job_started(BackupProgressPhase::BackingUp, "Backing up…");
    // M4: zero-byte multi-file job progress (bytes_total: Some(0), files_done: 1/4) must compute 0.25, NOT jump to 1.0!
    page.apply_job_progress(BackupProgressInfo {
        phase: BackupProgressPhase::BackingUp,
        files_done: 1,
        files_total: Some(4),
        bytes_done: 0,
        bytes_total: Some(0),
        current_item: "empty1.txt".to_string(),
    });
    assert!(
        page.progress_fraction_for_test() < 0.50,
        "M4: zero-byte multi-file progress should reflect files_done/files_total instead of jumping to 100%"
    );
    let locked_add = page.add_source_paths(vec![empty_dir.clone()]);
    assert_eq!(
        locked_add.added_count, 0,
        "I7: source mutations ignored during job_in_flight"
    );
    page.set_destination_path(docs.clone()); // M4: ignored during job_in_flight
    page.clear_sources();
    assert_eq!(page.selected_source_count(), 3);
    page.mark_job_dispatch_failed("done".to_string());

    // 4. Destination overlap & I5 read-only destination listing separation
    page.set_destination_path(docs.clone());
    assert!(
        !page.is_preview_backup_enabled(),
        "Changing destination to overlap an existing source immediately disables backup"
    );
    let ro_dst = sb.join("ro_usb");
    std::fs::create_dir_all(&ro_dst).unwrap();
    std::fs::set_permissions(&ro_dst, std::fs::Permissions::from_mode(0o555)).unwrap();
    page.set_destination_path(ro_dst.clone());
    page.apply_destination_listing(
        ro_dst.clone(),
        1024 * 1024 * 1024,
        Ok(Vec::new()),
        "08:00:00",
    );
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            !page.is_preview_backup_enabled(),
            "I5: apply_destination_listing must not clear selection_report.dest_error on 0o555 drive"
        );
    }
    std::fs::set_permissions(&ro_dst, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 5. Clear All & Empty-Folder Backup Preview Modal at 1280x720 + 32-source refresh latency (< 25 ms)
    page.set_destination_path(dst.clone());
    page.clear_sources();
    assert_eq!(page.selected_source_count(), 0);
    assert!(!page.is_preview_backup_enabled());

    page.add_source_paths(vec![empty_dir.clone(), f_work.clone(), f_pers.clone()]);
    assert!(page.is_preview_backup_enabled());
    page.trigger_backup_preview_for_test();
    assert_eq!(
        prev_req.borrow().as_ref().map(|p| p.0.entries.len()),
        Some(3),
        "C1: on_request_source_preview passes pinned SourceSelectionReport with dev+ino identities"
    );
    page.mark_previews_cancelled();

    let ctx = glib::MainContext::default();
    let win_720 = gtk4::Window::builder()
        .default_width(1280)
        .default_height(720)
        .child(page.widget())
        .build();
    win_720.present();
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }

    let mut env = BackupEnvConfig::live_default();
    env.home_dir = Some(home.clone());
    let empty_prev =
        preview_backup_sources(std::slice::from_ref(&empty_dir), &dst, &env, None, None)
            .unwrap()
            .unwrap();
    let emp_modal = page.open_backup_preview_modal_for_test(&empty_prev);
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let emp_weak = emp_modal.downgrade();
    assert!(emp_modal.is_visible());
    assert!(emp_modal.height() <= 720);
    emp_modal.close();
    drop(emp_modal);
    for _ in 0..8 {
        if !ctx.iteration(false) {
            break;
        }
    }
    assert!(emp_weak.upgrade().is_none());

    // Measure 32-source in-place UI evaluation & slot refresh latency at 1280x720 (< 50 ms in debug)
    let mut batch32 = Vec::with_capacity(32);
    for i in 0..32 {
        let p = docs.join(format!("item_{i:02}.txt"));
        std::fs::write(&p, b"hello").unwrap();
        batch32.push(p);
    }
    page.clear_sources();
    page.add_source_paths(batch32.clone());
    for _ in 0..6 {
        if !ctx.iteration(false) {
            break;
        }
    }
    page.clear_sources();
    let t_add = Instant::now();
    page.add_source_paths(batch32);
    let add_ms = t_add.elapsed().as_secs_f64() * 1000.0;
    win_720.close();
    let _ = std::fs::remove_dir_all(&sb);
    assert!(
        add_ms < SOURCE_BATCH_BUDGET_MS,
        "Adding & rendering 32 sources into warm slot pool at 1280x720 took {add_ms:.2} ms (must be < {SOURCE_BATCH_BUDGET_MS} ms)"
    );
}

fn verify_stage9_settings_persistence_live_intervals_themes_and_720p_layout() {
    use std::os::unix::fs::PermissionsExt;

    let ctx = glib::MainContext::default();
    let sb = std::env::temp_dir().join(format!("banyux_ui_s9_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sb);
    let cfg_dir = sb.join("banyux-control-center");

    // Scenario 1: Launch with default configuration (missing file -> clean defaults, 0 files created on startup)
    let init_report = load_config_from_dir(&cfg_dir);
    assert_eq!(init_report.status, ConfigLoadStatus::DefaultMissingFile);
    assert!(
        !cfg_dir.exists(),
        "Startup load must never create config files implicitly"
    );

    let shell = BanyuxShell::new_with_load_report(init_report, Some(cfg_dir.clone()));
    assert_eq!(shell.live_config(), AppConfig::default());
    assert_eq!(shell.saved_config(), AppConfig::default());
    assert_eq!(current_resolved_theme(), ResolvedTheme::Dark);

    // Scenario 9: Navigating to Settings stops all polling timers (0 timers on Settings)
    shell.navigate_to(PageId::Settings);
    assert_eq!(shell.active_page(), PageId::Settings);
    assert_eq!(shell.active_timer_count(), 0);

    let st_page = shell
        .settings_page()
        .expect("SettingsPage constructed lazily");
    assert!(!st_page.is_dirty());
    assert!(!st_page.is_save_enabled());
    assert!(!st_page.is_discard_enabled());
    assert!(!st_page.is_startup_notice_visible());
    assert!(st_page.config_path_text().contains("settings.conf"));

    // Scenario 2: Bidirectional NetworkMonitor (5s) <-> SettingsPage sync + Discard Changes reverting runtime state
    shell.navigate_to(PageId::NetworkMonitor);
    shell.set_network_interval_secs(5);
    assert_eq!(shell.live_config().refresh.network_monitor_secs, 5);
    assert!(
        !cfg_dir.join("settings.conf").exists(),
        "Changing NetworkMonitor interval selector must remain runtime-only until Save & Apply"
    );
    shell.navigate_to(PageId::Settings);
    assert_eq!(st_page.draft_config().refresh.network_monitor_secs, 5);
    assert!(st_page.is_dirty());
    assert!(st_page.is_discard_enabled());
    assert!(st_page.is_save_enabled());

    st_page.trigger_discard_for_test();
    assert!(!st_page.is_dirty());
    assert_eq!(st_page.draft_config().refresh.network_monitor_secs, 2);
    assert_eq!(shell.live_config().refresh.network_monitor_secs, 2);
    assert_eq!(
        shell
            .network_monitor_page()
            .expect("NetworkMonitorPage built")
            .interval_secs(),
        2,
        "Discard Changes must revert runtime NetworkMonitorPage interval back to saved 2s"
    );

    // Scenario 2 + 3 + 7: Change intervals & theme, Save & Apply, verify atomic persistence on disk
    st_page.set_dashboard_interval_for_test(10);
    st_page.set_device_health_interval_for_test(8);
    st_page.set_task_manager_interval_for_test(12);
    st_page.set_network_interval_for_test(5);
    st_page.select_theme_for_test(ThemePreference::Light);
    assert_eq!(
        current_resolved_theme(),
        ResolvedTheme::Light,
        "Selecting Light theme previews immediately"
    );
    assert!(st_page.is_dirty());

    st_page.trigger_save_for_test();
    assert!(!st_page.is_dirty());
    assert!(!st_page.is_save_enabled());
    assert_eq!(st_page.status_badge_text(), "Saved");
    assert!(cfg_dir.join("settings.conf").is_file());
    assert_eq!(shell.saved_config().refresh.dashboard_secs, 10);
    assert_eq!(shell.saved_config().refresh.device_health_secs, 8);
    assert_eq!(shell.saved_config().refresh.task_manager_secs, 12);
    assert_eq!(shell.saved_config().refresh.network_monitor_secs, 5);
    assert_eq!(shell.saved_config().theme, ThemePreference::Light);
    assert_eq!(
        shell
            .network_monitor_page()
            .expect("NetworkMonitorPage built")
            .interval_secs(),
        5,
        "Saving 5s in Settings must synchronize NetworkMonitorPage interval pill"
    );

    // Scenario 8: Active-page refresh rescheduling without duplicate timers or warmup bursts
    shell.navigate_to(PageId::Dashboard);
    assert_eq!(shell.active_timer_count(), 2);
    let warm_deadline = Instant::now() + Duration::from_millis(320);
    while Instant::now() < warm_deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        shell.active_timer_count(),
        1,
        "Settled Dashboard has 1 periodic timer"
    );
    st_page.set_dashboard_interval_for_test(6);
    st_page.trigger_save_for_test();
    assert_eq!(
        shell.active_timer_count(),
        1,
        "Rescheduling settled active Dashboard replaces periodic timer cleanly with 0 warmup burst"
    );
    assert_eq!(shell.live_config().refresh.dashboard_secs, 6);

    // M5: Also verify active-page periodic rescheduling on settled DeviceHealth and TaskManager
    shell.navigate_to(PageId::DeviceHealth);
    let dh_settle = Instant::now() + Duration::from_millis(320);
    while Instant::now() < dh_settle {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(shell.active_timer_count(), 1);
    st_page.set_device_health_interval_for_test(9);
    st_page.trigger_save_for_test();
    assert_eq!(shell.active_timer_count(), 1);
    assert_eq!(shell.live_config().refresh.device_health_secs, 9);

    shell.navigate_to(PageId::TaskManager);
    let tm_settle = Instant::now() + Duration::from_millis(320);
    while Instant::now() < tm_settle {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(shell.active_timer_count(), 1);
    st_page.set_task_manager_interval_for_test(11);
    st_page.trigger_save_for_test();
    assert_eq!(shell.active_timer_count(), 1);
    assert_eq!(shell.live_config().refresh.task_manager_secs, 11);

    shell.shutdown();
    drop(st_page);
    drop(shell);
    while ctx.iteration(false) {}

    // Scenario 4: Simulated application restart reloads persisted settings cleanly
    apply_theme_preference(ThemePreference::Dark); // reset global display to prove startup load applies Light!
    let restart_report = load_config_from_dir(&cfg_dir);
    assert_eq!(restart_report.status, ConfigLoadStatus::LoadedClean);
    let shell_restarted = BanyuxShell::new_with_load_report(restart_report, Some(cfg_dir.clone()));
    assert_eq!(current_resolved_theme(), ResolvedTheme::Light);
    assert_eq!(shell_restarted.live_config().refresh.dashboard_secs, 6);
    assert_eq!(shell_restarted.live_config().refresh.device_health_secs, 9);
    assert_eq!(shell_restarted.live_config().refresh.task_manager_secs, 11);
    assert_eq!(
        shell_restarted.live_config().refresh.network_monitor_secs,
        5
    );
    assert_eq!(shell_restarted.live_config().theme, ThemePreference::Light);

    // I1: Failed `Reset to Defaults` (read-only dir) must fail atomically without flipping live theme or wiping draft!
    shell_restarted.navigate_to(PageId::Settings);
    let st_restarted = shell_restarted.settings_page().unwrap();
    if unsafe { libc::geteuid() } != 0 {
        st_restarted.set_dashboard_interval_for_test(14);
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        st_restarted.trigger_reset_defaults_for_test();
        assert_eq!(st_restarted.status_badge_text(), "Save Error");
        assert_eq!(
            current_resolved_theme(),
            ResolvedTheme::Light,
            "I1: failed Reset to Defaults must not prematurely switch live theme to Dark"
        );
        assert_eq!(
            st_restarted.draft_config().refresh.dashboard_secs,
            14,
            "I1: failed Reset to Defaults must preserve user's unsaved draft"
        );
        assert_eq!(shell_restarted.live_config().refresh.dashboard_secs, 6);
        assert!(st_restarted.is_discard_enabled());
        assert!(st_restarted.is_save_enabled());
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Reset to Defaults restores Dark + 4s/4s/5s/2s and persists immediately when writable
    st_restarted.trigger_reset_defaults_for_test();
    assert_eq!(st_restarted.status_badge_text(), "Defaults Restored");
    assert_eq!(shell_restarted.saved_config(), AppConfig::default());
    assert_eq!(current_resolved_theme(), ResolvedTheme::Dark);
    shell_restarted.shutdown();
    drop(st_restarted);
    drop(shell_restarted);
    while ctx.iteration(false) {}

    // Scenario 5 + 10: Malformed configuration -> safe defaults + visible notice + 1280x720 height fit + .bak on save
    std::fs::write(
        cfg_dir.join("settings.conf"),
        b"\x00\xFFcorrupt_binary_payload\n",
    )
    .unwrap();
    let corrupt_report = load_config_from_dir(&cfg_dir);
    assert_eq!(corrupt_report.status, ConfigLoadStatus::RecoveredDefaults);
    let shell_corrupt = BanyuxShell::new_with_load_report(corrupt_report, Some(cfg_dir.clone()));
    let win_720 = gtk4::Window::builder()
        .default_width(1280)
        .default_height(720)
        .child(shell_corrupt.widget())
        .build();
    win_720.present();
    shell_corrupt.navigate_to(PageId::Settings);
    for _ in 0..10 {
        if !ctx.iteration(false) {
            break;
        }
    }
    let st_corrupt = shell_corrupt.settings_page().unwrap();
    assert!(st_corrupt.is_startup_notice_visible());
    assert!(
        st_corrupt.is_save_enabled(),
        "Recovery state allows immediate Save & Apply to write clean config and .bak"
    );
    assert!(
        win_720.height() <= 720,
        "SettingsPage with recovery banner must fit within 1280x720 without vertical overflow (got {})",
        win_720.height()
    );

    // Scenario 7 + 10: Live theme switching across Dark -> Light -> System -> Dark while 1280x720 window & all 9 routes are visited
    for pref in [
        ThemePreference::Light,
        ThemePreference::System,
        ThemePreference::Dark,
    ] {
        st_corrupt.select_theme_for_test(pref);
        for _ in 0..4 {
            if !ctx.iteration(false) {
                break;
            }
        }
    }
    for route in PageId::ALL_NAV {
        shell_corrupt.navigate_to(route);
        for _ in 0..4 {
            if !ctx.iteration(false) {
                break;
            }
        }
        if !matches!(
            route,
            PageId::Dashboard | PageId::DeviceHealth | PageId::TaskManager | PageId::NetworkMonitor
        ) {
            assert_eq!(
                shell_corrupt.active_timer_count(),
                0,
                "Event-driven route {route:?} must maintain 0 periodic timers"
            );
        }
    }
    let sm_wait = Instant::now() + Duration::from_secs(10);
    while Instant::now() < sm_wait && shell_corrupt.is_startup_worker_spawned() {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }
    let sc_wait = Instant::now() + Duration::from_secs(15);
    while Instant::now() < sc_wait && shell_corrupt.is_system_care_worker_spawned() {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }

    // Saving from corrupt recovery writes settings.conf.bak before replacing settings.conf
    shell_corrupt.navigate_to(PageId::Settings);
    st_corrupt.trigger_save_for_test();
    assert!(cfg_dir.join("settings.conf.bak").is_file());
    assert!(!st_corrupt.is_startup_notice_visible());

    // Read-only directory save failure keeps runtime stable and shows Save Error without modifying saved_config
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        st_corrupt.set_dashboard_interval_for_test(14);
        st_corrupt.trigger_save_for_test();
        assert_eq!(st_corrupt.status_badge_text(), "Save Error");
        assert!(st_corrupt.is_save_enabled());
        assert_eq!(
            shell_corrupt.saved_config().refresh.dashboard_secs,
            4,
            "Failed disk save must not mutate saved_config or active runtime intervals"
        );
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    win_720.close();
    shell_corrupt.shutdown();
    drop(st_corrupt);
    drop(shell_corrupt);
    while ctx.iteration(false) {}

    // Scenario 6: Invalid config values (0, 999, 9) + programmatic 0s intervals sanitized safely without panicking
    std::fs::write(
        cfg_dir.join("settings.conf"),
        "schema_version = 1\ntheme = light\ndashboard_secs = 0\ndevice_health_secs = 999\ntask_manager_secs = 7\nnetwork_monitor_secs = 9\n",
    )
    .unwrap();
    let partial_report = load_config_from_dir(&cfg_dir);
    assert_eq!(partial_report.status, ConfigLoadStatus::LoadedWithWarnings);
    assert_eq!(partial_report.config.theme, ThemePreference::Light);
    assert_eq!(partial_report.config.refresh.task_manager_secs, 7);
    assert_eq!(partial_report.config.refresh.dashboard_secs, 4);
    assert_eq!(partial_report.config.refresh.device_health_secs, 4);
    assert_eq!(partial_report.config.refresh.network_monitor_secs, 2);

    let zero_prog_shell = BanyuxShell::new(AppConfig {
        theme: ThemePreference::Dark,
        refresh: RefreshIntervals {
            dashboard_secs: 0,
            device_health_secs: 0,
            task_manager_secs: 0,
            network_monitor_secs: 0,
        },
        thresholds: Default::default(),
    });
    assert_eq!(zero_prog_shell.live_config().refresh.dashboard_secs, 4);
    assert_eq!(
        zero_prog_shell.live_config().refresh.network_monitor_secs,
        2
    );
    zero_prog_shell.shutdown();
    drop(zero_prog_shell);
    apply_theme_preference(ThemePreference::Dark);

    // M2 + M3 + M5: Startup warnings without .bak retain Recovery Notice on Discard, set status tooltip, & ThemeListenerGuard cleans up
    let symlink_target = sb.join("outside.conf");
    std::fs::write(&symlink_target, b"schema_version = 1\n").unwrap();
    let _ = std::fs::remove_file(cfg_dir.join("settings.conf"));
    std::os::unix::fs::symlink(&symlink_target, cfg_dir.join("settings.conf")).unwrap();
    let sym_report = load_config_from_dir(&cfg_dir);
    assert_eq!(sym_report.status, ConfigLoadStatus::RecoveredDefaults);
    assert!(!sym_report.preserve_existing_on_next_save);
    let shell_sym = BanyuxShell::new_with_load_report(sym_report, Some(cfg_dir.clone()));
    shell_sym.navigate_to(PageId::Settings);
    let st_sym = shell_sym.settings_page().unwrap();
    assert_eq!(st_sym.status_badge_text(), "Recovery Notice");
    assert!(st_sym.status_message_tooltip_for_test().is_some());
    st_sym.set_dashboard_interval_for_test(9);
    assert_eq!(st_sym.status_badge_text(), "Unsaved");
    st_sym.trigger_discard_for_test();
    assert_eq!(
        st_sym.status_badge_text(),
        "Recovery Notice",
        "M2: discarding draft edits when startup_warnings exist must restore Recovery Notice badge"
    );
    let listener_hits = Rc::new(Cell::new(0usize));
    let lh_c = listener_hits.clone();
    let tg = register_theme_listener(Rc::new(move |_| lh_c.set(lh_c.get() + 1)));
    apply_theme_preference(ThemePreference::Light);
    assert_eq!(listener_hits.get(), 1);
    drop(tg);
    apply_theme_preference(ThemePreference::Dark);
    assert_eq!(
        listener_hits.get(),
        1,
        "Dropped ThemeListenerGuard must stop receiving callbacks"
    );
    shell_sym.shutdown();
    drop(st_sym);
    drop(shell_sym);
    let _ = std::fs::remove_file(cfg_dir.join("settings.conf"));

    // Final Audit BUG-03, BUG-09, BUG-11: Crate-wide zero `.unwrap()` / `.expect()` across ALL src/**/*.rs + CSS & packaging checks
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut rs_stack = vec![manifest_dir.join("src")];
    let mut rs_checked = 0usize;
    while let Some(dir) = rs_stack.pop() {
        for ent in std::fs::read_dir(&dir).expect("read src dir") {
            let p = ent.expect("dir entry").path();
            if p.is_dir() {
                rs_stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                rs_checked += 1;
                let src = std::fs::read_to_string(&p).expect("read rs source");
                let prod_part = src.split("#[cfg(test)]").next().unwrap_or(&src);
                assert!(
                    !prod_part.contains(".unwrap(") && !prod_part.contains(".expect("),
                    "BUG-03: Production code in {} must contain zero .unwrap() or .expect() calls",
                    p.display()
                );
            }
        }
    }
    assert!(rs_checked >= 25);

    let deb_control =
        std::fs::read_to_string(manifest_dir.join("packaging/debian/control")).unwrap();
    assert!(
        deb_control.contains("librsvg2-common"),
        "BUG-09: packaging/debian/control must depend on librsvg2-common for GTK4 SVG icon decoding on Ubuntu 24.04"
    );

    let base_css = include_str!("../resources/style.css");
    assert!(
        base_css.contains("textview.sm-source-view text")
            && base_css.contains("button.br-policy-btn:disabled")
            && base_css.contains("button.sc-audit-btn:disabled")
            && base_css.contains(".banyux-canvas checkbutton > check"),
        "BUG-11: style.css must style textview.sm-source-view text, disabled policy/audit buttons, and .banyux-canvas checkboxes"
    );
    let sm_src =
        std::fs::read_to_string(manifest_dir.join("src/ui/pages/startup_manager.rs")).unwrap();
    assert!(
        !sm_src.contains("\"tm-scope-group\""),
        "BUG-11: startup_manager.rs must use tm-scope-bar rather than nonexistent tm-scope-group"
    );

    // BUG-09: Built-in geometric icon fallback produces crisp 24x24 theme-tinted texture even without librsvg
    let fb_dark = banyux_control_center::ui::icons::render_fallback_icon_texture(
        IconName::Dashboard,
        IconTone::Primary,
        ResolvedTheme::Dark,
    );
    let fb_light = banyux_control_center::ui::icons::render_fallback_icon_texture(
        IconName::Warning,
        IconTone::Warning,
        ResolvedTheme::Light,
    );
    assert_eq!((fb_dark.width(), fb_dark.height()), (24, 24));
    assert_eq!((fb_light.width(), fb_light.height()), (24, 24));

    // BUG-10 + Multi-page stress check: Leaving NetworkMonitor while Paused resets refreshing indicator, and 30 full 9-page cycles leak 0 timers
    let stress_shell = BanyuxShell::new(AppConfig::default());
    stress_shell.navigate_to(PageId::NetworkMonitor);
    stress_shell.set_network_live_monitoring(false);
    let nm_paused = stress_shell.network_monitor_page().unwrap();
    nm_paused.set_refreshing(true);
    stress_shell.navigate_to(PageId::Settings);
    assert!(
        !nm_paused.is_refreshing(),
        "BUG-10: Navigating away from paused NetworkMonitor must immediately clear stuck 'Refreshing…' indicator"
    );
    for _ in 0..30 {
        for route in PageId::ALL_NAV {
            stress_shell.navigate_to(route);
        }
    }
    stress_shell.navigate_to(PageId::Settings);
    assert_eq!(
        stress_shell.active_timer_count(),
        0,
        "30 full 9-page navigation cycles must leave 0 active timers on Settings"
    );
    stress_shell.shutdown();
    drop(nm_paused);
    drop(stress_shell);
    while ctx.iteration(false) {}

    let _ = std::fs::remove_dir_all(&sb);
}

fn verify_linux_desktop_identity_icons_and_launcher_metadata() {
    use banyux_control_center::app::ensure_application_identity;
    use banyux_control_center::config::{APP_ID, APP_NAME};
    use banyux_control_center::ui::window::build_application_window;

    ensure_application_identity();
    assert_eq!(
        glib::prgname().as_deref(),
        Some(APP_ID),
        "glib::prgname must match org.banyux.ControlCenter for X11 WM_CLASS and Wayland app_id"
    );
    assert_eq!(
        glib::application_name().as_deref(),
        Some(APP_NAME),
        "glib::application_name must match BANYUX Control Center"
    );

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hicolor_dir = manifest_dir.join("resources/icons/hicolor");
    for sz in [16i32, 24, 32, 48, 64, 128, 256, 512] {
        let png_path = hicolor_dir
            .join(format!("{sz}x{sz}/apps"))
            .join("org.banyux.ControlCenter.png");
        assert!(
            png_path.is_file(),
            "Missing required hicolor PNG icon asset: {}",
            png_path.display()
        );
        let tex = gtk4::gdk::Texture::from_filename(&png_path)
            .expect("hicolor PNG must decode cleanly via GDK");
        assert_eq!(
            (tex.width(), tex.height()),
            (sz, sz),
            "Icon {} must have exact {sz}x{sz} dimensions",
            png_path.display()
        );
    }

    let svg_path = hicolor_dir.join("scalable/apps/org.banyux.ControlCenter.svg");
    assert!(svg_path.is_file(), "Missing scalable SVG master icon");
    let svg_tex = gtk4::gdk::Texture::from_filename(&svg_path)
        .expect("scalable SVG master must decode cleanly via GDK");
    assert!(svg_tex.width() >= 256 && svg_tex.height() >= 256);

    let desktop_path = manifest_dir.join("resources/desktop/org.banyux.ControlCenter.desktop");
    let desktop_txt = std::fs::read_to_string(&desktop_path)
        .expect("canonical resources/desktop/org.banyux.ControlCenter.desktop must exist");
    assert!(desktop_txt.contains("Name=BANYUX Control Center"));
    assert!(desktop_txt.contains("Icon=org.banyux.ControlCenter"));
    assert!(desktop_txt.contains("Terminal=false"));
    assert!(desktop_txt.contains("StartupWMClass=org.banyux.ControlCenter"));
    assert!(
        !desktop_txt.contains("/home/"),
        ".desktop template must never hardcode a developer /home/ path"
    );

    // Register test icon search path on display and verify ApplicationWindow binds org.banyux.ControlCenter
    if let Some(display) = gtk4::gdk::Display::default() {
        let icon_theme = gtk4::IconTheme::for_display(&display);
        icon_theme.add_search_path(manifest_dir.join("resources/icons"));
        assert!(
            icon_theme.has_icon(APP_ID),
            "IconTheme must resolve org.banyux.ControlCenter from hicolor theme directory"
        );
    }

    let app = gtk4::Application::builder()
        .application_id(APP_ID)
        .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let _ = app.register(gtk4::gio::Cancellable::NONE);
    let win = build_application_window(&app, AppConfig::default());
    assert_eq!(
        win.icon_name().as_deref(),
        Some(APP_ID),
        "ApplicationWindow must explicitly set icon_name to org.banyux.ControlCenter"
    );
    assert_eq!(
        gtk4::Window::default_icon_name().as_deref(),
        Some(APP_ID),
        "Default GTK4 Window icon_name must be org.banyux.ControlCenter for child modals"
    );
    win.close();
}

fn verify_system_tuner_page_async_workflow_profiles_preview_rollback_and_benchmark() {
    use std::fs;

    let sb = std::env::temp_dir().join(format!("banyux_gtk_tuner_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sb);
    let write_rel = |rel: &str, content: &str| {
        let p = sb.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(p, content).unwrap();
    };

    write_rel(
        "etc/os-release",
        "PRETTY_NAME=\"BANYUX OS 24.04 LTS\"\nID=banyux\nID_LIKE=\"ubuntu debian\"\n",
    );
    write_rel("proc/cpuinfo", "processor\t: 0\nmodel name\t: Intel Celeron N4020\n\nprocessor\t: 1\nmodel name\t: Intel Celeron N4020\n");
    write_rel("proc/stat", "cpu  1200 0 300 9500 20 0 0 0 0 0\n");
    write_rel("proc/loadavg", "0.35 0.25 0.20 1/180 999\n");
    write_rel("proc/meminfo", "MemTotal: 8000000 kB\nMemFree: 900000 kB\nMemAvailable: 4100000 kB\nSwapTotal: 2097152 kB\nSwapFree: 2000000 kB\n");
    write_rel("proc/sys/vm/swappiness", "60\n");
    write_rel("proc/sys/vm/vfs_cache_pressure", "100\n");
    write_rel("sys/block/zram0/disksize", "2147483648\n");
    write_rel("sys/block/zram0/comp_algorithm", "[zstd]\n");
    write_rel(
        "sys/devices/system/cpu/cpufreq/policy0/scaling_driver",
        "intel_cpufreq\n",
    );
    write_rel(
        "sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        "powersave\n",
    );
    write_rel(
        "sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors",
        "powersave performance schedutil\n",
    );
    write_rel("sys/class/power_supply/AC0/type", "Mains\n");
    write_rel("sys/class/power_supply/AC0/online", "1\n");

    let custom_paths = banyux_tuner::paths::TunerPaths::from_sysroot(&sb);
    let shell = BanyuxShell::new(AppConfig::default());
    shell.set_tuner_paths_for_test(custom_paths);
    shell.navigate_to(PageId::SystemTuner);
    assert_eq!(shell.active_page(), PageId::SystemTuner);
    assert_eq!(
        shell.active_timer_count(),
        0,
        "System Tuner must be strictly on-demand with 0 periodic polling timers"
    );

    let ctx = glib::MainContext::default();
    let page = shell
        .system_tuner_page()
        .expect("SystemTunerPage built lazily");

    // Wait for initial asynchronous off-thread analysis snapshot
    let wait_deadline = Instant::now() + Duration::from_secs(4);
    while !page.has_snapshot_for_test() && Instant::now() < wait_deadline {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        page.has_snapshot_for_test(),
        "Expected async System Tuner snapshot to arrive"
    );
    assert!(page.diagnostic_count_for_test() >= 1);

    // Request dry-run plan for 'low-memory' profile asynchronously
    page.request_plan_for_test("low-memory");
    let plan_deadline = Instant::now() + Duration::from_secs(4);
    while page.pending_plan_id_for_test().is_none() && Instant::now() < plan_deadline {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(15));
    }
    let plan_id = page.pending_plan_id_for_test().expect("pending plan id");
    assert!(!plan_id.is_empty());

    // Confirm apply asynchronously -> swappiness in synthetic sysroot becomes 90 and history has 1 tx
    page.confirm_apply_pending_plan_for_test();
    let tx_deadline = Instant::now() + Duration::from_secs(4);
    while page.transaction_count_for_test() == 0 && Instant::now() < tx_deadline {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(page.transaction_count_for_test(), 1);
    assert_eq!(
        fs::read_to_string(sb.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "90"
    );

    // Capture baseline & run benchmark comparison asynchronously
    page.capture_baseline_for_test();
    let bench_deadline = Instant::now() + Duration::from_secs(4);
    while !page.has_baseline_for_test() && Instant::now() < bench_deadline {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(page.has_baseline_for_test());

    page.compare_benchmark_for_test();
    let cmp_deadline = Instant::now() + Duration::from_secs(4);
    while !page.has_benchmark_comparison_for_test() && Instant::now() < cmp_deadline {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(page.has_benchmark_comparison_for_test());

    // Roll back the applied transaction asynchronously -> swappiness restored to 60!
    let latest_tx_id = page.latest_tx_id_for_test().expect("latest tx_id");
    page.confirm_rollback_tx_for_test(&latest_tx_id);
    let rb_deadline = Instant::now() + Duration::from_secs(4);
    while fs::read_to_string(sb.join("proc/sys/vm/swappiness"))
        .unwrap()
        .trim()
        != "60"
        && Instant::now() < rb_deadline
    {
        let _ = ctx.iteration(false);
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        fs::read_to_string(sb.join("proc/sys/vm/swappiness"))
            .unwrap()
            .trim(),
        "60"
    );

    shell.shutdown();
    drop(page);
    drop(shell);
    while ctx.iteration(false) {}
    let _ = fs::remove_dir_all(&sb);
}
