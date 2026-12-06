// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::current_time_hms;
use banyux_tuner::analyzer::{analyze_system, AnalysisReport};
use banyux_tuner::benchmark::{
    compare_benchmarks, run_benchmark, BenchmarkComparison, BenchmarkSnapshot,
};
use banyux_tuner::inspector::{inspect_system, SystemProfile};
use banyux_tuner::metrics::collect_metrics_window;
use banyux_tuner::paths::TunerPaths;
use banyux_tuner::planner::{create_plan_from_selector, TuningPlan};
use banyux_tuner::profiles::{evaluate_all_profiles, ProfileEvaluation};
use banyux_tuner::recommender::{generate_recommendations, RecommendationReport};
use banyux_tuner::rollback::{rollback_transaction, RollbackReport};
use banyux_tuner::transaction::{apply_plan, list_transactions, ApplyOptions, TransactionRecord};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

#[derive(Debug, Clone)]
pub struct TunerUiSnapshot {
    pub sampled_time_hms: String,
    pub profile: SystemProfile,
    pub analysis: AnalysisReport,
    pub recommendations: RecommendationReport,
    pub profiles: Vec<ProfileEvaluation>,
    pub transactions: Vec<TransactionRecord>,
}

#[derive(Debug, Clone)]
pub enum TunerWorkerEvent {
    SnapshotReady(Result<Box<TunerUiSnapshot>, String>),
    PlanReady(Result<TuningPlan, String>),
    ApplyFinished(Result<(TransactionRecord, Box<TunerUiSnapshot>), String>),
    RollbackFinished(Result<(RollbackReport, Box<TunerUiSnapshot>), String>),
    BaselineCaptured(Result<BenchmarkSnapshot, String>),
    BenchmarkCompared(Result<BenchmarkComparison, String>),
}

enum WorkerCommand {
    RefreshSnapshot(TunerPaths),
    BuildPlan {
        paths: TunerPaths,
        selector: String,
    },
    ApplyConfirmed {
        paths: TunerPaths,
        plan_id: String,
    },
    RollbackConfirmed {
        paths: TunerPaths,
        tx_id: String,
    },
    CaptureBaseline(TunerPaths),
    CompareBenchmark {
        paths: TunerPaths,
        baseline: BenchmarkSnapshot,
    },
    Shutdown,
}

struct WorkerSlot {
    tx: Option<Sender<WorkerCommand>>,
    handle: Option<JoinHandle<()>>,
}

pub struct SystemTunerWorker {
    slot: Mutex<WorkerSlot>,
    paths: Arc<Mutex<TunerPaths>>,
    busy: Arc<AtomicBool>,
    callback: Arc<dyn Fn(TunerWorkerEvent) + Send + Sync>,
}

impl SystemTunerWorker {
    pub fn new(on_event: impl Fn(TunerWorkerEvent) + Send + Sync + 'static) -> Self {
        Self {
            slot: Mutex::new(WorkerSlot {
                tx: None,
                handle: None,
            }),
            paths: Arc::new(Mutex::new(TunerPaths::real_system())),
            busy: Arc::new(AtomicBool::new(false)),
            callback: Arc::new(on_event),
        }
    }

    pub fn set_paths(&self, custom: TunerPaths) {
        if let Ok(mut g) = self.paths.lock() {
            *g = custom;
        }
    }

    pub fn current_paths(&self) -> TunerPaths {
        match self.paths.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }

    pub fn request_refresh(&self) -> bool {
        self.send_cmd(WorkerCommand::RefreshSnapshot(self.current_paths()))
    }

    pub fn request_plan(&self, selector: String) -> bool {
        self.send_cmd(WorkerCommand::BuildPlan {
            paths: self.current_paths(),
            selector,
        })
    }

    pub fn request_apply_confirmed(&self, plan_id: String) -> bool {
        self.send_cmd(WorkerCommand::ApplyConfirmed {
            paths: self.current_paths(),
            plan_id,
        })
    }

    pub fn request_rollback_confirmed(&self, tx_id: String) -> bool {
        self.send_cmd(WorkerCommand::RollbackConfirmed {
            paths: self.current_paths(),
            tx_id,
        })
    }

    pub fn request_capture_baseline(&self) -> bool {
        self.send_cmd(WorkerCommand::CaptureBaseline(self.current_paths()))
    }

    pub fn request_compare_benchmark(&self, baseline: BenchmarkSnapshot) -> bool {
        self.send_cmd(WorkerCommand::CompareBenchmark {
            paths: self.current_paths(),
            baseline,
        })
    }

    fn send_cmd(&self, cmd: WorkerCommand) -> bool {
        let mut guard = match self.slot.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        if guard.tx.is_none() {
            let (tx, rx) = mpsc::channel::<WorkerCommand>();
            let cb = self.callback.clone();
            let busy_flag = self.busy.clone();
            let builder = thread::Builder::new().name("banyux-tuner-wk".to_string());
            let Ok(handle) = builder.spawn(move || {
                while let Ok(msg) = rx.recv() {
                    if matches!(msg, WorkerCommand::Shutdown) {
                        break;
                    }
                    busy_flag.store(true, Ordering::SeqCst);
                    let ev = execute_command(msg);
                    busy_flag.store(false, Ordering::SeqCst);
                    cb(ev);
                }
            }) else {
                return false;
            };
            guard.tx = Some(tx);
            guard.handle = Some(handle);
        }

        if let Some(tx) = &guard.tx {
            tx.send(cmd).is_ok()
        } else {
            false
        }
    }

    pub fn shutdown(&self) {
        let handle = {
            let mut guard = match self.slot.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some(tx) = guard.tx.take() {
                let _ = tx.send(WorkerCommand::Shutdown);
            }
            guard.handle.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.busy.store(false, Ordering::SeqCst);
    }
}

impl Drop for SystemTunerWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn collect_full_snapshot(paths: &TunerPaths) -> Result<Box<TunerUiSnapshot>, String> {
    let profile = inspect_system(paths).map_err(|e| e.to_string())?;
    let sample_ms = if paths.is_synthetic_sysroot { 50 } else { 150 };
    let window = if paths.proc_dir.join("stat").is_file() {
        collect_metrics_window(paths, 2, sample_ms).map_err(|e| e.to_string())?
    } else {
        banyux_tuner::metrics::MetricsWindow::from_samples(Vec::new())
    };
    let analysis = analyze_system(&profile, &window);
    let recommendations = generate_recommendations(paths, &profile, &analysis);
    let profiles = evaluate_all_profiles(paths, &profile);
    let transactions = list_transactions(paths).unwrap_or_default();

    Ok(Box::new(TunerUiSnapshot {
        sampled_time_hms: current_time_hms(),
        profile,
        analysis,
        recommendations,
        profiles,
        transactions,
    }))
}

fn execute_command(cmd: WorkerCommand) -> TunerWorkerEvent {
    match cmd {
        WorkerCommand::RefreshSnapshot(paths) => {
            TunerWorkerEvent::SnapshotReady(collect_full_snapshot(&paths))
        }
        WorkerCommand::BuildPlan { paths, selector } => {
            let res = create_plan_from_selector(&paths, &selector).map_err(|e| e.to_string());
            TunerWorkerEvent::PlanReady(res)
        }
        WorkerCommand::ApplyConfirmed { paths, plan_id } => {
            let res = apply_plan(&paths, &plan_id, ApplyOptions { confirmed: true })
                .map_err(|e| e.to_string())
                .and_then(|tx| collect_full_snapshot(&paths).map(|snap| (tx, snap)));
            TunerWorkerEvent::ApplyFinished(res)
        }
        WorkerCommand::RollbackConfirmed { paths, tx_id } => {
            let res = rollback_transaction(&paths, &tx_id, true)
                .map_err(|e| e.to_string())
                .and_then(|rb| collect_full_snapshot(&paths).map(|snap| (rb, snap)));
            TunerWorkerEvent::RollbackFinished(res)
        }
        WorkerCommand::CaptureBaseline(paths) => {
            let sample_ms = if paths.is_synthetic_sysroot { 50 } else { 120 };
            let res = run_benchmark(&paths, 2, sample_ms, true).map_err(|e| e.to_string());
            TunerWorkerEvent::BaselineCaptured(res)
        }
        WorkerCommand::CompareBenchmark { paths, baseline } => {
            let sample_ms = if paths.is_synthetic_sysroot { 50 } else { 120 };
            let res = run_benchmark(&paths, 2, sample_ms, true)
                .map(|cur| compare_benchmarks(&baseline, &cur))
                .map_err(|e| e.to_string());
            TunerWorkerEvent::BenchmarkCompared(res)
        }
        WorkerCommand::Shutdown => TunerWorkerEvent::SnapshotReady(Err("Shutdown".to_string())),
    }
}
