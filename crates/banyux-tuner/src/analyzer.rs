// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::fs_safe::json_escape;
use crate::inspector::SystemProfile;
use crate::metrics::{MetricsSummary, MetricsWindow};
use crate::rules::evaluate_all_rules;
pub use crate::rules::{
    DiagnosticFinding, DiagnosticRiskClass, DiagnosticSeverity, EvidenceConfidence,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottleneckClass {
    NormalUtilization,
    TransientSpike,
    SustainedPressure,
    ConfigurationSuboptimal,
    HardwareLimitation,
    UnsupportedCondition,
    InsufficientEvidence,
}

impl BottleneckClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NormalUtilization => "normal_utilization",
            Self::TransientSpike => "transient_spike",
            Self::SustainedPressure => "sustained_pressure",
            Self::ConfigurationSuboptimal => "configuration_suboptimal",
            Self::HardwareLimitation => "hardware_limitation",
            Self::UnsupportedCondition => "unsupported_condition",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NormalUtilization => "Normal Resource Utilization",
            Self::TransientSpike => "Transient Resource Spike",
            Self::SustainedPressure => "Sustained Performance Pressure",
            Self::ConfigurationSuboptimal => "Suboptimal System Configuration",
            Self::HardwareLimitation => "Hardware Capacity Ceiling",
            Self::UnsupportedCondition => "Unsupported Environment Condition",
            Self::InsufficientEvidence => "Insufficient Diagnostic Evidence",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnalysisReport {
    pub primary_class: BottleneckClass,
    pub summary_explanation: String,
    pub metrics_summary: MetricsSummary,
    pub findings: Vec<DiagnosticFinding>,
}

pub fn analyze_system(profile: &SystemProfile, window: &MetricsWindow) -> AnalysisReport {
    let findings = evaluate_all_rules(profile, window);
    let s = &window.summary;

    if window.samples.len() < 2 {
        return AnalysisReport {
            primary_class: BottleneckClass::InsufficientEvidence,
            summary_explanation: "Fewer than 2 metric samples were collected; delta CPU, swap, and I/O rate diagnostics require at least 2 samples.".to_string(),
            metrics_summary: s.clone(),
            findings,
        };
    }

    let has_sustained_pressure = findings
        .iter()
        .any(|f| matches!(f.rule_id.as_str(), "MEM-001" | "CPU-001" | "IO-001"));
    let has_config_issue = findings.iter().any(|f| {
        matches!(
            f.rule_id.as_str(),
            "CPU-002" | "MEM-003" | "BOOT-001" | "MEM-002" | "DISK-001"
        )
    });

    // Detect transient single-interval CPU burst that settled back down
    let is_transient_spike = !has_sustained_pressure
        && s.max_cpu_busy_pct >= 85.0
        && (s.max_cpu_busy_pct - s.min_cpu_busy_pct) >= 40.0;

    let primary_class = if has_sustained_pressure {
        // If CPU-001 is the ONLY pressure finding on a <= 2-thread CPU with schedutil/performance already active, highlight HardwareLimitation vs SustainedPressure
        let only_cpu_ceiling = findings.len() == 1
            && findings[0].rule_id == "CPU-001"
            && profile.cpu.logical_threads <= 2
            && matches!(
                profile.cpu.scaling_governor.as_deref(),
                Some("schedutil") | Some("performance")
            );
        if only_cpu_ceiling {
            BottleneckClass::HardwareLimitation
        } else {
            BottleneckClass::SustainedPressure
        }
    } else if is_transient_spike {
        BottleneckClass::TransientSpike
    } else if has_config_issue {
        BottleneckClass::ConfigurationSuboptimal
    } else if profile.memory.total_bytes == 0 {
        BottleneckClass::UnsupportedCondition
    } else {
        BottleneckClass::NormalUtilization
    };

    let summary_explanation = match primary_class {
        BottleneckClass::NormalUtilization => format!(
            "System is operating within healthy bounds (avg CPU {:.1}%, available RAM {:.1}%, swap I/O 0 pages).",
            s.avg_cpu_busy_pct, s.latest_mem_available_pct
        ),
        BottleneckClass::TransientSpike => format!(
            "Observed a short-lived CPU burst (peak {:.1}%, trough {:.1}%) that settled without sustained saturation.",
            s.max_cpu_busy_pct, s.min_cpu_busy_pct
        ),
        BottleneckClass::SustainedPressure => format!(
            "Detected sustained resource pressure across the {} ms sampling window ({} diagnostic finding(s)).",
            s.duration_ms,
            findings.len()
        ),
        BottleneckClass::ConfigurationSuboptimal => format!(
            "No immediate thrashing detected, but {} hardware-specific configuration improvement(s) were identified.",
            findings.len()
        ),
        BottleneckClass::HardwareLimitation => {
            "Workload demand exceeds physical CPU core/RAM capacity despite optimal kernel configuration.".to_string()
        }
        BottleneckClass::UnsupportedCondition => {
            "Required Linux /proc or /sys telemetry interfaces were unavailable in this environment.".to_string()
        }
        BottleneckClass::InsufficientEvidence => {
            "Insufficient sampling duration to classify dynamic bottlenecks.".to_string()
        }
    };

    AnalysisReport {
        primary_class,
        summary_explanation,
        metrics_summary: s.clone(),
        findings,
    }
}

pub fn format_analysis_report(r: &AnalysisReport) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("=== BANYUX System Tuner — Performance Analysis Report ===\n");
    out.push_str(&format!(
        "Classification : {} ({})\n",
        r.primary_class.label(),
        r.primary_class.as_str()
    ));
    out.push_str(&format!("Summary        : {}\n", r.summary_explanation));
    out.push_str(&format!(
        "Window Metrics : {} sample(s) over {} ms | avg CPU {:.1}% | iowait {:.1}% | avail RAM {:.1}% | loadavg {:.2}\n",
        r.metrics_summary.sample_count,
        r.metrics_summary.duration_ms,
        r.metrics_summary.avg_cpu_busy_pct,
        r.metrics_summary.avg_iowait_pct,
        r.metrics_summary.latest_mem_available_pct,
        r.metrics_summary.latest_loadavg_1m
    ));

    if r.findings.is_empty() {
        out.push_str("Findings       : None (all diagnostic rules clear)\n");
    } else {
        out.push_str(&format!("Findings ({})   :\n", r.findings.len()));
        for f in &r.findings {
            let sev = match f.severity {
                DiagnosticSeverity::Critical => "CRITICAL",
                DiagnosticSeverity::Warning => "WARNING",
                DiagnosticSeverity::Info => "INFO",
            };
            out.push_str(&format!(
                "  - [{}] {} (v{}, {}): {}\n",
                sev,
                f.rule_id,
                f.rule_version,
                f.confidence.as_str(),
                f.title
            ));
            out.push_str(&format!("    Explanation : {}\n", f.explanation));
            for ev in &f.evidence {
                out.push_str(&format!("    Evidence    : {ev}\n"));
            }
            out.push_str(&format!("    Guidance    : {}\n", f.recommendation_summary));
        }
    }
    out
}

pub fn analysis_report_to_json(r: &AnalysisReport) -> String {
    let findings_json: Vec<String> = r
        .findings
        .iter()
        .map(|f| {
            let ev_json: Vec<String> = f
                .evidence
                .iter()
                .map(|e| format!("\"{}\"", json_escape(e)))
                .collect();
            format!(
                "{{\"rule_id\":\"{}\",\"rule_version\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"confidence\":\"{}\",\"explanation\":\"{}\",\"evidence\":[{}],\"recommendation_summary\":\"{}\",\"risk_class\":\"{}\"}}",
                json_escape(&f.rule_id),
                f.rule_version,
                json_escape(&f.title),
                f.severity.as_str(),
                f.confidence.as_str(),
                json_escape(&f.explanation),
                ev_json.join(","),
                json_escape(&f.recommendation_summary),
                f.risk_class.as_str()
            )
        })
        .collect();

    format!(
        "{{\"primary_class\":\"{}\",\"summary_explanation\":\"{}\",\"metrics\":{{\"sample_count\":{},\"duration_ms\":{},\"avg_cpu_busy_pct\":{:.2},\"avg_iowait_pct\":{:.2},\"latest_mem_available_pct\":{:.2},\"latest_loadavg_1m\":{:.2},\"swap_in_pages_delta\":{},\"swap_out_pages_delta\":{}}},\"findings\":[{}]}}",
        r.primary_class.as_str(),
        json_escape(&r.summary_explanation),
        r.metrics_summary.sample_count,
        r.metrics_summary.duration_ms,
        r.metrics_summary.avg_cpu_busy_pct,
        r.metrics_summary.avg_iowait_pct,
        r.metrics_summary.latest_mem_available_pct,
        r.metrics_summary.latest_loadavg_1m,
        r.metrics_summary.swap_in_pages_delta,
        r.metrics_summary.swap_out_pages_delta,
        findings_json.join(",")
    )
}
