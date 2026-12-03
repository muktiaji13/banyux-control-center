// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use sysinfo::{MemoryRefreshKind, System};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemorySnapshot {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub usage_percent: f32,
}

pub fn collect_memory(sys: &mut System) -> MemorySnapshot {
    sys.refresh_memory_specifics(MemoryRefreshKind::new().with_ram());
    let total_bytes = sys.total_memory();
    let used_bytes = sys.used_memory().min(total_bytes);
    let usage_percent = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 100.0) as f32
    } else {
        0.0
    }
    .clamp(0.0, 100.0);

    MemorySnapshot {
        used_bytes,
        total_bytes,
        usage_percent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_collector_reads_ram_without_process_refresh() {
        let mut sys = System::new();
        let mem = collect_memory(&mut sys);
        assert!(mem.total_bytes > 0);
        assert!(mem.used_bytes <= mem.total_bytes);
        assert!((0.0..=100.0).contains(&mem.usage_percent));
        assert!(sys.processes().is_empty());
    }
}
