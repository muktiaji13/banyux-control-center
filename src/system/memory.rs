// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use sysinfo::{MemoryRefreshKind, System};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemorySnapshot {
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub usage_percent: f32,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_usage_percent: Option<f32>,
}

impl MemorySnapshot {
    pub fn from_raw(
        total_bytes: u64,
        used_bytes: u64,
        available_bytes: u64,
        swap_total_bytes: u64,
        swap_used_bytes: u64,
    ) -> Self {
        let used_bytes = used_bytes.min(total_bytes);
        let available_bytes = available_bytes.min(total_bytes);
        let usage_percent = if total_bytes > 0 {
            (((used_bytes as f64 / total_bytes as f64) * 100.0) as f32).clamp(0.0, 100.0)
        } else {
            0.0
        };

        let swap_used_bytes = swap_used_bytes.min(swap_total_bytes);
        let swap_usage_percent = if swap_total_bytes > 0 {
            Some(
                (((swap_used_bytes as f64 / swap_total_bytes as f64) * 100.0) as f32)
                    .clamp(0.0, 100.0),
            )
        } else {
            None
        };

        Self {
            used_bytes,
            available_bytes,
            total_bytes,
            usage_percent,
            swap_used_bytes,
            swap_total_bytes,
            swap_usage_percent,
        }
    }
}

pub fn collect_memory(sys: &mut System) -> MemorySnapshot {
    sys.refresh_memory_specifics(MemoryRefreshKind::new().with_ram().with_swap());
    let total = sys.total_memory();
    let avail = sys.available_memory().min(total);
    let used = total.saturating_sub(avail);
    let swap_total = sys.total_swap();
    let swap_free = sys.free_swap().min(swap_total);
    let swap_used = swap_total.saturating_sub(swap_free);
    MemorySnapshot::from_raw(total, used, avail, swap_total, swap_used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_collector_reads_ram_and_swap_without_process_refresh() {
        let mut sys = System::new();
        let mem = collect_memory(&mut sys);
        assert!(mem.total_bytes > 0);
        assert!(mem.used_bytes <= mem.total_bytes);
        assert!(mem.available_bytes <= mem.total_bytes);
        assert!((0.0..=100.0).contains(&mem.usage_percent));
        assert!(sys.processes().is_empty());
    }

    #[test]
    fn memory_snapshot_handles_zero_and_active_swap_cleanly() {
        let no_swap = MemorySnapshot::from_raw(
            8 * 1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
            6 * 1024 * 1024 * 1024,
            0,
            0,
        );
        assert_eq!(no_swap.usage_percent, 25.0);
        assert_eq!(no_swap.swap_usage_percent, None);

        let with_swap = MemorySnapshot::from_raw(
            8 * 1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
            4 * 1024 * 1024 * 1024,
            1024 * 1024 * 1024,
        );
        assert_eq!(with_swap.swap_usage_percent, Some(25.0));
    }
}
