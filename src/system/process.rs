// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fs;

pub fn parse_loadavg_total_tasks(content: &str) -> Option<u32> {
    let entities = content.split_whitespace().nth(3)?;
    let (_running, total_str) = entities.split_once('/')?;
    let total: u32 = total_str.parse().ok()?;
    (total > 0).then_some(total)
}

pub fn read_kernel_task_count() -> Option<u32> {
    let raw = fs::read_to_string("/proc/loadavg").ok()?;
    parse_loadavg_total_tasks(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg_parser_extracts_total_tasks_and_rejects_malformed_input() {
        assert_eq!(
            parse_loadavg_total_tasks("0.42 0.38 0.31 2/845 19402\n"),
            Some(845)
        );
        assert_eq!(parse_loadavg_total_tasks("corrupted"), None);
        assert_eq!(
            parse_loadavg_total_tasks("0.1 0.1 0.1 2/notanumber 1"),
            None
        );
        assert!(read_kernel_task_count().is_some_and(|n| n >= 1));
    }
}
