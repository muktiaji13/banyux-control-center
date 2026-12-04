// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const MIN_NET_SAMPLE_GAP: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkState {
    Offline,
    Calibrating {
        interface: String,
    },
    Active {
        interface: String,
        rx_bytes_per_sec: u64,
        tx_bytes_per_sec: u64,
    },
}

#[derive(Debug, Clone)]
struct BaselineSample {
    interface: String,
    rx_bytes: u64,
    tx_bytes: u64,
    sampled_at: Instant,
}

#[derive(Debug, Default)]
pub struct NetworkCollector {
    baseline: Option<BaselineSample>,
    last_state: Option<NetworkState>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_baseline(&mut self) {
        self.baseline = None;
        self.last_state = None;
    }

    pub fn sample(&mut self) -> NetworkState {
        let active_iface = detect_active_interface();
        let counters = fs::read_to_string("/proc/net/dev")
            .map(|c| parse_proc_net_dev(&c))
            .unwrap_or_default();
        self.sample_from_inputs(active_iface, &counters, Instant::now())
    }

    pub fn sample_from_inputs(
        &mut self,
        active_iface: Option<String>,
        counters: &[(String, u64, u64)],
        now: Instant,
    ) -> NetworkState {
        let Some(iface) = active_iface else {
            self.baseline = None;
            self.last_state = Some(NetworkState::Offline);
            return NetworkState::Offline;
        };

        let Some(&(_, curr_rx, curr_tx)) = counters.iter().find(|(name, _, _)| name == &iface)
        else {
            self.baseline = None;
            self.last_state = Some(NetworkState::Offline);
            return NetworkState::Offline;
        };

        if let Some(prev) = &self.baseline {
            if prev.interface == iface {
                let elapsed = now.saturating_duration_since(prev.sampled_at);
                if elapsed < MIN_NET_SAMPLE_GAP {
                    return self
                        .last_state
                        .clone()
                        .unwrap_or_else(|| NetworkState::Calibrating {
                            interface: iface.clone(),
                        });
                }

                if curr_rx >= prev.rx_bytes && curr_tx >= prev.tx_bytes {
                    let secs = elapsed.as_secs_f64();
                    let rx_rate = ((curr_rx - prev.rx_bytes) as f64 / secs) as u64;
                    let tx_rate = ((curr_tx - prev.tx_bytes) as f64 / secs) as u64;

                    self.baseline = Some(BaselineSample {
                        interface: iface.clone(),
                        rx_bytes: curr_rx,
                        tx_bytes: curr_tx,
                        sampled_at: now,
                    });
                    let state = NetworkState::Active {
                        interface: iface,
                        rx_bytes_per_sec: rx_rate,
                        tx_bytes_per_sec: tx_rate,
                    };
                    self.last_state = Some(state.clone());
                    return state;
                }
            }
        }

        self.baseline = Some(BaselineSample {
            interface: iface.clone(),
            rx_bytes: curr_rx,
            tx_bytes: curr_tx,
            sampled_at: now,
        });
        let state = NetworkState::Calibrating { interface: iface };
        self.last_state = Some(state.clone());
        state
    }
}

fn iface_link_usable(iface: &str) -> bool {
    let base = Path::new("/sys/class/net").join(iface);
    if let Ok(oper) = fs::read_to_string(base.join("operstate")) {
        if oper.trim() == "down" {
            return false;
        }
    }
    if let Ok(carrier) = fs::read_to_string(base.join("carrier")) {
        if carrier.trim() == "0" {
            return false;
        }
    }
    true
}

fn detect_active_interface() -> Option<String> {
    if let Ok(route) = fs::read_to_string("/proc/net/route") {
        if let Some(iface) = parse_default_route_iface(&route) {
            if iface_link_usable(&iface) {
                return Some(iface);
            }
        }
    }

    let entries = fs::read_dir(Path::new("/sys/class/net")).ok()?;
    let mut states = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let oper = fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
        states.push((name, oper));
    }
    select_fallback_iface(&states)
}

pub fn parse_default_route_iface(route_content: &str) -> Option<String> {
    let mut best: Option<(u32, &str)> = None;

    for line in route_content.lines().skip(1) {
        let mut it = line.split_whitespace();
        let Some(iface) = it.next() else { continue };
        let Some(dest) = it.next() else { continue };
        let _gateway = it.next();
        let Some(flags_str) = it.next() else { continue };
        let _refcnt = it.next();
        let _use_cnt = it.next();
        let Some(metric_str) = it.next() else {
            continue;
        };
        let Some(mask) = it.next() else { continue };

        let Ok(flags) = u32::from_str_radix(flags_str, 16) else {
            continue;
        };
        let metric: u32 = metric_str.parse().unwrap_or(u32::MAX);

        // Require RTF_UP (0x1), reject RTF_REJECT (0x200), and require /0 default mask (00000000)
        if iface != "lo"
            && dest == "00000000"
            && mask == "00000000"
            && (flags & 0x1) != 0
            && (flags & 0x200) == 0
            && best.as_ref().map_or(true, |(m, _)| metric < *m)
        {
            best = Some((metric, iface));
        }
    }

    best.map(|(_, iface)| iface.to_string())
}

pub fn select_fallback_iface(iface_operstates: &[(String, String)]) -> Option<String> {
    let mut best: Option<(u8, &str)> = None;

    for (name, oper) in iface_operstates {
        if oper.trim() != "up" {
            continue;
        }
        if name == "lo"
            || name.starts_with("veth")
            || name.starts_with("docker")
            || name.starts_with("virbr")
            || name.starts_with("br-")
        {
            continue;
        }
        let prio = if name.starts_with("en")
            || name.starts_with("eth")
            || name.starts_with("wl")
            || name.starts_with("ww")
        {
            0
        } else {
            1
        };
        if best.map_or(true, |(cur_p, cur_n)| {
            (prio, name.as_str()) < (cur_p, cur_n)
        }) {
            best = Some((prio, name.as_str()));
        }
    }

    best.map(|(_, n)| n.to_string())
}

pub fn parse_proc_net_dev(dev_content: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in dev_content.lines() {
        let Some((iface_raw, stats_raw)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() {
            continue;
        }
        let mut fields = stats_raw.split_whitespace();
        let Some(rx_str) = fields.next() else {
            continue;
        };
        let Some(tx_str) = fields.nth(7) else {
            continue;
        };
        if let (Ok(rx), Ok(tx)) = (rx_str.parse::<u64>(), tx_str.parse::<u64>()) {
            out.push((iface.to_string(), rx, tx));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_route_proc_net_dev_and_fallback_priority() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        assert_eq!(parse_default_route_iface(route), Some("wlp2s0".to_string()));

        let dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   10000     100    0    0    0     0          0         0    10000     100    0    0    0     0       0          0
wlp2s0: 1500000    1200    0    0    0     0          0         0   450000     800    0    0    0     0       0          0
";
        let parsed = parse_proc_net_dev(dev);
        assert_eq!(
            parsed,
            vec![
                ("lo".to_string(), 10_000, 10_000),
                ("wlp2s0".to_string(), 1_500_000, 450_000),
            ]
        );

        let fallback = select_fallback_iface(&[
            ("lo".into(), "unknown".into()),
            ("docker0".into(), "up".into()),
            ("enp3s0".into(), "up".into()),
        ]);
        assert_eq!(fallback, Some("enp3s0".to_string()));
    }

    #[test]
    fn computes_rx_tx_deltas_and_handles_rollback_and_iface_switch() {
        let mut collector = NetworkCollector::new();
        let t0 = Instant::now();

        let s0 = collector.sample_from_inputs(
            Some("wlp2s0".into()),
            &[("wlp2s0".into(), 1_000_000, 500_000)],
            t0,
        );
        assert_eq!(
            s0,
            NetworkState::Calibrating {
                interface: "wlp2s0".into()
            }
        );

        let s1 = collector.sample_from_inputs(
            Some("wlp2s0".into()),
            &[("wlp2s0".into(), 3_000_000, 900_000)],
            t0 + Duration::from_secs(2),
        );
        assert_eq!(
            s1,
            NetworkState::Active {
                interface: "wlp2s0".into(),
                rx_bytes_per_sec: 1_000_000,
                tx_bytes_per_sec: 200_000,
            }
        );

        let rapid = collector.sample_from_inputs(
            Some("wlp2s0".into()),
            &[("wlp2s0".into(), 3_001_000, 900_500)],
            t0 + Duration::from_millis(2050),
        );
        assert_eq!(rapid, s1);

        let s2 = collector.sample_from_inputs(
            Some("wlp2s0".into()),
            &[("wlp2s0".into(), 12_000, 4_000)],
            t0 + Duration::from_secs(4),
        );
        assert_eq!(
            s2,
            NetworkState::Calibrating {
                interface: "wlp2s0".into()
            }
        );

        let s3 = collector.sample_from_inputs(
            Some("enp3s0".into()),
            &[("enp3s0".into(), 8_000_000, 2_000_000)],
            t0 + Duration::from_secs(6),
        );
        assert_eq!(
            s3,
            NetworkState::Calibrating {
                interface: "enp3s0".into()
            }
        );

        let s4 = collector.sample_from_inputs(None, &[], t0 + Duration::from_secs(8));
        assert_eq!(s4, NetworkState::Offline);
    }

    #[test]
    fn final_audit_reject_flag_and_nonzero_mask_filtered_in_default_route() {
        // BUG-12: RTF_REJECT (0x0201) and non-default mask must NOT be selected as active default route!
        let routes = concat!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
            "lo\t00000000\t00000000\t0201\t0\t0\t50\t00000000\t0\t0\t0\n",
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
            "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
        );
        assert_eq!(parse_default_route_iface(routes).as_deref(), Some("wlan0"));
    }
}
