// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mukutist

use crate::system::current_time_hms;
use std::collections::{HashMap, VecDeque};
use std::ffi::CStr;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_TRAFFIC_HISTORY: usize = 30;
const MIN_SAMPLE_GAP: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Cellular,
    Loopback,
    VpnTunnel,
    Bridge,
    Virtual,
}

impl InterfaceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ethernet => "Ethernet",
            Self::Wifi => "Wi-Fi",
            Self::Cellular => "Cellular",
            Self::Loopback => "Loopback",
            Self::VpnTunnel => "VPN / Tunnel",
            Self::Bridge => "Bridge",
            Self::Virtual => "Virtual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceLocality {
    Physical,
    Virtual,
}

impl InterfaceLocality {
    pub fn label(self) -> &'static str {
        match self {
            Self::Physical => "Physical",
            Self::Virtual => "Virtual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    Up,
    Down,
    Unknown,
}

impl AdminState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Connected,
    Disconnected,
    Dormant,
    Loopback,
    TunnelUp,
    Unavailable,
}

impl LinkState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::Disconnected => "No Carrier",
            Self::Dormant => "Dormant",
            Self::Loopback => "Loopback",
            Self::TunnelUp => "Tunnel Active",
            Self::Unavailable => "Unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpConfigState {
    GlobalAddressing,
    LinkLocalOnly,
    Unconfigured,
}

impl IpConfigState {
    pub fn label(self) -> &'static str {
        match self {
            Self::GlobalAddressing => "IP Configured",
            Self::LinkLocalOnly => "Link-Local Only",
            Self::Unconfigured => "No IP Assigned",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternetReachability {
    NotVerifiedPassive,
    NoDefaultRoute,
    NoLinkOrIp,
}

impl InternetReachability {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotVerifiedPassive => "Not verified (passive local monitor)",
            Self::NoDefaultRoute => "Unavailable (no default route)",
            Self::NoLinkOrIp => "Offline (no active link or IP)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemConnectivity {
    RoutedActive,
    LocalOnly,
    LinkOnlyNoIp,
    Offline,
}

impl SystemConnectivity {
    pub fn headline(self) -> &'static str {
        match self {
            Self::RoutedActive => "Routed Network Active",
            Self::LocalOnly => "Local Network Only",
            Self::LinkOnlyNoIp => "Link Connected — No IP",
            Self::Offline => "Offline / Loopback Only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drop: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drop: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThroughputState {
    Calibrating,
    Active {
        rx_bytes_per_sec: u64,
        tx_bytes_per_sec: u64,
        rx_packets_per_sec: u64,
        tx_packets_per_sec: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficPoint {
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IfAddrMap {
    pub ipv4: HashMap<String, Vec<String>>,
    pub ipv6: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub iface: String,
    pub destination: String,
    pub gateway: Option<String>,
    pub metric: u32,
    pub is_default: bool,
    pub is_ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsConfig {
    pub nameservers: Vec<String>,
    pub search_domains: Vec<String>,
    pub uses_systemd_stub: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAssessment {
    pub interface_up: bool,
    pub link_connected: bool,
    pub ip_state: IpConfigState,
    pub default_route_present: bool,
    pub internet_reachability: InternetReachability,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub kind: InterfaceKind,
    pub locality: InterfaceLocality,
    pub admin_state: AdminState,
    pub link_state: LinkState,
    pub operstate_raw: String,
    pub mac_address: Option<String>,
    pub mtu: Option<u32>,
    pub speed_mbps: Option<u32>,
    pub driver: Option<String>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub default_gateway: Option<String>,
    pub routes: Vec<RouteEntry>,
    pub counters: Option<DevCounters>,
    pub throughput: ThroughputState,
    pub history: Vec<TrafficPoint>,
    pub peak_rx_bps: u64,
    pub peak_tx_bps: u64,
    pub assessment: InterfaceAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMonitorSnapshot {
    pub sampled_time_hms: String,
    pub connectivity: SystemConnectivity,
    pub primary_iface: Option<String>,
    pub default_route: Option<RouteEntry>,
    pub dns: DnsConfig,
    pub interfaces: Vec<InterfaceSnapshot>,
}

pub struct RawNetworkInputs<'a> {
    pub sys_net_dir: &'a Path,
    pub addrs: &'a IfAddrMap,
    pub proc_net_dev: &'a str,
    pub proc_net_route: &'a str,
    pub proc_net_ipv6_route: &'a str,
    pub etc_resolv_conf: &'a str,
    pub systemd_resolv_conf: Option<&'a str>,
    pub now: Instant,
}

#[derive(Debug, Clone)]
struct CounterBaseline {
    counters: DevCounters,
    sampled_at: Instant,
    last_throughput: ThroughputState,
}

#[derive(Default)]
pub struct NetworkMonitorCollector {
    baselines: HashMap<String, CounterBaseline>,
    histories: HashMap<String, VecDeque<TrafficPoint>>,
}

impl NetworkMonitorCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_baselines(&mut self) {
        self.baselines.clear();
        self.histories.clear();
    }

    pub fn tracked_interface_count(&self) -> usize {
        self.baselines.len()
    }

    pub fn collect_live(&mut self) -> NetworkMonitorSnapshot {
        let addrs = collect_live_ifaddrs();
        let proc_net_dev = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let proc_net_route = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let proc_net_ipv6_route = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        let etc_resolv_conf = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let systemd_resolv = fs::read_to_string("/run/systemd/resolve/resolv.conf").ok();

        self.collect_from_raw(RawNetworkInputs {
            sys_net_dir: Path::new("/sys/class/net"),
            addrs: &addrs,
            proc_net_dev: &proc_net_dev,
            proc_net_route: &proc_net_route,
            proc_net_ipv6_route: &proc_net_ipv6_route,
            etc_resolv_conf: &etc_resolv_conf,
            systemd_resolv_conf: systemd_resolv.as_deref(),
            now: Instant::now(),
        })
    }

    pub fn collect_from_raw(&mut self, inputs: RawNetworkInputs<'_>) -> NetworkMonitorSnapshot {
        let dev_map = parse_proc_net_dev_full(inputs.proc_net_dev);
        let mut all_routes = parse_ipv4_routes(inputs.proc_net_route);
        all_routes.extend(parse_ipv6_routes(inputs.proc_net_ipv6_route));

        let dns = parse_dns_config(inputs.etc_resolv_conf, inputs.systemd_resolv_conf);

        let mut iface_names: Vec<String> = Vec::new();
        if let Ok(rd) = fs::read_dir(inputs.sys_net_dir) {
            for entry in rd.flatten() {
                if let Some(s) = entry.file_name().to_str() {
                    if !s.is_empty() {
                        iface_names.push(s.to_string());
                    }
                }
            }
        }
        // Fallback to /proc/net/dev keys if /sys/class/net is unavailable in minimal namespace
        if iface_names.is_empty() {
            iface_names.extend(dev_map.keys().cloned());
        }
        iface_names.sort();
        iface_names.dedup();

        // Evict vanished interfaces so baselines and history maps never grow unbounded
        self.baselines
            .retain(|k, _| iface_names.binary_search(k).is_ok());
        self.histories
            .retain(|k, _| iface_names.binary_search(k).is_ok());

        let metas: Vec<(String, SysfsIfaceMeta)> = iface_names
            .into_iter()
            .map(|name| {
                let iface_dir = inputs.sys_net_dir.join(&name);
                let meta = read_sysfs_iface_meta(&name, &iface_dir);
                (name, meta)
            })
            .collect();

        // Select system-wide primary default route only across interfaces that are administratively Up and link-connected
        let default_route = all_routes
            .iter()
            .filter(|r| {
                r.is_default
                    && r.iface != "lo"
                    && metas.iter().any(|(n, m)| {
                        n == &r.iface
                            && m.kind != InterfaceKind::Loopback
                            && m.admin_state == AdminState::Up
                            && matches!(m.link_state, LinkState::Connected | LinkState::TunnelUp)
                    })
            })
            .min_by_key(|r| (r.is_ipv6, r.metric))
            .cloned();

        let mut interfaces = Vec::with_capacity(metas.len());
        for (name, meta) in metas {
            let ipv4_addrs = inputs.addrs.ipv4.get(&name).cloned().unwrap_or_default();
            let ipv6_addrs = inputs.addrs.ipv6.get(&name).cloned().unwrap_or_default();

            let iface_routes: Vec<RouteEntry> = all_routes
                .iter()
                .filter(|r| r.iface == name)
                .cloned()
                .collect();

            let link_active = meta.kind != InterfaceKind::Loopback
                && meta.admin_state == AdminState::Up
                && matches!(meta.link_state, LinkState::Connected | LinkState::TunnelUp);

            let has_default_route = link_active && iface_routes.iter().any(|r| r.is_default);

            let default_gw = if has_default_route {
                iface_routes
                    .iter()
                    .filter(|r| r.is_default)
                    .min_by_key(|r| (r.is_ipv6, r.metric))
                    .and_then(|r| r.gateway.clone())
            } else {
                None
            };

            let counters = dev_map.get(&name).copied();
            let (throughput, history, peak_rx_bps, peak_tx_bps) =
                self.update_interface_traffic(&name, counters, inputs.now);

            let assessment = evaluate_interface_assessment(
                meta.kind,
                meta.admin_state,
                meta.link_state,
                &ipv4_addrs,
                &ipv6_addrs,
                has_default_route,
            );

            interfaces.push(InterfaceSnapshot {
                name,
                kind: meta.kind,
                locality: meta.locality,
                admin_state: meta.admin_state,
                link_state: meta.link_state,
                operstate_raw: meta.operstate_raw,
                mac_address: meta.mac_address,
                mtu: meta.mtu,
                speed_mbps: meta.speed_mbps,
                driver: meta.driver,
                ipv4_addrs,
                ipv6_addrs,
                default_gateway: default_gw,
                routes: iface_routes,
                counters,
                throughput,
                history,
                peak_rx_bps,
                peak_tx_bps,
                assessment,
            });
        }

        // Order: default-route interface first, then Up physical, Up VPN/bridge, Down physical, virtual, loopback last
        interfaces.sort_by(|a, b| {
            iface_display_rank(a)
                .cmp(&iface_display_rank(b))
                .then_with(|| a.name.cmp(&b.name))
        });

        let connectivity = evaluate_system_connectivity(&interfaces);
        let primary_iface = default_route
            .as_ref()
            .map(|r| r.iface.clone())
            .filter(|n| interfaces.iter().any(|i| &i.name == n))
            .or_else(|| {
                interfaces
                    .iter()
                    .find(|i| {
                        i.kind != InterfaceKind::Loopback
                            && i.assessment.interface_up
                            && i.assessment.link_connected
                    })
                    .map(|i| i.name.clone())
            })
            .or_else(|| interfaces.first().map(|i| i.name.clone()));

        NetworkMonitorSnapshot {
            sampled_time_hms: current_time_hms(),
            connectivity,
            primary_iface,
            default_route,
            dns,
            interfaces,
        }
    }

    fn update_interface_traffic(
        &mut self,
        name: &str,
        counters: Option<DevCounters>,
        now: Instant,
    ) -> (ThroughputState, Vec<TrafficPoint>, u64, u64) {
        let Some(curr) = counters else {
            self.baselines.remove(name);
            self.histories.remove(name);
            return (ThroughputState::Calibrating, Vec::new(), 0, 0);
        };

        let throughput = if let Some(prev) = self.baselines.get_mut(name) {
            let elapsed = now.saturating_duration_since(prev.sampled_at);
            if elapsed < MIN_SAMPLE_GAP {
                prev.last_throughput
            } else if curr.rx_bytes >= prev.counters.rx_bytes
                && curr.tx_bytes >= prev.counters.tx_bytes
                && curr.rx_packets >= prev.counters.rx_packets
                && curr.tx_packets >= prev.counters.tx_packets
            {
                let secs = elapsed.as_secs_f64();
                let rx_bps = ((curr.rx_bytes - prev.counters.rx_bytes) as f64 / secs) as u64;
                let tx_bps = ((curr.tx_bytes - prev.counters.tx_bytes) as f64 / secs) as u64;
                let rx_pps = ((curr.rx_packets - prev.counters.rx_packets) as f64 / secs) as u64;
                let tx_pps = ((curr.tx_packets - prev.counters.tx_packets) as f64 / secs) as u64;

                let state = ThroughputState::Active {
                    rx_bytes_per_sec: rx_bps,
                    tx_bytes_per_sec: tx_bps,
                    rx_packets_per_sec: rx_pps,
                    tx_packets_per_sec: tx_pps,
                };
                prev.counters = curr;
                prev.sampled_at = now;
                prev.last_throughput = state;

                let ring = self
                    .histories
                    .entry(name.to_string())
                    .or_insert_with(|| VecDeque::with_capacity(MAX_TRAFFIC_HISTORY));
                if ring.len() >= MAX_TRAFFIC_HISTORY {
                    ring.pop_front();
                }
                ring.push_back(TrafficPoint {
                    rx_bytes_per_sec: rx_bps,
                    tx_bytes_per_sec: tx_bps,
                });
                state
            } else {
                // Counter reset / rollback: reset baseline cleanly without negative or wrapped speeds
                prev.counters = curr;
                prev.sampled_at = now;
                prev.last_throughput = ThroughputState::Calibrating;
                ThroughputState::Calibrating
            }
        } else {
            self.baselines.insert(
                name.to_string(),
                CounterBaseline {
                    counters: curr,
                    sampled_at: now,
                    last_throughput: ThroughputState::Calibrating,
                },
            );
            ThroughputState::Calibrating
        };

        let history_vec: Vec<TrafficPoint> = self
            .histories
            .get(name)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();
        let peak_rx = history_vec
            .iter()
            .map(|p| p.rx_bytes_per_sec)
            .max()
            .unwrap_or(0);
        let peak_tx = history_vec
            .iter()
            .map(|p| p.tx_bytes_per_sec)
            .max()
            .unwrap_or(0);

        (throughput, history_vec, peak_rx, peak_tx)
    }
}

struct SysfsIfaceMeta {
    kind: InterfaceKind,
    locality: InterfaceLocality,
    admin_state: AdminState,
    link_state: LinkState,
    operstate_raw: String,
    mac_address: Option<String>,
    mtu: Option<u32>,
    speed_mbps: Option<u32>,
    driver: Option<String>,
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_sysfs_iface_meta(name: &str, dir: &Path) -> SysfsIfaceMeta {
    let device_path = dir.join("device");
    let has_device = device_path.exists();
    let locality = if has_device {
        InterfaceLocality::Physical
    } else {
        InterfaceLocality::Virtual
    };

    let driver = if has_device {
        fs::read_link(device_path.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
    } else {
        None
    };

    let arphrd: u32 = read_trimmed(&dir.join("type"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let flags: Option<u32> = read_trimmed(&dir.join("flags")).and_then(|s| {
        let hex = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(&s);
        u32::from_str_radix(hex, 16).ok()
    });
    let raw_flags = flags.unwrap_or(0);

    let operstate_raw = read_trimmed(&dir.join("operstate")).unwrap_or_else(|| "unknown".into());
    let carrier: Option<i32> = read_trimmed(&dir.join("carrier")).and_then(|s| s.parse().ok());
    let uevent = read_trimmed(&dir.join("uevent")).unwrap_or_default();

    let is_loopback = name == "lo" || arphrd == 772 || (raw_flags & 0x8) != 0;
    let is_wifi = dir.join("wireless").exists()
        || dir.join("phy80211").exists()
        || uevent.contains("DEVTYPE=wlan")
        || name.starts_with("wl");
    let is_bridge = dir.join("bridge").exists() || uevent.contains("DEVTYPE=bridge");
    let is_cellular = uevent.contains("DEVTYPE=wwan") || name.starts_with("ww");
    let is_vpn = !is_loopback
        && (dir.join("tun_flags").exists()
            || matches!(arphrd, 65534 | 512 | 768 | 769 | 778)
            || uevent.contains("DEVTYPE=wireguard")
            || (raw_flags & 0x10) != 0
            || name.starts_with("wg")
            || name.starts_with("tun")
            || name.starts_with("tap")
            || name.starts_with("tailscale")
            || name.starts_with("ppp")
            || name.starts_with("zt")
            || name.starts_with("nordlynx"));

    let kind = if is_loopback {
        InterfaceKind::Loopback
    } else if is_wifi {
        InterfaceKind::Wifi
    } else if is_cellular {
        InterfaceKind::Cellular
    } else if is_bridge {
        InterfaceKind::Bridge
    } else if is_vpn {
        InterfaceKind::VpnTunnel
    } else if locality == InterfaceLocality::Physical {
        InterfaceKind::Ethernet
    } else {
        InterfaceKind::Virtual
    };

    let admin_state = match flags {
        Some(f) => {
            if (f & 0x1) != 0 {
                AdminState::Up
            } else {
                AdminState::Down
            }
        }
        None => match operstate_raw.as_str() {
            "up" | "dormant" => AdminState::Up,
            "down" | "lowerlayerdown" => AdminState::Down,
            _ => AdminState::Unknown,
        },
    };

    let lower_up = (raw_flags & 0x10000) != 0; // IFF_LOWER_UP
    let ptp_running = (raw_flags & 0x50) != 0; // IFF_POINTOPOINT | IFF_RUNNING
    let explicit_down = matches!(operstate_raw.as_str(), "down" | "lowerlayerdown");

    let link_state = if kind == InterfaceKind::Loopback && admin_state == AdminState::Up {
        LinkState::Loopback
    } else if kind == InterfaceKind::VpnTunnel
        && admin_state == AdminState::Up
        && carrier != Some(0)
        && !explicit_down
    {
        LinkState::TunnelUp
    } else if operstate_raw == "dormant" {
        LinkState::Dormant
    } else if carrier == Some(1)
        || operstate_raw == "up"
        || (admin_state == AdminState::Up
            && carrier != Some(0)
            && !explicit_down
            && (lower_up || (kind == InterfaceKind::Cellular && ptp_running)))
    {
        LinkState::Connected
    } else if admin_state == AdminState::Down || carrier == Some(0) || explicit_down {
        LinkState::Disconnected
    } else {
        LinkState::Unavailable
    };

    let mac_address = read_trimmed(&dir.join("address")).and_then(|raw| {
        let up = raw.to_ascii_uppercase();
        if up.is_empty() || up == "00:00:00:00:00:00" || up.chars().all(|c| c == '0' || c == ':') {
            None
        } else {
            Some(up)
        }
    });

    let mtu = read_trimmed(&dir.join("mtu"))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&m| m > 0);

    // Accept only positive sane link speeds (1 Mbps ..= 400_000 Mbps); reject -1, 0, and u32::MAX placeholders.
    let speed_mbps = read_trimmed(&dir.join("speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&sp| sp > 0 && sp <= 400_000)
        .map(|sp| sp as u32);

    SysfsIfaceMeta {
        kind,
        locality,
        admin_state,
        link_state,
        operstate_raw,
        mac_address,
        mtu,
        speed_mbps,
        driver,
    }
}

fn classify_ip_state(
    kind: InterfaceKind,
    ipv4_addrs: &[String],
    ipv6_addrs: &[String],
) -> IpConfigState {
    if ipv4_addrs.is_empty() && ipv6_addrs.is_empty() {
        return IpConfigState::Unconfigured;
    }
    if kind == InterfaceKind::Loopback {
        return IpConfigState::LinkLocalOnly;
    }

    let has_routable_v4 = ipv4_addrs.iter().any(|cidr| {
        let ip_part = cidr.split('/').next().unwrap_or(cidr);
        ip_part
            .parse::<Ipv4Addr>()
            .map(|ip| {
                let o = ip.octets();
                !ip.is_loopback() && !ip.is_unspecified() && !(o[0] == 169 && o[1] == 254)
            })
            .unwrap_or(false)
    });

    let has_routable_v6 = ipv6_addrs.iter().any(|cidr| {
        let ip_part = cidr.split('/').next().unwrap_or(cidr);
        ip_part
            .parse::<Ipv6Addr>()
            .map(|ip| {
                let seg0 = ip.segments()[0];
                !ip.is_loopback() && !ip.is_unspecified() && (seg0 & 0xffc0) != 0xfe80
            })
            .unwrap_or(false)
    });

    if has_routable_v4 || has_routable_v6 {
        IpConfigState::GlobalAddressing
    } else {
        IpConfigState::LinkLocalOnly
    }
}

fn evaluate_interface_assessment(
    kind: InterfaceKind,
    admin_state: AdminState,
    link_state: LinkState,
    ipv4_addrs: &[String],
    ipv6_addrs: &[String],
    default_route_present: bool,
) -> InterfaceAssessment {
    let interface_up = admin_state == AdminState::Up;
    let link_connected = matches!(
        link_state,
        LinkState::Connected | LinkState::Loopback | LinkState::TunnelUp
    );
    let ip_state = classify_ip_state(kind, ipv4_addrs, ipv6_addrs);

    let internet_reachability =
        if interface_up && link_connected && ip_state == IpConfigState::GlobalAddressing {
            if default_route_present {
                InternetReachability::NotVerifiedPassive
            } else {
                InternetReachability::NoDefaultRoute
            }
        } else {
            InternetReachability::NoLinkOrIp
        };

    InterfaceAssessment {
        interface_up,
        link_connected,
        ip_state,
        default_route_present,
        internet_reachability,
    }
}

fn evaluate_system_connectivity(interfaces: &[InterfaceSnapshot]) -> SystemConnectivity {
    let mut has_global_ip_link = false;
    let mut has_carrier_link = false;

    for iface in interfaces {
        if iface.kind == InterfaceKind::Loopback {
            continue;
        }
        if iface.assessment.interface_up && iface.assessment.link_connected {
            has_carrier_link = true;
            if iface.assessment.ip_state == IpConfigState::GlobalAddressing {
                has_global_ip_link = true;
                if iface.assessment.default_route_present {
                    return SystemConnectivity::RoutedActive;
                }
            } else if iface.kind == InterfaceKind::VpnTunnel
                && iface.assessment.default_route_present
            {
                return SystemConnectivity::RoutedActive;
            }
        }
    }

    if has_global_ip_link {
        SystemConnectivity::LocalOnly
    } else if has_carrier_link {
        SystemConnectivity::LinkOnlyNoIp
    } else {
        SystemConnectivity::Offline
    }
}

fn ipv4_contiguous_prefix(mask_host: u32) -> Option<u32> {
    if mask_host == 0 || mask_host.leading_ones() + mask_host.trailing_zeros() == 32 {
        Some(mask_host.leading_ones())
    } else {
        None
    }
}

fn ipv6_contiguous_prefix(mask_bytes: &[u8; 16]) -> Option<u32> {
    let raw = u128::from_be_bytes(*mask_bytes);
    if raw == 0 || raw.leading_ones() + raw.trailing_zeros() == 128 {
        Some(raw.leading_ones())
    } else {
        None
    }
}

fn iface_display_rank(i: &InterfaceSnapshot) -> u8 {
    if i.assessment.default_route_present {
        0
    } else if i.kind == InterfaceKind::Loopback {
        5
    } else if i.locality == InterfaceLocality::Physical && i.assessment.interface_up {
        1
    } else if i.assessment.interface_up
        && matches!(i.kind, InterfaceKind::VpnTunnel | InterfaceKind::Bridge)
    {
        2
    } else if i.locality == InterfaceLocality::Physical {
        3
    } else {
        4
    }
}

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `libc::getifaddrs` and is freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

pub fn collect_live_ifaddrs() -> IfAddrMap {
    let mut map = IfAddrMap::default();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid pointer to receive the `getifaddrs` linked list.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return map;
    }
    let _guard = IfAddrsGuard(head);

    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the `getifaddrs` list while `_guard` is alive.
        let node = unsafe { &*cur };
        cur = node.ifa_next;

        if node.ifa_name.is_null() || node.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated string provided by libc.
        let name = unsafe { CStr::from_ptr(node.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `ifa_addr` is non-null; read `sa_family` via `read_unaligned` before typed socket reads.
        let family =
            unsafe { std::ptr::addr_of!((*node.ifa_addr).sa_family).read_unaligned() } as i32;

        if family == libc::AF_INET {
            // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in` layout; `read_unaligned` avoids alignment assumptions.
            let sin = unsafe { (node.ifa_addr as *const libc::sockaddr_in).read_unaligned() };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let formatted = if !node.ifa_netmask.is_null()
                && unsafe { std::ptr::addr_of!((*node.ifa_netmask).sa_family).read_unaligned() }
                    as i32
                    == libc::AF_INET
            {
                let mask_sin =
                    unsafe { (node.ifa_netmask as *const libc::sockaddr_in).read_unaligned() };
                let mask_host = u32::from_be(mask_sin.sin_addr.s_addr);
                if let Some(prefix) = ipv4_contiguous_prefix(mask_host) {
                    format!("{ip}/{prefix}")
                } else {
                    format!("{ip}/{}", Ipv4Addr::from(mask_host))
                }
            } else {
                ip.to_string()
            };
            map.ipv4.entry(name).or_default().push(formatted);
        } else if family == libc::AF_INET6 {
            // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6` layout; `read_unaligned` avoids alignment assumptions.
            let sin6 = unsafe { (node.ifa_addr as *const libc::sockaddr_in6).read_unaligned() };
            let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let formatted = if !node.ifa_netmask.is_null()
                && unsafe { std::ptr::addr_of!((*node.ifa_netmask).sa_family).read_unaligned() }
                    as i32
                    == libc::AF_INET6
            {
                let mask6 =
                    unsafe { (node.ifa_netmask as *const libc::sockaddr_in6).read_unaligned() };
                if let Some(prefix) = ipv6_contiguous_prefix(&mask6.sin6_addr.s6_addr) {
                    format!("{ip6}/{prefix}")
                } else {
                    format!("{ip6}/{}", Ipv6Addr::from(mask6.sin6_addr.s6_addr))
                }
            } else {
                ip6.to_string()
            };
            map.ipv6.entry(name).or_default().push(formatted);
        }
    }

    // Place global/ULA IPv6 addresses ahead of link-local fe80:: addresses
    for list in map.ipv6.values_mut() {
        list.sort_by_key(|s| s.starts_with("fe80:"));
    }

    map
}

pub fn parse_proc_net_dev_full(content: &str) -> HashMap<String, DevCounters> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let Some((iface_raw, stats_raw)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() {
            continue;
        }
        let mut nums = stats_raw.split_whitespace();
        let (Some(rx_b), Some(rx_p), Some(rx_e), Some(rx_d)) =
            (nums.next(), nums.next(), nums.next(), nums.next())
        else {
            continue;
        };
        // Skip rx_fifo, rx_frame, rx_compressed, rx_multicast (4 fields)
        let _ = (nums.next(), nums.next(), nums.next(), nums.next());
        let (Some(tx_b), Some(tx_p), Some(tx_e), Some(tx_d)) =
            (nums.next(), nums.next(), nums.next(), nums.next())
        else {
            continue;
        };

        let (
            Ok(rx_bytes),
            Ok(rx_packets),
            Ok(rx_errs),
            Ok(rx_drop),
            Ok(tx_bytes),
            Ok(tx_packets),
            Ok(tx_errs),
            Ok(tx_drop),
        ) = (
            rx_b.parse(),
            rx_p.parse(),
            rx_e.parse(),
            rx_d.parse(),
            tx_b.parse(),
            tx_p.parse(),
            tx_e.parse(),
            tx_d.parse(),
        )
        else {
            continue;
        };

        map.insert(
            iface.to_string(),
            DevCounters {
                rx_bytes,
                rx_packets,
                rx_errs,
                rx_drop,
                tx_bytes,
                tx_packets,
                tx_errs,
                tx_drop,
            },
        );
    }
    map
}

// Linux `/proc/net/route` prints `__be32` IPv4 fields via `%08X` in native host byte order.
fn decode_proc_ipv4_hex(hex_host_order: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(hex_host_order, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

pub fn parse_ipv4_routes(content: &str) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let mut it = line.split_whitespace();
        let (Some(iface), Some(dest_hex), Some(gw_hex), Some(flags_hex)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let _ = (it.next(), it.next());
        let Some(metric_str) = it.next() else {
            continue;
        };
        let Some(mask_hex) = it.next() else {
            continue;
        };

        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        // Require RTF_UP (0x1) and skip RTF_REJECT (0x200, e.g. unreachable/prohibit routes)
        if (flags & 0x1) == 0 || (flags & 0x200) != 0 {
            continue;
        }
        let (Some(dest_ip), Some(gw_ip), Some(mask_ip)) = (
            decode_proc_ipv4_hex(dest_hex),
            decode_proc_ipv4_hex(gw_hex),
            decode_proc_ipv4_hex(mask_hex),
        ) else {
            continue;
        };
        let metric: u32 = metric_str.parse().unwrap_or(0);
        let mask_host = u32::from_be_bytes(mask_ip.octets());
        let (is_default, destination) = match ipv4_contiguous_prefix(mask_host) {
            Some(prefix) => {
                let is_def = dest_ip.is_unspecified() && prefix == 0;
                let dest = if is_def {
                    "0.0.0.0/0".to_string()
                } else {
                    format!("{dest_ip}/{prefix}")
                };
                (is_def, dest)
            }
            None => (false, format!("{dest_ip}/{mask_ip}")),
        };
        let gateway = if gw_ip.is_unspecified() {
            None
        } else {
            Some(gw_ip.to_string())
        };

        out.push(RouteEntry {
            iface: iface.to_string(),
            destination,
            gateway,
            metric,
            is_default,
            is_ipv6: false,
        });
    }
    out
}

fn decode_proc_ipv6_hex(hex32: &str) -> Option<Ipv6Addr> {
    if hex32.len() != 32 || !hex32.is_ascii() {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, slot) in octets.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex32[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
}

pub fn parse_ipv6_routes(content: &str) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let (
            Some(dest_hex),
            Some(dest_plen_hex),
            Some(_src_hex),
            Some(_src_plen_hex),
            Some(nh_hex),
            Some(metric_hex),
            Some(_refcnt),
            Some(_use_cnt),
            Some(flags_hex),
            Some(iface),
        ) = (
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
        )
        else {
            continue;
        };

        if iface == "lo" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        // Require RTF_UP (0x1) and skip RTF_REJECT (0x200), RTF_LOCAL (0x80000000), and RTF_CACHE (0x01000000)
        if (flags & 0x1) == 0
            || (flags & 0x200) != 0
            || (flags & 0x8000_0000) != 0
            || (flags & 0x0100_0000) != 0
        {
            continue;
        }
        let (Some(dest_ip), Ok(plen), Some(nh_ip)) = (
            decode_proc_ipv6_hex(dest_hex),
            u8::from_str_radix(dest_plen_hex, 16),
            decode_proc_ipv6_hex(nh_hex),
        ) else {
            continue;
        };
        let metric = u32::from_str_radix(metric_hex, 16).unwrap_or(0);
        let is_default = dest_ip.is_unspecified() && plen == 0;
        // Skip multicast ff00::/8 and /128 host routes while preserving unicast subnet routes
        if !is_default && (dest_ip.octets()[0] == 0xff || plen >= 128) {
            continue;
        }
        let destination = if is_default {
            "::/0".to_string()
        } else {
            format!("{dest_ip}/{plen}")
        };
        let gateway = if nh_ip.is_unspecified() {
            None
        } else {
            Some(nh_ip.to_string())
        };
        out.push(RouteEntry {
            iface: iface.to_string(),
            destination,
            gateway,
            metric,
            is_default,
            is_ipv6: true,
        });
    }
    out
}

fn parse_single_resolv_conf(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut ns = Vec::new();
    let mut domains = Vec::new();
    for line in raw.lines() {
        let clean = line.split(['#', ';']).next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let mut parts = clean.split_whitespace();
        match parts.next() {
            Some("nameserver") => {
                if let Some(srv) = parts.next() {
                    if !ns.iter().any(|existing| existing == srv) {
                        ns.push(srv.to_string());
                    }
                }
            }
            Some("search" | "domain") => {
                for dom in parts {
                    if !dom.is_empty() && !domains.iter().any(|existing| existing == dom) {
                        domains.push(dom.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    (ns, domains)
}

fn is_loopback_stub_dns(srv: &str) -> bool {
    matches!(srv, "127.0.0.53" | "127.0.0.1" | "::1")
}

pub fn parse_dns_config(etc_resolv: &str, systemd_resolv: Option<&str>) -> DnsConfig {
    let (etc_ns, etc_dom) = parse_single_resolv_conf(etc_resolv);
    let stub_only = !etc_ns.is_empty() && etc_ns.iter().all(|s| is_loopback_stub_dns(s));

    if stub_only {
        if let Some(up_raw) = systemd_resolv {
            let (up_ns, up_dom) = parse_single_resolv_conf(up_raw);
            let non_stub: Vec<String> = up_ns
                .into_iter()
                .filter(|s| !is_loopback_stub_dns(s))
                .collect();
            if !non_stub.is_empty() {
                return DnsConfig {
                    nameservers: non_stub,
                    search_domains: if up_dom.is_empty() { etc_dom } else { up_dom },
                    uses_systemd_stub: true,
                };
            }
        }
        let has_systemd_stub = etc_ns.iter().any(|s| s == "127.0.0.53");
        return DnsConfig {
            nameservers: etc_ns,
            search_domains: etc_dom,
            uses_systemd_stub: has_systemd_stub,
        };
    }

    DnsConfig {
        nameservers: etc_ns,
        search_domains: etc_dom,
        uses_systemd_stub: false,
    }
}

struct WorkerGenState {
    epoch: u64,
    in_flight: AtomicBool,
    pending_refresh: AtomicBool,
    stopped: AtomicBool,
}

struct NetWorkerSlot {
    tx: Option<mpsc::Sender<()>>,
    gen_state: Option<Arc<WorkerGenState>>,
    retired_handles: Vec<JoinHandle<()>>,
}

fn reap_finished_handles(handles: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < handles.len() {
        if handles[i].is_finished() {
            let h = handles.swap_remove(i);
            let _ = h.join();
        } else {
            i += 1;
        }
    }
}

struct OneShotGuard(Arc<AtomicUsize>);

impl Drop for OneShotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct NetworkMonitorWorker {
    next_epoch: AtomicU64,
    active_epoch: Arc<AtomicU64>,
    reset_pending: Arc<AtomicBool>,
    one_shots_in_flight: Arc<AtomicUsize>,
    collector: Arc<Mutex<NetworkMonitorCollector>>,
    on_snapshot: Arc<dyn Fn(u64, NetworkMonitorSnapshot) + Send + Sync>,
    slot: Mutex<NetWorkerSlot>,
}

impl NetworkMonitorWorker {
    pub fn new<F>(on_snapshot: F) -> Self
    where
        F: Fn(u64, NetworkMonitorSnapshot) + Send + Sync + 'static,
    {
        Self {
            next_epoch: AtomicU64::new(1),
            active_epoch: Arc::new(AtomicU64::new(0)),
            reset_pending: Arc::new(AtomicBool::new(false)),
            one_shots_in_flight: Arc::new(AtomicUsize::new(0)),
            collector: Arc::new(Mutex::new(NetworkMonitorCollector::new())),
            on_snapshot: Arc::new(on_snapshot),
            slot: Mutex::new(NetWorkerSlot {
                tx: None,
                gen_state: None,
                retired_handles: Vec::new(),
            }),
        }
    }

    pub fn activate_new_epoch(&self) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.active_epoch.store(ep, Ordering::SeqCst);
        if let Some(prev) = guard.gen_state.take() {
            prev.stopped.store(true, Ordering::SeqCst);
            prev.pending_refresh.store(false, Ordering::SeqCst);
        }
        guard.tx.take();
        reap_finished_handles(&mut guard.retired_handles);
        guard.gen_state = Some(Arc::new(WorkerGenState {
            epoch: ep,
            in_flight: AtomicBool::new(false),
            pending_refresh: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        }));
        ep
    }

    /// Stops live background polling while preserving rate baselines and 30-sample chart history.
    pub fn pause_monitoring(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        self.active_epoch.store(0, Ordering::SeqCst);
        if let Some(prev) = guard.gen_state.take() {
            prev.stopped.store(true, Ordering::SeqCst);
            prev.pending_refresh.store(false, Ordering::SeqCst);
        }
        guard.tx.take();
        reap_finished_handles(&mut guard.retired_handles);
    }

    /// Stops live background polling AND resets baselines/history (used on page exit and window shutdown).
    pub fn deactivate_and_reset(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        self.active_epoch.store(0, Ordering::SeqCst);
        self.reset_pending.store(true, Ordering::SeqCst);
        if let Some(prev) = guard.gen_state.take() {
            prev.stopped.store(true, Ordering::SeqCst);
            prev.pending_refresh.store(false, Ordering::SeqCst);
        }
        guard.tx.take();
        reap_finished_handles(&mut guard.retired_handles);
        if let Ok(mut col) = self.collector.try_lock() {
            col.reset_baselines();
            self.reset_pending.store(false, Ordering::SeqCst);
        }
    }

    /// Runs a single asynchronous snapshot while Paused and exits the worker thread immediately upon completion.
    pub fn request_one_shot(&self) -> u64 {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        let ep = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        self.active_epoch.store(ep, Ordering::SeqCst);
        if let Some(prev) = guard.gen_state.take() {
            prev.stopped.store(true, Ordering::SeqCst);
            prev.pending_refresh.store(false, Ordering::SeqCst);
        }
        guard.tx.take();
        reap_finished_handles(&mut guard.retired_handles);

        let active_ep = self.active_epoch.clone();
        let reset_pending = self.reset_pending.clone();
        let collector = self.collector.clone();
        let cb = self.on_snapshot.clone();
        self.one_shots_in_flight.fetch_add(1, Ordering::SeqCst);
        let flight_guard = OneShotGuard(self.one_shots_in_flight.clone());

        match thread::Builder::new()
            .name("banyux-net".to_string())
            .spawn(move || {
                let _guard = flight_guard;
                let maybe_snap = {
                    let mut col = collector.lock().unwrap_or_else(|e| e.into_inner());
                    if reset_pending.swap(false, Ordering::SeqCst) {
                        col.reset_baselines();
                    }
                    if active_ep.load(Ordering::SeqCst) != ep {
                        None
                    } else {
                        Some(col.collect_live())
                    }
                };
                if let Some(snap) = maybe_snap {
                    if active_ep.load(Ordering::SeqCst) == ep {
                        cb(ep, snap);
                    }
                }
            }) {
            Ok(handle) => {
                guard.retired_handles.push(handle);
                ep
            }
            Err(_) => {
                self.active_epoch.store(0, Ordering::SeqCst);
                0
            }
        }
    }

    pub fn request_refresh(&self, epoch: u64) -> bool {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if epoch == 0 || self.active_epoch.load(Ordering::SeqCst) != epoch {
            return false;
        }
        reap_finished_handles(&mut guard.retired_handles);

        let gen = match &guard.gen_state {
            Some(g) if g.epoch == epoch && !g.stopped.load(Ordering::SeqCst) => g.clone(),
            _ => {
                let fresh = Arc::new(WorkerGenState {
                    epoch,
                    in_flight: AtomicBool::new(false),
                    pending_refresh: AtomicBool::new(false),
                    stopped: AtomicBool::new(false),
                });
                guard.gen_state = Some(fresh.clone());
                guard.tx.take();
                fresh
            }
        };

        if guard.tx.is_none() {
            let (tx, rx) = mpsc::channel::<()>();
            let active_ep = self.active_epoch.clone();
            let reset_pending = self.reset_pending.clone();
            let collector = self.collector.clone();
            let gen_thread = gen.clone();
            let cb = self.on_snapshot.clone();
            match thread::Builder::new()
                .name("banyux-net".to_string())
                .spawn(move || {
                    run_net_worker_loop(rx, active_ep, reset_pending, collector, gen_thread, cb)
                }) {
                Ok(handle) => {
                    guard.tx = Some(tx);
                    guard.retired_handles.push(handle);
                }
                Err(_) => {
                    return false;
                }
            }
        }

        if gen
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            if let Some(tx) = &guard.tx {
                if tx.send(()).is_err() {
                    gen.in_flight.store(false, Ordering::SeqCst);
                    return false;
                }
            }
        } else {
            gen.pending_refresh.store(true, Ordering::SeqCst);
        }
        true
    }

    pub fn active_epoch(&self) -> u64 {
        self.active_epoch.load(Ordering::SeqCst)
    }

    pub fn is_worker_spawned(&self) -> bool {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        reap_finished_handles(&mut guard.retired_handles);
        guard.tx.is_some()
            || (self.active_epoch.load(Ordering::SeqCst) != 0
                && self.one_shots_in_flight.load(Ordering::SeqCst) > 0)
    }
}

impl Drop for NetworkMonitorWorker {
    fn drop(&mut self) {
        let handles = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            self.active_epoch.store(0, Ordering::SeqCst);
            if let Some(prev) = guard.gen_state.take() {
                prev.stopped.store(true, Ordering::SeqCst);
                prev.pending_refresh.store(false, Ordering::SeqCst);
            }
            guard.tx.take();
            std::mem::take(&mut guard.retired_handles)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

fn run_net_worker_loop(
    rx: mpsc::Receiver<()>,
    active_epoch: Arc<AtomicU64>,
    reset_pending: Arc<AtomicBool>,
    collector: Arc<Mutex<NetworkMonitorCollector>>,
    gen: Arc<WorkerGenState>,
    on_snapshot: Arc<dyn Fn(u64, NetworkMonitorSnapshot) + Send + Sync>,
) {
    while rx.recv().is_ok() {
        while rx.try_recv().is_ok() {}

        loop {
            gen.pending_refresh.store(false, Ordering::SeqCst);
            if gen.stopped.load(Ordering::SeqCst)
                || active_epoch.load(Ordering::SeqCst) != gen.epoch
            {
                gen.in_flight.store(false, Ordering::SeqCst);
                return;
            }

            let maybe_snap = {
                let mut col = collector.lock().unwrap_or_else(|e| e.into_inner());
                if reset_pending.swap(false, Ordering::SeqCst) {
                    col.reset_baselines();
                }
                if gen.stopped.load(Ordering::SeqCst)
                    || active_epoch.load(Ordering::SeqCst) != gen.epoch
                {
                    None
                } else {
                    Some(col.collect_live())
                }
            };

            let Some(snap) = maybe_snap else {
                gen.in_flight.store(false, Ordering::SeqCst);
                return;
            };

            if !gen.stopped.load(Ordering::SeqCst)
                && active_epoch.load(Ordering::SeqCst) == gen.epoch
            {
                on_snapshot(gen.epoch, snap);
            } else {
                gen.in_flight.store(false, Ordering::SeqCst);
                return;
            }

            if gen.pending_refresh.swap(false, Ordering::SeqCst)
                && !gen.stopped.load(Ordering::SeqCst)
                && active_epoch.load(Ordering::SeqCst) == gen.epoch
            {
                continue;
            }

            gen.in_flight.store(false, Ordering::SeqCst);
            if gen.pending_refresh.swap(false, Ordering::SeqCst)
                && !gen.stopped.load(Ordering::SeqCst)
                && active_epoch.load(Ordering::SeqCst) == gen.epoch
                && gen
                    .in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                continue;
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct TempSysNet {
        root: PathBuf,
        net_dir: PathBuf,
    }

    struct TestIface<'a> {
        name: &'a str,
        driver: Option<&'a str>,
        is_wifi: bool,
        is_bridge: bool,
        arphrd: &'a str,
        flags: &'a str,
        operstate: &'a str,
        carrier: Option<&'a str>,
        mtu: &'a str,
        speed: Option<&'a str>,
        mac: &'a str,
    }

    impl TempSysNet {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "banyux_net_test_{}_{}_{}",
                tag,
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&root);
            let net_dir = root.join("sys/class/net");
            fs::create_dir_all(&net_dir).unwrap();
            Self { root, net_dir }
        }

        fn add_iface(&self, spec: TestIface<'_>) {
            let d = self.net_dir.join(spec.name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("type"), format!("{}\n", spec.arphrd)).unwrap();
            fs::write(d.join("flags"), format!("{}\n", spec.flags)).unwrap();
            fs::write(d.join("operstate"), format!("{}\n", spec.operstate)).unwrap();
            if let Some(c) = spec.carrier {
                fs::write(d.join("carrier"), format!("{c}\n")).unwrap();
            }
            fs::write(d.join("mtu"), format!("{}\n", spec.mtu)).unwrap();
            if let Some(sp) = spec.speed {
                fs::write(d.join("speed"), format!("{sp}\n")).unwrap();
            }
            fs::write(d.join("address"), format!("{}\n", spec.mac)).unwrap();
            if spec.is_wifi {
                fs::create_dir_all(d.join("wireless")).unwrap();
            }
            if spec.is_bridge {
                fs::create_dir_all(d.join("bridge")).unwrap();
            }
            if let Some(drv) = spec.driver {
                let pci_dev = self.root.join("sys/devices/pci0000:00").join(spec.name);
                let drv_target = self.root.join("sys/bus/pci/drivers").join(drv);
                fs::create_dir_all(&pci_dev).unwrap();
                fs::create_dir_all(&drv_target).unwrap();
                symlink(&pci_dev, d.join("device")).unwrap();
                symlink(&drv_target, pci_dev.join("driver")).unwrap();
            }
        }
    }

    impl Drop for TempSysNet {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn sysfs_and_ifaddrs_classify_physical_wifi_eth_loopback_vpn_bridge_and_reject_invalid_speed_mac(
    ) {
        let sys = TempSysNet::new("classify");
        sys.add_iface(TestIface {
            name: "wlp2s0",
            driver: Some("iwlwifi"),
            is_wifi: true,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: Some("-1"),
            mac: "a4:5e:60:c1:8b:09",
        });
        sys.add_iface(TestIface {
            name: "enp3s0",
            driver: Some("r8169"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1002",
            operstate: "down",
            carrier: Some("0"),
            mtu: "1500",
            speed: Some("4294967295"),
            mac: "dc:a6:32:11:22:33",
        });
        sys.add_iface(TestIface {
            name: "enp4s0",
            driver: Some("igc"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: Some("2500"),
            mac: "aa:bb:cc:dd:ee:ff",
        });
        sys.add_iface(TestIface {
            name: "wg0",
            driver: None,
            is_wifi: false,
            is_bridge: false,
            arphrd: "65534",
            flags: "0x91",
            operstate: "unknown",
            carrier: None,
            mtu: "1420",
            speed: None,
            mac: "",
        });
        sys.add_iface(TestIface {
            name: "lo",
            driver: None,
            is_wifi: false,
            is_bridge: false,
            arphrd: "772",
            flags: "0x49",
            operstate: "unknown",
            carrier: Some("1"),
            mtu: "65536",
            speed: None,
            mac: "00:00:00:00:00:00",
        });
        sys.add_iface(TestIface {
            name: "br-lan",
            driver: None,
            is_wifi: false,
            is_bridge: true,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: Some("0"),
            mac: "02:42:ac:11:00:01",
        });

        let mut addrs = IfAddrMap::default();
        addrs
            .ipv4
            .insert("wlp2s0".into(), vec!["192.168.1.42/24".into()]);
        addrs.ipv6.insert(
            "wlp2s0".into(),
            vec!["2001:db8::42/64".into(), "fe80::1/64".into()],
        );
        addrs.ipv4.insert("lo".into(), vec!["127.0.0.1/8".into()]);
        addrs.ipv4.insert("wg0".into(), vec!["10.8.0.2/32".into()]);

        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
";

        let mut col = NetworkMonitorCollector::new();
        let snap = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: "",
            proc_net_route: route,
            proc_net_ipv6_route: "",
            etc_resolv_conf: "nameserver 1.1.1.1\n",
            systemd_resolv_conf: None,
            now: Instant::now(),
        });

        let find = |n: &str| snap.interfaces.iter().find(|i| i.name == n).unwrap();

        let wifi = find("wlp2s0");
        assert_eq!(wifi.kind, InterfaceKind::Wifi);
        assert_eq!(wifi.locality, InterfaceLocality::Physical);
        assert_eq!(wifi.admin_state, AdminState::Up);
        assert_eq!(wifi.link_state, LinkState::Connected);
        assert_eq!(wifi.driver.as_deref(), Some("iwlwifi"));
        assert_eq!(wifi.speed_mbps, None);
        assert_eq!(wifi.mac_address.as_deref(), Some("A4:5E:60:C1:8B:09"));

        let eth_down = find("enp3s0");
        assert_eq!(eth_down.kind, InterfaceKind::Ethernet);
        assert_eq!(eth_down.locality, InterfaceLocality::Physical);
        assert_eq!(eth_down.admin_state, AdminState::Down);
        assert_eq!(eth_down.link_state, LinkState::Disconnected);
        assert_eq!(eth_down.speed_mbps, None);

        let eth_up = find("enp4s0");
        assert_eq!(eth_up.speed_mbps, Some(2500));

        let vpn = find("wg0");
        assert_eq!(vpn.kind, InterfaceKind::VpnTunnel);
        assert_eq!(vpn.locality, InterfaceLocality::Virtual);
        assert_eq!(vpn.admin_state, AdminState::Up);
        assert_eq!(vpn.link_state, LinkState::TunnelUp);
        assert_eq!(vpn.mac_address, None);

        let lo = find("lo");
        assert_eq!(lo.kind, InterfaceKind::Loopback);
        assert_eq!(lo.locality, InterfaceLocality::Virtual);
        assert_eq!(lo.link_state, LinkState::Loopback);
        assert_eq!(lo.mac_address, None);

        let br = find("br-lan");
        assert_eq!(br.kind, InterfaceKind::Bridge);
        assert_eq!(br.speed_mbps, None);
    }

    #[test]
    fn connection_assessment_distinguishes_up_link_ip_route_and_passive_internet_reachability() {
        let sys = TempSysNet::new("assess");
        sys.add_iface(TestIface {
            name: "enp3s0",
            driver: Some("e1000e"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: Some("1000"),
            mac: "aa:bb:cc:00:11:22",
        });
        sys.add_iface(TestIface {
            name: "lo",
            driver: None,
            is_wifi: false,
            is_bridge: false,
            arphrd: "772",
            flags: "0x49",
            operstate: "unknown",
            carrier: Some("1"),
            mtu: "65536",
            speed: None,
            mac: "00:00:00:00:00:00",
        });

        let mut addrs = IfAddrMap::default();
        addrs
            .ipv4
            .insert("enp3s0".into(), vec!["10.0.0.5/24".into()]);
        addrs.ipv4.insert("lo".into(), vec!["127.0.0.1/8".into()]);

        // Case 1: Interface Up + Link Connected + IPv4 Assigned, NO default route -> LocalOnly (never claims internet!)
        let mut col = NetworkMonitorCollector::new();
        let local_snap = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: "",
            proc_net_route: "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                             enp3s0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\n",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: Instant::now(),
        });
        assert_eq!(local_snap.connectivity, SystemConnectivity::LocalOnly);
        let eth = local_snap
            .interfaces
            .iter()
            .find(|i| i.name == "enp3s0")
            .unwrap();
        assert!(eth.assessment.interface_up);
        assert!(eth.assessment.link_connected);
        assert_eq!(eth.assessment.ip_state, IpConfigState::GlobalAddressing);
        assert!(!eth.assessment.default_route_present);
        assert_eq!(
            eth.assessment.internet_reachability,
            InternetReachability::NoDefaultRoute
        );

        // Case 2: Link-local IPv6 only without default route -> LinkLocalOnly / LinkOnlyNoIp
        let mut ll_addrs = IfAddrMap::default();
        ll_addrs
            .ipv6
            .insert("enp3s0".into(), vec!["fe80::abcd/64".into()]);
        let ll_snap = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &ll_addrs,
            proc_net_dev: "",
            proc_net_route: "",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: Instant::now(),
        });
        let eth_ll = ll_snap
            .interfaces
            .iter()
            .find(|i| i.name == "enp3s0")
            .unwrap();
        assert_eq!(eth_ll.assessment.ip_state, IpConfigState::LinkLocalOnly);
        assert_eq!(ll_snap.connectivity, SystemConnectivity::LinkOnlyNoIp);

        // Case 3: Default route added -> RoutedActive with NotVerifiedPassive reachability
        let routed_snap = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: "",
            proc_net_route: "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                             enp3s0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\n",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: Instant::now(),
        });
        assert_eq!(routed_snap.connectivity, SystemConnectivity::RoutedActive);
        assert_eq!(routed_snap.primary_iface.as_deref(), Some("enp3s0"));
        let eth_routed = routed_snap
            .interfaces
            .iter()
            .find(|i| i.name == "enp3s0")
            .unwrap();
        assert!(eth_routed.assessment.default_route_present);
        assert_eq!(
            eth_routed.assessment.internet_reachability,
            InternetReachability::NotVerifiedPassive
        );
        assert_eq!(eth_routed.default_gateway.as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn proc_net_dev_routes_and_dns_parsers_handle_gateways_onlink_ipv6_and_systemd_resolved() {
        let dev_raw = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
wlp2s0: 9876543    4321    2    5    0     0          0         0  1234567    2100    1    3    0     0       0          0
";
        let devs = parse_proc_net_dev_full(dev_raw);
        let c = devs.get("wlp2s0").unwrap();
        assert_eq!(
            *c,
            DevCounters {
                rx_bytes: 9_876_543,
                rx_packets: 4_321,
                rx_errs: 2,
                rx_drop: 5,
                tx_bytes: 1_234_567,
                tx_packets: 2_100,
                tx_errs: 1,
                tx_drop: 3,
            }
        );

        let route_raw = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
wg0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0
";
        let v4_routes = parse_ipv4_routes(route_raw);
        assert_eq!(v4_routes.len(), 3);
        assert_eq!(v4_routes[0].gateway.as_deref(), Some("192.168.1.1"));
        assert!(v4_routes[0].is_default);
        assert_eq!(v4_routes[1].destination, "192.168.1.0/24");
        assert_eq!(v4_routes[1].gateway, None);
        assert_eq!(v4_routes[2].iface, "wg0");
        assert!(v4_routes[2].is_default);
        assert_eq!(v4_routes[2].gateway, None);

        let v6_raw = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021122fffe334455 00000258 00000001 00000000 00000003 wlp2s0\n";
        let v6_routes = parse_ipv6_routes(v6_raw);
        assert_eq!(v6_routes.len(), 1);
        assert!(v6_routes[0].is_default);
        assert_eq!(v6_routes[0].iface, "wlp2s0");
        assert_eq!(
            v6_routes[0].gateway.as_deref(),
            Some("fe80::211:22ff:fe33:4455")
        );

        let stub_etc =
            "# systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch home.arpa\n";
        let upstream = "nameserver 1.1.1.1\nnameserver 9.9.9.9\nsearch corp.example\n";
        let dns = parse_dns_config(stub_etc, Some(upstream));
        assert!(dns.uses_systemd_stub);
        assert_eq!(dns.nameservers, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(dns.search_domains, vec!["corp.example"]);
    }

    #[test]
    fn collector_computes_speeds_guards_counter_resets_bounds_history_and_evicts_vanished_ifaces() {
        let sys = TempSysNet::new("rates");
        sys.add_iface(TestIface {
            name: "wlp2s0",
            driver: Some("iwlwifi"),
            is_wifi: true,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: None,
            mac: "aa:bb:cc:dd:ee:01",
        });
        sys.add_iface(TestIface {
            name: "usb0",
            driver: Some("cdc_ether"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: Some("100"),
            mac: "aa:bb:cc:dd:ee:02",
        });

        let addrs = IfAddrMap::default();
        let mut col = NetworkMonitorCollector::new();
        let t0 = Instant::now();

        let mk_dev = |rx_b: u64, rx_p: u64, tx_b: u64, tx_p: u64, with_usb: bool| {
            let mut s = format!(
                "Inter-|\n face |\nwlp2s0: {rx_b} {rx_p} 0 0 0 0 0 0 {tx_b} {tx_p} 0 0 0 0 0 0\n"
            );
            if with_usb {
                s.push_str("usb0: 1000 10 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n");
            }
            s
        };

        let s0 = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: &mk_dev(1_000_000, 1_000, 500_000, 500, true),
            proc_net_route: "",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0,
        });
        assert_eq!(col.tracked_interface_count(), 2);
        let w0 = s0.interfaces.iter().find(|i| i.name == "wlp2s0").unwrap();
        assert_eq!(w0.throughput, ThroughputState::Calibrating);
        assert!(w0.history.is_empty());

        let s1 = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: &mk_dev(3_000_000, 1_400, 1_000_000, 700, true),
            proc_net_route: "",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0 + Duration::from_secs(2),
        });
        let w1 = s1.interfaces.iter().find(|i| i.name == "wlp2s0").unwrap();
        assert_eq!(
            w1.throughput,
            ThroughputState::Active {
                rx_bytes_per_sec: 1_000_000,
                tx_bytes_per_sec: 250_000,
                rx_packets_per_sec: 200,
                tx_packets_per_sec: 100,
            }
        );
        assert_eq!(w1.history.len(), 1);

        // Counter rollback/reset at t + 4s must NOT underflow or emit huge speeds
        let s_reset = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: &mk_dev(10_000, 20, 4_000, 10, true),
            proc_net_route: "",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0 + Duration::from_secs(4),
        });
        let w_reset = s_reset
            .interfaces
            .iter()
            .find(|i| i.name == "wlp2s0")
            .unwrap();
        assert_eq!(w_reset.throughput, ThroughputState::Calibrating);

        // Feed 40 monotonic samples and verify history ring buffer never exceeds MAX_TRAFFIC_HISTORY (30)
        for step in 1..=40u64 {
            let snap = col.collect_from_raw(RawNetworkInputs {
                sys_net_dir: &sys.net_dir,
                addrs: &addrs,
                proc_net_dev: &mk_dev(
                    10_000 + step * 50_000,
                    20 + step * 50,
                    4_000 + step * 20_000,
                    10 + step * 20,
                    true,
                ),
                proc_net_route: "",
                proc_net_ipv6_route: "",
                etc_resolv_conf: "",
                systemd_resolv_conf: None,
                now: t0 + Duration::from_secs(4 + step * 2),
            });
            let w = snap.interfaces.iter().find(|i| i.name == "wlp2s0").unwrap();
            assert!(w.history.len() <= MAX_TRAFFIC_HISTORY);
        }

        // Unplug usb0 from sysfs and verify eviction from collector tracking maps
        fs::remove_dir_all(sys.net_dir.join("usb0")).unwrap();
        let _ = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: &mk_dev(2_100_000, 2_500, 900_000, 900, false),
            proc_net_route: "",
            proc_net_ipv6_route: "",
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0 + Duration::from_secs(90),
        });
        assert_eq!(col.tracked_interface_count(), 1);
    }

    #[test]
    fn network_worker_spawns_lazily_coalesces_requests_and_stops_thread_on_deactivate() {
        let received: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let recv_cb = received.clone();
        let worker = NetworkMonitorWorker::new(move |ep, _snap| {
            recv_cb.lock().unwrap().push(ep);
        });

        assert!(!worker.is_worker_spawned());
        assert_eq!(worker.active_epoch(), 0);

        let ep1 = worker.activate_new_epoch();
        assert_eq!(ep1, 1);
        assert!(!worker.is_worker_spawned());

        worker.request_refresh(ep1);
        worker.request_refresh(ep1);
        assert!(worker.is_worker_spawned());

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && received.lock().unwrap().is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(received.lock().unwrap().contains(&ep1));

        // I1: pause_monitoring stops worker thread without wiping baselines/history;
        // request_one_shot delivers a single sample and exits the worker thread promptly.
        worker.pause_monitoring();
        assert_eq!(worker.active_epoch(), 0);
        assert!(!worker.is_worker_spawned());

        let one_shot_ep = worker.request_one_shot();
        assert!(one_shot_ep > ep1);
        let one_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < one_deadline && !received.lock().unwrap().contains(&one_shot_ep) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(received.lock().unwrap().contains(&one_shot_ep));
        let exit_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < exit_deadline && worker.is_worker_spawned() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !worker.is_worker_spawned(),
            "one-shot manual refresh while Paused must not leave a persistent worker thread"
        );

        // C1: Rapid deactivate_and_reset + reactivate while mid-flight must never lose queued epochs or leak threads
        for _ in 0..8 {
            let ep = worker.activate_new_epoch();
            worker.request_refresh(ep);
            worker.deactivate_and_reset();
        }
        let final_ep = worker.activate_new_epoch();
        worker.request_refresh(final_ep);
        let race_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < race_deadline && !received.lock().unwrap().contains(&final_ep) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(received.lock().unwrap().contains(&final_ep));

        worker.deactivate_and_reset();
        assert_eq!(worker.active_epoch(), 0);
        assert!(!worker.is_worker_spawned());
    }

    #[test]
    fn review_regressions_rapid_sample_unplugged_route_reject_wwan_ipv6_subnet_and_no_expect() {
        // C3: Verify production network_monitor.rs has zero .expect( or .unwrap( outside #[cfg(test)]
        let self_src = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/system/network_monitor.rs"
        ))
        .unwrap();
        let prod_part = self_src.split("#[cfg(test)]").next().unwrap_or(&self_src);
        assert!(
            !prod_part.contains(".expect("),
            "production network_monitor.rs must not contain .expect("
        );
        assert!(
            !prod_part.contains(".unwrap("),
            "production network_monitor.rs must not contain .unwrap("
        );

        // I5: < 100 ms rapid sample guard preserves previous Active speed without advancing baseline or pushing duplicate history
        let sys = TempSysNet::new("review_reg");
        sys.add_iface(TestIface {
            name: "enp3s0",
            driver: Some("r8169"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "1",
            flags: "0x1003", // IFF_UP, but carrier = 0 (unplugged cable!)
            operstate: "down",
            carrier: Some("0"),
            mtu: "1500",
            speed: Some("-1"),
            mac: "bc:24:11:00:11:22",
        });
        sys.add_iface(TestIface {
            name: "docker0",
            driver: None,
            is_wifi: false,
            is_bridge: true,
            arphrd: "1",
            flags: "0x1003",
            operstate: "up",
            carrier: Some("1"),
            mtu: "1500",
            speed: None,
            mac: "02:42:ac:11:00:01",
        });
        sys.add_iface(TestIface {
            name: "wwan0",
            driver: Some("qmi_wwan"),
            is_wifi: false,
            is_bridge: false,
            arphrd: "65534",  // raw-ip WWAN
            flags: "0x10091", // IFF_UP | IFF_POINTOPOINT | IFF_LOWER_UP
            operstate: "unknown",
            carrier: None,
            mtu: "1500",
            speed: None,
            mac: "",
        });
        fs::write(sys.net_dir.join("wwan0/uevent"), "DEVTYPE=wwan\n").unwrap();

        let mut addrs = IfAddrMap::default();
        addrs
            .ipv4
            .insert("enp3s0".to_string(), vec!["192.168.1.99/24".to_string()]);
        addrs
            .ipv4
            .insert("docker0".to_string(), vec!["172.17.0.1/16".to_string()]);
        addrs
            .ipv6
            .insert("docker0".to_string(), vec!["fd00:db8::1/64".to_string()]);

        // C2: Unplugged enp3s0 has a lingering default route AND an RTF_REJECT (0x0201) route exists;
        // system connectivity MUST be LocalOnly (from docker0), NEVER RoutedActive!
        let routes_unplugged_and_reject = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
enp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
docker0\t00000000\t00000000\t0201\t0\t0\t50\t00000000\t0\t0\t0\n\
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t00FF00FF\t0\t0\t0\n";
        // I4: IPv6 subnet route on docker0 (fd00:db8::/64) must be retained!
        let routes6_subnet = "\
fd000db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 docker0\n";

        let mut col = NetworkMonitorCollector::new();
        let t0 = Instant::now();
        let dev0 = "Inter-|\n face |\nenp3s0: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\ndocker0: 1000 10 0 0 0 0 0 0 500 5 0 0 0 0 0 0\nwwan0: 5000 50 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n";
        let s0 = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: dev0,
            proc_net_route: routes_unplugged_and_reject,
            proc_net_ipv6_route: routes6_subnet,
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0,
        });

        assert_eq!(
            s0.connectivity,
            SystemConnectivity::LocalOnly,
            "unplugged enp3s0 default route + RTF_REJECT route must not produce RoutedActive"
        );
        assert!(s0.default_route.is_none());
        let enp = s0.interfaces.iter().find(|i| i.name == "enp3s0").unwrap();
        assert!(!enp.assessment.default_route_present);

        // I2: Non-contiguous mask 00FF00FF -> 255.0.255.0 formatted explicitly rather than fabricated /16
        let dkr = s0.interfaces.iter().find(|i| i.name == "docker0").unwrap();
        assert!(
            dkr.routes
                .iter()
                .any(|r| r.destination.contains("255.0.255.0")),
            "expected non-contiguous mask route to show explicit mask, got {:?}",
            dkr.routes
        );
        // I4: IPv6 subnet route fd00:db8::/64 retained
        assert!(
            dkr.routes.iter().any(|r| r.destination == "fd00:db8::/64"),
            "expected IPv6 subnet route on docker0, got {:?}",
            dkr.routes
        );

        // I3: Raw-IP Cellular wwan0 with IFF_UP | IFF_LOWER_UP and unknown operstate is Connected
        let wwan = s0.interfaces.iter().find(|i| i.name == "wwan0").unwrap();
        assert_eq!(wwan.kind, InterfaceKind::Cellular);
        assert_eq!(wwan.link_state, LinkState::Connected);
        assert!(wwan.assessment.link_connected);

        // Advance 1s -> Active speed on docker0, 1 history point
        let dev1 = "Inter-|\n face |\nenp3s0: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\ndocker0: 11000 110 0 0 0 0 0 0 5500 55 0 0 0 0 0 0\nwwan0: 5000 50 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n";
        let s1 = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: dev1,
            proc_net_route: routes_unplugged_and_reject,
            proc_net_ipv6_route: routes6_subnet,
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0 + Duration::from_secs(1),
        });
        let dkr1 = s1.interfaces.iter().find(|i| i.name == "docker0").unwrap();
        assert_eq!(dkr1.history.len(), 1);

        // Rapid sample +40ms later (< 100ms guard) must preserve Active speed and keep history len == 1
        let dev_rapid = "Inter-|\n face |\nenp3s0: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\ndocker0: 19000 150 0 0 0 0 0 0 9000 90 0 0 0 0 0 0\nwwan0: 5000 50 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n";
        let s_rapid = col.collect_from_raw(RawNetworkInputs {
            sys_net_dir: &sys.net_dir,
            addrs: &addrs,
            proc_net_dev: dev_rapid,
            proc_net_route: routes_unplugged_and_reject,
            proc_net_ipv6_route: routes6_subnet,
            etc_resolv_conf: "",
            systemd_resolv_conf: None,
            now: t0 + Duration::from_millis(1_040),
        });
        let dkr_rapid = s_rapid
            .interfaces
            .iter()
            .find(|i| i.name == "docker0")
            .unwrap();
        assert_eq!(dkr_rapid.throughput, dkr1.throughput);
        assert_eq!(dkr_rapid.history.len(), 1);
    }

    #[test]
    fn final_audit_ipv6_non_ascii_hex_does_not_panic() {
        // BUG-02: 32-byte non-ASCII field ('é' = 2 bytes + 30 ASCII bytes) previously panicked on `&hex32[0..2]`!
        let malformed = "0\u{00e9}00000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000001 00000001 00000000 00000001 eth0\n";
        let routes = parse_ipv6_routes(malformed);
        assert!(routes.is_empty());
    }
}
