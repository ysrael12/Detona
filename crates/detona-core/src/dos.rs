//! `[[dos]]` schema: flood limits, connection limits, and port-scan detection per zone (Spec 09).

use crate::types::{IpMatch, ZoneName, is_valid_tunnel_name};
use crate::zones::ZoneRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Action taken when a threshold is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DosAction {
    /// Count and log, but let the packet continue.
    LogOnly,
    /// Drop only the packets above the threshold.
    DropExcess,
    /// Drop and block the source address for `auto_ban_secs`.
    AutoBan,
}

/// Packet rate allowed per source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateThreshold {
    pub packets_per_sec: u32,
    pub burst: u32,
    pub action: DosAction,
}

/// Distinct ports or hosts one source may contact per window.
///
/// Enforced as a token bucket: a fast scan trips at the threshold, and a scan slower than
/// `threshold / window_secs` does not trip at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortScanConfig {
    pub window_secs: u32,
    pub distinct_ports: u32,
    pub distinct_hosts: u32,
    /// `log_only` or `auto_ban`.
    pub action: DosAction,
}

/// Protection applied to packets entering through `zone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DosPolicy {
    pub name: String,
    pub zone: ZoneName,
    #[serde(default)]
    pub syn_flood: Option<RateThreshold>,
    #[serde(default)]
    pub udp_flood: Option<RateThreshold>,
    #[serde(default)]
    pub icmp_flood: Option<RateThreshold>,
    #[serde(default)]
    pub max_conns_per_ip: Option<u32>,
    #[serde(default)]
    pub port_scan: Option<PortScanConfig>,
    #[serde(default = "default_autoban_secs")]
    pub auto_ban_secs: u32,
    /// Sources that are never limited or banned. IPsec peers, WAN gateways, and probe targets are
    /// added automatically.
    #[serde(default)]
    pub allowlist: Vec<IpMatch>,
}

const fn default_autoban_secs() -> u32 {
    900
}

pub(crate) fn validate_dos(policies: &[DosPolicy], zones: &ZoneRegistry) -> Vec<String> {
    let mut errors = Vec::new();
    let mut names = HashSet::new();
    for policy in policies {
        let name = &policy.name;
        let mut fail = |msg: &str| errors.push(format!("dos policy {name:?} {msg}"));
        if !is_valid_tunnel_name(name) {
            fail("has an invalid name");
        }
        if !names.insert(name.as_str()) {
            fail("is defined twice");
        }
        if !zones.contains_zone(&policy.zone) {
            fail(&format!("references unknown zone `{}`", policy.zone));
        }
        let floods = [policy.syn_flood, policy.udp_flood, policy.icmp_flood];
        if floods
            .iter()
            .flatten()
            .any(|t| t.packets_per_sec == 0 || t.burst == 0)
            || policy.max_conns_per_ip == Some(0)
            || policy.auto_ban_secs == 0
        {
            fail("must use limits greater than zero");
        }
        if let Some(scan) = policy.port_scan {
            if [scan.window_secs, scan.distinct_ports, scan.distinct_hosts].contains(&0) {
                fail("must use port_scan values greater than zero");
            }
            if scan.action == DosAction::DropExcess {
                fail("must use log_only or auto_ban for port_scan");
            }
        }
    }
    errors
}
