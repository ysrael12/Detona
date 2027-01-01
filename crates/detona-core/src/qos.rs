//! `[qos]` schema: egress shaping per interface (Spec 11).

use crate::types::{Protocol, is_valid_interface_name, is_valid_tunnel_name};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Queue discipline used on a shaped interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueDiscipline {
    /// One HTB class per profile, each with an `fq_codel` leaf.
    #[default]
    HtbFqCodel,
    /// CAKE, which only looks at DSCP: profile rates do not apply, their `dscp` does.
    Cake,
}

/// Total rate at which an interface may send.
///
/// Only egress can be shaped. To limit downloads, shape the interface that faces the LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapedInterface {
    pub interface: String,
    pub bandwidth_kbps: u64,
    #[serde(default)]
    pub qdisc: QueueDiscipline,
}

/// Traffic class with a guaranteed and a maximum rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShaperProfile {
    pub name: String,
    /// `1` is served first, `7` last.
    pub priority: u8,
    pub guaranteed_kbps: u64,
    pub max_kbps: u64,
    /// DSCP value (`0..=63`) written to matching packets.
    #[serde(default)]
    pub dscp: Option<u8>,
}

/// Assigns traffic to a [`ShaperProfile`]. The first matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosRule {
    pub name: String,
    pub profile: String,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub dst_ports: Vec<u16>,
    #[serde(default)]
    pub match_dscp: Option<u8>,
}

/// Traffic shaping configuration, applied by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<ShapedInterface>,
    #[serde(default)]
    pub profiles: Vec<ShaperProfile>,
    #[serde(default)]
    pub rules: Vec<QosRule>,
}

/// Maximum number of profiles, so class IDs stay clear of the default class.
const MAX_PROFILES: usize = 64;

impl QosConfig {
    /// `tc` handle identifying the queues that belong to Detona.
    pub const HANDLE: &str = "de70";

    /// `tc` class minor number of the profile at `index`.
    #[must_use]
    pub const fn class_minor(index: usize) -> usize {
        0x10 + index
    }

    pub(crate) fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut names = HashSet::new();
        for iface in &self.interfaces {
            if !is_valid_interface_name(&iface.interface) {
                errors.push(format!(
                    "qos has invalid interface name {:?}",
                    iface.interface
                ));
            }
            if !names.insert(iface.interface.as_str()) {
                errors.push(format!(
                    "qos interface `{}` is defined twice",
                    iface.interface
                ));
            }
            if iface.bandwidth_kbps == 0 {
                errors.push(format!(
                    "qos interface `{}` needs a bandwidth",
                    iface.interface
                ));
            }
            let guaranteed: u64 = self
                .profiles
                .iter()
                .fold(0, |sum, p| sum.saturating_add(p.guaranteed_kbps));
            if iface.qdisc == QueueDiscipline::HtbFqCodel && guaranteed > iface.bandwidth_kbps {
                errors.push(format!(
                    "qos profiles guarantee {guaranteed} kbps, more than the {} kbps of `{}`",
                    iface.bandwidth_kbps, iface.interface
                ));
            }
        }
        if self.profiles.len() > MAX_PROFILES {
            errors.push(format!("qos supports at most {MAX_PROFILES} profiles"));
        }
        let mut profiles = HashSet::new();
        for p in &self.profiles {
            if !is_valid_tunnel_name(&p.name) || !profiles.insert(p.name.as_str()) {
                errors.push(format!(
                    "qos profile {:?} has an invalid or repeated name",
                    p.name
                ));
            }
            if !(1..=7).contains(&p.priority) || p.dscp.is_some_and(|d| d > 63) {
                errors.push(format!(
                    "qos profile `{}` needs priority 1 to 7 and dscp 0 to 63",
                    p.name
                ));
            }
            if p.guaranteed_kbps == 0 || p.max_kbps < p.guaranteed_kbps {
                errors.push(format!(
                    "qos profile `{}` needs guaranteed_kbps above zero and not above max_kbps",
                    p.name
                ));
            }
        }
        for rule in &self.rules {
            if !is_valid_tunnel_name(&rule.name) {
                errors.push(format!("qos rule {:?} has an invalid name", rule.name));
            }
            if !profiles.contains(rule.profile.as_str()) {
                errors.push(format!(
                    "qos rule `{}` references unknown profile `{}`",
                    rule.name, rule.profile
                ));
            }
            if !rule.dst_ports.is_empty()
                && !matches!(rule.protocol, Some(Protocol::Tcp | Protocol::Udp))
            {
                errors.push(format!(
                    "qos rule `{}` needs tcp or udp to match ports",
                    rule.name
                ));
            }
            if rule.match_dscp.is_some_and(|d| d > 63) {
                errors.push(format!(
                    "qos rule `{}` has an invalid match_dscp",
                    rule.name
                ));
            }
        }
        errors
    }
}
