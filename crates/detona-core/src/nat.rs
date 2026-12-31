//! Edge NAT & Port Forwarding rule model and semantic validation (Spec 07).

use crate::types::{IpMatch, IpRange, PortRange, Protocol, ZoneName};
use crate::zones::ZoneRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

const fn default_true() -> bool {
    true
}

/// Declarative NAT rule compiled into `nftables` `prerouting_nat` / `postrouting_nat` (Spec 07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum NatRule {
    /// Dynamic outbound NAT sharing the egress interface IP (DHCP/PPPoE WAN).
    Masquerade {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        out_zone: ZoneName,
        src_cidr: IpMatch,
    },
    /// Static outbound NAT translating `src_cidr` to a fixed IP or IP pool.
    Snat {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        out_zone: ZoneName,
        src_cidr: IpMatch,
        pool_start: IpAddr,
        #[serde(default)]
        pool_end: Option<IpAddr>,
    },
    /// Inbound Port Forwarding / Virtual IP (`WAN:ext_port -> DMZ:internal_ip:internal_port`).
    PortForward {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        in_zone: ZoneName,
        protocol: Protocol,
        #[serde(default)]
        external_ip: Option<IpAddr>,
        external_ports: PortRange,
        internal_ip: IpAddr,
        #[serde(default)]
        internal_port: Option<u16>,
        #[serde(default = "default_true")]
        auto_filter_rule: bool,
        #[serde(default)]
        hairpin_nat: bool,
    },
    /// Bidirectional 1:1 NAT mapping an external public IP to an internal host.
    OneToOne {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        wan_zone: ZoneName,
        external_ip: IpAddr,
        internal_ip: IpAddr,
    },
}

impl NatRule {
    /// Returns the numeric rule identifier.
    #[must_use]
    pub const fn id(&self) -> u32 {
        match self {
            Self::Masquerade { id, .. }
            | Self::Snat { id, .. }
            | Self::PortForward { id, .. }
            | Self::OneToOne { id, .. } => *id,
        }
    }

    /// Returns the human-readable rule name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Masquerade { name, .. }
            | Self::Snat { name, .. }
            | Self::PortForward { name, .. }
            | Self::OneToOne { name, .. } => name,
        }
    }

    /// Returns whether this NAT rule is active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        match self {
            Self::Masquerade { enabled, .. }
            | Self::Snat { enabled, .. }
            | Self::PortForward { enabled, .. }
            | Self::OneToOne { enabled, .. } => *enabled,
        }
    }
}

/// Validates all NAT rules against defined Security Zones and IP forwarding settings.
///
/// Returns `(errors, warnings)`.
#[must_use]
pub fn validate_nat_rules(
    rules: &[NatRule],
    zones: &ZoneRegistry,
    ipv4_forwarding: bool,
    ipv6_forwarding: bool,
) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_ids = HashSet::with_capacity(rules.len());
    let mut has_enabled = false;

    for rule in rules {
        let id = rule.id();
        if !seen_ids.insert(id) {
            errors.push(format!("duplicate nat rule id {id}"));
        }
        if rule.name().trim().is_empty() {
            errors.push(format!("nat rule id {id} must have a non-empty name"));
        }
        if rule.is_enabled() {
            has_enabled = true;
        }

        match rule {
            NatRule::Masquerade { out_zone, .. } => {
                if !zones.contains_zone(out_zone) {
                    errors.push(format!(
                        "nat rule id {id} references unknown out_zone `{out_zone}`"
                    ));
                }
            }
            NatRule::Snat {
                out_zone,
                pool_start,
                pool_end,
                ..
            } => {
                if !zones.contains_zone(out_zone) {
                    errors.push(format!(
                        "nat rule id {id} references unknown out_zone `{out_zone}`"
                    ));
                }
                if let Some(end) = pool_end
                    && let Err(e) = IpRange::new(*pool_start, *end)
                {
                    errors.push(format!("nat rule id {id}: {e}"));
                }
            }
            NatRule::PortForward {
                in_zone,
                protocol,
                external_ip,
                internal_ip,
                hairpin_nat,
                ..
            } => {
                if !zones.contains_zone(in_zone) {
                    errors.push(format!(
                        "nat rule id {id} references unknown in_zone `{in_zone}`"
                    ));
                }
                if !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
                    errors.push(format!(
                        "nat rule id {id} port_forward requires tcp or udp protocol"
                    ));
                }
                if let Some(ext) = external_ip
                    && ext.is_ipv4() != internal_ip.is_ipv4()
                {
                    errors.push(format!(
                        "nat rule id {id} mixes IPv4 and IPv6 between external_ip and internal_ip"
                    ));
                }
                if *hairpin_nat && external_ip.is_none() {
                    warnings.push(format!(
                        "nat rule id {id} enables hairpin_nat without explicit external_ip; hairpin rule requires external_ip"
                    ));
                }
            }
            NatRule::OneToOne {
                wan_zone,
                external_ip,
                internal_ip,
                ..
            } => {
                if !zones.contains_zone(wan_zone) {
                    errors.push(format!(
                        "nat rule id {id} references unknown wan_zone `{wan_zone}`"
                    ));
                }
                if external_ip.is_ipv4() != internal_ip.is_ipv4() {
                    errors.push(format!(
                        "nat rule id {id} mixes IPv4 and IPv6 between external_ip and internal_ip"
                    ));
                }
            }
        }
    }

    if has_enabled && !ipv4_forwarding && !ipv6_forwarding {
        errors.push(
            "enabled NAT rules require system.enable_ipv4_forwarding = true (or IPv6 forwarding)"
                .to_owned(),
        );
    }

    (errors, warnings)
}
