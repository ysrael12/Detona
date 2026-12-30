//! Declarative firewall rule model and packet matching.

use crate::packet::PacketInfo;
use crate::types::{Action, IpMatch, PortRange, Protocol};
use serde::{Deserialize, Serialize};

const fn default_enabled() -> bool {
    true
}

/// A single ordered firewall rule with orthogonal logging (`log: bool`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u32,
    pub name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub origin_port: Option<PortRange>,
    #[serde(default)]
    pub destination_port: Option<PortRange>,
    #[serde(default)]
    pub origin_ip: Option<IpMatch>,
    #[serde(default)]
    pub destination_ip: Option<IpMatch>,
    #[serde(default)]
    pub interface: Option<String>,
}

impl Rule {
    /// Returns `true` if `self` is enabled and every configured predicate matches `pkt`.
    #[must_use]
    pub fn matches(&self, pkt: &PacketInfo) -> bool {
        if !self.enabled {
            return false;
        }

        if let Some(proto) = self.protocol
            && proto != pkt.protocol
        {
            return false;
        }

        if let Some(range) = self.origin_port {
            match pkt.origin_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }

        if let Some(range) = self.destination_port {
            match pkt.destination_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }

        if let Some(ip_match) = self.origin_ip
            && !ip_match.contains(pkt.origin_ip)
        {
            return false;
        }

        if let Some(ip_match) = self.destination_ip
            && !ip_match.contains(pkt.destination_ip)
        {
            return false;
        }

        if let Some(iface) = &self.interface
            && pkt.interface.as_deref() != Some(iface.as_str())
        {
            return false;
        }

        true
    }
}
