use crate::package::PackageInfo;
use crate::utils_types::{PortRange, Protocol};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
// The action to apply when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Action {
    Accept,
    Discard,
    Log,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub action: Action,
    pub protocol: Option<Protocol>,
    pub origin_port: Option<PortRange>,
    pub destination_port: Option<PortRange>,
    pub origin_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub interface: Option<String>,
}

impl Rule {
    pub fn matches(&self, pkt: &PackageInfo) -> bool {
        // Protocol: rule has Option (None = any), packet has concrete value.
        if let Some(proto) = self.protocol {
            if proto != pkt.protocol {
                return false;
            }
        }

        // Origin port: rule has PortRange, packet has Option<u16>.
        if let Some(range) = self.origin_port {
            match pkt.origin_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }

        // Destination port.
        if let Some(range) = self.destination_port {
            match pkt.destination_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }

        // Origin IP: exact match (for now — CIDR comes later).
        if let Some(ip) = self.origin_ip {
            if ip != pkt.origin_ip {
                return false;
            }
        }

        // Destination IP.
        if let Some(ip) = self.destination_ip {
            if ip != pkt.destination_ip {
                return false;
            }
        }

        // Interface: rule has Option<String>, packet has Option<String>.
        if let Some(iface) = &self.interface {
            if pkt.interface.as_deref() != Some(iface.as_str()) {
                return false;
            }
        }

        true
    }
}
