//! Fundamental validated types for firewall rules and packets.

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use thiserror::Error;

/// Errors raised when constructing validated core types.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TypeError {
    /// A port range was constructed with `start > end`.
    #[error("invalid port range: start ({start}) must be <= end ({end})")]
    InvalidPortRange { start: u16, end: u16 },

    /// An IP address or CIDR string could not be parsed.
    #[error("invalid IP address or CIDR `{value}`")]
    InvalidIpMatch { value: String },
}

/// Supported L4/L3 transport protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
        }
    }
}

/// Mode used when actively rejecting a packet instead of silently dropping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectMode {
    TcpReset,
    IcmpPortUnreachable,
    IcmpAdminProhibited,
}

/// Terminal verdict applied to a packet (logging is orthogonal via `Rule::log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Accept,
    Drop,
    Reject { mode: RejectMode },
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("ACCEPT"),
            Self::Drop => f.write_str("DROP"),
            Self::Reject {
                mode: RejectMode::TcpReset,
            } => f.write_str("REJECT(tcp-rst)"),
            Self::Reject {
                mode: RejectMode::IcmpPortUnreachable,
            } => f.write_str("REJECT(icmp-port-unreach)"),
            Self::Reject {
                mode: RejectMode::IcmpAdminProhibited,
            } => f.write_str("REJECT(icmp-admin-prohib)"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPortRange {
    start: u16,
    end: u16,
}

/// Inclusive port range guaranteed to satisfy `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawPortRange")]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Creates a validated inclusive port range.
    ///
    /// # Errors
    /// Returns [`TypeError::InvalidPortRange`] if `start > end`.
    #[must_use = "port range construction is fallible and should be checked"]
    pub fn new(start: u16, end: u16) -> Result<Self, TypeError> {
        if start > end {
            return Err(TypeError::InvalidPortRange { start, end });
        }
        Ok(Self { start, end })
    }

    /// Creates a range matching a single port.
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Lower bound of the range (inclusive).
    #[must_use]
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Upper bound of the range (inclusive).
    #[must_use]
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Returns `true` if `port` lies within `[start, end]`.
    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl TryFrom<RawPortRange> for PortRange {
    type Error = TypeError;

    fn try_from(raw: RawPortRange) -> Result<Self, Self::Error> {
        Self::new(raw.start, raw.end)
    }
}

/// Matches either an exact IP host or a CIDR subnet (IPv4 or IPv6).
///
/// Accepts both `"10.0.0.5"` (normalized to `/32`) and `"10.0.0.0/24"` when parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpMatch(IpNet);

impl IpMatch {
    /// Creates an [`IpMatch`] from a CIDR network.
    #[must_use]
    pub const fn from_net(net: IpNet) -> Self {
        Self(net)
    }

    /// Creates an [`IpMatch`] matching a single host IP (`/32` or `/128`).
    #[must_use]
    pub fn from_addr(addr: IpAddr) -> Self {
        Self(IpNet::from(addr))
    }

    /// Returns the underlying [`IpNet`].
    #[must_use]
    pub const fn net(self) -> IpNet {
        self.0
    }

    /// Returns `true` if `addr` belongs to this host or subnet.
    #[must_use]
    pub fn contains(self, addr: IpAddr) -> bool {
        self.0.contains(&addr)
    }
}

impl From<IpAddr> for IpMatch {
    fn from(addr: IpAddr) -> Self {
        Self::from_addr(addr)
    }
}

impl From<IpNet> for IpMatch {
    fn from(net: IpNet) -> Self {
        Self::from_net(net)
    }
}

impl FromStr for IpMatch {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Self(net));
        }
        if let Ok(addr) = s.parse::<IpAddr>() {
            return Ok(Self::from_addr(addr));
        }
        Err(TypeError::InvalidIpMatch {
            value: s.to_owned(),
        })
    }
}

impl fmt::Display for IpMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for IpMatch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for IpMatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_rejects_inverted_bounds() {
        let err = PortRange::new(8080, 8000).unwrap_err();
        assert_eq!(
            err,
            TypeError::InvalidPortRange {
                start: 8080,
                end: 8000
            }
        );
    }

    #[test]
    fn ip_match_parses_both_host_and_cidr() {
        let host: IpMatch = "10.0.0.5".parse().unwrap();
        assert!(host.contains("10.0.0.5".parse().unwrap()));
        assert!(!host.contains("10.0.0.6".parse().unwrap()));

        let net: IpMatch = "192.168.10.0/24".parse().unwrap();
        assert!(net.contains("192.168.10.42".parse().unwrap()));
        assert!(!net.contains("192.168.11.1".parse().unwrap()));
    }
}
