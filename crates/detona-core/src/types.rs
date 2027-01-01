//! Fundamental validated types for firewall rules, zones, and packets.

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

    /// An IP range was constructed with mismatched address families or `start > end`.
    #[error("invalid IP range: `{start}`..=`{end}`")]
    InvalidIpRange { start: IpAddr, end: IpAddr },

    /// A security zone name was blank.
    #[error("zone name must not be empty")]
    EmptyZoneName,
}

/// Validated non-empty logical security zone identifier (e.g., `WAN`, `LAN`, `DMZ`, `MGMT`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct ZoneName(String);

impl ZoneName {
    /// Creates a new validated [`ZoneName`].
    ///
    /// # Errors
    /// Returns [`TypeError::EmptyZoneName`] if `name` is empty or whitespace-only.
    pub fn new(name: impl Into<String>) -> Result<Self, TypeError> {
        let s = name.into();
        if s.trim().is_empty() {
            return Err(TypeError::EmptyZoneName);
        }
        Ok(Self(s))
    }

    /// Borrows the zone name as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ZoneName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ZoneName {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for ZoneName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Returns `true` if `name` is a Linux interface name that is safe to embed in generated scripts.
///
/// Stricter than the kernel: only ASCII letters, digits, and `. _ - @ :`, up to 15 bytes.
#[must_use]
pub fn is_valid_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && name != "." && name != ".." && is_script_safe(name)
}

/// Returns `true` if `name` is a tunnel identifier that is safe to embed in generated scripts.
#[must_use]
pub fn is_valid_tunnel_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && is_script_safe(name)
}

/// Returns `true` if `value` can be written inside a double-quoted value of a generated config file.
#[must_use]
pub fn is_safe_config_value(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= 512
        && !value
            .chars()
            .any(|c| c.is_control() || "\"\\{}#$`".contains(c))
}

fn is_script_safe(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':'))
}

/// Packet traversal direction on an edge gateway (Spec 03 / Spec 05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Destined to the firewall host itself (SSH, Web UI, DNS, ICMP).
    Input,
    /// Originated by the firewall host itself (probes, threat feeds, syslog).
    Output,
    /// Routed across interfaces/zones (e.g., `LAN -> WAN`, `WAN -> DMZ`).
    Forward,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input => f.write_str("INPUT"),
            Self::Output => f.write_str("OUTPUT"),
            Self::Forward => f.write_str("FORWARD"),
        }
    }
}

/// Supported concrete L4/L3 protocols extracted from packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Icmpv6 => f.write_str("ICMPv6"),
        }
    }
}

/// Protocol matcher used in services and policies (Spec 02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolSpec {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Number(u8),
}

impl ProtocolSpec {
    /// Returns `true` if `proto` matches this specification.
    #[must_use]
    pub const fn matches(self, proto: Protocol) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => matches!(proto, Protocol::Tcp),
            Self::Udp => matches!(proto, Protocol::Udp),
            Self::Icmp => matches!(proto, Protocol::Icmp),
            Self::Icmpv6 => matches!(proto, Protocol::Icmpv6),
            Self::Number(n) => matches!(
                (n, proto),
                (6, Protocol::Tcp)
                    | (17, Protocol::Udp)
                    | (1, Protocol::Icmp)
                    | (58, Protocol::Icmpv6)
            ),
        }
    }
}

impl From<Protocol> for ProtocolSpec {
    fn from(p: Protocol) -> Self {
        match p {
            Protocol::Tcp => Self::Tcp,
            Protocol::Udp => Self::Udp,
            Protocol::Icmp => Self::Icmp,
            Protocol::Icmpv6 => Self::Icmpv6,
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

/// Terminal verdict applied to a packet (logging is orthogonal via `log: bool`).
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

/// Validated inclusive IP range (`start <= end`, same address family).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpRange {
    start: IpAddr,
    end: IpAddr,
}

impl IpRange {
    /// Creates a validated inclusive IP range.
    ///
    /// # Errors
    /// Returns [`TypeError::InvalidIpRange`] if address families differ or `start > end`.
    pub fn new(start: IpAddr, end: IpAddr) -> Result<Self, TypeError> {
        let valid = match (start, end) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a <= b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a <= b,
            _ => false,
        };
        if !valid {
            return Err(TypeError::InvalidIpRange { start, end });
        }
        Ok(Self { start, end })
    }

    /// First address of the range (inclusive).
    #[must_use]
    pub const fn start(self) -> IpAddr {
        self.start
    }

    /// Last address of the range (inclusive).
    #[must_use]
    pub const fn end(self) -> IpAddr {
        self.end
    }

    /// Returns `true` if `addr` falls within `[start, end]`.
    #[must_use]
    pub fn contains(self, addr: IpAddr) -> bool {
        match (self.start, self.end, addr) {
            (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(a)) => a >= s && a <= e,
            (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(a)) => a >= s && a <= e,
            _ => false,
        }
    }
}

/// Match list supporting optional negation (`invert = true`) and empty = any (Spec 05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchList<T> {
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    pub items: Vec<T>,
}

impl<T> Default for MatchList<T> {
    fn default() -> Self {
        Self {
            invert: false,
            items: Vec::new(),
        }
    }
}

impl<T> MatchList<T> {
    /// Creates a match-all (`any`) list.
    #[must_use]
    pub const fn any() -> Self {
        Self {
            invert: false,
            items: Vec::new(),
        }
    }

    /// Creates a positive match list from `items`.
    #[must_use]
    pub const fn of(items: Vec<T>) -> Self {
        Self {
            invert: false,
            items,
        }
    }

    /// Returns `true` when no items are specified (meaning `any`).
    #[must_use]
    pub fn is_any(&self) -> bool {
        self.items.is_empty()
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

    #[test]
    fn script_embedded_names_reject_quotes_newlines_and_overlong_values() {
        for ok in ["eth0", "eth2.10", "wg-mgmt", "veth_lan@if3"] {
            assert!(is_valid_interface_name(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            "eth 0",
            "eth0\" accept",
            "eth0\n",
            "eth*",
            "a/b",
            "abcdefghijklmnop",
        ] {
            assert!(!is_valid_interface_name(bad), "{bad:?}");
        }
        assert!(is_valid_tunnel_name("matriz-filial-sao-paulo"));
        assert!(!is_valid_tunnel_name("sp\" drop"));
        assert!(is_safe_config_value("C=BR, O=Empresa, CN=fw-sp"));
        assert!(!is_safe_config_value("fw\n}"));
    }

    #[test]
    fn ip_range_validates_order_and_family() {
        let r = IpRange::new("10.0.0.10".parse().unwrap(), "10.0.0.20".parse().unwrap()).unwrap();
        assert!(r.contains("10.0.0.15".parse().unwrap()));
        assert!(!r.contains("10.0.0.21".parse().unwrap()));

        assert!(IpRange::new("10.0.0.20".parse().unwrap(), "10.0.0.10".parse().unwrap()).is_err());
        assert!(IpRange::new("10.0.0.1".parse().unwrap(), "::1".parse().unwrap()).is_err());
    }
}
