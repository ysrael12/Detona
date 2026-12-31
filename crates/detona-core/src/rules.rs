//! Declarative edge firewall policy rule model (Spec 05).

use crate::types::{Action, Direction, IpMatch, MatchList, PortRange, Protocol, ZoneName};
use serde::{Deserialize, Serialize};

const fn default_enabled() -> bool {
    true
}

/// Ordered firewall policy rule supporting both Zone-to-Zone/Object matching and inline predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: u32,
    pub name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub floating: bool,
    #[serde(default)]
    pub direction: Option<Direction>,
    #[serde(default)]
    pub src_zone: Option<ZoneName>,
    #[serde(default)]
    pub dst_zone: Option<ZoneName>,
    #[serde(default)]
    pub src_addr: MatchList<String>,
    #[serde(default)]
    pub dst_addr: MatchList<String>,
    #[serde(default)]
    pub services: MatchList<String>,
    #[serde(default)]
    pub schedule: Option<String>,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
    #[serde(default)]
    pub comment: Option<String>,

    // Optional inline L3/L4 fields for lightweight rules without named objects.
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

/// Backwards-compatible alias for [`PolicyRule`].
pub type Rule = PolicyRule;

impl PolicyRule {
    /// Creates a minimal enabled rule with all match criteria set to `Any`.
    #[must_use]
    pub fn minimal(id: u32, name: impl Into<String>, action: Action) -> Self {
        Self {
            id,
            name: name.into(),
            enabled: true,
            floating: false,
            direction: None,
            src_zone: None,
            dst_zone: None,
            src_addr: MatchList::any(),
            dst_addr: MatchList::any(),
            services: MatchList::any(),
            schedule: None,
            action,
            log: false,
            comment: None,
            protocol: None,
            origin_port: None,
            destination_port: None,
            origin_ip: None,
            destination_ip: None,
            interface: None,
        }
    }
}
