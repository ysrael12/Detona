//! Pure edge firewall core: L2–L4 dissector, zones, objects, NAT, VPN/Web schemas, stateful conntrack, and policy engine.

pub mod config;
pub mod conntrack;
pub mod engine;
pub mod management;
pub mod nat;
pub mod objects;
pub mod packet;
pub mod rules;
pub mod types;
pub mod zones;

pub use config::{
    ConfigError, DefaultsConfig, FirewallConfig, SUPPORTED_SCHEMA_VERSION, SystemConfig,
    ValidationReport,
};
pub use conntrack::{
    Clock, ConntrackConfig, FlowKey, LookupResult, SessionEntry, SessionState, SessionTable,
    SystemClock, TcpState,
};
pub use engine::{CompiledPolicySet, Decision, DecisionReason, Engine, RuleCounterSnapshot};
pub use management::{
    AuthPolicyConfig, DpdAction, IpsecAuthMode, IpsecDpdConfig, IpsecMode, IpsecTunnelConfig,
    TunnelRole, UiBindPolicy, VpnConfig, WebUiConfig, WireGuardPeerConfig, WireGuardTunnelConfig,
};
pub use nat::NatRule;
pub use objects::{
    AddressObject, CompiledAddress, CompiledObjects, CompiledService, ObjectsConfig,
    ScheduleObject, ServiceObject,
};
pub use packet::{
    PacketAnomaly, PacketInfo, PacketMeta, TcpFlags, parse_ethernet, parse_ethernet_meta, parse_ip,
    parse_ip_meta,
};
pub use rules::{PolicyRule, Rule};
pub use types::{
    Action, Direction, IpMatch, IpRange, MatchList, PortRange, Protocol, ProtocolSpec, RejectMode,
    TypeError, ZoneName,
};
pub use zones::{RpfMode, SecurityZoneConfig, ZoneRegistry};
