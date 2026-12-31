//! Pure firewall core: packet dissection, validated types, declarative config, and policy engine.

pub mod config;
pub mod engine;
pub mod packet;
pub mod rules;
pub mod types;

pub use config::{ConfigError, DefaultsConfig, FirewallConfig};
pub use engine::{Decision, DecisionReason, Engine};
pub use packet::{PacketInfo, parse_ethernet, parse_ip};
pub use rules::Rule;
pub use types::{Action, IpMatch, PortRange, Protocol, RejectMode, TypeError};
