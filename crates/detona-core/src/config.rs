//! Declarative TOML configuration loading and semantic validation (Spec 00 / 01 / 02 / 05).

use crate::conntrack::ConntrackConfig;
use crate::dos::DosPolicy;
use crate::engine::CompiledPolicySet;
use crate::management::{AuthPolicyConfig, VpnConfig, WebUiConfig};
use crate::nat::NatRule;
use crate::objects::ObjectsConfig;
use crate::qos::QosConfig;
use crate::routing::RoutingConfig;
use crate::rules::PolicyRule;
use crate::types::{Action, PortRange, Protocol};
use crate::zones::SecurityZoneConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Current supported configuration schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Errors raised when reading, parsing, or validating a `detona.toml` file.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Reading the configuration file from disk failed.
    #[error("failed to read config file `{path}`")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Parsing TOML failed (syntax, unknown field, or invalid type).
    #[error("failed to parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),

    /// Semantic validation failed with one or more issues.
    #[error("config validation failed:\n{}", format_issues(.0))]
    Validation(Vec<String>),
}

fn format_issues(issues: &[String]) -> String {
    issues
        .iter()
        .map(|issue| format!("  - {issue}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Non-fatal diagnostic warnings returned by [`FirewallConfig::validate_with_warnings`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationReport {
    pub warnings: Vec<String>,
}

const fn default_drop_action() -> Action {
    Action::Drop
}

const fn default_true() -> bool {
    true
}

fn default_anti_lockout_ports() -> Vec<u16> {
    vec![22]
}

/// Host-level edge gateway settings (Spec 01 / 03 / ADR-0005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemConfig {
    #[serde(default)]
    pub enable_ipv4_forwarding: bool,
    #[serde(default)]
    pub enable_ipv6_forwarding: bool,
    #[serde(default = "default_true")]
    pub drop_anomalies: bool,
    #[serde(default = "default_anti_lockout_ports")]
    pub anti_lockout_ports: Vec<u16>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            enable_ipv4_forwarding: false,
            enable_ipv6_forwarding: false,
            drop_anomalies: true,
            anti_lockout_ports: default_anti_lockout_ports(),
        }
    }
}

/// Default fallback policy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_drop_action")]
    pub action: Action,
    #[serde(default = "default_true")]
    pub log_default_deny: bool,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            action: Action::Drop,
            log_default_deny: true,
        }
    }
}

/// Root declarative configuration loaded from `detona.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub system: SystemConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub zones: Vec<SecurityZoneConfig>,
    #[serde(default)]
    pub objects: ObjectsConfig,
    #[serde(default)]
    pub conntrack: ConntrackConfig,
    #[serde(default, alias = "rules")]
    pub policies: Vec<PolicyRule>,
    #[serde(default)]
    pub nat: Vec<NatRule>,
    #[serde(default)]
    pub web_ui: WebUiConfig,
    #[serde(default)]
    pub auth: AuthPolicyConfig,
    #[serde(default)]
    pub vpn: VpnConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub dos: Vec<DosPolicy>,
    #[serde(default)]
    pub qos: QosConfig,
}

impl FirewallConfig {
    /// Parses and semantically validates a configuration from a TOML string.
    ///
    /// # Errors
    /// Returns [`ConfigError::Parse`] on syntax/type errors or [`ConfigError::Validation`]
    /// if semantic invariants are violated.
    #[must_use = "parsed configuration should be used or validated"]
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads, parses, and validates a configuration file from disk.
    ///
    /// # Errors
    /// Returns [`ConfigError::Io`], [`ConfigError::Parse`], or [`ConfigError::Validation`].
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    /// Builds a built-in safe example configuration (default drop, allow TCP 22 & 443).
    #[must_use]
    pub fn built_in_example() -> Self {
        let mut ssh = PolicyRule::minimal(10, "Allow SSH", Action::Accept);
        ssh.log = true;
        ssh.protocol = Some(Protocol::Tcp);
        ssh.destination_port = Some(PortRange::single(22));

        let mut https = PolicyRule::minimal(20, "Allow HTTPS", Action::Accept);
        https.protocol = Some(Protocol::Tcp);
        https.destination_port = Some(PortRange::single(443));

        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            system: SystemConfig::default(),
            defaults: DefaultsConfig::default(),
            zones: Vec::new(),
            objects: ObjectsConfig::default(),
            conntrack: ConntrackConfig::default(),
            policies: vec![ssh, https],
            nat: Vec::new(),
            web_ui: WebUiConfig::default(),
            auth: AuthPolicyConfig::default(),
            vpn: VpnConfig::default(),
            routing: RoutingConfig::default(),
            dos: Vec::new(),
            qos: QosConfig::default(),
        }
    }

    /// Runs semantic checks across the configuration, discarding warnings.
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] listing every detected semantic issue.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_with_warnings().map(|_| ())
    }

    /// Runs full semantic compilation and returns non-fatal warnings (e.g. shadowed rules, uRPF).
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] listing every detected semantic issue.
    pub fn validate_with_warnings(&self) -> Result<ValidationReport, ConfigError> {
        let (_, report) = CompiledPolicySet::compile(self)?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_repository_example_toml() {
        let example = include_str!("../../../configs/detona.example.toml");
        let cfg = FirewallConfig::from_toml_str(example).expect("example config must be valid");
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.policies.len(), 4);
    }

    #[test]
    fn loads_edge_example_toml_with_zero_warnings() {
        let edge = include_str!("../../../configs/detona.edge.example.toml");
        let cfg = FirewallConfig::from_toml_str(edge).expect("edge example config must be valid");
        let report = cfg.validate_with_warnings().unwrap();
        assert!(
            report.warnings.is_empty(),
            "expected zero warnings for edge example, got: {:?}",
            report.warnings
        );
        assert_eq!(cfg.zones.len(), 5);
        assert_eq!(cfg.policies.len(), 5);
        assert_eq!(cfg.vpn.ipsec.len(), 1);
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let raw = "schema_version = 99\n";
        let err = FirewallConfig::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)));
    }

    #[test]
    fn rejects_duplicate_rule_ids_and_icmp_with_ports() {
        let raw = r#"
schema_version = 1

[[policies]]
id = 10
name = "First"
action = { type = "accept" }
protocol = "icmp"
destination_port = { start = 80, end = 80 }

[[policies]]
id = 10
name = "   "
action = { type = "drop" }
"#;
        let err = FirewallConfig::from_toml_str(raw).unwrap_err();
        match err {
            ConfigError::Validation(issues) => {
                assert_eq!(issues.len(), 3, "unexpected issues: {issues:?}");
            }
            other => panic!("expected validation error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_zone_and_object_references() {
        let raw = r#"
schema_version = 1

[[policies]]
id = 1
name = "Broken refs"
src_zone = "NO_SUCH_ZONE"
src_addr = { items = ["missing_alias"] }
services = { items = ["missing_svc"] }
schedule = "missing_sched"
action = { type = "accept" }
"#;
        let err = FirewallConfig::from_toml_str(raw).unwrap_err();
        match err {
            ConfigError::Validation(issues) => {
                assert_eq!(issues.len(), 4, "unexpected issues: {issues:?}");
            }
            other => panic!("expected validation error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_inverted_port_range_during_deserialization() {
        let raw = r#"
schema_version = 1

[[policies]]
id = 1
name = "Bad range"
action = { type = "accept" }
protocol = "tcp"
destination_port = { start = 9000, end = 8000 }
"#;
        let err = FirewallConfig::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = r#"
schema_version = 1
unknown_flag = true
"#;
        let err = FirewallConfig::from_toml_str(raw).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }
}
