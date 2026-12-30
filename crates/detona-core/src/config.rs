//! Declarative TOML configuration loading and semantic validation (Spec 00).

use crate::rules::Rule;
use crate::types::{Action, PortRange, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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

const fn default_drop_action() -> Action {
    Action::Drop
}

const fn default_true() -> bool {
    true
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub rules: Vec<Rule>,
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
        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            defaults: DefaultsConfig::default(),
            rules: vec![
                Rule {
                    id: 10,
                    name: "Allow SSH".to_owned(),
                    enabled: true,
                    action: Action::Accept,
                    log: true,
                    protocol: Some(Protocol::Tcp),
                    origin_port: None,
                    destination_port: Some(PortRange::single(22)),
                    origin_ip: None,
                    destination_ip: None,
                    interface: None,
                },
                Rule {
                    id: 20,
                    name: "Allow HTTPS".to_owned(),
                    enabled: true,
                    action: Action::Accept,
                    log: false,
                    protocol: Some(Protocol::Tcp),
                    origin_port: None,
                    destination_port: Some(PortRange::single(443)),
                    origin_ip: None,
                    destination_ip: None,
                    interface: None,
                },
            ],
        }
    }

    /// Runs semantic checks across the configuration.
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] listing every detected semantic issue.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut issues = Vec::new();

        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            issues.push(format!(
                "unsupported schema_version {} (expected {SUPPORTED_SCHEMA_VERSION})",
                self.schema_version
            ));
        }

        let mut seen_ids = HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            if !seen_ids.insert(rule.id) {
                issues.push(format!("duplicate rule id {}", rule.id));
            }
            if rule.name.trim().is_empty() {
                issues.push(format!("rule id {} must have a non-empty name", rule.id));
            }
            if matches!(rule.protocol, Some(Protocol::Icmp))
                && (rule.origin_port.is_some() || rule.destination_port.is_some())
            {
                issues.push(format!(
                    "rule id {} ({}) specifies ports with protocol = icmp",
                    rule.id, rule.name
                ));
            }
            if let Some(iface) = &rule.interface
                && iface.trim().is_empty()
            {
                issues.push(format!(
                    "rule id {} ({}) specifies an empty interface name",
                    rule.id, rule.name
                ));
            }
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(issues))
        }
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
        assert_eq!(cfg.rules.len(), 4);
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

[[rules]]
id = 10
name = "First"
action = { type = "accept" }
protocol = "icmp"
destination_port = { start = 80, end = 80 }

[[rules]]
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
    fn rejects_inverted_port_range_during_deserialization() {
        let raw = r#"
schema_version = 1

[[rules]]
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
