//! Security Zones configuration and interface-to-zone index (Spec 01 / ADR-0006).

use crate::types::{Action, ZoneName, is_valid_interface_name};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Reverse Path Filtering (`rp_filter`) policy per zone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpfMode {
    Disabled,
    #[default]
    Strict,
    Loose,
}

const fn default_drop() -> Action {
    Action::Drop
}

/// Declarative definition of a logical Security Zone (e.g., `WAN`, `LAN`, `DMZ`, `MGMT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityZoneConfig {
    pub name: ZoneName,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default = "default_drop")]
    pub intra_zone_action: Action,
    #[serde(default)]
    pub block_bogons: bool,
    #[serde(default)]
    pub rpf_mode: RpfMode,
    #[serde(default)]
    pub allow_mgmt_input: bool,
}

/// Compiled O(1) lookup table mapping interface names to their exclusive Security Zone.
#[derive(Debug, Clone, Default)]
pub struct ZoneRegistry {
    by_name: HashMap<ZoneName, SecurityZoneConfig>,
    iface_to_zone: HashMap<String, ZoneName>,
}

impl ZoneRegistry {
    /// Builds and validates a [`ZoneRegistry`], enforcing ADR-0006 (exclusive interface membership).
    ///
    /// Returns `(registry, errors, warnings)`.
    #[must_use]
    pub fn compile(zones: &[SecurityZoneConfig]) -> (Self, Vec<String>, Vec<String>) {
        let mut by_name = HashMap::with_capacity(zones.len());
        let mut iface_to_zone: HashMap<String, ZoneName> = HashMap::new();
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        for zone in zones {
            if by_name.contains_key(&zone.name) {
                errors.push(format!("duplicate security zone `{}`", zone.name));
                continue;
            }

            let mut seen_in_zone = HashSet::with_capacity(zone.members.len());
            for iface in &zone.members {
                if iface.trim().is_empty() {
                    errors.push(format!(
                        "zone `{}` contains an empty interface name",
                        zone.name
                    ));
                    continue;
                }
                if !is_valid_interface_name(iface) {
                    errors.push(format!(
                        "zone `{}` contains invalid interface name {iface:?}",
                        zone.name
                    ));
                    continue;
                }
                if !seen_in_zone.insert(iface.as_str()) {
                    warnings.push(format!(
                        "interface `{iface}` is listed more than once in zone `{}`",
                        zone.name
                    ));
                    continue;
                }
                if let Some(other) = iface_to_zone.get(iface) {
                    errors.push(format!(
                        "interface `{iface}` belongs to both zone `{other}` and zone `{}` (ADR-0006 requires exclusive zone membership)",
                        zone.name
                    ));
                } else {
                    iface_to_zone.insert(iface.clone(), zone.name.clone());
                }
            }

            // ADR-0006: Multi-WAN zones with strict uRPF risk dropping asymmetric return traffic.
            if zone.name.as_str().eq_ignore_ascii_case("wan")
                && zone.members.len() > 1
                && zone.rpf_mode == RpfMode::Strict
            {
                warnings.push(format!(
                    "zone `{}` has {} interfaces with rpf_mode = strict; consider rpf_mode = loose for Multi-WAN (ADR-0006)",
                    zone.name,
                    zone.members.len()
                ));
            }

            by_name.insert(zone.name.clone(), zone.clone());
        }

        (
            Self {
                by_name,
                iface_to_zone,
            },
            errors,
            warnings,
        )
    }

    /// Returns `true` if a zone with `name` exists.
    #[must_use]
    pub fn contains_zone(&self, name: &ZoneName) -> bool {
        self.by_name.contains_key(name)
    }

    /// Returns the configuration of `name`, if defined.
    #[must_use]
    pub fn zone(&self, name: &ZoneName) -> Option<&SecurityZoneConfig> {
        self.by_name.get(name)
    }

    /// Resolves a network interface name to its exclusive Security Zone in O(1).
    #[must_use]
    pub fn zone_for_interface(&self, iface: &str) -> Option<&ZoneName> {
        self.iface_to_zone.get(iface)
    }

    /// Returns `true` if no zones are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str, members: &[&str], rpf: RpfMode) -> SecurityZoneConfig {
        SecurityZoneConfig {
            name: ZoneName::new(name).unwrap(),
            members: members.iter().map(|s| (*s).to_owned()).collect(),
            intra_zone_action: Action::Drop,
            block_bogons: false,
            rpf_mode: rpf,
            allow_mgmt_input: false,
        }
    }

    #[test]
    fn rejects_interface_in_two_zones() {
        let zones = vec![
            zone("WAN", &["eth0"], RpfMode::Strict),
            zone("LAN", &["eth0", "eth1"], RpfMode::Strict),
        ];
        let (_reg, errors, _warnings) = ZoneRegistry::compile(&zones);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("eth0"));
    }

    #[test]
    fn warns_on_multi_wan_strict_rpf() {
        let zones = vec![zone("WAN", &["eth0", "eth1"], RpfMode::Strict)];
        let (reg, errors, warnings) = ZoneRegistry::compile(&zones);
        assert!(errors.is_empty());
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            reg.zone_for_interface("eth1").map(ZoneName::as_str),
            Some("WAN")
        );
    }
}
