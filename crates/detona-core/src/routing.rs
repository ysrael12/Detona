//! `[routing]` schema: WAN gateways, SLA probes, and SD-WAN steering rules (Spec 12).

use crate::types::{IpMatch, is_valid_interface_name, is_valid_tunnel_name};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use thiserror::Error;

/// Validation errors for Multi-WAN and SD-WAN routing configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RoutingError {
    #[error("duplicate WAN gateway name `{0}`")]
    DuplicateGateway(String),

    #[error("duplicate routing table id `{0}`")]
    DuplicateTableId(u32),

    #[error("duplicate gateway fwmark `0x{0:x}`")]
    DuplicateFwmark(u32),

    #[error("gateway `{0}` must have weight >= 1 and tier >= 1")]
    InvalidWeightOrTier(String),

    #[error("gateway `{0}` fwmark must be non-zero and table_id must be in 1..=252")]
    InvalidMarkOrTable(String),

    #[error("gateway name {0:?} is invalid")]
    InvalidName(String),

    #[error("gateway `{gateway}` has invalid interface name {interface:?}")]
    InvalidInterface { gateway: String, interface: String },

    #[error(
        "gateway `{0}` needs at least one SLA target, and non-zero interval, timeout, and thresholds"
    )]
    InvalidSla(String),

    #[error("SD-WAN rule name {0:?} is invalid")]
    InvalidRuleName(String),

    #[error("SD-WAN rule `{rule}` references unknown gateway `{gateway}`")]
    UnknownGateway { rule: String, gateway: String },
}

/// SLA health-check parameters with hysteresis thresholds to prevent route flapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlaProbeConfig {
    /// External probe targets (e.g., `1.1.1.1`, `8.8.8.8`).
    #[serde(default = "default_targets")]
    pub targets: Vec<IpAddr>,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: f64,
    #[serde(default = "default_max_loss_pct")]
    pub max_loss_pct: f64,
    /// Consecutive failed probes required before declaring a gateway `Down`.
    #[serde(default = "default_down_threshold")]
    pub down_threshold: u32,
    /// Consecutive healthy probes required before restoring a `Down` gateway back to `Up`.
    #[serde(default = "default_recovery_threshold")]
    pub recovery_threshold: u32,
}

fn default_targets() -> Vec<IpAddr> {
    vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])]
}
const fn default_interval() -> u64 {
    5
}
const fn default_timeout_ms() -> u64 {
    1500
}
const fn default_max_latency_ms() -> f64 {
    120.0
}
const fn default_max_loss_pct() -> f64 {
    5.0
}
const fn default_down_threshold() -> u32 {
    3
}
const fn default_recovery_threshold() -> u32 {
    5
}

impl Default for SlaProbeConfig {
    fn default() -> Self {
        Self {
            targets: default_targets(),
            interval_secs: default_interval(),
            timeout_ms: default_timeout_ms(),
            max_latency_ms: default_max_latency_ms(),
            max_loss_pct: default_max_loss_pct(),
            down_threshold: default_down_threshold(),
            recovery_threshold: default_recovery_threshold(),
        }
    }
}

/// WAN uplink gateway participating in Multi-WAN failover or SD-WAN steering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WanGateway {
    pub name: String,
    pub interface: String,
    pub gateway_ip: IpAddr,
    /// Failover priority tier (`1` = primary, `2` = secondary/LTE backup).
    pub tier: u8,
    /// Relative weight used when multiple gateways share the same tier under weighted load-balancing.
    pub weight: u32,
    /// `fwmark` / `ct mark` value assigned to flows pinned to this WAN (connection stickiness).
    pub fwmark: u32,
    /// Linux policy routing table ID (`1..=252`).
    pub table_id: u32,
    #[serde(default)]
    pub sla: SlaProbeConfig,
}

/// SD-WAN traffic steering strategy across candidate WAN gateways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringStrategy {
    /// Use the lowest tier (`1` before `2`) among `Up` gateways; fall back to `Degraded` if none are `Up`.
    #[default]
    FailoverByTier,
    /// Distribute flows across top-tier healthy gateways proportional to `weight`.
    WeightedLoadBalance,
    /// Pick the healthy gateway with the lowest measured RTT.
    LowestLatency,
}

/// Policy-Based Routing (PBR) / SD-WAN steering rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdWanRule {
    pub name: String,
    #[serde(default)]
    pub src_cidr: Option<IpMatch>,
    /// TCP or UDP destination port.
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub strategy: SteeringStrategy,
    /// Subset of candidate gateway names (empty = all configured gateways).
    #[serde(default)]
    pub candidate_gateways: Vec<String>,
}

/// Top-level Multi-WAN & SD-WAN configuration (Spec 12).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub gateways: Vec<WanGateway>,
    #[serde(default)]
    pub rules: Vec<SdWanRule>,
}

/// Measured condition of a gateway.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GatewayHealth {
    Up { rtt_ms: f64 },
    Degraded { rtt_ms: f64 },
    Down,
}

/// Gateways that should carry new flows of one SD-WAN rule, for one IP family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanChoice {
    /// Index into [`RoutingConfig::rules`], or `None` for traffic matching no rule.
    pub rule: Option<usize>,
    pub ipv6: bool,
    /// `(fwmark, weight)` of each chosen gateway, never empty.
    pub targets: Vec<(u32, u32)>,
}

/// Result of [`RoutingConfig::select`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WanSelection {
    /// Marks of gateways that are not down. Existing flows stay on them.
    pub usable: Vec<u32>,
    pub choices: Vec<WanChoice>,
}

impl RoutingConfig {
    /// Validates Multi-WAN gateway uniqueness, table IDs, fwmarks, and SD-WAN rule references.
    ///
    /// # Errors
    /// Returns [`RoutingError`] on invalid configuration.
    pub fn validate(&self) -> Result<(), RoutingError> {
        let mut names = HashSet::new();
        let mut tables = HashSet::new();
        let mut marks = HashSet::new();

        for gw in &self.gateways {
            if !names.insert(gw.name.as_str()) {
                return Err(RoutingError::DuplicateGateway(gw.name.clone()));
            }
            if !is_valid_tunnel_name(&gw.name) {
                return Err(RoutingError::InvalidName(gw.name.clone()));
            }
            if !is_valid_interface_name(&gw.interface) {
                return Err(RoutingError::InvalidInterface {
                    gateway: gw.name.clone(),
                    interface: gw.interface.clone(),
                });
            }
            let sla = &gw.sla;
            if sla.targets.is_empty()
                || [sla.interval_secs, sla.timeout_ms].contains(&0)
                || [sla.down_threshold, sla.recovery_threshold].contains(&0)
            {
                return Err(RoutingError::InvalidSla(gw.name.clone()));
            }
            if gw.tier == 0 || gw.weight == 0 {
                return Err(RoutingError::InvalidWeightOrTier(gw.name.clone()));
            }
            if gw.fwmark == 0 || !(1..=252).contains(&gw.table_id) {
                return Err(RoutingError::InvalidMarkOrTable(gw.name.clone()));
            }
            if !tables.insert(gw.table_id) {
                return Err(RoutingError::DuplicateTableId(gw.table_id));
            }
            if !marks.insert(gw.fwmark) {
                return Err(RoutingError::DuplicateFwmark(gw.fwmark));
            }
        }

        for rule in &self.rules {
            if !is_valid_tunnel_name(&rule.name) {
                return Err(RoutingError::InvalidRuleName(rule.name.clone()));
            }
            for gw_name in &rule.candidate_gateways {
                if !names.contains(gw_name.as_str()) {
                    return Err(RoutingError::UnknownGateway {
                        rule: rule.name.clone(),
                        gateway: gw_name.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Chooses the gateways for each rule, then for the remaining traffic (failover by tier).
    ///
    /// Degraded gateways are used only when no candidate is up. A rule without any usable candidate
    /// is omitted, so its traffic falls through to the next rule.
    #[must_use]
    pub fn select(&self, health: impl Fn(&str) -> GatewayHealth) -> WanSelection {
        if !self.enabled {
            return WanSelection::default();
        }
        let usable = self
            .gateways
            .iter()
            .filter(|gw| health(&gw.name) != GatewayHealth::Down)
            .map(|gw| gw.fwmark)
            .collect();
        let rules = self
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (Some(i), r.strategy, r.candidate_gateways.as_slice()))
            .chain([(None, SteeringStrategy::FailoverByTier, &[][..])]);
        let mut choices = Vec::new();
        for (rule, strategy, names) in rules {
            for ipv6 in [false, true] {
                let targets = self.pick(strategy, names, ipv6, &health);
                if !targets.is_empty() {
                    choices.push(WanChoice {
                        rule,
                        ipv6,
                        targets,
                    });
                }
            }
        }
        WanSelection { usable, choices }
    }

    fn pick(
        &self,
        strategy: SteeringStrategy,
        names: &[String],
        ipv6: bool,
        health: &impl Fn(&str) -> GatewayHealth,
    ) -> Vec<(u32, u32)> {
        let (mut up, mut degraded) = (Vec::new(), Vec::new());
        for gw in &self.gateways {
            if gw.gateway_ip.is_ipv6() != ipv6 || !(names.is_empty() || names.contains(&gw.name)) {
                continue;
            }
            match health(&gw.name) {
                GatewayHealth::Up { rtt_ms } => up.push((gw, rtt_ms)),
                GatewayHealth::Degraded { rtt_ms } => degraded.push((gw, rtt_ms)),
                GatewayHealth::Down => {}
            }
        }
        let mut pool = if up.is_empty() { degraded } else { up };
        pool.sort_by_key(|(gw, _)| gw.tier);
        match strategy {
            SteeringStrategy::FailoverByTier => pool.truncate(1),
            SteeringStrategy::LowestLatency => {
                pool.sort_by(|a, b| a.1.total_cmp(&b.1));
                pool.truncate(1);
            }
            SteeringStrategy::WeightedLoadBalance => {
                let top = pool.first().map(|(gw, _)| gw.tier);
                pool.retain(|(gw, _)| Some(gw.tier) == top);
            }
        }
        pool.iter().map(|(gw, _)| (gw.fwmark, gw.weight)).collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::FirewallConfig;

    #[test]
    fn gateways_load_from_toml_and_invalid_ones_are_rejected() {
        let gateway = |iface: &str| {
            format!(
                "schema_version = 1\n[routing]\nenabled = true\n[[routing.gateways]]\nname = \"fiber\"\ninterface = \"{iface}\"\ngateway_ip = \"203.0.113.1\"\ntier = 1\nweight = 1\nfwmark = 257\ntable_id = 101\n"
            )
        };
        let cfg = FirewallConfig::from_toml_str(&gateway("eth0")).unwrap();
        assert_eq!(cfg.routing.gateways[0].sla.targets.len(), 2);
        assert!(FirewallConfig::from_toml_str(&gateway("eth 0; reboot")).is_err());
    }

    #[test]
    fn selection_follows_health_strategy_and_family() {
        use super::*;
        let mut raw = "schema_version = 1\n[routing]\nenabled = true\n".to_owned();
        for (i, (name, ip, tier, weight)) in [
            ("fiber", "203.0.113.1", 1, 3),
            ("cable", "198.51.100.1", 1, 1),
            ("lte", "192.0.2.1", 2, 1),
            ("fiber6", "2001:db8::1", 1, 1),
        ]
        .iter()
        .enumerate()
        {
            let id = i + 1;
            raw += &format!(
                "[[routing.gateways]]\nname = \"{name}\"\ninterface = \"eth{id}\"\ngateway_ip = \"{ip}\"\ntier = {tier}\nweight = {weight}\nfwmark = {id}\ntable_id = {id}\n"
            );
        }
        raw += "[[routing.rules]]\nname = \"voip\"\ndst_port = 5060\nstrategy = \"lowest_latency\"\ncandidate_gateways = [\"fiber\", \"cable\"]\n[[routing.rules]]\nname = \"bulk\"\nstrategy = \"weighted_load_balance\"\n";
        let cfg = FirewallConfig::from_toml_str(&raw).unwrap().routing;
        let targets = |sel: &WanSelection, rule, ipv6| {
            sel.choices
                .iter()
                .find(|c| c.rule == rule && c.ipv6 == ipv6)
                .map(|c| c.targets.clone())
        };

        let sel = cfg.select(|name| GatewayHealth::Up {
            rtt_ms: if name == "cable" { 5.0 } else { 20.0 },
        });
        assert_eq!(targets(&sel, Some(0), false), Some(vec![(2, 1)]));
        assert_eq!(targets(&sel, Some(0), true), None);
        assert_eq!(targets(&sel, Some(1), false), Some(vec![(1, 3), (2, 1)]));
        assert_eq!(targets(&sel, None, false), Some(vec![(1, 3)]));
        assert_eq!(targets(&sel, None, true), Some(vec![(4, 1)]));

        let sel = cfg.select(|name| match name {
            "fiber" => GatewayHealth::Down,
            "cable" => GatewayHealth::Degraded { rtt_ms: 900.0 },
            _ => GatewayHealth::Up { rtt_ms: 40.0 },
        });
        assert_eq!(sel.usable, [2, 3, 4]);
        assert_eq!(targets(&sel, Some(0), false), Some(vec![(2, 1)]));
        assert_eq!(targets(&sel, None, false), Some(vec![(3, 1)]));
    }
}
