//! Edge Routing, Multi-WAN failover/load-balancing, SLA health probes with hysteresis, and SD-WAN PBR (Spec 12).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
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

    #[error("SD-WAN rule `{rule}` references unknown gateway `{gateway}`")]
    UnknownGateway { rule: String, gateway: String },
}

/// Live operational health state of a WAN uplink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayStatus {
    Up,
    Degraded,
    Down,
}

/// SLA health-check parameters with hysteresis thresholds to prevent route flapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    vec![
        IpAddr::from([1, 1, 1, 1]),
        IpAddr::from([8, 8, 8, 8]),
    ]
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
pub struct SdWanRule {
    pub name: String,
    #[serde(default)]
    pub src_cidr: Option<String>,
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
pub struct RoutingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub gateways: Vec<WanGateway>,
    #[serde(default)]
    pub rules: Vec<SdWanRule>,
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
}

/// Result of a single SLA probe tick against a WAN gateway.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProbeSample {
    pub reachable: bool,
    pub rtt_ms: f64,
    pub packet_loss_pct: f64,
}

/// Recorded transition when a gateway changes health state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayTransition {
    pub timestamp: DateTime<Utc>,
    pub gateway: String,
    pub from: GatewayStatus,
    pub to: GatewayStatus,
    pub rtt_ms: f64,
    pub packet_loss_pct: f64,
}

/// Per-gateway runtime SLA state.
#[derive(Debug, Clone, PartialEq)]
pub struct GatewayState {
    pub status: GatewayStatus,
    pub last_rtt_ms: f64,
    pub last_loss_pct: f64,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
}

/// Tracks SLA probes for all WAN gateways with hysteresis (`down_threshold` / `recovery_threshold`).
#[derive(Debug, Default)]
pub struct GatewayHealthTracker {
    configs: BTreeMap<String, SlaProbeConfig>,
    states: BTreeMap<String, GatewayState>,
}

impl GatewayHealthTracker {
    /// Initializes all configured gateways in the `Up` state.
    #[must_use]
    pub fn from_gateways(gateways: &[WanGateway]) -> Self {
        let mut configs = BTreeMap::new();
        let mut states = BTreeMap::new();
        for gw in gateways {
            configs.insert(gw.name.clone(), gw.sla.clone());
            states.insert(
                gw.name.clone(),
                GatewayState {
                    status: GatewayStatus::Up,
                    last_rtt_ms: 0.0,
                    last_loss_pct: 0.0,
                    consecutive_failures: 0,
                    consecutive_successes: 0,
                },
            );
        }
        Self { configs, states }
    }

    /// Feeds one probe observation for `gateway`, returning `Some(GatewayTransition)` if state changed.
    pub fn record_probe(&mut self, gateway: &str, sample: ProbeSample) -> Option<GatewayTransition> {
        let cfg = self.configs.get(gateway)?;
        let st = self.states.get_mut(gateway)?;
        let prev = st.status;
        st.last_rtt_ms = sample.rtt_ms;
        st.last_loss_pct = sample.packet_loss_pct;

        if !sample.reachable {
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            st.consecutive_successes = 0;
            if st.consecutive_failures >= cfg.down_threshold {
                st.status = GatewayStatus::Down;
            }
        } else {
            let sla_ok =
                sample.rtt_ms <= cfg.max_latency_ms && sample.packet_loss_pct <= cfg.max_loss_pct;
            st.consecutive_failures = 0;

            match st.status {
                GatewayStatus::Down => {
                    if sla_ok {
                        st.consecutive_successes = st.consecutive_successes.saturating_add(1);
                        if st.consecutive_successes >= cfg.recovery_threshold {
                            st.status = GatewayStatus::Up;
                            st.consecutive_successes = 0;
                        }
                    } else {
                        st.consecutive_successes = 0;
                    }
                }
                GatewayStatus::Up => {
                    if !sla_ok {
                        st.status = GatewayStatus::Degraded;
                    }
                }
                GatewayStatus::Degraded => {
                    if sla_ok {
                        st.consecutive_successes = st.consecutive_successes.saturating_add(1);
                        if st.consecutive_successes >= cfg.recovery_threshold {
                            st.status = GatewayStatus::Up;
                            st.consecutive_successes = 0;
                        }
                    } else {
                        st.consecutive_successes = 0;
                    }
                }
            }
        }

        if st.status != prev {
            Some(GatewayTransition {
                timestamp: Utc::now(),
                gateway: gateway.to_owned(),
                from: prev,
                to: st.status,
                rtt_ms: sample.rtt_ms,
                packet_loss_pct: sample.packet_loss_pct,
            })
        } else {
            None
        }
    }

    /// Reads the current state of a gateway.
    #[must_use]
    pub fn state(&self, gateway: &str) -> Option<&GatewayState> {
        self.states.get(gateway)
    }

    /// Iterates over all tracked gateways and their current health states.
    pub fn all_states(&self) -> impl Iterator<Item = (&str, &GatewayState)> {
        self.states.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Generated Linux policy routing + `nftables` `ct mark` connection-stickiness plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiWanPlan {
    pub ip_route_commands: Vec<String>,
    pub ip_rule_commands: Vec<String>,
    pub nft_stickiness_rules: Vec<String>,
}

/// Selects active WAN uplinks and renders Linux PBR (`ip route`/`ip rule`) + `nft ct mark` stickiness.
pub struct MultiWanPlanner;

impl MultiWanPlanner {
    /// Selects the best active WAN gateway given the strategy, current health tracker, and a deterministic flow hash.
    #[must_use]
    pub fn select_gateway<'a>(
        gateways: &'a [WanGateway],
        tracker: &GatewayHealthTracker,
        strategy: SteeringStrategy,
        flow_hash: u64,
    ) -> Option<&'a WanGateway> {
        let up: Vec<&WanGateway> = gateways
            .iter()
            .filter(|gw| {
                tracker
                    .state(&gw.name)
                    .is_some_and(|s| s.status == GatewayStatus::Up)
            })
            .collect();

        let pool: Vec<&WanGateway> = if !up.is_empty() {
            up
        } else {
            gateways
                .iter()
                .filter(|gw| {
                    tracker
                        .state(&gw.name)
                        .is_some_and(|s| s.status == GatewayStatus::Degraded)
                })
                .collect()
        };

        if pool.is_empty() {
            return None;
        }

        match strategy {
            SteeringStrategy::FailoverByTier => pool.into_iter().min_by_key(|gw| (gw.tier, gw.name.as_str())),
            SteeringStrategy::LowestLatency => pool.into_iter().min_by(|a, b| {
                let ra = tracker.state(&a.name).map_or(f64::MAX, |s| s.last_rtt_ms);
                let rb = tracker.state(&b.name).map_or(f64::MAX, |s| s.last_rtt_ms);
                ra.total_cmp(&rb).then_with(|| a.tier.cmp(&b.tier))
            }),
            SteeringStrategy::WeightedLoadBalance => {
                let min_tier = pool.iter().map(|gw| gw.tier).min()?;
                let top_tier: Vec<&WanGateway> =
                    pool.into_iter().filter(|gw| gw.tier == min_tier).collect();
                let total_weight: u64 = top_tier.iter().map(|gw| u64::from(gw.weight)).sum();
                if total_weight == 0 {
                    return top_tier.first().copied();
                }
                let mut slot = flow_hash % total_weight;
                for gw in &top_tier {
                    let w = u64::from(gw.weight);
                    if slot < w {
                        return Some(*gw);
                    }
                    slot -= w;
                }
                top_tier.first().copied()
            }
        }
    }

    /// Generates idempotent Linux PBR commands (`ip route` per WAN table, `ip rule fwmark`, and `nft` `ct mark` restore).
    ///
    /// # Errors
    /// Returns [`RoutingError`] if the configuration is invalid.
    pub fn render_linux_plan(cfg: &RoutingConfig) -> Result<MultiWanPlan, RoutingError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(MultiWanPlan {
                ip_route_commands: Vec::new(),
                ip_rule_commands: Vec::new(),
                nft_stickiness_rules: Vec::new(),
            });
        }

        let mut ip_route_commands = Vec::new();
        let mut ip_rule_commands = Vec::new();
        let mut nft_stickiness_rules = vec![
            "ct mark != 0 meta mark set ct mark comment \"multiwan:restore-sticky-mark\"".to_owned(),
        ];

        for (idx, gw) in cfg.gateways.iter().enumerate() {
            let family = if gw.gateway_ip.is_ipv6() { "-6 " } else { "" };
            ip_route_commands.push(format!(
                "ip {family}route replace default via {} dev {} table {}",
                gw.gateway_ip, gw.interface, gw.table_id
            ));
            let pref = 100 + idx;
            ip_rule_commands.push(format!(
                "ip {family}rule replace pref {pref} fwmark 0x{:x} lookup {}",
                gw.fwmark, gw.table_id
            ));
            // Inbound traffic arriving on this WAN gets stamped so replies leave via the same WAN.
            nft_stickiness_rules.push(format!(
                "iifname \"{}\" ct state new ct mark set 0x{:x} comment \"multiwan:pin-inbound-{}\"",
                gw.interface, gw.fwmark, gw.name
            ));
        }

        Ok(MultiWanPlan {
            ip_route_commands,
            ip_rule_commands,
            nft_stickiness_rules,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gateways() -> Vec<WanGateway> {
        vec![
            WanGateway {
                name: "wan_fiber".to_owned(),
                interface: "eth0".to_owned(),
                gateway_ip: "203.0.113.1".parse().unwrap(),
                tier: 1,
                weight: 3,
                fwmark: 0x101,
                table_id: 101,
                sla: SlaProbeConfig {
                    down_threshold: 3,
                    recovery_threshold: 2,
                    max_latency_ms: 80.0,
                    max_loss_pct: 2.0,
                    ..SlaProbeConfig::default()
                },
            },
            WanGateway {
                name: "wan_lte".to_owned(),
                interface: "wwan0".to_owned(),
                gateway_ip: "198.51.100.1".parse().unwrap(),
                tier: 2,
                weight: 1,
                fwmark: 0x102,
                table_id: 102,
                sla: SlaProbeConfig {
                    down_threshold: 3,
                    recovery_threshold: 2,
                    max_latency_ms: 150.0,
                    max_loss_pct: 5.0,
                    ..SlaProbeConfig::default()
                },
            },
        ]
    }

    #[test]
    fn hysteresis_prevents_flapping_and_fails_over_to_tier_2() {
        let gws = sample_gateways();
        let mut tracker = GatewayHealthTracker::from_gateways(&gws);

        // Two consecutive misses (< down_threshold=3) keep fiber Up.
        assert!(tracker
            .record_probe(
                "wan_fiber",
                ProbeSample {
                    reachable: false,
                    rtt_ms: 0.0,
                    packet_loss_pct: 100.0
                }
            )
            .is_none());
        assert!(tracker
            .record_probe(
                "wan_fiber",
                ProbeSample {
                    reachable: false,
                    rtt_ms: 0.0,
                    packet_loss_pct: 100.0
                }
            )
            .is_none());
        assert_eq!(tracker.state("wan_fiber").unwrap().status, GatewayStatus::Up);

        // Third miss transitions wan_fiber -> Down and switches traffic to wan_lte.
        let tr = tracker
            .record_probe(
                "wan_fiber",
                ProbeSample {
                    reachable: false,
                    rtt_ms: 0.0,
                    packet_loss_pct: 100.0
                },
            )
            .unwrap();
        assert_eq!(tr.to, GatewayStatus::Down);

        let chosen =
            MultiWanPlanner::select_gateway(&gws, &tracker, SteeringStrategy::FailoverByTier, 0)
                .unwrap();
        assert_eq!(chosen.name, "wan_lte");

        // One healthy probe is NOT enough to recover (recovery_threshold = 2).
        assert!(tracker
            .record_probe(
                "wan_fiber",
                ProbeSample {
                    reachable: true,
                    rtt_ms: 12.0,
                    packet_loss_pct: 0.0
                }
            )
            .is_none());
        assert_eq!(tracker.state("wan_fiber").unwrap().status, GatewayStatus::Down);

        // Second consecutive healthy probe restores wan_fiber -> Up!
        let rec = tracker
            .record_probe(
                "wan_fiber",
                ProbeSample {
                    reachable: true,
                    rtt_ms: 11.0,
                    packet_loss_pct: 0.0
                },
            )
            .unwrap();
        assert_eq!(rec.to, GatewayStatus::Up);
        let chosen =
            MultiWanPlanner::select_gateway(&gws, &tracker, SteeringStrategy::FailoverByTier, 0)
                .unwrap();
        assert_eq!(chosen.name, "wan_fiber");
    }

    #[test]
    fn lowest_latency_and_weighted_load_balance_select_properly() {
        let mut gws = sample_gateways();
        gws[1].tier = 1; // Both Tier 1 for active-active LB.
        let mut tracker = GatewayHealthTracker::from_gateways(&gws);
        tracker.record_probe(
            "wan_fiber",
            ProbeSample {
                reachable: true,
                rtt_ms: 45.0,
                packet_loss_pct: 0.0,
            },
        );
        tracker.record_probe(
            "wan_lte",
            ProbeSample {
                reachable: true,
                rtt_ms: 18.0,
                packet_loss_pct: 0.0,
            },
        );

        let fastest =
            MultiWanPlanner::select_gateway(&gws, &tracker, SteeringStrategy::LowestLatency, 0)
                .unwrap();
        assert_eq!(fastest.name, "wan_lte");

        // Weights 3:1 -> hashes 0,1,2 -> wan_fiber, hash 3 -> wan_lte.
        assert_eq!(
            MultiWanPlanner::select_gateway(&gws, &tracker, SteeringStrategy::WeightedLoadBalance, 2)
                .unwrap()
                .name,
            "wan_fiber"
        );
        assert_eq!(
            MultiWanPlanner::select_gateway(&gws, &tracker, SteeringStrategy::WeightedLoadBalance, 3)
                .unwrap()
                .name,
            "wan_lte"
        );
    }

    #[test]
    fn renders_pbr_tables_and_ct_mark_stickiness_rules() {
        let cfg = RoutingConfig {
            enabled: true,
            gateways: sample_gateways(),
            rules: Vec::new(),
        };
        let plan = MultiWanPlanner::render_linux_plan(&cfg).unwrap();
        assert_eq!(plan.ip_route_commands.len(), 2);
        assert_eq!(plan.ip_rule_commands.len(), 2);
        assert!(plan.ip_route_commands[0].contains("table 101"));
        assert!(plan.ip_rule_commands[0].contains("fwmark 0x101 lookup 101"));
        assert!(plan.nft_stickiness_rules[0].contains("meta mark set ct mark"));
    }
}
