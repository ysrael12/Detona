//! Edge Routing, Multi-WAN failover/load-balancing, SLA health probes with hysteresis, and SD-WAN PBR (Spec 12).

use crate::interfaces::NetError;
use crate::tool::run_tool;
use chrono::{DateTime, Utc};
use detona_core::{GatewayHealth, RoutingConfig, SlaProbeConfig, WanGateway};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Live operational health state of a WAN uplink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayStatus {
    Up,
    Degraded,
    Down,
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

impl GatewayState {
    /// Summarizes this state for [`RoutingConfig::select`].
    #[must_use]
    pub const fn health(&self) -> GatewayHealth {
        let rtt_ms = self.last_rtt_ms;
        match self.status {
            GatewayStatus::Up => GatewayHealth::Up { rtt_ms },
            GatewayStatus::Degraded => GatewayHealth::Degraded { rtt_ms },
            GatewayStatus::Down => GatewayHealth::Down,
        }
    }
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
    pub fn record_probe(
        &mut self,
        gateway: &str,
        sample: ProbeSample,
    ) -> Option<GatewayTransition> {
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

/// `proto` tag of every route and rule created here, so foreign ones are never touched.
const ROUTE_PROTO: u32 = 222;
/// First `ip rule` preference used by Detona.
const RULE_PREF: usize = 10_000;
/// First preference of the fallback rules, consulted after the `main` and `default` tables.
const FALLBACK_PREF: usize = 40_000;

/// Replaces Detona's policy routing with one table per gateway of `cfg`, or removes it when disabled.
///
/// # Errors
/// Returns [`NetError`] if `ip` rejects a rule. A route that cannot be installed yet, because its
/// interface is down, is not an error: [`refresh_routes`] adds it later.
pub fn install_policy_routing(cfg: &RoutingConfig) -> Result<(), NetError> {
    for family in ["-4", "-6"] {
        run_tool(
            "ip",
            &[
                family,
                "rule",
                "flush",
                "protocol",
                &ROUTE_PROTO.to_string(),
            ],
            "",
        )?;
        // `ip` exits with an error when there is nothing to flush.
        let _ = run_tool(
            "ip",
            &[
                family,
                "route",
                "flush",
                "table",
                "all",
                "protocol",
                &ROUTE_PROTO.to_string(),
            ],
            "",
        );
    }
    if !cfg.enabled || cfg.gateways.is_empty() {
        return Ok(());
    }
    refresh_routes(cfg);
    for (family, ipv6) in [("-4", false), ("-6", true)] {
        let gateways: Vec<&WanGateway> = cfg
            .gateways
            .iter()
            .filter(|g| g.gateway_ip.is_ipv6() == ipv6)
            .collect();
        if gateways.is_empty() {
            continue;
        }
        // Local networks stay reachable: a mark only replaces the default route.
        let mut batch = format!(
            "rule add pref {RULE_PREF} lookup main suppress_prefixlength 0 protocol {ROUTE_PROTO}\n"
        );
        for (i, gw) in gateways.iter().enumerate() {
            batch += &format!(
                "rule add pref {} fwmark {:#x} lookup {} protocol {ROUTE_PROTO}\n",
                RULE_PREF + 1 + i,
                gw.fwmark,
                gw.table_id
            );
        }
        // Without any default route, which happens when the main uplink loses its interface, the
        // reverse path filter would drop replies on the remaining uplinks and local sockets would
        // fail before their packets could be marked.
        let mut by_tier = gateways;
        by_tier.sort_by_key(|gw| gw.tier);
        for (i, gw) in by_tier.iter().enumerate() {
            batch += &format!(
                "rule add pref {} lookup {} protocol {ROUTE_PROTO}\n",
                FALLBACK_PREF + i,
                gw.table_id
            );
        }
        run_tool("ip", &[family, "-batch", "-"], &batch)?;
    }
    Ok(())
}

/// Returns the uplinks where strict reverse path filtering drops replies to redirected traffic.
#[must_use]
pub fn strict_rp_filter(cfg: &RoutingConfig) -> Vec<String> {
    // The kernel uses the higher of both values: 0 is off, 1 is strict, 2 is loose.
    let read = |name: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"))
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(0)
    };
    let all = read("all");
    cfg.gateways
        .iter()
        .filter(|gw| gw.gateway_ip.is_ipv4() && read(&gw.interface).max(all) == 1)
        .map(|gw| gw.interface.clone())
        .collect()
}

/// Reinstalls each gateway's default route, which the kernel drops when its interface goes down.
///
/// Returns the gateways whose route could not be installed.
pub fn refresh_routes(cfg: &RoutingConfig) -> Vec<String> {
    cfg.gateways
        .iter()
        .filter(|gw| {
            let family = if gw.gateway_ip.is_ipv6() { "-6" } else { "-4" };
            let route = format!(
                "route replace default via {} dev {} table {} protocol {ROUTE_PROTO}\n",
                gw.gateway_ip, gw.interface, gw.table_id
            );
            run_tool("ip", &[family, "-batch", "-"], &route).is_err()
        })
        .map(|gw| gw.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_changes_only_after_the_thresholds() {
        let gw = WanGateway {
            name: "fiber".to_owned(),
            interface: "eth0".to_owned(),
            gateway_ip: "203.0.113.1".parse().unwrap(),
            tier: 1,
            weight: 1,
            fwmark: 1,
            table_id: 101,
            sla: SlaProbeConfig {
                down_threshold: 3,
                recovery_threshold: 2,
                ..Default::default()
            },
        };
        let mut tracker = GatewayHealthTracker::from_gateways(&[gw]);
        let mut feed = |reachable: bool, rtt_ms: f64| {
            let loss = if reachable { 0.0 } else { 100.0 };
            tracker.record_probe(
                "fiber",
                ProbeSample {
                    reachable,
                    rtt_ms,
                    packet_loss_pct: loss,
                },
            );
            tracker.state("fiber").unwrap().status
        };
        use GatewayStatus::{Degraded, Down, Up};
        assert_eq!(
            [feed(false, 0.0), feed(false, 0.0), feed(true, 5.0)],
            [Up, Up, Up]
        );
        assert_eq!(
            [feed(false, 0.0), feed(false, 0.0), feed(false, 0.0)],
            [Up, Up, Down]
        );
        assert_eq!([feed(true, 5.0), feed(true, 5.0)], [Down, Up]);
        assert_eq!(feed(true, 9_000.0), Degraded);
    }
}
