//! Pure stateless policy evaluation engine returning structured decisions (ADR-0003).

use crate::config::FirewallConfig;
use crate::packet::PacketInfo;
use crate::rules::Rule;
use crate::types::Action;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Explains why a [`Decision`] was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    PolicyMatch,
    DefaultPolicy,
}

impl fmt::Display for DecisionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyMatch => f.write_str("policy_match"),
            Self::DefaultPolicy => f.write_str("default_policy"),
        }
    }
}

/// Structured evaluation outcome returned by [`Engine::decide`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub matched_rule_id: Option<u32>,
    pub should_log: bool,
    pub reason: DecisionReason,
}

/// Pure filtering engine with first-match-wins semantics and configurable default policy.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Rule>,
    default_action: Action,
    log_default_deny: bool,
}

impl Engine {
    /// Builds an engine with a default-drop policy (disabled rules are filtered out).
    #[must_use]
    pub fn new(rules: Vec<Rule>) -> Self {
        let active_rules = rules.into_iter().filter(|r| r.enabled).collect();
        Self {
            rules: active_rules,
            default_action: Action::Drop,
            log_default_deny: false,
        }
    }

    /// Builds an engine from a validated [`FirewallConfig`].
    #[must_use]
    pub fn from_config(config: &FirewallConfig) -> Self {
        Self::new(config.rules.clone())
            .with_default(config.defaults.action)
            .with_log_default_deny(config.defaults.log_default_deny)
    }

    /// Overrides the fallback policy when no rule matches.
    #[must_use]
    pub fn with_default(mut self, action: Action) -> Self {
        self.default_action = action;
        self
    }

    /// Configures whether unmatched packets falling back to a non-accept default should be logged.
    #[must_use]
    pub fn with_log_default_deny(mut self, enabled: bool) -> Self {
        self.log_default_deny = enabled;
        self
    }

    /// Returns the active rules loaded into the engine.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Returns the configured default fallback action.
    #[must_use]
    pub const fn default_action(&self) -> Action {
        self.default_action
    }

    /// Evaluates `pkt` using first-match-wins order, falling back to the default policy.
    #[must_use]
    pub fn decide(&self, pkt: &PacketInfo) -> Decision {
        for rule in &self.rules {
            if rule.matches(pkt) {
                return Decision {
                    action: rule.action,
                    matched_rule_id: Some(rule.id),
                    should_log: rule.log,
                    reason: DecisionReason::PolicyMatch,
                };
            }
        }

        Decision {
            action: self.default_action,
            matched_rule_id: None,
            should_log: self.log_default_deny && !matches!(self.default_action, Action::Accept),
            reason: DecisionReason::DefaultPolicy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{IpMatch, PortRange, Protocol, RejectMode};

    fn pkt(protocol: Protocol, src: (u16, &str), dst: (u16, &str)) -> PacketInfo {
        PacketInfo {
            protocol,
            origin_port: Some(src.0),
            destination_port: Some(dst.0),
            origin_ip: src.1.parse().unwrap(),
            destination_ip: dst.1.parse().unwrap(),
            interface: None,
            size: 60,
        }
    }

    fn base_rule(id: u32, action: Action) -> Rule {
        Rule {
            id,
            name: format!("rule-{id}"),
            enabled: true,
            action,
            log: false,
            protocol: None,
            origin_port: None,
            destination_port: None,
            origin_ip: None,
            destination_ip: None,
            interface: None,
        }
    }

    #[test]
    fn empty_rules_uses_default_drop() {
        let engine = Engine::new(vec![]);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        let decision = engine.decide(&p);
        assert_eq!(decision.action, Action::Drop);
        assert_eq!(decision.matched_rule_id, None);
        assert_eq!(decision.reason, DecisionReason::DefaultPolicy);
        assert!(!decision.should_log);
    }

    #[test]
    fn default_can_be_overridden_and_logged() {
        let engine = Engine::new(vec![])
            .with_default(Action::Drop)
            .with_log_default_deny(true);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        let decision = engine.decide(&p);
        assert_eq!(decision.action, Action::Drop);
        assert!(decision.should_log);

        let allow_engine = Engine::new(vec![]).with_default(Action::Accept);
        assert_eq!(allow_engine.decide(&p).action, Action::Accept);
    }

    #[test]
    fn first_matching_rule_wins_and_preserves_orthogonal_log() {
        let mut r1 = base_rule(10, Action::Accept);
        r1.log = true;
        r1.protocol = Some(Protocol::Tcp);
        r1.destination_port = Some(PortRange::single(443));

        let r2 = base_rule(20, Action::Drop);
        let engine = Engine::new(vec![r1, r2]);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));

        let decision = engine.decide(&p);
        assert_eq!(
            decision,
            Decision {
                action: Action::Accept,
                matched_rule_id: Some(10),
                should_log: true,
                reason: DecisionReason::PolicyMatch,
            }
        );
    }

    #[test]
    fn rule_order_matters() {
        let r1 = base_rule(1, Action::Drop);
        let mut r2 = base_rule(2, Action::Accept);
        r2.protocol = Some(Protocol::Tcp);
        r2.destination_port = Some(PortRange::single(443));

        let engine = Engine::new(vec![r1, r2]);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        let decision = engine.decide(&p);
        assert_eq!(decision.action, Action::Drop);
        assert_eq!(decision.matched_rule_id, Some(1));
    }

    #[test]
    fn disabled_rules_are_skipped() {
        let mut r1 = base_rule(1, Action::Accept);
        r1.enabled = false;
        let engine = Engine::new(vec![r1]);
        assert!(engine.rules().is_empty());

        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p).action, Action::Drop);
    }

    #[test]
    fn reject_action_and_cidr_match_work() {
        let mut r = base_rule(
            40,
            Action::Reject {
                mode: RejectMode::TcpReset,
            },
        );
        r.log = true;
        r.protocol = Some(Protocol::Tcp);
        r.origin_ip = Some("192.168.10.0/24".parse::<IpMatch>().unwrap());
        r.destination_port = Some(PortRange::single(23));

        let engine = Engine::new(vec![r]);

        let p_in = pkt(Protocol::Tcp, (55000, "192.168.10.77"), (23, "10.0.0.2"));
        let d_in = engine.decide(&p_in);
        assert_eq!(
            d_in.action,
            Action::Reject {
                mode: RejectMode::TcpReset
            }
        );
        assert_eq!(d_in.matched_rule_id, Some(40));
        assert!(d_in.should_log);

        let p_out = pkt(Protocol::Tcp, (55000, "192.168.11.77"), (23, "10.0.0.2"));
        assert_eq!(engine.decide(&p_out).action, Action::Drop);
    }

    #[test]
    fn rule_with_interface_only_matches_matching_iface() {
        let mut r = base_rule(5, Action::Accept);
        r.interface = Some("enp0s3".into());
        let engine = Engine::new(vec![r]);

        let mut p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        p.interface = Some("enp0s3".into());
        assert_eq!(engine.decide(&p).action, Action::Accept);

        p.interface = Some("wlan0".into());
        assert_eq!(engine.decide(&p).action, Action::Drop);

        p.interface = None;
        assert_eq!(engine.decide(&p).action, Action::Drop);
    }

    #[test]
    fn port_range_matches_boundaries() {
        let mut r = base_rule(7, Action::Accept);
        r.protocol = Some(Protocol::Tcp);
        r.destination_port = Some(PortRange::new(8000, 8080).unwrap());
        let engine = Engine::new(vec![r]);

        let mut p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (8000, "10.0.0.2"));
        assert_eq!(engine.decide(&p).action, Action::Accept);

        p.destination_port = Some(8080);
        assert_eq!(engine.decide(&p).action, Action::Accept);

        p.destination_port = Some(8042);
        assert_eq!(engine.decide(&p).action, Action::Accept);

        p.destination_port = Some(7999);
        assert_eq!(engine.decide(&p).action, Action::Drop);

        p.destination_port = Some(8081);
        assert_eq!(engine.decide(&p).action, Action::Drop);
    }

    #[test]
    fn icmp_packet_with_port_rule_does_not_match() {
        let mut r = base_rule(8, Action::Accept);
        r.protocol = Some(Protocol::Tcp);
        r.destination_port = Some(PortRange::single(443));
        let engine = Engine::new(vec![r]);

        let icmp = PacketInfo {
            protocol: Protocol::Icmp,
            origin_port: None,
            destination_port: None,
            origin_ip: "10.0.0.1".parse().unwrap(),
            destination_ip: "10.0.0.2".parse().unwrap(),
            interface: None,
            size: 28,
        };
        assert_eq!(engine.decide(&icmp).action, Action::Drop);
    }
}
