use crate::package::PackageInfo;
use crate::rules::{Action, Rule};

// The filtering engine: pure decision logic, no I/O.
pub struct Engine {
    rules: Vec<Rule>,
    default_action: Action,
}

impl Engine {
    // Builds an engine with a default-deny policy.
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            default_action: Action::Discard,
        }
    }

    // Allows overriding the default policy (e.g. default-accept).
    pub fn with_default(mut self, action: Action) -> Self {
        self.default_action = action;
        self
    }

    // Returns the action for a packet: first matching rule wins,
    // falling back to the default policy.
    pub fn decide(&self, pkt: &PackageInfo) -> Action {
        for rule in &self.rules {
            if rule.matches(pkt) {
                return rule.action;
            }
        }
        self.default_action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::PackageInfo;
    use crate::rules::{Action, Rule};
    use crate::utils_types::PortRange;
    use crate::utils_types::Protocol;

    /// Helper: builds a PackageInfo for tests, with sensible defaults.
    fn pkt(protocol: Protocol, src: (u16, &str), dst: (u16, &str)) -> PackageInfo {
        PackageInfo {
            protocol,
            origin_port: Some(src.0),
            destination_port: Some(dst.0),
            origin_ip: src.1.parse().unwrap(),
            destination_ip: dst.1.parse().unwrap(),
            interface: None,
            size: 60,
        }
    }

    fn range(start: u16, end: u16) -> PortRange {
        PortRange { start, end }
    }

    #[test]
    fn empty_rules_uses_default_deny() {
        let engine = Engine::new(vec![]);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Discard);
    }

    #[test]
    fn default_can_be_overridden() {
        let engine = Engine::new(vec![]).with_default(Action::Accept);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Accept);
    }

    #[test]
    fn first_matching_rule_wins() {
        // Rule 1: allow TCP to port 443
        // Rule 2: discard everything
        // A TCP packet to 443 should match Rule 1 first, NOT fall through.
        let rules = vec![
            Rule {
                action: Action::Accept,
                protocol: Some(Protocol::Tcp),
                origin_port: None,
                destination_port: Some(range(443, 443)),
                origin_ip: None,
                destination_ip: None,
                interface: None,
            },
            Rule {
                action: Action::Discard,
                protocol: None,
                origin_port: None,
                destination_port: None,
                origin_ip: None,
                destination_ip: None,
                interface: None,
            },
        ];
        let engine = Engine::new(rules);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Accept);
    }

    #[test]
    fn rule_order_matters() {
        // Same rules, reversed order: the "discard all" comes first,
        // so nothing ever gets accepted.
        let rules = vec![
            Rule {
                action: Action::Discard,
                protocol: None,
                origin_port: None,
                destination_port: None,
                origin_ip: None,
                destination_ip: None,
                interface: None,
            },
            Rule {
                action: Action::Accept,
                protocol: Some(Protocol::Tcp),
                origin_port: None,
                destination_port: Some(range(443, 443)),
                origin_ip: None,
                destination_ip: None,
                interface: None,
            },
        ];
        let engine = Engine::new(rules);
        let p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Discard);
    }

    #[test]
    fn rule_with_all_none_matches_anything() {
        let rules = vec![Rule {
            action: Action::Accept,
            protocol: None,
            origin_port: None,
            destination_port: None,
            origin_ip: None,
            destination_ip: None,
            interface: None,
        }];
        let engine = Engine::new(rules);
        let p = pkt(Protocol::Udp, (12345, "1.1.1.1"), (53, "8.8.8.8"));
        assert_eq!(engine.decide(&p), Action::Accept);
    }

    #[test]
    fn rule_with_interface_only_matches_matching_iface() {
        let rules = vec![Rule {
            action: Action::Accept,
            protocol: None,
            origin_port: None,
            destination_port: None,
            origin_ip: None,
            destination_ip: None,
            interface: Some("enp0s3".into()),
        }];
        let engine = Engine::new(rules);

        let mut p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (443, "10.0.0.2"));
        p.interface = Some("enp0s3".into());
        assert_eq!(engine.decide(&p), Action::Accept);

        // Same packet, different interface → no match → default deny
        p.interface = Some("wlan0".into());
        assert_eq!(engine.decide(&p), Action::Discard);

        // No interface info in packet → no match → default deny
        p.interface = None;
        assert_eq!(engine.decide(&p), Action::Discard);
    }

    #[test]
    fn port_range_matches_boundaries() {
        let rules = vec![Rule {
            action: Action::Accept,
            protocol: Some(Protocol::Tcp),
            origin_port: None,
            destination_port: Some(range(8000, 8080)),
            origin_ip: None,
            destination_ip: None,
            interface: None,
        }];
        let engine = Engine::new(rules);

        // Start boundary
        let mut p = pkt(Protocol::Tcp, (50000, "10.0.0.1"), (8000, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Accept);

        // End boundary
        p.destination_port = Some(8080);
        assert_eq!(engine.decide(&p), Action::Accept);

        // Inside the range
        p.destination_port = Some(8042);
        assert_eq!(engine.decide(&p), Action::Accept);

        // One below start → no match
        p.destination_port = Some(7999);
        assert_eq!(engine.decide(&p), Action::Discard);

        // One above end → no match
        p.destination_port = Some(8081);
        assert_eq!(engine.decide(&p), Action::Discard);
    }

    #[test]
    fn ip_match_is_exact_for_now() {
        let rules = vec![Rule {
            action: Action::Accept,
            protocol: Some(Protocol::Tcp),
            origin_port: None,
            destination_port: Some(range(443, 443)),
            origin_ip: Some("10.0.0.5".parse().unwrap()),
            destination_ip: None,
            interface: None,
        }];
        let engine = Engine::new(rules);

        let p = pkt(Protocol::Tcp, (50000, "10.0.0.5"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p), Action::Accept);

        // Different source IP → no match → default deny
        let p2 = pkt(Protocol::Tcp, (50000, "10.0.0.6"), (443, "10.0.0.2"));
        assert_eq!(engine.decide(&p2), Action::Discard);
    }

    #[test]
    fn icmp_packet_with_port_rule_does_not_match() {
        // Rule targets TCP port 443; an ICMP packet has no ports.
        let rules = vec![Rule {
            action: Action::Accept,
            protocol: Some(Protocol::Tcp),
            origin_port: None,
            destination_port: Some(range(443, 443)),
            origin_ip: None,
            destination_ip: None,
            interface: None,
        }];
        let engine = Engine::new(rules);

        let icmp = PackageInfo {
            protocol: Protocol::Icmp,
            origin_port: None,
            destination_port: None,
            origin_ip: "10.0.0.1".parse().unwrap(),
            destination_ip: "10.0.0.2".parse().unwrap(),
            interface: None,
            size: 28,
        };
        assert_eq!(engine.decide(&icmp), Action::Discard);
    }
}
