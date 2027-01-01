//! Compiled stateful edge policy engine with atomic counters and lock-free `ArcSwap` hot-reload (Spec 05).

use crate::config::{ConfigError, FirewallConfig, SUPPORTED_SCHEMA_VERSION, ValidationReport};
use crate::conntrack::{ConntrackConfig, LookupResult, SessionEntry, SessionTable};
use crate::management::validate_management;
use crate::nat::validate_nat_rules;
use crate::objects::{CompiledAddress, CompiledObjects, CompiledService, ScheduleObject};
use crate::packet::PacketInfo;
use crate::rules::PolicyRule;
use crate::types::{
    Action, Direction, IpMatch, PortRange, Protocol, ZoneName, is_valid_interface_name,
};
use crate::zones::ZoneRegistry;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Explains why a [`Decision`] was reached (Spec 05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    PacketAnomaly,
    AntiLockout,
    /// IPv6 neighbor discovery from the same link, always accepted.
    NeighborDiscovery,
    FloatingPolicy,
    ConntrackEstablished,
    ConntrackInvalid,
    ConntrackTableFull,
    ZonePolicy,
    IntraZonePolicy,
    DefaultPolicy,
}

impl fmt::Display for DecisionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::PacketAnomaly => "packet_anomaly",
            Self::AntiLockout => "anti_lockout",
            Self::NeighborDiscovery => "neighbor_discovery",
            Self::FloatingPolicy => "floating_policy",
            Self::ConntrackEstablished => "conntrack_established",
            Self::ConntrackInvalid => "conntrack_invalid",
            Self::ConntrackTableFull => "conntrack_table_full",
            Self::ZonePolicy => "zone_policy",
            Self::IntraZonePolicy => "intra_zone_policy",
            Self::DefaultPolicy => "default_policy",
        };
        f.write_str(label)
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

/// Lock-free atomic hit/byte counters per compiled policy rule.
#[derive(Debug, Default)]
pub struct RuleCounters {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub last_hit_unix_secs: AtomicU64,
}

/// Point-in-time serializable snapshot of a rule's counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCounterSnapshot {
    pub packets: u64,
    pub bytes: u64,
    pub last_hit_unix_secs: u64,
}

impl RuleCounters {
    fn record(&self, bytes: usize, now_secs: u64) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.last_hit_unix_secs.store(now_secs, Ordering::Relaxed);
    }

    #[must_use]
    fn snapshot(&self) -> RuleCounterSnapshot {
        RuleCounterSnapshot {
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            last_hit_unix_secs: self.last_hit_unix_secs.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct CompiledAddrMatcher {
    invert: bool,
    targets: Vec<CompiledAddress>,
}

impl CompiledAddrMatcher {
    fn is_any(&self) -> bool {
        self.targets.is_empty()
    }

    fn matches(&self, addr: IpAddr) -> bool {
        if self.targets.is_empty() {
            return true;
        }
        let hit = self.targets.iter().any(|t| t.contains(addr));
        if self.invert { !hit } else { hit }
    }
}

#[derive(Debug)]
struct CompiledServiceMatcher {
    invert: bool,
    services: Vec<CompiledService>,
}

impl CompiledServiceMatcher {
    fn is_any(&self) -> bool {
        self.services.is_empty()
    }

    fn matches(&self, pkt: &PacketInfo) -> bool {
        if self.services.is_empty() {
            return true;
        }
        let hit = self.services.iter().any(|s| s.matches(pkt));
        if self.invert { !hit } else { hit }
    }
}

#[derive(Debug)]
struct CompiledRule {
    id: u32,
    floating: bool,
    direction: Option<Direction>,
    src_zone: Option<ZoneName>,
    dst_zone: Option<ZoneName>,
    src_addr: CompiledAddrMatcher,
    dst_addr: CompiledAddrMatcher,
    services: CompiledServiceMatcher,
    schedule: Option<ScheduleObject>,
    action: Action,
    log: bool,
    // Inline L3/L4 fields
    protocol: Option<Protocol>,
    origin_port: Option<PortRange>,
    destination_port: Option<PortRange>,
    origin_ip: Option<IpMatch>,
    destination_ip: Option<IpMatch>,
    interface: Option<String>,
    counters: RuleCounters,
}

impl CompiledRule {
    fn is_unconditional_in_scope(&self) -> bool {
        self.src_addr.is_any()
            && self.dst_addr.is_any()
            && self.services.is_any()
            && self.schedule.is_none()
            && self.protocol.is_none()
            && self.origin_port.is_none()
            && self.destination_port.is_none()
            && self.origin_ip.is_none()
            && self.destination_ip.is_none()
            && self.interface.is_none()
    }

    fn shadows(&self, later: &Self) -> bool {
        if self.floating != later.floating || !self.is_unconditional_in_scope() {
            return false;
        }
        let dir_covers = self.direction.is_none() || self.direction == later.direction;
        let src_z_covers = self.src_zone.is_none() || self.src_zone == later.src_zone;
        let dst_z_covers = self.dst_zone.is_none() || self.dst_zone == later.dst_zone;
        dir_covers && src_z_covers && dst_z_covers
    }

    fn matches(
        &self,
        pkt: &PacketInfo,
        src_zone: Option<&ZoneName>,
        dst_zone: Option<&ZoneName>,
        now: DateTime<Utc>,
    ) -> bool {
        if let Some(dir) = self.direction
            && pkt.direction != Some(dir)
        {
            return false;
        }
        if let Some(expected_src_zone) = &self.src_zone
            && src_zone != Some(expected_src_zone)
        {
            return false;
        }
        if let Some(expected_dst_zone) = &self.dst_zone
            && dst_zone != Some(expected_dst_zone)
        {
            return false;
        }
        if let Some(sched) = &self.schedule
            && !sched.is_active_at(now)
        {
            return false;
        }
        if !self.src_addr.matches(pkt.origin_ip) {
            return false;
        }
        if !self.dst_addr.matches(pkt.destination_ip) {
            return false;
        }
        if !self.services.matches(pkt) {
            return false;
        }
        if let Some(proto) = self.protocol
            && proto != pkt.protocol
        {
            return false;
        }
        if let Some(range) = self.origin_port {
            match pkt.origin_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }
        if let Some(range) = self.destination_port {
            match pkt.destination_port {
                Some(p) if range.contains(p) => {}
                _ => return false,
            }
        }
        if let Some(ip_match) = self.origin_ip
            && !ip_match.contains(pkt.origin_ip)
        {
            return false;
        }
        if let Some(ip_match) = self.destination_ip
            && !ip_match.contains(pkt.destination_ip)
        {
            return false;
        }
        if let Some(iface) = &self.interface
            && pkt.interface.as_deref() != Some(iface.as_str())
        {
            return false;
        }
        true
    }
}

/// Immutable, pre-compiled firewall policy snapshot swapped atomically via [`ArcSwap`].
#[derive(Debug)]
pub struct CompiledPolicySet {
    zones: ZoneRegistry,
    floating_rules: Vec<CompiledRule>,
    zone_rules: Vec<CompiledRule>,
    default_action: Action,
    log_default_deny: bool,
    drop_anomalies: bool,
    anti_lockout_ports: Vec<u16>,
    conntrack_enabled: bool,
}

impl CompiledPolicySet {
    /// Compiles and validates a [`FirewallConfig`] into an immutable [`CompiledPolicySet`].
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] if any semantic constraint fails.
    pub fn compile(cfg: &FirewallConfig) -> Result<(Self, ValidationReport), ConfigError> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if cfg.schema_version != SUPPORTED_SCHEMA_VERSION {
            errors.push(format!(
                "unsupported schema_version {} (expected {SUPPORTED_SCHEMA_VERSION})",
                cfg.schema_version
            ));
        }

        let (zones, z_errs, z_warns) = ZoneRegistry::compile(&cfg.zones);
        errors.extend(z_errs);
        warnings.extend(z_warns);

        let (objects, o_errs, o_warns) = CompiledObjects::compile(&cfg.objects);
        errors.extend(o_errs);
        warnings.extend(o_warns);

        let (nat_errs, nat_warns) = validate_nat_rules(
            &cfg.nat,
            &zones,
            cfg.system.enable_ipv4_forwarding,
            cfg.system.enable_ipv6_forwarding,
        );
        errors.extend(nat_errs);
        warnings.extend(nat_warns);

        let (mgmt_errs, mgmt_warns) = validate_management(&cfg.web_ui, &cfg.auth, &cfg.vpn, &zones);
        errors.extend(mgmt_errs);
        warnings.extend(mgmt_warns);
        errors.extend(crate::dos::validate_dos(&cfg.dos, &zones));
        errors.extend(cfg.qos.validate());
        errors.extend(cfg.conntrack.validate());
        if let Err(err) = cfg.routing.validate() {
            errors.push(format!("routing: {err}"));
        }

        let mut seen_ids = HashSet::with_capacity(cfg.policies.len());
        let mut floating_rules: Vec<CompiledRule> = Vec::new();
        let mut zone_rules: Vec<CompiledRule> = Vec::new();
        let mut has_forward_policy = false;

        for rule in &cfg.policies {
            if !seen_ids.insert(rule.id) {
                errors.push(format!("duplicate rule id {}", rule.id));
            }
            if rule.name.trim().is_empty() {
                errors.push(format!("rule id {} must have a non-empty name", rule.id));
            }
            if matches!(rule.protocol, Some(Protocol::Icmp | Protocol::Icmpv6))
                && (rule.origin_port.is_some() || rule.destination_port.is_some())
            {
                errors.push(format!(
                    "rule id {} ({}) specifies ports with protocol {}",
                    rule.id,
                    rule.name,
                    rule.protocol.unwrap()
                ));
            }
            if let Some(iface) = &rule.interface
                && !is_valid_interface_name(iface)
            {
                errors.push(format!(
                    "rule id {} ({}) specifies an empty or invalid interface name",
                    rule.id, rule.name
                ));
            }
            if rule.direction == Some(Direction::Forward) {
                has_forward_policy = true;
            }

            if let Some(z) = &rule.src_zone
                && !zones.contains_zone(z)
            {
                errors.push(format!(
                    "rule id {} ({}) references unknown src_zone `{z}`",
                    rule.id, rule.name
                ));
            }
            if let Some(z) = &rule.dst_zone
                && !zones.contains_zone(z)
            {
                errors.push(format!(
                    "rule id {} ({}) references unknown dst_zone `{z}`",
                    rule.id, rule.name
                ));
            }

            let mut src_targets = Vec::with_capacity(rule.src_addr.items.len());
            for item in &rule.src_addr.items {
                match objects.resolve_addr_ref(item) {
                    Some(addr) => src_targets.push(addr),
                    None => errors.push(format!(
                        "rule id {} ({}) references unknown src_addr `{item}`",
                        rule.id, rule.name
                    )),
                }
            }

            let mut dst_targets = Vec::with_capacity(rule.dst_addr.items.len());
            for item in &rule.dst_addr.items {
                match objects.resolve_addr_ref(item) {
                    Some(addr) => dst_targets.push(addr),
                    None => errors.push(format!(
                        "rule id {} ({}) references unknown dst_addr `{item}`",
                        rule.id, rule.name
                    )),
                }
            }

            let mut compiled_services = Vec::with_capacity(rule.services.items.len());
            for svc_name in &rule.services.items {
                match objects.services.get(svc_name) {
                    Some(svc) => compiled_services.push(svc.clone()),
                    None => errors.push(format!(
                        "rule id {} ({}) references unknown service `{svc_name}`",
                        rule.id, rule.name
                    )),
                }
            }

            let schedule = if let Some(sched_name) = &rule.schedule {
                match objects.schedules.get(sched_name) {
                    Some(sched) => Some(sched.clone()),
                    None => {
                        errors.push(format!(
                            "rule id {} ({}) references unknown schedule `{sched_name}`",
                            rule.id, rule.name
                        ));
                        None
                    }
                }
            } else {
                None
            };

            if !rule.enabled {
                continue;
            }

            let unreachable_scope = match rule.direction {
                Some(Direction::Input) => rule.dst_zone.is_some(),
                Some(Direction::Output) => rule.src_zone.is_some() || rule.interface.is_some(),
                Some(Direction::Forward) | None => false,
            };
            if unreachable_scope {
                warnings.push(format!(
                    "rule id {} can never match: input traffic has no dst_zone, and output traffic has no src_zone or interface",
                    rule.id
                ));
            }
            if rule.direction.is_none() && rule.dst_zone.is_none() && rule.action == Action::Accept
            {
                warnings.push(format!(
                    "rule id {} has no direction, so it also accepts traffic addressed to the firewall itself; set direction to make the intent explicit",
                    rule.id
                ));
            }

            let compiled = CompiledRule {
                id: rule.id,
                floating: rule.floating,
                direction: rule.direction,
                src_zone: rule.src_zone.clone(),
                dst_zone: rule.dst_zone.clone(),
                src_addr: CompiledAddrMatcher {
                    invert: rule.src_addr.invert,
                    targets: src_targets,
                },
                dst_addr: CompiledAddrMatcher {
                    invert: rule.dst_addr.invert,
                    targets: dst_targets,
                },
                services: CompiledServiceMatcher {
                    invert: rule.services.invert,
                    services: compiled_services,
                },
                schedule,
                action: rule.action,
                log: rule.log,
                protocol: rule.protocol,
                origin_port: rule.origin_port,
                destination_port: rule.destination_port,
                origin_ip: rule.origin_ip,
                destination_ip: rule.destination_ip,
                interface: rule.interface.clone(),
                counters: RuleCounters::default(),
            };

            let target_vec = if compiled.floating {
                &mut floating_rules
            } else {
                &mut zone_rules
            };
            for earlier in target_vec.iter() {
                if earlier.shadows(&compiled) {
                    warnings.push(format!(
                        "rule id {} is shadowed by broader earlier rule id {}",
                        compiled.id, earlier.id
                    ));
                    break;
                }
            }
            target_vec.push(compiled);
        }

        if has_forward_policy
            && !cfg.system.enable_ipv4_forwarding
            && !cfg.system.enable_ipv6_forwarding
        {
            warnings.push(
                "forward policies are defined while system.enable_ipv4_forwarding and enable_ipv6_forwarding are both false"
                    .to_owned(),
            );
        }

        if !errors.is_empty() {
            return Err(ConfigError::Validation(errors));
        }

        Ok((
            Self {
                zones,
                floating_rules,
                zone_rules,
                default_action: cfg.defaults.action,
                log_default_deny: cfg.defaults.log_default_deny,
                drop_anomalies: cfg.system.drop_anomalies,
                anti_lockout_ports: cfg.system.anti_lockout_ports.clone(),
                conntrack_enabled: cfg.conntrack.enabled,
            },
            ValidationReport { warnings },
        ))
    }

    /// Total number of enabled compiled rules (floating + zone rules).
    #[must_use]
    pub fn active_rule_count(&self) -> usize {
        self.floating_rules.len() + self.zone_rules.len()
    }

    /// Configured default fallback action.
    #[must_use]
    pub const fn default_action(&self) -> Action {
        self.default_action
    }
}

/// Thread-safe, stateful edge firewall policy engine with lock-free hot-reload.
pub struct Engine {
    policy_set: ArcSwap<CompiledPolicySet>,
    conntrack: SessionTable,
}

impl Engine {
    /// Builds a stateless-friendly engine from plain rules (conntrack disabled for simple tests).
    #[must_use]
    pub fn new(rules: Vec<PolicyRule>) -> Self {
        let cfg = FirewallConfig {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            conntrack: ConntrackConfig {
                enabled: false,
                ..ConntrackConfig::default()
            },
            policies: rules,
            ..FirewallConfig::built_in_example()
        };
        let (compiled, _) = CompiledPolicySet::compile(&cfg)
            .expect("programmatically constructed Engine::new rules must be valid");
        Self {
            policy_set: ArcSwap::from_pointee(compiled),
            conntrack: SessionTable::new(cfg.conntrack),
        }
    }

    /// Builds a full stateful engine from a validated [`FirewallConfig`].
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] if compilation fails.
    pub fn try_from_config(config: &FirewallConfig) -> Result<Self, ConfigError> {
        let (compiled, _) = CompiledPolicySet::compile(config)?;
        Ok(Self {
            policy_set: ArcSwap::from_pointee(compiled),
            conntrack: SessionTable::new(config.conntrack.clone()),
        })
    }

    /// Convenience wrapper assuming `config` was already validated via `FirewallConfig::from_*`.
    ///
    /// # Panics
    /// Panics if `config` fails semantic validation (call [`Self::try_from_config`] for untrusted input).
    #[must_use]
    pub fn from_config(config: &FirewallConfig) -> Self {
        Self::try_from_config(config).expect("validated FirewallConfig must compile")
    }

    /// Atomically swaps the active compiled ruleset without blocking concurrent readers (`ArcSwap`).
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] and leaves the active policy untouched if invalid.
    pub fn reload(&self, new_config: &FirewallConfig) -> Result<ValidationReport, ConfigError> {
        let (compiled, report) = CompiledPolicySet::compile(new_config)?;
        self.policy_set.store(Arc::new(compiled));
        Ok(report)
    }

    /// Returns the number of active (enabled) compiled rules.
    #[must_use]
    pub fn active_rule_count(&self) -> usize {
        self.policy_set.load().active_rule_count()
    }

    /// Returns the configured default fallback action.
    #[must_use]
    pub fn default_action(&self) -> Action {
        self.policy_set.load().default_action()
    }

    /// Returns a point-in-time snapshot of hit/byte counters keyed by `rule_id`.
    #[must_use]
    pub fn counters_snapshot(&self) -> BTreeMap<u32, RuleCounterSnapshot> {
        let set = self.policy_set.load();
        set.floating_rules
            .iter()
            .chain(set.zone_rules.iter())
            .map(|rule| (rule.id, rule.counters.snapshot()))
            .collect()
    }

    /// Returns a snapshot of currently tracked conntrack sessions.
    #[must_use]
    pub fn active_sessions(&self) -> Vec<SessionEntry> {
        self.conntrack.active_sessions()
    }

    /// Terminates a tracked session by ID.
    pub fn kill_session(&self, session_id: u64) -> bool {
        self.conntrack.kill_session(session_id)
    }

    /// Sweeps expired conntrack entries as of `now_secs`.
    pub fn sweep_expired_sessions(&self, now_secs: u64) -> usize {
        self.conntrack.sweep_expired(now_secs)
    }

    /// Evaluates `pkt` at the current UTC timestamp.
    #[must_use]
    pub fn decide(&self, pkt: &PacketInfo) -> Decision {
        self.decide_at(pkt, Utc::now())
    }

    /// Evaluates `pkt` deterministically at timestamp `now` (ideal for schedule/conntrack tests).
    #[must_use]
    pub fn decide_at(&self, pkt: &PacketInfo, now: DateTime<Utc>) -> Decision {
        let set = self.policy_set.load();
        let now_secs = u64::try_from(now.timestamp()).unwrap_or(0);

        // 1. Packet scrubbing / anomaly drop (Spec 03)
        if set.drop_anomalies && pkt.anomaly.is_some() {
            return Decision {
                action: Action::Drop,
                matched_rule_id: None,
                should_log: true,
                reason: DecisionReason::PacketAnomaly,
            };
        }

        let src_zone = pkt
            .interface
            .as_deref()
            .and_then(|iface| set.zones.zone_for_interface(iface));
        let dst_zone = pkt
            .out_interface
            .as_deref()
            .and_then(|iface| set.zones.zone_for_interface(iface));

        // 2. Anti-Lockout rule for management zones (ADR-0005 / Spec 05)
        if pkt.direction == Some(Direction::Input)
            && pkt.protocol == Protocol::Tcp
            && let Some(zone_name) = src_zone
            && let Some(zone_cfg) = set.zones.zone(zone_name)
            && zone_cfg.allow_mgmt_input
            && pkt
                .destination_port
                .is_some_and(|port| set.anti_lockout_ports.contains(&port))
        {
            return Decision {
                action: Action::Accept,
                matched_rule_id: None,
                should_log: false,
                reason: DecisionReason::AntiLockout,
            };
        }

        // IPv6 neighbor discovery: a hop limit of 255 proves the sender is on the same link.
        if pkt.direction == Some(Direction::Input)
            && pkt.protocol == Protocol::Icmpv6
            && pkt.ttl == 255
            && matches!(pkt.icmp_type_code, Some((133..=136, _)))
        {
            return Decision {
                action: Action::Accept,
                matched_rule_id: None,
                should_log: false,
                reason: DecisionReason::NeighborDiscovery,
            };
        }

        // 3. Floating / global rules (Spec 05)
        for rule in &set.floating_rules {
            if rule.matches(pkt, src_zone, dst_zone, now) {
                rule.counters.record(pkt.size, now_secs);
                return Decision {
                    action: rule.action,
                    matched_rule_id: Some(rule.id),
                    should_log: rule.log,
                    reason: DecisionReason::FloatingPolicy,
                };
            }
        }

        // 4. Conntrack fast-path (Spec 04)
        if set.conntrack_enabled {
            match self.conntrack.lookup_and_update(pkt, now_secs) {
                LookupResult::Established { rule_id, .. } => {
                    return Decision {
                        action: Action::Accept,
                        matched_rule_id: rule_id,
                        should_log: false,
                        reason: DecisionReason::ConntrackEstablished,
                    };
                }
                LookupResult::Invalid(_) => {
                    return Decision {
                        action: Action::Drop,
                        matched_rule_id: None,
                        should_log: set.log_default_deny,
                        reason: DecisionReason::ConntrackInvalid,
                    };
                }
                LookupResult::TableFull => {
                    return Decision {
                        action: Action::Drop,
                        matched_rule_id: None,
                        should_log: true,
                        reason: DecisionReason::ConntrackTableFull,
                    };
                }
                LookupResult::New => {}
            }
        }

        // 5. Zone-to-Zone / Direction policies (first-match-wins)
        for rule in &set.zone_rules {
            if rule.matches(pkt, src_zone, dst_zone, now) {
                rule.counters.record(pkt.size, now_secs);
                if set.conntrack_enabled && rule.action == Action::Accept {
                    let _ = self.conntrack.insert(
                        pkt,
                        Some(rule.id),
                        src_zone.cloned(),
                        dst_zone.cloned(),
                        now_secs,
                    );
                }
                return Decision {
                    action: rule.action,
                    matched_rule_id: Some(rule.id),
                    should_log: rule.log,
                    reason: DecisionReason::ZonePolicy,
                };
            }
        }

        // 6. Intra-zone policy fallback when traffic stays inside a single configured zone
        if let (Some(sz), Some(dz)) = (src_zone, dst_zone)
            && sz == dz
            && let Some(zone_cfg) = set.zones.zone(sz)
        {
            if set.conntrack_enabled && zone_cfg.intra_zone_action == Action::Accept {
                let _ =
                    self.conntrack
                        .insert(pkt, None, Some(sz.clone()), Some(dz.clone()), now_secs);
            }
            return Decision {
                action: zone_cfg.intra_zone_action,
                matched_rule_id: None,
                should_log: set.log_default_deny
                    && !matches!(zone_cfg.intra_zone_action, Action::Accept),
                reason: DecisionReason::IntraZonePolicy,
            };
        }

        // 7. Implicit default policy
        Decision {
            action: set.default_action,
            matched_rule_id: None,
            should_log: set.log_default_deny && !matches!(set.default_action, Action::Accept),
            reason: DecisionReason::DefaultPolicy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{PacketAnomaly, TcpFlags};
    use crate::types::RejectMode;
    use chrono::TimeZone;
    use std::thread;

    fn pkt(protocol: Protocol, src: (u16, &str), dst: (u16, &str)) -> PacketInfo {
        PacketInfo {
            timestamp_ns: 0,
            direction: Some(Direction::Forward),
            interface: None,
            out_interface: None,
            src_mac: None,
            dst_mac: None,
            vlan_id: None,
            protocol,
            origin_port: Some(src.0),
            destination_port: Some(dst.0),
            origin_ip: src.1.parse().unwrap(),
            destination_ip: dst.1.parse().unwrap(),
            ttl: 64,
            dscp: 0,
            is_fragment: false,
            tcp_flags: if protocol == Protocol::Tcp {
                Some(TcpFlags::SYN)
            } else {
                None
            },
            icmp_type_code: None,
            anomaly: None,
            size: 60,
        }
    }

    #[test]
    fn zone_to_zone_stateful_flow_allows_return_and_counts_hits() {
        let toml_cfg = r#"
schema_version = 1

[system]
enable_ipv4_forwarding = true

[[zones]]
name = "LAN"
members = ["eth1"]
intra_zone_action = { type = "accept" }
allow_mgmt_input = true

[[zones]]
name = "WAN"
members = ["eth0"]
intra_zone_action = { type = "drop" }

[objects.addresses.lan_corp]
type = "cidr"
value = "192.168.10.0/24"

[objects.services.https]
protocol = "tcp"
dst_ports = [{ start = 443, end = 443 }]

[[policies]]
id = 100
name = "LAN to WAN HTTPS"
direction = "forward"
src_zone = "LAN"
dst_zone = "WAN"
src_addr = { items = ["lan_corp"] }
services = { items = ["https"] }
action = { type = "accept" }
log = true
"#;
        let cfg = FirewallConfig::from_toml_str(toml_cfg).unwrap();
        let engine = Engine::from_config(&cfg);
        let now = Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap();

        // Outbound SYN LAN -> WAN matches policy 100
        let mut syn = pkt(Protocol::Tcp, (50000, "192.168.10.10"), (443, "1.1.1.1"));
        syn.interface = Some("eth1".into());
        syn.out_interface = Some("eth0".into());

        let d1 = engine.decide_at(&syn, now);
        assert_eq!(d1.action, Action::Accept);
        assert_eq!(d1.matched_rule_id, Some(100));
        assert!(d1.should_log);
        assert_eq!(d1.reason, DecisionReason::ZonePolicy);

        // Return SYN+ACK WAN -> LAN succeeds automatically via Conntrack!
        let mut syn_ack = pkt(Protocol::Tcp, (443, "1.1.1.1"), (50000, "192.168.10.10"));
        syn_ack.interface = Some("eth0".into());
        syn_ack.out_interface = Some("eth1".into());
        syn_ack.tcp_flags = Some(TcpFlags::SYN | TcpFlags::ACK);

        let d2 = engine.decide_at(&syn_ack, now);
        assert_eq!(d2.action, Action::Accept);
        assert_eq!(d2.reason, DecisionReason::ConntrackEstablished);
        assert_eq!(d2.matched_rule_id, Some(100));

        // Unsolicited SYN WAN -> LAN is dropped by default deny!
        let mut wan_syn = pkt(Protocol::Tcp, (40000, "1.1.1.1"), (443, "192.168.10.10"));
        wan_syn.interface = Some("eth0".into());
        wan_syn.out_interface = Some("eth1".into());
        let d3 = engine.decide_at(&wan_syn, now);
        assert_eq!(d3.action, Action::Drop);
        assert_eq!(d3.reason, DecisionReason::DefaultPolicy);

        // Rule counter recorded 1 hit, 60 bytes
        let counters = engine.counters_snapshot();
        assert_eq!(counters[&100].packets, 1);
        assert_eq!(counters[&100].bytes, 60);

        // Anti-lockout protects SSH Input on LAN (allow_mgmt_input = true)
        let mut ssh_in = pkt(
            Protocol::Tcp,
            (51000, "192.168.10.10"),
            (22, "192.168.10.1"),
        );
        ssh_in.direction = Some(Direction::Input);
        ssh_in.interface = Some("eth1".into());
        let d_mgmt = engine.decide_at(&ssh_in, now);
        assert_eq!(d_mgmt.action, Action::Accept);
        assert_eq!(d_mgmt.reason, DecisionReason::AntiLockout);
    }

    #[test]
    fn inverted_match_list_and_anomaly_scrubbing_work() {
        let toml_cfg = r#"
schema_version = 1

[conntrack]
enabled = false

[objects.addresses.blocked_subnet]
type = "cidr"
value = "10.99.0.0/16"

[[policies]]
id = 1
name = "Allow everyone except blocked_subnet"
src_addr = { invert = true, items = ["blocked_subnet"] }
action = { type = "accept" }

[[policies]]
id = 2
name = "Reject blocked_subnet"
action = { type = "reject", mode = "tcp_reset" }
log = true
"#;
        let engine = Engine::from_config(&FirewallConfig::from_toml_str(toml_cfg).unwrap());

        let allowed = pkt(Protocol::Tcp, (40000, "10.1.0.5"), (443, "8.8.8.8"));
        assert_eq!(engine.decide(&allowed).action, Action::Accept);

        let blocked = pkt(Protocol::Tcp, (40000, "10.99.1.5"), (443, "8.8.8.8"));
        assert_eq!(
            engine.decide(&blocked).action,
            Action::Reject {
                mode: RejectMode::TcpReset
            }
        );

        let mut xmas = allowed;
        xmas.anomaly = Some(PacketAnomaly::TcpXmasScan);
        let d_anom = engine.decide(&xmas);
        assert_eq!(d_anom.action, Action::Drop);
        assert_eq!(d_anom.reason, DecisionReason::PacketAnomaly);
    }

    #[test]
    fn detects_shadowed_rules_warning() {
        let toml_cfg = r#"
schema_version = 1

[[policies]]
id = 1
name = "Drop all"
action = { type = "drop" }

[[policies]]
id = 2
name = "Allow HTTPS (shadowed!)"
direction = "input"
protocol = "tcp"
destination_port = { start = 443, end = 443 }
action = { type = "accept" }
"#;
        let cfg = FirewallConfig::from_toml_str(toml_cfg).unwrap();
        let report = cfg.validate_with_warnings().unwrap();
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("rule id 2 is shadowed by broader earlier rule id 1"));
    }

    #[test]
    fn warns_about_implicit_input_accept_and_impossible_scope() {
        let mut open = PolicyRule::minimal(1, "open", Action::Accept);
        let mut impossible = PolicyRule::minimal(2, "impossible", Action::Accept);
        impossible.direction = Some(Direction::Output);
        impossible.interface = Some("eth0".to_owned());
        let mut cfg = FirewallConfig::built_in_example();
        cfg.policies = vec![open.clone(), impossible];
        let warnings = cfg.validate_with_warnings().unwrap().warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("rule id 1 has no direction"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("rule id 2 can never match"))
        );

        open.interface = Some("eth0\" accept #".to_owned());
        cfg.policies = vec![open];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn concurrent_reads_during_arcswap_hot_reload() {
        let cfg_allow = FirewallConfig::from_toml_str(
            r#"
schema_version = 1
[conntrack]
enabled = false
[[policies]]
id = 1
name = "Allow all"
action = { type = "accept" }
"#,
        )
        .unwrap();
        let cfg_drop = FirewallConfig::from_toml_str(
            r#"
schema_version = 1
[conntrack]
enabled = false
[[policies]]
id = 1
name = "Drop all"
action = { type = "drop" }
"#,
        )
        .unwrap();

        let engine = Arc::new(Engine::from_config(&cfg_allow));
        let p = pkt(Protocol::Udp, (12345, "10.0.0.1"), (53, "8.8.8.8"));

        thread::scope(|s| {
            for _ in 0..4 {
                let eng = Arc::clone(&engine);
                let pkt_ref = &p;
                s.spawn(move || {
                    for _ in 0..500 {
                        let d = eng.decide(pkt_ref);
                        assert!(matches!(d.action, Action::Accept | Action::Drop));
                    }
                });
            }
            s.spawn(|| {
                for i in 0..50 {
                    let next = if i % 2 == 0 { &cfg_drop } else { &cfg_allow };
                    engine.reload(next).unwrap();
                }
            });
        });
    }
}
