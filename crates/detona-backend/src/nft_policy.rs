//! Lowers [`PolicyRule`]s into `nftables` statements with the semantics of `detona_core::Engine` (Spec 05).
//!
//! Invariant: every match criterion becomes an `nft` expression or a [`BackendError::Unsupported`].
//! A criterion is never dropped, because that would silently widen the rule.

use crate::BackendError;
use chrono::{Timelike, Weekday};
use detona_core::{
    Action, AddressObject, CompiledObjects, CompiledService, Direction, FirewallConfig, IpMatch,
    MatchList, ObjectsConfig, PolicyRule, PortRange, Protocol, ProtocolSpec, RejectMode,
    ScheduleObject,
};
use ipnet::{IpNet, IpSubnets, Ipv4Subnets, Ipv6Subnets};
use std::fmt::Write;
use std::net::IpAddr;

use crate::nftables::{NFLOG_GROUP, zone_set_name};

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// Address family a match is restricted to inside the dual-stack `inet` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    const fn of(net: &IpNet) -> Self {
        match net {
            IpNet::V4(_) => Self::V4,
            IpNet::V6(_) => Self::V6,
        }
    }

    const fn keyword(self) -> &'static str {
        match self {
            Self::V4 => "ip",
            Self::V6 => "ip6",
        }
    }

    const fn nfproto(self) -> &'static str {
        match self {
            Self::V4 => "meta nfproto ipv4",
            Self::V6 => "meta nfproto ipv6",
        }
    }
}

/// Transport predicates of one rule or service. Empty lists mean "any".
#[derive(Debug, Clone, Default)]
struct L4Match {
    proto: Option<u8>,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    icmp_types: Vec<u8>,
}

/// One alternative of a disjunction: a conjunction of `nft` terms plus what they imply.
#[derive(Debug, Clone, Default)]
struct Variant {
    family: Option<Family>,
    proto: Option<u8>,
    terms: Vec<String>,
}

/// A policy rule ready to be emitted into any chain where it applies.
pub(crate) struct LoweredPolicy<'a> {
    rule: &'a PolicyRule,
    lines: Vec<String>,
    /// Body of the auxiliary `policy_<id>` chain used to express negated service lists.
    chain: Option<Vec<String>>,
}

impl<'a> LoweredPolicy<'a> {
    /// Lowers every enabled policy of `config`, preserving order.
    ///
    /// # Errors
    /// Returns [`BackendError::Unsupported`] when a criterion has no faithful `nft` translation.
    pub(crate) fn lower_all(
        config: &'a FirewallConfig,
        objects: &CompiledObjects,
    ) -> Result<Vec<Self>, BackendError> {
        config
            .policies
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| lower(rule, &config.objects, objects))
            .collect()
    }

    pub(crate) const fn is_floating(&self) -> bool {
        self.rule.floating
    }

    /// Mirrors `Engine`: no direction means every direction, and a locally delivered or locally
    /// generated packet has no egress or ingress zone respectively.
    pub(crate) fn applies_to(&self, hook: Direction) -> bool {
        self.rule.direction.is_none_or(|d| d == hook)
            && match hook {
                Direction::Input => self.rule.dst_zone.is_none(),
                Direction::Output => self.rule.src_zone.is_none() && self.rule.interface.is_none(),
                Direction::Forward => true,
            }
    }

    pub(crate) fn write_lines(&self, out: &mut String) {
        for line in &self.lines {
            writeln!(out, "        {line}").ok();
        }
    }

    pub(crate) fn write_chain(&self, out: &mut String) {
        if let Some(body) = &self.chain {
            writeln!(out, "    chain policy_{} {{", self.rule.id).ok();
            for line in body {
                writeln!(out, "        {line}").ok();
            }
            writeln!(out, "    }}").ok();
        }
    }
}

fn lower<'a>(
    rule: &'a PolicyRule,
    raw_objects: &ObjectsConfig,
    objects: &CompiledObjects,
) -> Result<LoweredPolicy<'a>, BackendError> {
    // Exhaustive on purpose: a new criterion must not compile until it is handled here.
    let PolicyRule {
        id,
        name: _,
        enabled: _,
        floating: _,
        direction: _,
        src_zone,
        dst_zone,
        src_addr,
        dst_addr,
        services,
        schedule,
        action,
        log,
        comment: _,
        protocol,
        origin_port,
        destination_port,
        origin_ip,
        destination_ip,
        interface,
    } = rule;
    let id = *id;

    let mut scope = Vec::new();
    if let Some(zone) = src_zone {
        scope.push(format!("iifname @{}", zone_set_name(zone)));
    }
    if let Some(zone) = dst_zone {
        scope.push(format!("oifname @{}", zone_set_name(zone)));
    }
    if let Some(iface) = interface {
        scope.push(format!("iifname \"{iface}\""));
    }

    let windows = match schedule {
        None => vec![Vec::new()],
        Some(name) => schedule_windows(
            objects
                .schedules
                .get(name)
                .ok_or_else(|| unsupported(id, &format!("unknown schedule `{name}`")))?,
        ),
    };

    let resolver = AddrResolver {
        id,
        raw: raw_objects,
        objects,
    };
    let src = resolver.resolve("saddr", *origin_ip, src_addr)?;
    let dst = resolver.resolve("daddr", *destination_ip, dst_addr)?;
    let addr_variants = address_variants(&src, &dst);

    let inline = L4Match {
        proto: protocol.map(protocol_number),
        src_ports: origin_port.iter().copied().collect(),
        dst_ports: destination_port.iter().copied().collect(),
        icmp_types: Vec::new(),
    };
    let service_matches = services
        .items
        .iter()
        .map(|name| {
            objects
                .services
                .get(name)
                .map(service_match)
                .ok_or_else(|| unsupported(id, &format!("unknown service `{name}`")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let negated = services.invert && !service_matches.is_empty();

    let mut l4_variants = Vec::new();
    if service_matches.is_empty() || negated {
        l4_variants = inline.variants(id)?;
    } else {
        for svc in &service_matches {
            if let Some(both) = inline.intersect(svc) {
                l4_variants.extend(both.variants(id)?);
            }
        }
    }

    let log_clause = if *log {
        format!(" log group {NFLOG_GROUP} prefix \"detona:id={id} \"")
    } else {
        String::new()
    };
    let comment = format!("detona:id={id}");

    // `not (a or b)` has no single-rule form in nft: return on each excluded service, then decide.
    let chain = if negated {
        let mut body = Vec::new();
        for svc in &service_matches {
            for variant in svc.variants(id)? {
                body.push(join(&variant.terms, "return"));
            }
        }
        body.extend(verdict_lines(&[], None, *action, &log_clause, &comment));
        Some(body)
    } else {
        None
    };

    let mut lines = Vec::new();
    for window in &windows {
        for addr in &addr_variants {
            for l4 in &l4_variants {
                if matches!((addr.family, l4.family), (Some(a), Some(b)) if a != b) {
                    continue;
                }
                let terms = [&scope, window, &addr.terms, &l4.terms]
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>();
                if negated {
                    lines.push(join(&terms, &format!("jump policy_{id}")));
                } else {
                    lines.extend(verdict_lines(
                        &terms,
                        l4.proto,
                        *action,
                        &log_clause,
                        &comment,
                    ));
                }
            }
        }
    }
    if lines.is_empty() {
        lines.push(format!(
            "# policy {id} matches no traffic with the current objects"
        ));
    }

    Ok(LoweredPolicy { rule, lines, chain })
}

/// Renders the final statement(s) for `action` after the already lowered `terms`.
///
/// `reject with tcp reset` only ever matches TCP, so other protocols get an ICMP error instead of
/// falling through to later rules.
pub(crate) fn verdict_lines(
    terms: &[String],
    proto: Option<u8>,
    action: Action,
    log_clause: &str,
    comment: &str,
) -> Vec<String> {
    let line = |extra: Option<&str>, verdict: &str| {
        let mut all = terms.to_vec();
        all.extend(extra.map(str::to_owned));
        join(
            &all,
            &format!("counter{log_clause} {verdict} comment \"{comment}\""),
        )
    };
    const RESET: &str = "reject with tcp reset";
    const UNREACHABLE: &str = "reject with icmpx port-unreachable";
    match action {
        Action::Accept => vec![line(None, "accept")],
        Action::Drop => vec![line(None, "drop")],
        Action::Reject {
            mode: RejectMode::IcmpPortUnreachable,
        } => vec![line(None, UNREACHABLE)],
        Action::Reject {
            mode: RejectMode::IcmpAdminProhibited,
        } => {
            vec![line(None, "reject with icmpx admin-prohibited")]
        }
        Action::Reject {
            mode: RejectMode::TcpReset,
        } => match proto {
            Some(TCP) => vec![line(None, RESET)],
            Some(_) => vec![line(None, UNREACHABLE)],
            None => vec![
                line(Some("meta l4proto tcp"), RESET),
                line(None, UNREACHABLE),
            ],
        },
    }
}

fn join(terms: &[String], tail: &str) -> String {
    let mut out = String::new();
    for term in terms {
        out.push_str(term);
        out.push(' ');
    }
    out.push_str(tail);
    out
}

fn unsupported(rule_id: u32, detail: &str) -> BackendError {
    BackendError::Unsupported(format!("policy {rule_id}: {detail}"))
}

// ── Addresses ───────────────────────────────────────────────────────────────

/// Address constraint for one side (source or destination) of a rule.
struct AddrSide {
    field: &'static str,
    inline: Option<IpNet>,
    /// Aggregated networks and whether the list is negated. `None` means any address.
    list: Option<(Vec<IpNet>, bool)>,
}

struct AddrResolver<'a> {
    id: u32,
    raw: &'a ObjectsConfig,
    objects: &'a CompiledObjects,
}

impl AddrResolver<'_> {
    fn resolve(
        &self,
        field: &'static str,
        inline: Option<IpMatch>,
        list: &MatchList<String>,
    ) -> Result<AddrSide, BackendError> {
        let mut nets = Vec::new();
        for item in &list.items {
            // Negating a list we cannot fully resolve would match the very hosts it excludes.
            if list.invert && has_unresolved_member(item, self.raw) {
                return Err(unsupported(
                    self.id,
                    &format!("cannot negate `{item}`: its addresses are not resolved"),
                ));
            }
            let addr = self
                .objects
                .resolve_addr_ref(item)
                .ok_or_else(|| unsupported(self.id, &format!("unknown address `{item}`")))?;
            nets.extend(addr.cidrs.iter().map(IpNet::trunc));
            for range in &addr.ranges {
                match (range.start(), range.end()) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        nets.extend(IpSubnets::from(Ipv4Subnets::new(a, b, 0)));
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => {
                        nets.extend(IpSubnets::from(Ipv6Subnets::new(a, b, 0)));
                    }
                    _ => return Err(unsupported(self.id, "address range mixes IP families")),
                }
            }
        }
        Ok(AddrSide {
            field,
            inline: inline.map(|ip| ip.net().trunc()),
            list: (!list.is_any()).then(|| (IpNet::aggregate(&nets), list.invert)),
        })
    }
}

impl AddrSide {
    const fn is_any(&self) -> bool {
        self.inline.is_none() && self.list.is_none()
    }

    /// Terms restricting this side within `family`, or `None` when no address there can match.
    fn terms(&self, family: Family) -> Option<Vec<String>> {
        let mut terms = Vec::new();
        if let Some(net) = &self.inline {
            if Family::of(net) != family {
                return None;
            }
            if net.prefix_len() > 0 {
                terms.push(format!("{} {} {net}", family.keyword(), self.field));
            }
        }
        if let Some((nets, invert)) = &self.list {
            let nets: Vec<_> = nets.iter().filter(|n| Family::of(n) == family).collect();
            let covers_all = nets.iter().any(|n| n.prefix_len() == 0);
            match (invert, nets.is_empty(), covers_all) {
                (false, true, _) | (true, _, true) => return None,
                (false, _, true) | (true, true, _) => {}
                (_, false, false) => {
                    let elems = nets
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let op = if *invert { "!= " } else { "" };
                    terms.push(format!(
                        "{} {} {op}{{ {elems} }}",
                        family.keyword(),
                        self.field
                    ));
                }
            }
        }
        Some(terms)
    }
}

fn address_variants(src: &AddrSide, dst: &AddrSide) -> Vec<Variant> {
    if src.is_any() && dst.is_any() {
        return vec![Variant::default()];
    }
    [Family::V4, Family::V6]
        .into_iter()
        .filter_map(|family| {
            let mut terms = src.terms(family)?;
            terms.extend(dst.terms(family)?);
            if terms.is_empty() {
                terms.push(family.nfproto().to_owned());
            }
            Some(Variant {
                family: Some(family),
                proto: None,
                terms,
            })
        })
        .collect()
}

/// `true` if `item` names an object whose addresses are only known at runtime.
/// Group cycles were already rejected by configuration validation.
fn has_unresolved_member(item: &str, raw: &ObjectsConfig) -> bool {
    match raw.addresses.get(item) {
        Some(
            AddressObject::Fqdn { .. }
            | AddressObject::GeoCountry { .. }
            | AddressObject::InterfaceNet { .. },
        ) => true,
        Some(AddressObject::Group { members }) => {
            members.iter().any(|m| has_unresolved_member(m, raw))
        }
        Some(AddressObject::Cidr { .. } | AddressObject::Range { .. }) | None => false,
    }
}

// ── Transport ───────────────────────────────────────────────────────────────

const fn protocol_number(proto: Protocol) -> u8 {
    match proto {
        Protocol::Tcp => TCP,
        Protocol::Udp => UDP,
        Protocol::Icmp => ICMP,
        Protocol::Icmpv6 => ICMPV6,
    }
}

fn service_match(svc: &CompiledService) -> L4Match {
    let CompiledService {
        protocol,
        src_ports,
        dst_ports,
        icmp_types,
    } = svc;
    L4Match {
        proto: match protocol {
            ProtocolSpec::Any => None,
            ProtocolSpec::Tcp => Some(TCP),
            ProtocolSpec::Udp => Some(UDP),
            ProtocolSpec::Icmp => Some(ICMP),
            ProtocolSpec::Icmpv6 => Some(ICMPV6),
            ProtocolSpec::Number(n) => Some(*n),
        },
        src_ports: src_ports.clone(),
        dst_ports: dst_ports.clone(),
        icmp_types: icmp_types.clone(),
    }
}

impl L4Match {
    /// Conjunction of both matches, or `None` when they exclude each other.
    fn intersect(&self, other: &Self) -> Option<Self> {
        let proto = match (self.proto, other.proto) {
            (Some(a), Some(b)) if a != b => return None,
            (a, b) => a.or(b),
        };
        let icmp_types = if self.icmp_types.is_empty() {
            other.icmp_types.clone()
        } else if other.icmp_types.is_empty() {
            self.icmp_types.clone()
        } else {
            let common: Vec<u8> = self
                .icmp_types
                .iter()
                .copied()
                .filter(|t| other.icmp_types.contains(t))
                .collect();
            if common.is_empty() {
                return None;
            }
            common
        };
        Some(Self {
            proto,
            src_ports: intersect_ports(&self.src_ports, &other.src_ports)?,
            dst_ports: intersect_ports(&other.dst_ports, &self.dst_ports)?,
            icmp_types,
        })
    }

    /// Expands into `nft` alternatives; an empty result means the match can never succeed.
    fn variants(&self, id: u32) -> Result<Vec<Variant>, BackendError> {
        let has_ports = !self.src_ports.is_empty() || !self.dst_ports.is_empty();
        let has_types = !self.icmp_types.is_empty();
        let protos = match (self.proto, has_ports, has_types) {
            // A packet carries ports or an ICMP type, never both.
            (_, true, true) => Vec::new(),
            (Some(p), _, _) => vec![Some(p)],
            (None, true, false) => vec![Some(TCP), Some(UDP)],
            (None, false, true) => vec![Some(ICMP), Some(ICMPV6)],
            (None, false, false) => vec![None],
        };

        let mut out = Vec::with_capacity(protos.len());
        for proto in protos {
            let Some(number) = proto else {
                out.push(Variant::default());
                continue;
            };
            let mut variant = Variant {
                family: None,
                proto,
                terms: Vec::new(),
            };
            if has_types {
                let (family, keyword) = match number {
                    ICMP => (Family::V4, "icmp"),
                    ICMPV6 => (Family::V6, "icmpv6"),
                    _ => continue,
                };
                let mut types = self.icmp_types.clone();
                types.sort_unstable();
                types.dedup();
                let types = types
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                variant.family = Some(family);
                variant.terms.push(format!("{keyword} type {{ {types} }}"));
            } else if has_ports {
                let keyword = match number {
                    TCP => "tcp",
                    UDP => "udp",
                    33 => "dccp",
                    132 => "sctp",
                    136 => "udplite",
                    other => {
                        return Err(unsupported(
                            id,
                            &format!("IP protocol {other} has no ports to match"),
                        ));
                    }
                };
                for (field, ports) in [("sport", &self.src_ports), ("dport", &self.dst_ports)] {
                    if !ports.is_empty() {
                        variant
                            .terms
                            .push(format!("{keyword} {field} {}", port_expr(ports)));
                    }
                }
            } else {
                let name = match number {
                    TCP => "tcp".to_owned(),
                    UDP => "udp".to_owned(),
                    ICMP => "icmp".to_owned(),
                    ICMPV6 => "icmpv6".to_owned(),
                    other => other.to_string(),
                };
                variant.terms.push(format!("meta l4proto {name}"));
            }
            out.push(variant);
        }
        Ok(out)
    }
}

/// Intersects two port lists where empty means any; `None` when they are disjoint.
fn intersect_ports(a: &[PortRange], b: &[PortRange]) -> Option<Vec<PortRange>> {
    if a.is_empty() || b.is_empty() {
        return Some([a, b].concat());
    }
    let common: Vec<_> = a
        .iter()
        .flat_map(|x| {
            b.iter()
                .filter_map(|y| PortRange::new(x.start().max(y.start()), x.end().min(y.end())).ok())
        })
        .collect();
    (!common.is_empty()).then_some(common)
}

fn port_expr(ports: &[PortRange]) -> String {
    // nft rejects overlapping intervals inside one set.
    let mut sorted: Vec<(u16, u16)> = ports.iter().map(|r| (r.start(), r.end())).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let elems: Vec<String> = merged
        .iter()
        .map(|&(start, end)| range_expr(start.into(), end.into()))
        .collect();
    if let [single] = elems.as_slice() {
        single.clone()
    } else {
        format!("{{ {} }}", elems.join(", "))
    }
}

/// `start-end`, or a plain value because nft rejects ranges of a single element.
fn range_expr(start: i64, end: i64) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

// ── Schedules ───────────────────────────────────────────────────────────────

/// Time windows in UTC, like `ScheduleObject::is_active_at`.
///
/// Hours and dates are written as plain seconds: `nft` would shift `"08:00"` by the host timezone.
fn schedule_windows(schedule: &ScheduleObject) -> Vec<Vec<String>> {
    const LAST_SECOND: u32 = 86_399;
    match schedule {
        ScheduleObject::Recurring { days, start, end } => {
            let window = |days: Vec<Weekday>, from: u32, to: u32| {
                vec![
                    day_expr(&days),
                    format!("meta hour {}", range_expr(from.into(), to.into())),
                ]
            };
            let (from, to) = (
                start.num_seconds_from_midnight(),
                end.num_seconds_from_midnight(),
            );
            if start <= end {
                vec![window(days.clone(), from, to)]
            } else {
                let next_days = days.iter().map(Weekday::succ).collect();
                vec![
                    window(days.clone(), from, LAST_SECOND),
                    window(next_days, 0, to),
                ]
            }
        }
        ScheduleObject::OneTime { start, end } => {
            let (from, to) = (start.and_utc().timestamp(), end.and_utc().timestamp());
            if to < 0 {
                return Vec::new();
            }
            vec![vec![format!("meta time {}", range_expr(from.max(0), to))]]
        }
    }
}

fn day_expr(days: &[Weekday]) -> String {
    let mut numbers: Vec<u32> = days.iter().map(Weekday::num_days_from_sunday).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let names: Vec<&str> = numbers
        .iter()
        .map(|n| match n {
            0 => "\"Sunday\"",
            1 => "\"Monday\"",
            2 => "\"Tuesday\"",
            3 => "\"Wednesday\"",
            4 => "\"Thursday\"",
            5 => "\"Friday\"",
            _ => "\"Saturday\"",
        })
        .collect();
    format!("meta day {{ {} }}", names.join(", "))
}

#[cfg(test)]
mod tests {
    use crate::{BackendError, NftablesCompiler};
    use detona_core::FirewallConfig;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    const OBJECTS: &str = r#"
schema_version = 1
zones = [{ name = "WAN", members = ["eth0"] }, { name = "LAN", members = ["eth1"] }]
[objects.addresses]
pool = { type = "range", start = "198.51.100.10", end = "198.51.100.12" }
partner = { type = "fqdn", hostname = "partner.example.com", min_ttl_secs = 60 }
mixed = { type = "group", members = ["10.1.0.0/16", "2001:db8:1::/48"] }
half_known = { type = "group", members = ["10.1.0.0/16", "partner"] }
[objects.services]
web = { protocol = "tcp", dst_ports = [{ start = 443, end = 443 }, { start = 80, end = 80 }] }
from_low = { protocol = "udp", src_ports = [{ start = 1, end = 1023 }] }
ping = { protocol = "icmp", icmp_types = [8] }
gre = { protocol = { number = 47 } }
gre_port = { protocol = { number = 47 }, dst_ports = [{ start = 1, end = 1 }] }
[objects.schedules]
work = { kind = "recurring", days = ["Mon", "Tue"], start = "08:00:00", end = "18:30:00" }
night = { kind = "recurring", days = ["Sat"], start = "22:00:00", end = "06:00:00" }
"#;

    fn render(rules: &str) -> Result<String, BackendError> {
        let cfg = FirewallConfig::from_toml_str(&format!("{OBJECTS}\n{rules}")).unwrap();
        NftablesCompiler::render(&cfg)
    }

    fn rule(id: u32, action: &str, body: &str) -> String {
        format!("[[policies]]\nid = {id}\nname = \"r{id}\"\naction = {action}\n{body}\n")
    }

    const ACCEPT: &str = "{ type = \"accept\" }";

    /// Match part of every line that carries the verdict of an ACCEPT forward rule with `body`.
    fn matches_of(body: &str) -> Vec<String> {
        let script = render(&rule(
            7,
            ACCEPT,
            &format!("direction = \"forward\"\n{body}"),
        ))
        .unwrap();
        assert_nft_accepts(&script);
        script
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_suffix("counter accept comment \"detona:id=7\"")
            })
            .map(|l| l.trim().to_owned())
            .collect()
    }

    /// Syntax-checks `script` with the real `nft` in a throwaway network namespace, when available.
    fn assert_nft_accepts(script: &str) {
        let sandboxed = |args: &[&str]| {
            let mut cmd = Command::new("unshare");
            cmd.args(["-rn", "nft"]).args(args);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            cmd
        };
        if !sandboxed(&["list", "tables"])
            .status()
            .is_ok_and(|s| s.success())
        {
            eprintln!("skipping nft syntax check: unprivileged namespaces or nft unavailable");
            return;
        }
        let mut child = sandboxed(&["-c", "-f", "-"]).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "nft rejected:\n{}\n{script}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn address_criteria_are_never_widened() {
        assert_eq!(
            matches_of("origin_ip = \"2001:db8::5\""),
            ["ip6 saddr 2001:db8::5/128"]
        );
        assert_eq!(
            matches_of("src_addr = { items = [\"pool\"] }"),
            ["ip saddr { 198.51.100.10/31, 198.51.100.12/32 }"]
        );
        assert_eq!(
            matches_of("dst_addr = { items = [\"mixed\"] }"),
            ["ip daddr { 10.1.0.0/16 }", "ip6 daddr { 2001:db8:1::/48 }"]
        );
        // Inline IP and address list are both required, as in Engine.
        assert_eq!(
            matches_of("origin_ip = \"10.1.0.5\"\nsrc_addr = { items = [\"mixed\"] }"),
            ["ip saddr 10.1.0.5/32 ip saddr { 10.1.0.0/16 }"]
        );
        // Different families on each side can never match.
        assert!(matches_of("origin_ip = \"10.0.0.1\"\ndestination_ip = \"::1\"").is_empty());
        assert_eq!(
            matches_of("origin_ip = \"0.0.0.0/0\""),
            ["meta nfproto ipv4"]
        );
    }

    #[test]
    fn unresolved_addresses_match_nothing_and_cannot_be_negated() {
        assert!(matches_of("src_addr = { items = [\"partner\"] }").is_empty());
        for item in ["partner", "half_known"] {
            let body = format!("src_addr = {{ items = [\"{item}\"], invert = true }}");
            let err = render(&rule(7, ACCEPT, &body)).unwrap_err();
            assert!(
                matches!(&err, BackendError::Unsupported(m) if m.contains("policy 7") && m.contains(item)),
                "{err}"
            );
        }
    }

    #[test]
    fn negated_addresses_keep_the_other_family() {
        assert_eq!(
            matches_of("src_addr = { items = [\"10.0.0.0/8\"], invert = true }"),
            ["ip saddr != { 10.0.0.0/8 }", "meta nfproto ipv6"]
        );
    }

    #[test]
    fn transport_criteria_are_never_widened() {
        assert_eq!(
            matches_of("destination_port = { start = 443, end = 443 }"),
            ["tcp dport 443", "udp dport 443"]
        );
        assert_eq!(
            matches_of("services = { items = [\"web\", \"from_low\", \"ping\", \"gre\"] }"),
            [
                "tcp dport { 80, 443 }",
                "udp sport 1-1023",
                "icmp type { 8 }",
                "meta l4proto 47"
            ]
        );
        // Inline ports narrow the service list instead of being ignored.
        assert_eq!(
            matches_of(
                "destination_port = { start = 400, end = 500 }\nservices = { items = [\"web\", \"ping\"] }"
            ),
            ["tcp dport 443"]
        );
        assert!(matches!(
            render(&rule(7, ACCEPT, "services = { items = [\"gre_port\"] }")),
            Err(BackendError::Unsupported(_))
        ));
    }

    #[test]
    fn negated_services_return_before_the_verdict() {
        let script = render(&rule(
            7,
            ACCEPT,
            "src_zone = \"LAN\"\ndst_zone = \"WAN\"\nservices = { items = [\"web\", \"ping\"], invert = true }",
        ))
        .unwrap();
        assert_nft_accepts(&script);
        let chain = script.split("chain policy_7 {").nth(1).unwrap();
        let body: Vec<&str> = chain
            .lines()
            .map(str::trim)
            .take_while(|l| *l != "}")
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            body,
            [
                "tcp dport { 80, 443 } return",
                "icmp type { 8 } return",
                "counter accept comment \"detona:id=7\"",
            ]
        );
        assert!(script.contains("iifname @zone_LAN oifname @zone_WAN jump policy_7"));
    }

    #[test]
    fn schedules_are_enforced_in_utc_and_split_at_midnight() {
        assert_eq!(
            matches_of("schedule = \"work\""),
            ["meta day { \"Monday\", \"Tuesday\" } meta hour 28800-66600"]
        );
        assert_eq!(
            matches_of("schedule = \"night\""),
            [
                "meta day { \"Saturday\" } meta hour 79200-86399",
                "meta day { \"Sunday\" } meta hour 0-21600",
            ]
        );
    }

    #[test]
    fn tcp_reset_on_any_protocol_still_blocks_non_tcp() {
        let action = "{ type = \"reject\", mode = \"tcp_reset\" }";
        let script = render(&rule(
            7,
            action,
            "direction = \"forward\"\nsrc_zone = \"WAN\"",
        ))
        .unwrap();
        assert_nft_accepts(&script);
        assert!(
            script.contains("iifname @zone_WAN meta l4proto tcp counter reject with tcp reset")
        );
        assert!(script.contains("iifname @zone_WAN counter reject with icmpx port-unreachable"));
    }

    fn chain<'a>(script: &'a str, name: &str) -> &'a str {
        let start = script.find(&format!("chain {name} {{")).unwrap();
        &script[start..start + script[start..].find("\n    }").unwrap()]
    }

    #[test]
    fn direction_and_floating_follow_the_engine_order() {
        let script = render(
            &[
                rule(1, ACCEPT, "protocol = \"tcp\""),
                rule(2, ACCEPT, "direction = \"input\""),
                rule(
                    3,
                    "{ type = \"drop\" }",
                    "floating = true\ndirection = \"forward\"",
                ),
                rule(4, ACCEPT, "dst_zone = \"WAN\""),
            ]
            .concat(),
        )
        .unwrap();
        assert_nft_accepts(&script);
        let ids = |name: &str| -> Vec<u32> {
            chain(&script, name)
                .split("detona:id=")
                .skip(1)
                .map(|s| s.split('"').next().unwrap().parse().unwrap())
                .collect()
        };
        assert_eq!(ids("input"), [1, 2]);
        assert_eq!(ids("forward"), [3, 1, 4]);
        assert_eq!(ids("output"), [1, 4]);
        let forward = chain(&script, "forward");
        assert!(forward.find("detona:id=3") < forward.find("ct state established"));
        assert!(forward.find("ct state established") < forward.find("detona:id=1"));
    }

    #[test]
    fn shipped_examples_compile_and_ambiguous_zone_names_are_rejected() {
        for raw in [
            include_str!("../../../configs/detona.edge.example.toml"),
            include_str!("../../../configs/detona.example.toml"),
        ] {
            let cfg = FirewallConfig::from_toml_str(raw).unwrap();
            assert_nft_accepts(&NftablesCompiler::render(&cfg).unwrap());
        }
        let cfg = FirewallConfig::from_toml_str(
            "schema_version = 1\nzones = [{ name = \"LAN A\" }, { name = \"LAN_A\" }]",
        )
        .unwrap();
        assert!(matches!(
            NftablesCompiler::render(&cfg),
            Err(BackendError::Unsupported(_))
        ));
    }
}
