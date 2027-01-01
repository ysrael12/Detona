//! Atomic `nftables` compiler and backend isolated inside `table inet detona` (Spec 06 / ADR-0002).

use crate::nft_edge::{
    FAMILIES, SET_SIZE, WAN_CHAIN, wan_lines, write_dos, write_qos, write_routing,
};
use crate::nft_policy::{LoweredPolicy, verdict_lines};
use crate::sysctl::Sysctls;
use crate::{ApplyReport, BackendError, CounterSnapshot, EnforcementBackend};
use detona_core::{
    Action, CompiledObjects, Direction, FirewallConfig, GatewayHealth, NatRule, OpenVpnProtocol,
    Protocol, RoutingConfig, RpfMode, TunnelRole, UiBindPolicy, WanSelection, ZoneName,
};
use ipnet::IpNet;
use std::collections::HashMap;
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::Instant;

const TABLE_NAME: &str = "detona";
/// Group receiving every logged packet. The prefix carries the reason and the verdict.
pub const NFLOG_GROUP: u16 = 10;
const ESTABLISHED: &str =
    "ct state established,related counter accept comment \"detona:established\"";

/// Neighbor discovery, without which IPv6 does not work at all. Routers never forward a hop limit
/// of 255, so only hosts on the same link can send these.
const NEIGHBOR_DISCOVERY: &str = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept comment \"detona:ndp\"";

/// Named sets filled at runtime. [`NftablesBackend::apply`] carries their contents over.
pub const DYNAMIC_SETS: [&str; 6] = [
    "threat_v4",
    "threat_v6",
    "threat_out_v4",
    "threat_out_v6",
    "autobanned_v4",
    "autobanned_v6",
];

const BOGONS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const BOGONS_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "2001:db8::/32",
];

/// Pure deterministic compiler turning a validated [`FirewallConfig`] into an atomic `nftables` script.
///
/// Invariant (ADR-0002): NEVER emits global `flush ruleset`; operates exclusively inside `table inet detona`.
pub struct NftablesCompiler;

impl NftablesCompiler {
    /// Renders an atomic `nftables` transaction script for `table inet detona`.
    ///
    /// # Errors
    /// Returns [`BackendError::Config`] if `config` fails semantic validation, or
    /// [`BackendError::Unsupported`] if a rule has no faithful `nft` translation.
    pub fn render(config: &FirewallConfig) -> Result<String, BackendError> {
        // Gateways are presumed healthy until a probe says otherwise.
        let all_up = config.routing.select(|_| GatewayHealth::Up { rtt_ms: 0.0 });
        Self::render_with(config, &all_up)
    }

    fn render_with(config: &FirewallConfig, wan: &WanSelection) -> Result<String, BackendError> {
        config.validate()?;
        let (objects, _, _) = CompiledObjects::compile(&config.objects);
        reject_zone_set_collisions(config)?;
        let policies = LoweredPolicy::lower_all(config, &objects)?;

        let mut out = String::with_capacity(4096);
        writeln!(
            out,
            "# Generated atomically by Detona Edge Firewall (ADR-0002)"
        )
        .ok();
        writeln!(out, "# Isolated table: `table inet {TABLE_NAME}`").ok();
        writeln!(out, "add table inet {TABLE_NAME}").ok();
        writeln!(out, "delete table inet {TABLE_NAME}").ok();
        writeln!(out, "table inet {TABLE_NAME} {{").ok();

        // 1. Named sets for Security Zones (interface name lookup O(1))
        for zone in &config.zones {
            let set_name = zone_set_name(&zone.name);
            writeln!(out, "    set {set_name} {{").ok();
            writeln!(out, "        type ifname").ok();
            if !zone.members.is_empty() {
                let elems = zone
                    .members
                    .iter()
                    .map(|m| format!("\"{m}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(out, "        elements = {{ {elems} }}").ok();
            }
            writeln!(out, "    }}").ok();
        }

        // 2. Dynamic sets prepared for Threat Feeds & Auto-Ban
        writeln!(
            out,
            "    set threat_v4 {{ type ipv4_addr; flags interval; }}"
        )
        .ok();
        writeln!(
            out,
            "    set threat_v6 {{ type ipv6_addr; flags interval; }}"
        )
        .ok();
        writeln!(
            out,
            "    set threat_out_v4 {{ type ipv4_addr; flags interval; }}"
        )
        .ok();
        writeln!(
            out,
            "    set threat_out_v6 {{ type ipv6_addr; flags interval; }}"
        )
        .ok();
        writeln!(
            out,
            "    set autobanned_v4 {{ type ipv4_addr; flags timeout; }}"
        )
        .ok();
        writeln!(
            out,
            "    set autobanned_v6 {{ type ipv6_addr; flags timeout; }}"
        )
        .ok();

        // 3. Bogon sets if any zone enables block_bogons
        let bogon_zones: Vec<&ZoneName> = config
            .zones
            .iter()
            .filter(|z| z.block_bogons)
            .map(|z| &z.name)
            .collect();
        if !bogon_zones.is_empty() {
            writeln!(
                out,
                "    set bogons_v4 {{ type ipv4_addr; flags interval; elements = {{ {} }} }}",
                BOGONS_V4.join(", ")
            )
            .ok();
            writeln!(
                out,
                "    set bogons_v6 {{ type ipv6_addr; flags interval; elements = {{ {} }} }}",
                BOGONS_V6.join(", ")
            )
            .ok();
        }

        if config.conntrack.enabled {
            for (_, kind, family) in FAMILIES {
                writeln!(
                    out,
                    "    set ct_src_{family} {{ type {kind}; size {SET_SIZE}; flags dynamic; }}"
                )
                .ok();
            }
        }

        for policy in &policies {
            policy.write_chain(&mut out);
        }

        // 4. chain prerouting_raw (Threat feeds, Auto-Ban, Bogons, TCP scrubbing)
        writeln!(out, "    chain prerouting_raw {{").ok();
        writeln!(
            out,
            "        type filter hook prerouting priority raw; policy accept;"
        )
        .ok();
        writeln!(out, "        ip saddr @autobanned_v4 counter drop").ok();
        writeln!(out, "        ip6 saddr @autobanned_v6 counter drop").ok();
        for (matcher, set) in [
            ("ip saddr", "threat_v4"),
            ("ip6 saddr", "threat_v6"),
            ("ip daddr", "threat_out_v4"),
            ("ip6 daddr", "threat_out_v6"),
        ] {
            writeln!(
                out,
                "        {matcher} @{set} counter{} drop",
                log_clause("threat", Action::Drop)
            )
            .ok();
        }
        // Link-local sources are bogons, yet neighbor discovery depends on them.
        writeln!(out, "        {NEIGHBOR_DISCOVERY}").ok();
        let log = drop_log(config, "bogon");
        for z in &bogon_zones {
            let set_name = zone_set_name(z);
            writeln!(
                out,
                "        iifname @{set_name} ip saddr @bogons_v4 counter{log} drop"
            )
            .ok();
            writeln!(
                out,
                "        iifname @{set_name} ip6 saddr @bogons_v6 counter{log} drop"
            )
            .ok();
        }
        let log = drop_log(config, "rpf");
        for zone in &config.zones {
            let route = match zone.rpf_mode {
                RpfMode::Disabled => continue,
                RpfMode::Strict => "fib saddr . iif oif missing",
                RpfMode::Loose => "fib saddr oif missing",
            };
            let zset = zone_set_name(&zone.name);
            writeln!(
                out,
                "        iifname @{zset} {route} counter{log} drop comment \"detona:rpf={zset}\""
            )
            .ok();
        }
        if config.system.drop_anomalies {
            let log = drop_log(config, "anomaly");
            writeln!(out, "        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter{log} drop comment \"detona:anomaly=null\"").ok();
            writeln!(out, "        tcp flags & (fin|psh|urg) == fin|psh|urg counter{log} drop comment \"detona:anomaly=xmas\"").ok();
            writeln!(out, "        tcp flags & (syn|fin) == syn|fin counter{log} drop comment \"detona:anomaly=synfin\"").ok();
            writeln!(out, "        tcp flags & (syn|rst) == syn|rst counter{log} drop comment \"detona:anomaly=synrst\"").ok();
        }
        writeln!(out, "    }}").ok();

        write_dos(&mut out, config);
        write_routing(&mut out, &config.routing, wan);
        write_qos(&mut out, &config.qos);

        // 5. chain prerouting_nat (DNAT / Port Forwarding / 1:1 / Hairpin)
        writeln!(out, "    chain prerouting_nat {{").ok();
        writeln!(
            out,
            "        type nat hook prerouting priority dstnat; policy accept;"
        )
        .ok();
        for nat in config.nat.iter().filter(|n| n.is_enabled()) {
            render_prerouting_nat(&mut out, nat);
        }
        writeln!(out, "    }}").ok();

        // 6. chain input (Anti-Lockout, WireGuard, Web UI over VPN_MGMT, Conntrack, Input policies)
        let default_policy = nft_chain_policy(config.defaults.action);
        writeln!(out, "    chain input {{").ok();
        writeln!(
            out,
            "        type filter hook input priority filter; policy {default_policy};"
        )
        .ok();
        writeln!(out, "        iifname \"lo\" accept").ok();

        // Anti-Lockout rules for zones with allow_mgmt_input = true (ADR-0005 / ADR-0007)
        for zone in config.zones.iter().filter(|z| z.allow_mgmt_input) {
            let zset = zone_set_name(&zone.name);
            for port in &config.system.anti_lockout_ports {
                writeln!(
                    out,
                    "        iifname @{zset} tcp dport {port} counter accept comment \"detona:anti_lockout\""
                )
                .ok();
            }
        }

        writeln!(out, "        {NEIGHBOR_DISCOVERY}").ok();

        // Spec 05 order: anti-lockout, floating rules, conntrack, then ordered policies
        write_policies(&mut out, &policies, Direction::Input, true);
        write_conntrack(&mut out, config);

        // Automatic WireGuard management tunnel ingress & Web UI access over VPN_MGMT (ADR-0007)
        for tunnel in &config.vpn.wireguard {
            writeln!(
                out,
                "        udp dport {} counter accept comment \"detona:wg={}\"",
                tunnel.listen_port, tunnel.iface
            )
            .ok();
            if config.web_ui.enabled && tunnel.role == TunnelRole::Management {
                let zset = zone_set_name(&tunnel.zone);
                writeln!(
                    out,
                    "        iifname @{zset} tcp dport {} counter accept comment \"detona:web_ui\"",
                    config.web_ui.port
                )
                .ok();
            }
        }
        if config.web_ui.enabled && config.web_ui.bind_policy == UiBindPolicy::VpnAndMgmt {
            for zone in config.zones.iter().filter(|z| z.allow_mgmt_input) {
                let zset = zone_set_name(&zone.name);
                writeln!(
                    out,
                    "        iifname @{zset} tcp dport {} counter accept comment \"detona:web_ui_mgmt\"",
                    config.web_ui.port
                )
                .ok();
            }
        }

        for tunnel in &config.vpn.openvpn {
            let proto = match tunnel.protocol {
                OpenVpnProtocol::Udp => "udp",
                OpenVpnProtocol::Tcp => "tcp",
            };
            writeln!(
                out,
                "        {proto} dport {} counter accept comment \"detona:openvpn={}\"",
                tunnel.listen_port, tunnel.name
            )
            .ok();
        }

        // Automatic IPsec Site-to-Site (WAN-to-WAN) ingress: IKE (UDP/500), NAT-T (UDP/4500), ESP (proto 50)
        for ipsec in config.vpn.ipsec.iter().filter(|t| t.enabled) {
            let mut wan_ifaces = vec![ipsec.local_wan_iface.as_str()];
            if let Some(backup) = ipsec.backup_wan_iface.as_deref() {
                wan_ifaces.push(backup);
            }
            let remote_match = ipsec
                .remote_gateway
                .parse::<IpAddr>()
                .map(|ip| format!("{} saddr {ip} ", ip_keyword(ip)))
                .unwrap_or_default();
            let udp_ports = if ipsec.nat_traversal {
                "{ 500, 4500 }"
            } else {
                "500"
            };
            for wan in wan_ifaces {
                writeln!(
                    out,
                    "        iifname \"{wan}\" {remote_match}udp dport {udp_ports} counter accept comment \"detona:ipsec_ike={}\"",
                    ipsec.name
                )
                .ok();
                writeln!(
                    out,
                    "        iifname \"{wan}\" {remote_match}meta l4proto esp counter accept comment \"detona:ipsec_esp={}\"",
                    ipsec.name
                )
                .ok();
            }
        }

        write_policies(&mut out, &policies, Direction::Input, false);
        write_default_action(&mut out, config, "input");
        writeln!(out, "    }}").ok();

        // 7. chain forward (Conntrack, IPsec MSS Clamping, Floating, Auto PortForward filter, Zone-to-Zone, Intra-zone)
        writeln!(out, "    chain forward {{").ok();
        writeln!(
            out,
            "        type filter hook forward priority filter; policy {default_policy};"
        )
        .ok();
        write_policies(&mut out, &policies, Direction::Forward, true);
        write_conntrack(&mut out, config);
        // Automatic TCP MSS Clamping for IPsec Site-to-Site tunnels to prevent fragmentation across WANs
        for ipsec in config
            .vpn
            .ipsec
            .iter()
            .filter(|t| t.enabled && t.mss_clamping)
        {
            let zset = zone_set_name(&ipsec.zone);
            writeln!(
                out,
                "        oifname @{zset} tcp flags syn tcp option maxseg size set rt mtu comment \"detona:ipsec_mss={}\"",
                ipsec.name
            )
            .ok();
        }

        // Auto-associated filter rules for PortForward (post-DNAT internal_ip:internal_port!)
        for nat in config.nat.iter().filter(|n| n.is_enabled()) {
            if let NatRule::PortForward {
                id,
                in_zone,
                protocol,
                external_ports,
                internal_ip,
                internal_port,
                auto_filter_rule: true,
                ..
            } = nat
            {
                let zset = zone_set_name(in_zone);
                let ip_kw = ip_keyword(*internal_ip);
                let proto_kw = nft_proto(*protocol);
                let dst_port_expr = match internal_port {
                    Some(p) => p.to_string(),
                    None if external_ports.start() == external_ports.end() => {
                        external_ports.start().to_string()
                    }
                    None => format!("{}-{}", external_ports.start(), external_ports.end()),
                };
                writeln!(
                    out,
                    "        iifname @{zset} {ip_kw} daddr {internal_ip} {proto_kw} dport {dst_port_expr} counter accept comment \"detona:nat_auto={id}\""
                )
                .ok();
            }
        }

        write_policies(&mut out, &policies, Direction::Forward, false);

        for zone in &config.zones {
            let zset = zone_set_name(&zone.name);
            let scope = [format!("iifname @{zset}"), format!("oifname @{zset}")];
            let comment = format!("detona:intra_{zset}");
            let action = zone.intra_zone_action;
            let log = if config.defaults.log_default_deny && action != Action::Accept {
                log_clause("intra_zone", action)
            } else {
                String::new()
            };
            for line in verdict_lines(&scope, None, action, &log, &comment) {
                writeln!(out, "        {line}").ok();
            }
        }

        write_default_action(&mut out, config, "forward");
        writeln!(out, "    }}").ok();

        // 8. chain output
        writeln!(out, "    chain output {{").ok();
        writeln!(
            out,
            "        type filter hook output priority filter; policy accept;"
        )
        .ok();
        writeln!(out, "        oifname \"lo\" accept").ok();
        write_policies(&mut out, &policies, Direction::Output, true);
        if config.conntrack.enabled {
            writeln!(out, "        {ESTABLISHED}").ok();
        }
        write_policies(&mut out, &policies, Direction::Output, false);
        writeln!(out, "    }}").ok();

        // 9. chain postrouting_nat (IPsec NAT Exemption -> Masquerade, SNAT, 1:1 SNAT, Hairpin)
        writeln!(out, "    chain postrouting_nat {{").ok();
        writeln!(
            out,
            "        type nat hook postrouting priority srcnat; policy accept;"
        )
        .ok();
        if config.vpn.ipsec.iter().any(|t| t.enabled) {
            // Crucial edge invariant: never Masquerade/SNAT traffic matching an outbound IPsec SA!
            writeln!(
                out,
                "        rt ipsec exists counter accept comment \"detona:ipsec_nat_exempt\""
            )
            .ok();
        }
        for nat in config.nat.iter().filter(|n| n.is_enabled()) {
            render_postrouting_nat(&mut out, nat);
        }
        writeln!(out, "    }}").ok();

        writeln!(out, "}}").ok();
        Ok(out)
    }
}

/// Emits the lowered policies that apply to `hook`, either the floating ones or the ordered ones.
fn write_policies(
    out: &mut String,
    policies: &[LoweredPolicy<'_>],
    hook: Direction,
    floating: bool,
) {
    for policy in policies
        .iter()
        .filter(|p| p.is_floating() == floating && p.applies_to(hook))
    {
        policy.write_lines(out);
    }
}

/// Emits the stateful fast path and the `[conntrack]` limits on new sessions.
fn write_conntrack(out: &mut String, config: &FirewallConfig) {
    let ct = &config.conntrack;
    if !ct.enabled {
        return;
    }
    writeln!(out, "        {ESTABLISHED}").ok();
    writeln!(
        out,
        "        ct state invalid counter{} drop",
        drop_log(config, "invalid_state")
    )
    .ok();
    if ct.strict_tcp {
        writeln!(out, "        ct state new tcp flags & (fin|syn|rst|ack) != syn counter{} drop comment \"detona:strict_tcp\"", drop_log(config, "strict_tcp")).ok();
    }
    for (ip, _, family) in FAMILIES {
        writeln!(
            out,
            "        ct state new add @ct_src_{family} {{ {ip} saddr ct count over {} }} counter{} drop comment \"detona:max_per_src\"",
            ct.max_sessions_per_src_ip,
            drop_log(config, "max_per_src")
        )
        .ok();
    }
}

/// Renders the `log` statement read back by [`parse_log_prefix`], with a leading space.
pub(crate) fn log_clause(reason: &str, action: Action) -> String {
    let verdict = match action {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject { .. } => "reject",
    };
    format!(" log group {NFLOG_GROUP} prefix \"detona:{reason}:{verdict}\"")
}

/// Splits the prefix of a logged packet into its reason, such as `id=100` or `threat`, and verdict.
#[must_use]
pub fn parse_log_prefix(prefix: &str) -> Option<(&str, &str)> {
    prefix.strip_prefix("detona:")?.rsplit_once(':')
}

/// Like [`log_clause`] for the built-in drops, which follow `defaults.log_default_deny`.
fn drop_log(config: &FirewallConfig, reason: &str) -> String {
    if config.defaults.log_default_deny {
        log_clause(reason, Action::Drop)
    } else {
        String::new()
    }
}

/// Ends a chain with an explicit, counted default verdict, so REJECT defaults are honored too.
fn write_default_action(out: &mut String, config: &FirewallConfig, chain: &str) {
    let action = config.defaults.action;
    let log = if config.defaults.log_default_deny && action != Action::Accept {
        log_clause(&format!("default_{chain}"), action)
    } else {
        String::new()
    };
    for line in verdict_lines(&[], None, action, &log, "detona:default") {
        writeln!(out, "        {line}").ok();
    }
}

/// Two zones sharing one set would silently merge their interfaces.
fn reject_zone_set_collisions(config: &FirewallConfig) -> Result<(), BackendError> {
    let mut seen: HashMap<String, &ZoneName> = HashMap::new();
    for zone in &config.zones {
        if let Some(other) = seen.insert(zone_set_name(&zone.name), &zone.name) {
            return Err(BackendError::Unsupported(format!(
                "zones `{other}` and `{}` map to the same nft set name",
                zone.name
            )));
        }
    }
    Ok(())
}

pub(crate) fn zone_set_name(zone: &ZoneName) -> String {
    let clean: String = zone
        .as_str()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("zone_{clean}")
}

fn ip_keyword(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

fn nft_proto(proto: Protocol) -> &'static str {
    match proto {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Icmpv6 => "icmpv6",
    }
}

fn nft_chain_policy(action: Action) -> &'static str {
    match action {
        Action::Accept => "accept",
        Action::Drop | Action::Reject { .. } => "drop",
    }
}

fn render_prerouting_nat(out: &mut String, nat: &NatRule) {
    match nat {
        NatRule::PortForward {
            id,
            in_zone,
            protocol,
            external_ip,
            external_ports,
            internal_ip,
            internal_port,
            hairpin_nat,
            ..
        } => {
            let zset = zone_set_name(in_zone);
            let ip_kw = ip_keyword(*internal_ip);
            let proto_kw = nft_proto(*protocol);
            let ext_match = external_ip
                .map(|ip| format!("{ip_kw} daddr {ip} "))
                .unwrap_or_default();
            let port_match = if external_ports.start() == external_ports.end() {
                external_ports.start().to_string()
            } else {
                format!("{}-{}", external_ports.start(), external_ports.end())
            };
            let target = match internal_port {
                Some(p) => format!("{internal_ip}:{p}"),
                None => internal_ip.to_string(),
            };
            writeln!(
                out,
                "        iifname @{zset} {ext_match}{proto_kw} dport {port_match} counter dnat {ip_kw} to {target} comment \"detona:nat={id}\""
            )
            .ok();
            if *hairpin_nat && let Some(ext_ip) = external_ip {
                writeln!(
                    out,
                    "        {ip_kw} daddr {ext_ip} {proto_kw} dport {port_match} counter dnat {ip_kw} to {target} comment \"detona:nat_hairpin={id}\""
                )
                .ok();
            }
        }
        NatRule::OneToOne {
            id,
            wan_zone,
            external_ip,
            internal_ip,
            ..
        } => {
            let zset = zone_set_name(wan_zone);
            let ip_kw = ip_keyword(*internal_ip);
            writeln!(
                out,
                "        iifname @{zset} {ip_kw} daddr {external_ip} counter dnat {ip_kw} to {internal_ip} comment \"detona:nat={id}\""
            )
            .ok();
        }
        NatRule::Masquerade { .. } | NatRule::Snat { .. } => {}
    }
}

fn render_postrouting_nat(out: &mut String, nat: &NatRule) {
    match nat {
        NatRule::Masquerade {
            id,
            out_zone,
            src_cidr,
            ..
        } => {
            let zset = zone_set_name(out_zone);
            let ip_kw = if matches!(src_cidr.net(), IpNet::V4(_)) {
                "ip"
            } else {
                "ip6"
            };
            writeln!(
                out,
                "        oifname @{zset} {ip_kw} saddr {} counter masquerade comment \"detona:nat={id}\"",
                src_cidr.net()
            )
            .ok();
        }
        NatRule::Snat {
            id,
            out_zone,
            src_cidr,
            pool_start,
            pool_end,
            ..
        } => {
            let zset = zone_set_name(out_zone);
            let ip_kw = ip_keyword(*pool_start);
            let target = match pool_end {
                Some(end) => format!("{pool_start}-{end}"),
                None => pool_start.to_string(),
            };
            writeln!(
                out,
                "        oifname @{zset} {ip_kw} saddr {} counter snat {ip_kw} to {target} comment \"detona:nat={id}\"",
                src_cidr.net()
            )
            .ok();
        }
        NatRule::OneToOne {
            id,
            wan_zone,
            external_ip,
            internal_ip,
            ..
        } => {
            let zset = zone_set_name(wan_zone);
            let ip_kw = ip_keyword(*external_ip);
            writeln!(
                out,
                "        oifname @{zset} {ip_kw} saddr {internal_ip} counter snat {ip_kw} to {external_ip} comment \"detona:nat={id}\""
            )
            .ok();
        }
        NatRule::PortForward {
            id,
            internal_ip,
            internal_port,
            protocol,
            hairpin_nat: true,
            ..
        } => {
            let ip_kw = ip_keyword(*internal_ip);
            let proto_kw = nft_proto(*protocol);
            let port_clause = internal_port
                .map(|p| format!(" {proto_kw} dport {p}"))
                .unwrap_or_default();
            writeln!(
                out,
                "        {ip_kw} daddr {internal_ip}{port_clause} ct status dnat counter masquerade comment \"detona:nat_hairpin={id}\""
            )
            .ok();
        }
        NatRule::PortForward { .. } => {}
    }
}

/// Real Linux kernel enforcement backend powered by atomic `nft` transactions on `table inet detona`.
pub struct NftablesBackend {
    nft_binary: String,
    /// Last gateway selection, valid only for the routing section it was computed from.
    wan: Option<(RoutingConfig, WanSelection)>,
    sysctls: Sysctls,
}

impl Default for NftablesBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NftablesBackend {
    /// Creates an [`NftablesBackend`] locating `nft` (preferring `/usr/sbin/nft` if present).
    #[must_use]
    pub fn new() -> Self {
        let nft_binary = if std::path::Path::new("/usr/sbin/nft").exists() {
            "/usr/sbin/nft".to_owned()
        } else {
            "nft".to_owned()
        };
        Self {
            nft_binary,
            wan: None,
            sysctls: Sysctls::default(),
        }
    }

    /// Lists `table inet detona` as JSON, or returns `None` when it is not loaded.
    ///
    /// Blocklists can hold hundreds of thousands of entries, so they are only listed on request.
    fn list_table(&self, with_elements: bool) -> Result<Option<serde_json::Value>, BackendError> {
        let tables = parse_json(&self.run_nft_stdin(&["-j", "list", "tables", "inet"], "")?)?;
        let loaded = nft_objects(&tables, "table")
            .any(|t| t.get("name").and_then(serde_json::Value::as_str) == Some(TABLE_NAME));
        if !loaded {
            return Ok(None);
        }
        let flags = if with_elements { "-j" } else { "-jt" };
        parse_json(&self.run_nft_stdin(&[flags, "list", "table", "inet", TABLE_NAME], "")?)
            .map(Some)
    }

    fn run_nft_stdin(&self, args: &[&str], script: &str) -> Result<String, BackendError> {
        let mut child = Command::new(&self.nft_binary)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BackendError::CommandFailed {
                cmd: format!("{} {}", self.nft_binary, args.join(" ")),
                detail: e.to_string(),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| BackendError::CommandFailed {
                    cmd: format!("{} {}", self.nft_binary, args.join(" ")),
                    detail: e.to_string(),
                })?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| BackendError::CommandFailed {
                cmd: format!("{} {}", self.nft_binary, args.join(" ")),
                detail: e.to_string(),
            })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                cmd: format!("{} {}", self.nft_binary, args.join(" ")),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl EnforcementBackend for NftablesBackend {
    fn name(&self) -> &'static str {
        "nftables"
    }

    fn dry_run_check(&self, config: &FirewallConfig) -> Result<Vec<String>, BackendError> {
        let report = config.validate_with_warnings()?;
        let script = NftablesCompiler::render(config)?;
        self.run_nft_stdin(&["-c", "-f", "-"], &script)?;
        Ok(report.warnings)
    }

    fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError> {
        let started = Instant::now();
        let mut report = config.validate_with_warnings()?;
        let mut script = match &self.wan {
            Some((routing, wan)) if *routing == config.routing => {
                NftablesCompiler::render_with(config, wan)?
            }
            _ => NftablesCompiler::render(config)?,
        };
        // The script recreates the table, so blocklists and bans must return in the same transaction.
        if let Some(table) = self.list_table(true)? {
            script.push_str(&restore_dynamic_sets(&table));
        }
        self.run_nft_stdin(&["-f", "-"], &script)?;
        // After the rules, so nothing is ever forwarded unfiltered.
        report.warnings.extend(self.sysctls.apply(config));

        Ok(ApplyReport {
            backend: self.name().to_owned(),
            rules_installed: config.policies.iter().filter(|r| r.enabled).count(),
            sets_updated: config.zones.len() + DYNAMIC_SETS.len(),
            nat_rules_installed: config.nat.iter().filter(|n| n.is_enabled()).count(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
            warnings: report.warnings,
        })
    }

    fn read_counters(&self) -> Result<Option<CounterSnapshot>, BackendError> {
        let Some(table) = self.list_table(false)? else {
            return Ok(None);
        };
        let mut counters = collect_counters(&table);
        for set in ["autobanned_v4", "autobanned_v6"] {
            let args = ["-j", "list", "set", "inet", TABLE_NAME, set];
            let listing = parse_json(&self.run_nft_stdin(&args, "")?)?;
            counters.banned.extend(
                nft_objects(&listing, "set")
                    .filter_map(|s| s.get("elem")?.as_array())
                    .flatten()
                    .filter_map(element_text)
                    .filter_map(|text| text.split(' ').next()?.parse::<IpAddr>().ok()),
            );
        }
        Ok(Some(counters))
    }

    fn sync_wan(
        &mut self,
        routing: &RoutingConfig,
        selection: &WanSelection,
    ) -> Result<(), BackendError> {
        let mut script = format!("flush chain inet {TABLE_NAME} {WAN_CHAIN}\n");
        for line in wan_lines(routing, selection) {
            writeln!(script, "add rule inet {TABLE_NAME} {WAN_CHAIN} {line}").ok();
        }
        self.run_nft_stdin(&["-f", "-"], &script)?;
        self.wan = Some((routing.clone(), selection.clone()));
        Ok(())
    }

    fn unban(&mut self, ip: IpAddr) -> Result<bool, BackendError> {
        let banned = self
            .read_counters()?
            .is_some_and(|c| c.banned.contains(&ip));
        if banned {
            let set = if ip.is_ipv4() {
                "autobanned_v4"
            } else {
                "autobanned_v6"
            };
            let script = format!("delete element inet {TABLE_NAME} {set} {{ {ip} }}\n");
            self.run_nft_stdin(&["-f", "-"], &script)?;
        }
        Ok(banned)
    }

    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<(), BackendError> {
        if !DYNAMIC_SETS.contains(&set_name) {
            return Err(BackendError::Unsupported(format!(
                "`{set_name}` is not a dynamic set"
            )));
        }
        let mut script = format!("flush set inet {TABLE_NAME} {set_name}\n");
        let elems: Vec<String> = IpNet::aggregate(&entries.to_vec())
            .iter()
            .map(ToString::to_string)
            .collect();
        script.push_str(&add_elements(set_name, &elems));
        self.run_nft_stdin(&["-f", "-"], &script)?;
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        // Before the rules go away, for the same reason as in `apply`.
        for warning in self.sysctls.restore() {
            eprintln!("detona: {warning}");
        }
        let script = format!("add table inet {TABLE_NAME}\ndelete table inet {TABLE_NAME}\n");
        self.run_nft_stdin(&["-f", "-"], &script)?;
        Ok(())
    }
}

fn parse_json(raw: &str) -> Result<serde_json::Value, BackendError> {
    serde_json::from_str(raw).map_err(|e| BackendError::ParseOutput(e.to_string()))
}

/// Iterates over the objects of one `kind` (`table`, `set`, `rule`) in `nft -j` output.
fn nft_objects<'a>(
    listing: &'a serde_json::Value,
    kind: &'a str,
) -> impl Iterator<Item = &'a serde_json::Value> {
    listing
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |item| item.get(kind))
}

fn add_elements(set_name: &str, elems: &[String]) -> String {
    if elems.is_empty() {
        return String::new();
    }
    format!(
        "add element inet {TABLE_NAME} {set_name} {{ {} }}\n",
        elems.join(", ")
    )
}

/// Renders `add element` statements for every dynamic set found in a table listing.
fn restore_dynamic_sets(table: &serde_json::Value) -> String {
    nft_objects(table, "set")
        .filter_map(|set| {
            let name = set.get("name")?.as_str()?;
            if !DYNAMIC_SETS.contains(&name) {
                return None;
            }
            let elems: Vec<String> = set
                .get("elem")?
                .as_array()?
                .iter()
                .filter_map(element_text)
                .collect();
            Some(add_elements(name, &elems))
        })
        .collect()
}

/// Converts one JSON set element back to `nft` syntax, keeping only the remaining ban time.
fn element_text(elem: &serde_json::Value) -> Option<String> {
    if let Some(addr) = elem.as_str() {
        return Some(addr.to_owned());
    }
    if let Some(prefix) = elem.get("prefix") {
        let addr = prefix.get("addr")?.as_str()?;
        return Some(format!("{addr}/{}", prefix.get("len")?.as_u64()?));
    }
    if let Some(range) = elem.get("range").and_then(serde_json::Value::as_array) {
        return Some(format!(
            "{}-{}",
            range.first()?.as_str()?,
            range.get(1)?.as_str()?
        ));
    }
    let inner = elem.get("elem")?;
    let value = element_text(inner.get("val")?)?;
    match inner.get("expires").and_then(serde_json::Value::as_u64) {
        Some(0) => None,
        Some(secs) => Some(format!("{value} timeout {secs}s")),
        None => Some(value),
    }
}

/// Totals `counter` statements per policy rule and per verdict.
fn collect_counters(table: &serde_json::Value) -> CounterSnapshot {
    let mut out = CounterSnapshot::default();
    for rule in nft_objects(table, "rule") {
        let text = |key: &str| {
            rule.get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
        };
        let Some(exprs) = rule.get("expr").and_then(serde_json::Value::as_array) else {
            continue;
        };
        let Some(counter) = exprs.iter().find_map(|e| e.get("counter")) else {
            continue;
        };
        let value = |key: &str| {
            counter
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let (packets, bytes) = (value("packets"), value("bytes"));

        if let Some(id) = text("comment")
            .strip_prefix("detona:id=")
            .and_then(|id| id.parse::<u32>().ok())
        {
            let entry = out.rules.entry(id).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(packets);
            entry.1 = entry.1.saturating_add(bytes);
        }
        // NAT chains see a connection the filter chains already counted.
        if text("chain").ends_with("_nat") {
            continue;
        }
        let has = |verdict: &str| exprs.iter().any(|e| e.get(verdict).is_some());
        let total = if has("accept") {
            &mut out.accepted
        } else if has("drop") {
            &mut out.dropped
        } else if has("reject") {
            &mut out.rejected
        } else {
            continue;
        };
        *total = total.saturating_add(packets);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_renders_isolated_table_nat_and_wireguard_without_global_flush() {
        let raw = r#"
schema_version = 1

[system]
enable_ipv4_forwarding = true
drop_anomalies = true
anti_lockout_ports = [22]

[web_ui]
enabled = true
port = 8443
bind_policy = "vpn_only"

[[zones]]
name = "WAN"
members = ["eth0"]
block_bogons = true

[[zones]]
name = "LAN"
members = ["eth1"]
intra_zone_action = { type = "accept" }

[[zones]]
name = "DMZ"
members = ["eth2"]

[[zones]]
name = "VPN_MGMT"
members = ["wg-mgmt"]
allow_mgmt_input = true

[[vpn.wireguard]]
iface = "wg-mgmt"
role = "management"
zone = "VPN_MGMT"
listen_port = 51820
address = "10.250.0.1/24"
external_endpoint = "203.0.113.10:51820"
private_key_path = "/var/lib/detona/secrets/wg-mgmt.key"

[[nat]]
id = 1
type = "masquerade"
name = "LAN outbound"
out_zone = "WAN"
src_cidr = "192.168.10.0/24"

[[nat]]
id = 2
type = "port_forward"
name = "DMZ HTTPS"
in_zone = "WAN"
protocol = "tcp"
external_ip = "203.0.113.10"
external_ports = { start = 443, end = 443 }
internal_ip = "10.20.0.10"
internal_port = 8443
auto_filter_rule = true
hairpin_nat = true

[[policies]]
id = 100
name = "LAN to WAN"
direction = "forward"
src_zone = "LAN"
dst_zone = "WAN"
action = { type = "accept" }
log = true
"#;
        let cfg = FirewallConfig::from_toml_str(raw).unwrap();
        let script = NftablesCompiler::render(&cfg).unwrap();

        // ADR-0002: NEVER global flush ruleset
        assert!(
            !script
                .lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains("flush ruleset"))
        );
        assert!(script.contains("table inet detona {"));
        assert!(script.contains("set zone_WAN {"));
        assert!(script.contains("set bogons_v4 {"));
        // Link-local neighbor discovery must be accepted before its sources are dropped as bogons
        assert!(script.find("detona:ndp") < script.find("ip6 saddr @bogons_v6"));
        // NAT rules (prerouting DNAT + Hairpin + postrouting Masquerade + auto filter)
        assert!(script.contains("dnat ip to 10.20.0.10:8443"));
        assert!(script.contains("comment \"detona:nat_hairpin=2\""));
        assert!(script.contains("oifname @zone_WAN ip saddr 192.168.10.0/24 counter masquerade"));
        assert!(script.contains(
            "ip daddr 10.20.0.10 tcp dport 8443 counter accept comment \"detona:nat_auto=2\""
        ));
        // ADR-0007: WireGuard UDP + Web UI restricted to VPN_MGMT
        assert!(script.contains("udp dport 51820 counter accept comment \"detona:wg=wg-mgmt\""));
        assert!(script.contains(
            "iifname @zone_VPN_MGMT tcp dport 8443 counter accept comment \"detona:web_ui\""
        ));
        // Policy counter + NFLOG group 10
        assert!(script.contains(
            "log group 10 prefix \"detona:id=100:accept\" accept comment \"detona:id=100\""
        ));
    }

    #[test]
    fn compiler_renders_ipsec_ike_esp_nat_exemption_and_mss_clamping() {
        let edge = include_str!("../../../configs/detona.edge.example.toml");
        let cfg = FirewallConfig::from_toml_str(edge).unwrap();
        let script = NftablesCompiler::render(&cfg).unwrap();

        // Primary + backup WAN allow IKE (500), NAT-T (4500), and ESP from remote gateway
        assert!(script.contains(
            "iifname \"eth0\" ip saddr 198.51.100.25 udp dport { 500, 4500 } counter accept comment \"detona:ipsec_ike=matriz-filial-sp\""
        ));
        assert!(script.contains(
            "iifname \"eth1\" ip saddr 198.51.100.25 meta l4proto esp counter accept comment \"detona:ipsec_esp=matriz-filial-sp\""
        ));
        // NAT exemption before Masquerade
        assert!(
            script.contains("rt ipsec exists counter accept comment \"detona:ipsec_nat_exempt\"")
        );
        // MSS clamping on VPN_S2S zone
        assert!(script.contains(
            "oifname @zone_VPN_S2S tcp flags syn tcp option maxseg size set rt mtu comment \"detona:ipsec_mss=matriz-filial-sp\""
        ));
    }

    #[test]
    fn totals_counters_per_rule_and_per_verdict() {
        let rule = |chain: &str, comment: &str, packets: u64, verdict: &str| {
            serde_json::json!({ "rule": {
                "chain": chain,
                "comment": comment,
                "expr": [{ "counter": { "packets": packets, "bytes": packets * 10 } }, { verdict: null }]
            }})
        };
        let listing = serde_json::json!({ "nftables": [
            rule("forward", "detona:id=100", 42, "accept"),
            rule("forward", "detona:id=100", 8, "accept"),
            rule("input", "detona:default", 5, "drop"),
            rule("input", "detona:id=7", 2, "reject"),
            rule("postrouting_nat", "detona:ipsec_nat_exempt", 99, "accept"),
        ]});
        let snap = collect_counters(&listing);
        assert_eq!(snap.rules.get(&100), Some(&(50, 500)));
        assert_eq!((snap.accepted, snap.dropped, snap.rejected), (50, 5, 2));
    }

    #[test]
    fn default_reject_is_honored() {
        let mut cfg = FirewallConfig::built_in_example();
        cfg.defaults.action = Action::Reject {
            mode: detona_core::RejectMode::IcmpAdminProhibited,
        };
        let script = NftablesCompiler::render(&cfg).unwrap();
        assert!(script.contains("reject with icmpx admin-prohibited comment \"detona:default\""));
    }
}
