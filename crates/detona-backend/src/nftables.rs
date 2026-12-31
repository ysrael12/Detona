//! Atomic `nftables` compiler and backend isolated inside `table inet detona` (Spec 06 / ADR-0002).

use crate::{ApplyReport, BackendError, EnforcementBackend};
use detona_core::{
    Action, CompiledObjects, Direction, FirewallConfig, NatRule, PolicyRule, Protocol,
    ProtocolSpec, RejectMode, TunnelRole, UiBindPolicy, ZoneName,
};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::Instant;

const TABLE_NAME: &str = "detona";
const NFLOG_GROUP: u16 = 10;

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
    /// Returns [`BackendError::Config`] if `config` fails semantic validation.
    pub fn render(config: &FirewallConfig) -> Result<String, BackendError> {
        config.validate()?;
        let (objects, _, _) = CompiledObjects::compile(&config.objects);

        let mut out = String::with_capacity(4096);
        writeln!(out, "# Generated atomically by Detona Edge Firewall (ADR-0002)").ok();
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
        writeln!(out, "    set threat_v4 {{ type ipv4_addr; flags interval; }}").ok();
        writeln!(out, "    set threat_v6 {{ type ipv6_addr; flags interval; }}").ok();
        writeln!(out, "    set autobanned_v4 {{ type ipv4_addr; flags timeout; }}").ok();
        writeln!(out, "    set autobanned_v6 {{ type ipv6_addr; flags timeout; }}").ok();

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

        // 4. chain prerouting_raw (Threat feeds, Auto-Ban, Bogons, TCP scrubbing)
        writeln!(out, "    chain prerouting_raw {{").ok();
        writeln!(out, "        type filter hook prerouting priority raw; policy accept;").ok();
        writeln!(out, "        ip saddr @autobanned_v4 counter drop").ok();
        writeln!(out, "        ip6 saddr @autobanned_v6 counter drop").ok();
        writeln!(out, "        ip saddr @threat_v4 counter log group {NFLOG_GROUP} prefix \"detona:threat \" drop").ok();
        writeln!(out, "        ip6 saddr @threat_v6 counter log group {NFLOG_GROUP} prefix \"detona:threat \" drop").ok();
        for z in &bogon_zones {
            let set_name = zone_set_name(z);
            writeln!(out, "        iifname @{set_name} ip saddr @bogons_v4 counter drop").ok();
            writeln!(out, "        iifname @{set_name} ip6 saddr @bogons_v6 counter drop").ok();
        }
        if config.system.drop_anomalies {
            writeln!(out, "        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop comment \"detona:anomaly=null\"").ok();
            writeln!(out, "        tcp flags & (fin|psh|urg) == fin|psh|urg counter drop comment \"detona:anomaly=xmas\"").ok();
            writeln!(out, "        tcp flags & (syn|fin) == syn|fin counter drop comment \"detona:anomaly=synfin\"").ok();
            writeln!(out, "        tcp flags & (syn|rst) == syn|rst counter drop comment \"detona:anomaly=synrst\"").ok();
        }
        writeln!(out, "    }}").ok();

        // 5. chain prerouting_nat (DNAT / Port Forwarding / 1:1 / Hairpin)
        writeln!(out, "    chain prerouting_nat {{").ok();
        writeln!(out, "        type nat hook prerouting priority dstnat; policy accept;").ok();
        for nat in config.nat.iter().filter(|n| n.is_enabled()) {
            render_prerouting_nat(&mut out, nat);
        }
        writeln!(out, "    }}").ok();

        // 6. chain input (Anti-Lockout, WireGuard, Web UI over VPN_MGMT, Conntrack, Input policies)
        let default_policy = nft_chain_policy(config.defaults.action);
        writeln!(out, "    chain input {{").ok();
        writeln!(out, "        type filter hook input priority filter; policy {default_policy};").ok();
        writeln!(out, "        iifname \"lo\" accept").ok();
        if config.conntrack.enabled {
            writeln!(out, "        ct state established,related accept").ok();
            writeln!(out, "        ct state invalid counter drop").ok();
        }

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

        for rule in config
            .policies
            .iter()
            .filter(|r| r.enabled && (r.floating || r.direction == Some(Direction::Input)))
        {
            render_policy_rules(&mut out, rule, &objects);
        }
        if config.defaults.log_default_deny && !matches!(config.defaults.action, Action::Accept) {
            writeln!(
                out,
                "        counter log group {NFLOG_GROUP} prefix \"detona:default_input \" comment \"detona:default\""
            )
            .ok();
        }
        writeln!(out, "    }}").ok();

        // 7. chain forward (Conntrack, IPsec MSS Clamping, Floating, Auto PortForward filter, Zone-to-Zone, Intra-zone)
        writeln!(out, "    chain forward {{").ok();
        writeln!(out, "        type filter hook forward priority filter; policy {default_policy};").ok();
        if config.conntrack.enabled {
            writeln!(out, "        ct state established,related accept").ok();
            writeln!(out, "        ct state invalid counter drop").ok();
        }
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

        for rule in config.policies.iter().filter(|r| {
            r.enabled
                && (r.floating
                    || r.direction == Some(Direction::Forward)
                    || r.direction.is_none())
        }) {
            render_policy_rules(&mut out, rule, &objects);
        }

        for zone in &config.zones {
            let zset = zone_set_name(&zone.name);
            let verdict = nft_verdict(zone.intra_zone_action);
            writeln!(
                out,
                "        iifname @{zset} oifname @{zset} counter {verdict} comment \"detona:intra_zone={}\"",
                zone.name
            )
            .ok();
        }

        if config.defaults.log_default_deny && !matches!(config.defaults.action, Action::Accept) {
            writeln!(
                out,
                "        counter log group {NFLOG_GROUP} prefix \"detona:default_forward \" comment \"detona:default\""
            )
            .ok();
        }
        writeln!(out, "    }}").ok();

        // 8. chain output
        writeln!(out, "    chain output {{").ok();
        writeln!(out, "        type filter hook output priority filter; policy accept;").ok();
        for rule in config
            .policies
            .iter()
            .filter(|r| r.enabled && r.direction == Some(Direction::Output))
        {
            render_policy_rules(&mut out, rule, &objects);
        }
        writeln!(out, "    }}").ok();

        // 9. chain postrouting_nat (IPsec NAT Exemption -> Masquerade, SNAT, 1:1 SNAT, Hairpin)
        writeln!(out, "    chain postrouting_nat {{").ok();
        writeln!(out, "        type nat hook postrouting priority srcnat; policy accept;").ok();
        if config.vpn.ipsec.iter().any(|t| t.enabled) {
            // Crucial edge invariant: never Masquerade/SNAT traffic matching an outbound IPsec SA!
            writeln!(
                out,
                "        meta ipsec exists counter accept comment \"detona:ipsec_nat_exempt\""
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

fn zone_set_name(zone: &ZoneName) -> String {
    let clean: String = zone
        .as_str()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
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

fn nft_verdict(action: Action) -> &'static str {
    match action {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject {
            mode: RejectMode::TcpReset,
        } => "reject with tcp reset",
        Action::Reject {
            mode: RejectMode::IcmpPortUnreachable,
        } => "reject with icmpx port-unreachable",
        Action::Reject {
            mode: RejectMode::IcmpAdminProhibited,
        } => "reject with icmpx admin-prohibited",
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

fn render_policy_rules(out: &mut String, rule: &PolicyRule, objects: &CompiledObjects) {
    let mut base_terms = Vec::new();
    if let Some(z) = &rule.src_zone {
        base_terms.push(format!("iifname @{}", zone_set_name(z)));
    }
    if let Some(z) = &rule.dst_zone {
        base_terms.push(format!("oifname @{}", zone_set_name(z)));
    }
    if let Some(iface) = &rule.interface {
        base_terms.push(format!("iifname \"{iface}\""));
    }

    // Inline or named source/dest IPv4 CIDRs
    let mut src_v4 = Vec::new();
    if let Some(ip) = rule.origin_ip
        && let IpNet::V4(v4) = ip.net()
    {
        src_v4.push(v4.to_string());
    }
    for item in &rule.src_addr.items {
        if let Some(addr) = objects.resolve_addr_ref(item) {
            for net in addr.cidrs {
                if let IpNet::V4(v4) = net {
                    src_v4.push(v4.to_string());
                }
            }
        }
    }
    if !src_v4.is_empty() {
        let op = if rule.src_addr.invert { "!= " } else { "" };
        base_terms.push(format!("ip saddr {op}{{ {} }}", src_v4.join(", ")));
    }

    let mut dst_v4 = Vec::new();
    if let Some(ip) = rule.destination_ip
        && let IpNet::V4(v4) = ip.net()
    {
        dst_v4.push(v4.to_string());
    }
    for item in &rule.dst_addr.items {
        if let Some(addr) = objects.resolve_addr_ref(item) {
            for net in addr.cidrs {
                if let IpNet::V4(v4) = net {
                    dst_v4.push(v4.to_string());
                }
            }
        }
    }
    if !dst_v4.is_empty() {
        let op = if rule.dst_addr.invert { "!= " } else { "" };
        base_terms.push(format!("ip daddr {op}{{ {} }}", dst_v4.join(", ")));
    }

    let log_clause = if rule.log {
        format!(" log group {NFLOG_GROUP} prefix \"detona:id={} \"", rule.id)
    } else {
        String::new()
    };
    let verdict = nft_verdict(rule.action);

    // Emit one nft rule per named service, or a single inline rule if no named services are referenced.
    if !rule.services.items.is_empty() {
        for svc_name in &rule.services.items {
            if let Some(svc) = objects.services.get(svc_name) {
                let mut terms = base_terms.clone();
                if let Some(proto_kw) = match svc.protocol {
                    ProtocolSpec::Tcp => Some("tcp"),
                    ProtocolSpec::Udp => Some("udp"),
                    ProtocolSpec::Icmp => Some("icmp"),
                    ProtocolSpec::Icmpv6 => Some("icmpv6"),
                    ProtocolSpec::Any | ProtocolSpec::Number(_) => None,
                } {
                    if !svc.dst_ports.is_empty() {
                        let ports = svc
                            .dst_ports
                            .iter()
                            .map(|r| {
                                if r.start() == r.end() {
                                    r.start().to_string()
                                } else {
                                    format!("{}-{}", r.start(), r.end())
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        terms.push(format!("{proto_kw} dport {{ {ports} }}"));
                    } else {
                        terms.push(format!("meta l4proto {proto_kw}"));
                    }
                }
                let prefix = if terms.is_empty() {
                    String::new()
                } else {
                    format!("{} ", terms.join(" "))
                };
                writeln!(
                    out,
                    "        {prefix}counter{log_clause} {verdict} comment \"detona:id={}\"",
                    rule.id
                )
                .ok();
            }
        }
        return;
    }

    let mut terms = base_terms;
    if let Some(proto) = rule.protocol {
        let p = nft_proto(proto);
        if let Some(range) = rule.origin_port {
            let expr = if range.start() == range.end() {
                range.start().to_string()
            } else {
                format!("{}-{}", range.start(), range.end())
            };
            terms.push(format!("{p} sport {expr}"));
        }
        if let Some(range) = rule.destination_port {
            let expr = if range.start() == range.end() {
                range.start().to_string()
            } else {
                format!("{}-{}", range.start(), range.end())
            };
            terms.push(format!("{p} dport {expr}"));
        } else if rule.origin_port.is_none() {
            terms.push(format!("meta l4proto {p}"));
        }
    }

    let prefix = if terms.is_empty() {
        String::new()
    } else {
        format!("{} ", terms.join(" "))
    };
    writeln!(
        out,
        "        {prefix}counter{log_clause} {verdict} comment \"detona:id={}\"",
        rule.id
    )
    .ok();
}

/// Real Linux kernel enforcement backend powered by atomic `nft` transactions on `table inet detona`.
pub struct NftablesBackend {
    nft_binary: String,
    active_script: Option<String>,
    previous_script: Option<String>,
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
        let bin = if std::path::Path::new("/usr/sbin/nft").exists() {
            "/usr/sbin/nft".to_owned()
        } else {
            "nft".to_owned()
        };
        Self {
            nft_binary: bin,
            active_script: None,
            previous_script: None,
        }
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
        let _ = self.run_nft_stdin(&["-c", "-f", "-"], &script)?;
        Ok(report.warnings)
    }

    fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError> {
        let started = Instant::now();
        let report = config.validate_with_warnings()?;
        let script = NftablesCompiler::render(config)?;
        let _ = self.run_nft_stdin(&["-f", "-"], &script)?;

        self.previous_script = self.active_script.replace(script);

        Ok(ApplyReport {
            backend: self.name().to_owned(),
            rules_installed: config.policies.iter().filter(|r| r.enabled).count(),
            sets_updated: config.zones.len() + 4,
            nat_rules_installed: config.nat.iter().filter(|n| n.is_enabled()).count(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
            warnings: report.warnings,
        })
    }

    fn rollback(&mut self) -> Result<(), BackendError> {
        let prev = self
            .previous_script
            .take()
            .ok_or(BackendError::NoRollbackSnapshot)?;
        let _ = self.run_nft_stdin(&["-f", "-"], &prev)?;
        self.active_script = Some(prev);
        Ok(())
    }

    fn read_counters(&self) -> Result<BTreeMap<u32, (u64, u64)>, BackendError> {
        let output = Command::new(&self.nft_binary)
            .args(["-j", "list", "table", "inet", TABLE_NAME])
            .output()
            .map_err(|e| BackendError::CommandFailed {
                cmd: format!("{} -j list table inet {TABLE_NAME}", self.nft_binary),
                detail: e.to_string(),
            })?;

        if !output.status.success() {
            return Err(BackendError::CommandFailed {
                cmd: format!("{} -j list table inet {TABLE_NAME}", self.nft_binary),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }

        parse_nft_json_counters(&String::from_utf8_lossy(&output.stdout))
    }

    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<(), BackendError> {
        let mut script = format!("flush set inet {TABLE_NAME} {set_name}\n");
        if !entries.is_empty() {
            let elems = entries
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                script,
                "add element inet {TABLE_NAME} {set_name} {{ {elems} }}"
            )
            .ok();
        }
        let _ = self.run_nft_stdin(&["-f", "-"], &script)?;
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        let script = format!("add table inet {TABLE_NAME}\ndelete table inet {TABLE_NAME}\n");
        let _ = self.run_nft_stdin(&["-f", "-"], &script)?;
        self.active_script = None;
        self.previous_script = None;
        Ok(())
    }
}

/// Parses `nft -j list table inet detona` JSON output extracting `(packets, bytes)` by `detona:id=<N>`.
pub(crate) fn parse_nft_json_counters(
    raw_json: &str,
) -> Result<BTreeMap<u32, (u64, u64)>, BackendError> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| BackendError::ParseOutput(e.to_string()))?;
    let mut counters: BTreeMap<u32, (u64, u64)> = BTreeMap::new();

    if let Some(items) = val.get("nftables").and_then(serde_json::Value::as_array) {
        for item in items {
            let Some(rule) = item.get("rule") else {
                continue;
            };
            let Some(comment) = rule.get("comment").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(id_str) = comment.strip_prefix("detona:id=") else {
                continue;
            };
            let Ok(rule_id) = id_str.parse::<u32>() else {
                continue;
            };
            if let Some(exprs) = rule.get("expr").and_then(serde_json::Value::as_array) {
                for expr in exprs {
                    if let Some(cnt) = expr.get("counter") {
                        let pkts = cnt
                            .get("packets")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        let bytes = cnt
                            .get("bytes")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        let entry = counters.entry(rule_id).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(pkts);
                        entry.1 = entry.1.saturating_add(bytes);
                    }
                }
            }
        }
    }

    Ok(counters)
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
        assert!(!script
            .lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains("flush ruleset")));
        assert!(script.contains("table inet detona {"));
        assert!(script.contains("set zone_WAN {"));
        assert!(script.contains("set bogons_v4 {"));
        // NAT rules (prerouting DNAT + Hairpin + postrouting Masquerade + auto filter)
        assert!(script.contains("dnat ip to 10.20.0.10:8443"));
        assert!(script.contains("comment \"detona:nat_hairpin=2\""));
        assert!(script.contains("oifname @zone_WAN ip saddr 192.168.10.0/24 counter masquerade"));
        assert!(script.contains("ip daddr 10.20.0.10 tcp dport 8443 counter accept comment \"detona:nat_auto=2\""));
        // ADR-0007: WireGuard UDP + Web UI restricted to VPN_MGMT
        assert!(script.contains("udp dport 51820 counter accept comment \"detona:wg=wg-mgmt\""));
        assert!(script.contains("iifname @zone_VPN_MGMT tcp dport 8443 counter accept comment \"detona:web_ui\""));
        // Policy counter + NFLOG group 10
        assert!(script.contains("log group 10 prefix \"detona:id=100 \" accept comment \"detona:id=100\""));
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
        assert!(script.contains("meta ipsec exists counter accept comment \"detona:ipsec_nat_exempt\""));
        // MSS clamping on VPN_S2S zone
        assert!(script.contains(
            "oifname @zone_VPN_S2S tcp flags syn tcp option maxseg size set rt mtu comment \"detona:ipsec_mss=matriz-filial-sp\""
        ));
    }

    #[test]
    fn parses_nft_json_counters_by_rule_id() {
        let sample = r#"{
            "nftables": [
                {
                    "rule": {
                        "family": "inet",
                        "table": "detona",
                        "chain": "forward",
                        "comment": "detona:id=100",
                        "expr": [
                            { "counter": { "packets": 42, "bytes": 8192 } }
                        ]
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "detona",
                        "chain": "forward",
                        "comment": "detona:id=100",
                        "expr": [
                            { "counter": { "packets": 8, "bytes": 1024 } }
                        ]
                    }
                }
            ]
        }"#;
        let map = parse_nft_json_counters(sample).unwrap();
        assert_eq!(map.get(&100), Some(&(50, 9216)));
    }
}
