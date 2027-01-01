//! `nft` chains for DoS protection, Multi-WAN steering, and QoS classification (Specs 09, 11, 12).

use crate::nftables::{NFLOG_GROUP, zone_set_name};
use detona_core::{
    DosAction, DosPolicy, FirewallConfig, IpMatch, Protocol, QosConfig, RoutingConfig, WanSelection,
};
use ipnet::IpNet;
use std::fmt::Write;
use std::net::IpAddr;

/// Chain holding the only Multi-WAN rules that change with gateway health.
pub(crate) const WAN_CHAIN: &str = "wan_steer";
/// Upper bound on tracked sources per limit, so a spoofed flood cannot exhaust kernel memory.
pub(crate) const SET_SIZE: u32 = 65_535;

/// `(address family keyword, nft set type, set name suffix)`.
pub(crate) const FAMILIES: [(&str, &str, &str); 2] =
    [("ip", "ipv4_addr", "v4"), ("ip6", "ipv6_addr", "v6")];

pub(crate) fn write_dos(out: &mut String, config: &FirewallConfig) {
    if config.dos.is_empty() {
        return;
    }
    let essential = essential_peers(config);
    for (i, policy) in config.dos.iter().enumerate() {
        write_dos_policy(out, i, policy, &essential);
    }
    out.push_str("    chain prerouting_dos {\n");
    out.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
    for (i, policy) in config.dos.iter().enumerate() {
        let zone = zone_set_name(&policy.zone);
        writeln!(out, "        iifname @{zone} jump dos_{i}").ok();
    }
    out.push_str("    }\n");
}

/// Addresses this firewall depends on: banning them would cut its own VPN or WAN probes.
fn essential_peers(config: &FirewallConfig) -> Vec<IpMatch> {
    let ipsec = config
        .vpn
        .ipsec
        .iter()
        .filter_map(|t| t.remote_gateway.parse::<IpAddr>().ok());
    let wan = config
        .routing
        .gateways
        .iter()
        .flat_map(|g| g.sla.targets.iter().copied().chain([g.gateway_ip]));
    ipsec.chain(wan).map(IpMatch::from_addr).collect()
}

fn write_dos_policy(out: &mut String, i: usize, policy: &DosPolicy, essential: &[IpMatch]) {
    let mut sets = String::new();
    let mut rules = String::new();
    let comment = format!("comment \"detona:dos={}\"", policy.name);
    let allowed: Vec<IpNet> = policy
        .allowlist
        .iter()
        .chain(essential)
        .map(|m| m.net())
        .collect();

    for (ip, kind, family) in FAMILIES {
        let nets: Vec<IpNet> = allowed
            .iter()
            .filter(|n| n.addr().is_ipv4() == (family == "v4"))
            .copied()
            .collect();
        for net in IpNet::aggregate(&nets) {
            writeln!(rules, "        {ip} saddr {} return", net.trunc()).ok();
        }

        let verdict = |action: DosAction| {
            let log = format!("log group {NFLOG_GROUP} prefix \"detona:dos \"");
            match action {
                DosAction::LogOnly => format!("counter {log}"),
                DosAction::DropExcess => "counter drop".to_owned(),
                DosAction::AutoBan => format!(
                    "add @autobanned_{family} {{ {ip} saddr timeout {}s }} counter {log} drop",
                    policy.auto_ban_secs
                ),
            }
        };
        let icmp = if family == "v4" { "icmp" } else { "ipv6-icmp" };
        for (name, matcher, limit) in [
            (
                "syn",
                "tcp flags & (fin|syn|rst|ack) == syn".to_owned(),
                policy.syn_flood,
            ),
            ("udp", "meta l4proto udp".to_owned(), policy.udp_flood),
            ("icmp", format!("meta l4proto {icmp}"), policy.icmp_flood),
        ] {
            let Some(limit) = limit else { continue };
            let set = format!("dos_{i}_{name}_{family}");
            write_tracking_set(&mut sets, &set, kind, Some(60));
            writeln!(
                rules,
                "        {matcher} update @{set} {{ {ip} saddr limit rate over {}/second burst {} packets }} {} {comment}",
                limit.packets_per_sec,
                limit.burst,
                verdict(limit.action)
            )
            .ok();
        }
        if let Some(max) = policy.max_conns_per_ip {
            let set = format!("dos_{i}_conn_{family}");
            write_tracking_set(&mut sets, &set, kind, None);
            writeln!(
                rules,
                "        ct state new add @{set} {{ {ip} saddr ct count over {max} }} counter drop {comment}"
            )
            .ok();
        }
        if let Some(scan) = policy.port_scan {
            // Only the first packet to each port or host reaches the limit, which therefore counts
            // distinct destinations instead of packets.
            for (name, target, target_kind, threshold) in [
                (
                    "ports",
                    "th dport".to_owned(),
                    "inet_service",
                    scan.distinct_ports,
                ),
                ("hosts", format!("{ip} daddr"), kind, scan.distinct_hosts),
            ] {
                let seen = format!("dos_{i}_{name}_seen_{family}");
                let rate = format!("dos_{i}_{name}_rate_{family}");
                write_tracking_set(
                    &mut sets,
                    &seen,
                    &format!("{kind} . {target_kind}"),
                    Some(scan.window_secs),
                );
                write_tracking_set(&mut sets, &rate, kind, Some(scan.window_secs.max(60)));
                let per_minute = (u64::from(threshold) * 60 / u64::from(scan.window_secs)).max(1);
                writeln!(
                    rules,
                    "        ct state new meta l4proto {{ tcp, udp }} {ip} saddr . {target} != @{seen} add @{seen} {{ {ip} saddr . {target} }} update @{rate} {{ {ip} saddr limit rate over {per_minute}/minute burst {threshold} packets }} {} {comment}",
                    verdict(scan.action)
                )
                .ok();
            }
        }
    }
    write!(out, "{sets}    chain dos_{i} {{\n{rules}    }}\n").ok();
}

fn write_tracking_set(out: &mut String, name: &str, kind: &str, timeout: Option<u32>) {
    let flags = match timeout {
        Some(secs) => format!("flags dynamic,timeout; timeout {secs}s;"),
        None => "flags dynamic;".to_owned(),
    };
    writeln!(
        out,
        "    set {name} {{ type {kind}; size {SET_SIZE}; {flags} }}"
    )
    .ok();
}

pub(crate) fn write_routing(out: &mut String, routing: &RoutingConfig, selection: &WanSelection) {
    if !routing.enabled || routing.gateways.is_empty() {
        return;
    }
    writeln!(out, "    chain {WAN_CHAIN} {{").ok();
    for line in wan_lines(routing, selection) {
        writeln!(out, "        {line}").ok();
    }
    out.push_str("    }\n    chain prerouting_wan {\n");
    out.push_str("        type filter hook prerouting priority mangle + 1; policy accept;\n");
    for gw in &routing.gateways {
        // Replies must leave through the uplink the connection came from.
        writeln!(
            out,
            "        iifname \"{}\" ct state new ct mark set {:#x}",
            gw.interface, gw.fwmark
        )
        .ok();
        writeln!(out, "        iifname \"{}\" accept", gw.interface).ok();
    }
    writeln!(out, "        jump {WAN_CHAIN}\n    }}").ok();
    // The firewall's own traffic. Marked sockets, such as the WAN probes, already chose an uplink.
    writeln!(
        out,
        "    chain output_wan {{\n        type route hook output priority mangle; policy accept;\n        oifname \"lo\" accept\n        meta mark != 0 accept\n        jump {WAN_CHAIN}\n    }}"
    )
    .ok();
}

/// Rules of [`WAN_CHAIN`]: keep flows on a working uplink, and choose one for the others.
pub(crate) fn wan_lines(routing: &RoutingConfig, selection: &WanSelection) -> Vec<String> {
    let mut lines = Vec::new();
    if !selection.usable.is_empty() {
        let marks: Vec<String> = selection.usable.iter().map(|m| format!("{m:#x}")).collect();
        lines.push(format!(
            "ct mark {{ {} }} meta mark set ct mark accept",
            marks.join(", ")
        ));
    }
    // Flows older than this configuration keep following the main routing table.
    lines.push("ct state established,related ct mark 0 accept".to_owned());
    for choice in &selection.choices {
        let mut line = format!(
            "meta nfproto {} ",
            if choice.ipv6 { "ipv6" } else { "ipv4" }
        );
        if let Some(rule) = choice.rule.and_then(|i| routing.rules.get(i)) {
            if let Some(src) = &rule.src_cidr {
                let net = src.net();
                if net.addr().is_ipv6() != choice.ipv6 {
                    continue;
                }
                let ip = if choice.ipv6 { "ip6" } else { "ip" };
                write!(line, "{ip} saddr {} ", net.trunc()).ok();
            }
            if let Some(port) = rule.dst_port {
                write!(line, "meta l4proto {{ tcp, udp }} th dport {port} ").ok();
            }
        }
        match choice.targets.as_slice() {
            [(mark, _)] => write!(line, "ct mark set {mark:#x} ").ok(),
            targets => {
                let mut start = 0;
                let slots: Vec<String> = targets
                    .iter()
                    .map(|(mark, weight)| {
                        let first = start;
                        start += u64::from(*weight);
                        match start - first {
                            1 => format!("{first} : {mark:#x}"),
                            _ => format!("{first}-{} : {mark:#x}", start - 1),
                        }
                    })
                    .collect();
                write!(
                    line,
                    "ct mark set numgen random mod {start} map {{ {} }} ",
                    slots.join(", ")
                )
                .ok()
            }
        };
        line.push_str("meta mark set ct mark accept");
        lines.push(line);
    }
    lines
}

pub(crate) fn write_qos(out: &mut String, qos: &QosConfig) {
    if !qos.enabled || qos.interfaces.is_empty() {
        return;
    }
    let devices: Vec<String> = qos
        .interfaces
        .iter()
        .map(|i| format!("\"{}\"", i.interface))
        .collect();
    out.push_str("    chain postrouting_qos {\n");
    out.push_str("        type filter hook postrouting priority mangle; policy accept;\n");
    writeln!(
        out,
        "        oifname != {{ {} }} accept",
        devices.join(", ")
    )
    .ok();
    for rule in &qos.rules {
        let Some(index) = qos.profiles.iter().position(|p| p.name == rule.profile) else {
            continue;
        };
        let dscp = qos.profiles[index].dscp;
        let mut matcher = String::new();
        if let Some(protocol) = rule.protocol {
            let name = match protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
                Protocol::Icmp => "icmp",
                Protocol::Icmpv6 => "ipv6-icmp",
            };
            write!(matcher, "meta l4proto {name} ").ok();
        }
        if !rule.dst_ports.is_empty() {
            let ports: Vec<String> = rule.dst_ports.iter().map(ToString::to_string).collect();
            write!(matcher, "th dport {{ {} }} ", ports.join(", ")).ok();
        }
        for (ip, _, family) in FAMILIES {
            let nfproto = if family == "v4" { "ipv4" } else { "ipv6" };
            let mut line = format!("meta nfproto {nfproto} {matcher}");
            if let Some(value) = rule.match_dscp {
                write!(line, "{ip} dscp {value} ").ok();
            }
            if let Some(value) = dscp {
                write!(line, "{ip} dscp set {value} ").ok();
            }
            writeln!(
                out,
                "        {line}meta priority set {}:{:x} accept comment \"detona:qos={}\"",
                QosConfig::HANDLE,
                QosConfig::class_minor(index),
                rule.name
            )
            .ok();
        }
    }
    out.push_str("    }\n");
}
