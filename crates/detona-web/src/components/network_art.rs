//! SVG perimeter and VPN tunnel illustrations, themed through CSS classes (no inline colors).

use crate::components::vpn_topology::{TopologyEdge, VpnTopologyGraph};
use crate::components::{esc, truncate};
use detona_core::FirewallConfig;

const MAX_ZONE_BOXES: usize = 4;
const MAX_TUNNELS: usize = 6;

/// Renders a titled box with up to two detail lines.
fn svg_box(x: usize, y: usize, w: usize, h: usize, tone: &str, lines: [&str; 3]) -> String {
    let max_chars = (w - 28) / 7;
    let [title, primary, secondary] = lines.map(|l| esc(&truncate(l, max_chars)));
    format!(
        r#"<g transform="translate({x} {y})"><rect class="art-box stroke-{tone}" width="{w}" height="{h}" rx="6"/><text class="art-title" x="14" y="21">{title}</text><text class="art-muted" x="14" y="38">{primary}</text><text class="art-muted" x="14" y="53">{secondary}</text></g>"#
    )
}

/// Renders a link: solid for primary paths, dashed plus a `BACKUP` label for failover.
fn svg_link(path: &str, tone: &str, backup: bool) -> String {
    let class = if backup { "link link-backup" } else { "link" };
    let motion = if backup {
        String::new()
    } else {
        format!(r#"<path class="flow-line" d="{path}"/>"#)
    };
    format!(r#"<path class="{class} stroke-{tone}" d="{path}"/>{motion}"#)
}

/// Wraps an SVG in a keyboard-scrollable stage so labels stay legible on narrow screens.
fn stage(id: &str, height: usize, title: &str, desc: &str, body: &str) -> String {
    let title = esc(title);
    format!(
        r#"<div class="svg-stage" role="region" aria-label="{title}" tabindex="0"><svg viewBox="0 0 960 {height}" class="net-svg" role="img" aria-labelledby="{id}-title {id}-desc"><title id="{id}-title">{title}</title><desc id="{id}-desc">{}</desc>{body}</svg></div>"#,
        esc(desc)
    )
}

/// Renders the perimeter path using the zones, uplinks, and tunnels present in `cfg`.
#[must_use]
pub fn render_edge_architecture_svg(cfg: &FirewallConfig, feed_count: usize) -> String {
    let is_wan = |name: &str| name.to_ascii_uppercase().contains("WAN");
    let uplinks = cfg
        .zones
        .iter()
        .filter(|z| is_wan(z.name.as_str()))
        .flat_map(|z| z.members.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(", ");
    let internal: Vec<_> = cfg
        .zones
        .iter()
        .filter(|z| !is_wan(z.name.as_str()))
        .collect();
    let backup_wan = cfg.vpn.ipsec.iter().find_map(|t| t.backup_wan_iface.as_deref());

    let mut body = svg_link("M208 74C290 74 290 124 372 124", "slate", false);
    body.push_str(&svg_link("M208 222C290 222 290 172 372 172", "wg", false));
    if let Some(iface) = backup_wan {
        body.push_str(&svg_link("M208 96C280 96 290 148 372 148", "slate", true));
        body.push_str(&format!(
            r#"<text class="art-label" x="222" y="142">BACKUP {}</text>"#,
            esc(&truncate(iface, 10))
        ));
    }
    body.push_str(&svg_box(
        24,
        42,
        184,
        64,
        "slate",
        [
            "WAN uplinks",
            if uplinks.is_empty() { "No WAN zone" } else { &uplinks },
            "",
        ],
    ));
    body.push_str(&svg_box(
        24,
        190,
        184,
        64,
        "wg",
        [
            "VPN tunnels",
            &format!("{} WireGuard", cfg.vpn.wireguard.len()),
            &format!("{} IPsec site-to-site", cfg.vpn.ipsec.len()),
        ],
    ));

    let steps = [
        format!("1. DoS checks and {feed_count} feeds"),
        format!("2. Conntrack and {} policies", cfg.policies.len()),
        format!("3. DPI and {} NAT rules", cfg.nat.len()),
    ];
    body.push_str(r#"<g transform="translate(372 50)"><rect class="art-core" width="216" height="196" rx="10"/><text class="art-core-title" x="108" y="34" text-anchor="middle">table inet detona</text>"#);
    for (idx, step) in steps.iter().enumerate() {
        let y = 54 + idx * 44;
        body.push_str(&format!(
            r#"<rect class="art-step" x="14" y="{y}" width="188" height="34" rx="4"/><text class="art-text" x="26" y="{}">{step}</text>"#,
            y + 22
        ));
    }
    body.push_str("</g>");

    // Keep one slot for the overflow box so the diagram never silently omits zones.
    let shown = if internal.len() > MAX_ZONE_BOXES {
        MAX_ZONE_BOXES - 1
    } else {
        internal.len()
    };
    let boxes = shown + usize::from(internal.len() > shown);
    let top = (296 - (boxes * 72).saturating_sub(8)) / 2;
    for idx in 0..boxes {
        let y = top + idx * 72;
        let mid = y + 32;
        if let Some(zone) = internal.get(idx).filter(|_| idx < shown) {
            let tone = if zone.name.as_str().to_ascii_uppercase().contains("VPN") {
                "wg"
            } else {
                "slate"
            };
            body.push_str(&svg_link(
                &format!("M588 148C670 148 670 {mid} 752 {mid}"),
                tone,
                false,
            ));
            let members = zone.members.join(", ");
            body.push_str(&svg_box(
                752,
                y,
                184,
                64,
                tone,
                [
                    &format!("Zone {}", zone.name),
                    if members.is_empty() { "No interfaces" } else { &members },
                    &format!("Intra-zone {}", zone.intra_zone_action),
                ],
            ));
        } else {
            body.push_str(&svg_box(
                752,
                y,
                184,
                64,
                "slate",
                [
                    &format!("{} more zones", internal.len() - shown),
                    "See VPN topology",
                    "",
                ],
            ));
        }
    }

    stage(
        "perimeter",
        296,
        "Perimeter path diagram",
        &format!(
            "WAN uplinks and {} VPN tunnels enter table inet detona, which connects to {} internal zones.",
            cfg.vpn.wireguard.len() + cfg.vpn.ipsec.len(),
            internal.len()
        ),
        &body,
    )
}

/// Renders the tunnel schematic. Zone links are excluded: they are not tunnels.
#[must_use]
pub fn render_vpn_tunnel_schematic_svg(graph: &VpnTopologyGraph) -> String {
    let tunnels: Vec<&TopologyEdge> = graph
        .edges
        .iter()
        .filter(|e| e.protocol != "zone")
        .collect();
    let drawn = tunnels.len().min(MAX_TUNNELS);
    let height = (drawn * 52 + 24).max(140);
    let center = height / 2;

    let mut body = String::new();
    for (idx, edge) in tunnels.iter().take(drawn).enumerate() {
        let y = (height - drawn * 52) / 2 + idx * 52 + 26;
        body.push_str(&svg_link(
            &format!("M212 {center}C320 {center} 320 {y} 430 {y}"),
            edge.tone(),
            edge.is_backup,
        ));
        let state = if edge.illustrative {
            "SAMPLE, not configured"
        } else if edge.is_backup {
            "BACKUP"
        } else {
            "PRIMARY"
        };
        body.push_str(&format!(
            r#"<g{sample}><rect class="art-box stroke-{tone}" x="430" y="{box_y}" width="506" height="40" rx="6"/><text class="art-title" x="446" y="{text_y}">{label}</text><text class="art-muted" x="920" y="{text_y}" text-anchor="end">{proto} · {state}</text></g>"#,
            sample = if edge.illustrative { r#" data-sample="true""# } else { "" },
            tone = edge.tone(),
            box_y = y - 20,
            text_y = y + 5,
            label = esc(&truncate(&edge.label, 34)),
            proto = edge.protocol_label(),
        ));
    }
    if tunnels.is_empty() {
        body.push_str(&format!(
            r#"<text class="art-muted" x="446" y="{center}">No VPN tunnels configured.</text>"#
        ));
    }
    body.push_str(&format!(
        r#"<g transform="translate(24 {})"><rect class="art-core" width="188" height="72" rx="10"/><text class="art-core-title" x="94" y="32" text-anchor="middle">{}</text><text class="art-muted" x="94" y="52" text-anchor="middle">{} tunnel links</text></g>"#,
        center - 36,
        esc(&truncate(&graph.gateway_name, 20)),
        tunnels.len(),
    ));

    let more = if tunnels.len() > drawn {
        format!(
            r#"<p class="muted">{} more tunnels are listed in the table below.</p>"#,
            tunnels.len() - drawn
        )
    } else {
        String::new()
    };
    stage(
        "tunnels",
        height,
        "VPN tunnel paths",
        "Solid lines are primary paths. Dashed lines are backup or sample paths. The links table lists the same data.",
        &body,
    ) + &more
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schematic_shows_tunnels_instead_of_zone_links() {
        let cfg = FirewallConfig::from_toml_str(include_str!(
            "../../../../configs/detona.edge.example.toml"
        ))
        .unwrap();
        let svg = render_vpn_tunnel_schematic_svg(&VpnTopologyGraph::from_config(&cfg));
        assert!(svg.contains("matriz-filial-sp"));
        assert!(svg.contains("OpenVPN"));
        assert!(!svg.contains("Zone link"));
        assert!(render_edge_architecture_svg(&cfg, 0).contains("BACKUP eth1"));
    }

    #[test]
    fn empty_configuration_still_renders() {
        let mut cfg = FirewallConfig::built_in_example();
        cfg.zones.clear();
        assert!(render_edge_architecture_svg(&cfg, 0).contains("No WAN zone"));
    }
}
