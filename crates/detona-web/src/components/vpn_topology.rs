//! Interactive Three.js 3D VPN Tunnel Topology & SVG Network Schematic HTMX module (Spec 15 & 16).

use crate::components::network_art::render_vpn_tunnel_schematic_svg;
use crate::components::icons::shape_glyph;
use crate::components::{badge, config_preview_badge, esc, status_badge, url_encode};
use detona_core::{FirewallConfig, IpsecMode};
use serde::{Deserialize, Serialize};

/// 3D graph node representing the central Detona gateway, WAN/LAN/DMZ zones, WireGuard peers, or IPsec remote sites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    /// Visual node class (`gateway`, `wireguard`, `wireguard_peer`, `ipsec_site`, `openvpn`, `zone_lan`, `zone_dmz`, `zone_wan`, `zone_vpn`).
    pub kind: String,
    pub zone: String,
    pub endpoint: String,
    pub subnet: String,
    /// Configuration state, not a live health probe.
    pub status: String,
    /// `true` for nodes that illustrate a supported protocol but are absent from the configuration.
    #[serde(default)]
    pub illustrative: bool,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub details: Vec<(String, String)>,
}

/// 3D curved tunnel/link connecting two [`TopologyNode`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub label: String,
    /// Protocol type (`wireguard`, `ipsec_vti`, `ipsec_policy`, `openvpn`, `zone`).
    pub protocol: String,
    pub cipher: String,
    pub rtt_ms: u32,
    /// `true` while `rtt_ms` is a static estimate rather than a measured probe result.
    #[serde(default)]
    pub rtt_estimated: bool,
    pub is_backup: bool,
    /// Whether the link is enabled in the configuration.
    pub active: bool,
    #[serde(default)]
    pub illustrative: bool,
}

/// Returns the operator-facing name of a node class.
fn kind_label(kind: &str) -> &'static str {
    match kind {
        "gateway" => "Gateway",
        "wireguard" => "WireGuard tunnel",
        "wireguard_peer" => "WireGuard peer",
        "ipsec_site" => "IPsec site",
        "openvpn" => "OpenVPN",
        "zone_wan" => "WAN zone",
        "zone_dmz" => "DMZ zone",
        "zone_vpn" => "VPN zone",
        _ => "Internal zone",
    }
}

impl TopologyNode {
    /// Returns the operator-facing name of this node's class.
    #[must_use]
    pub fn kind_label(&self) -> &'static str {
        kind_label(&self.kind)
    }
}

impl TopologyEdge {
    /// Returns the operator-facing protocol name.
    #[must_use]
    pub fn protocol_label(&self) -> &'static str {
        match self.protocol.as_str() {
            "wireguard" => "WireGuard",
            "ipsec_vti" => "IPsec (VTI)",
            "ipsec_policy" => "IPsec (policy)",
            "openvpn" => "OpenVPN",
            _ => "Zone link",
        }
    }

    /// Returns the design-system tone shared by badges, SVG strokes, and the 3D scene.
    #[must_use]
    pub fn tone(&self) -> &'static str {
        match self.protocol.as_str() {
            "wireguard" => "wg",
            "ipsec_vti" | "ipsec_policy" => "warn",
            "openvpn" => "allow",
            _ => "slate",
        }
    }
}

/// Complete 3D/2D VPN & perimeter topology graph served at `GET /api/v1/vpn/topology`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VpnTopologyGraph {
    pub gateway_name: String,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

impl VpnTopologyGraph {
    /// Builds a deterministic 3D topology graph directly from [`FirewallConfig`].
    #[must_use]
    pub fn from_config(cfg: &FirewallConfig) -> Self {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        // 1. Central Detona NGFW Gateway anchored at origin (0, 0, 0)
        nodes.push(TopologyNode {
            id: "detona-gw".to_owned(),
            label: "Detona Edge GW".to_owned(),
            kind: "gateway".to_owned(),
            zone: "CORE".to_owned(),
            endpoint: format!("port {} ({:?})", cfg.web_ui.port, cfg.web_ui.bind_policy),
            subnet: "table inet detona".to_owned(),
            status: "Configured".to_owned(),
            illustrative: false,
            x: 0.0,
            y: 0.4,
            z: 0.0,
            details: vec![
                ("Dataplane".to_owned(), "nftables + NFQUEUE + tc".to_owned()),
                ("Zones".to_owned(), cfg.zones.len().to_string()),
                ("Policies".to_owned(), cfg.policies.len().to_string()),
                ("NAT Rules".to_owned(), cfg.nat.len().to_string()),
                (
                    "Default Action".to_owned(),
                    cfg.defaults.action.to_string(),
                ),
            ],
        });

        // 2. Internal & Perimeter Security Zones positioned along the right semicircle (+X)
        let zone_count = cfg.zones.len().max(1) as f32;
        for (idx, z) in cfg.zones.iter().enumerate() {
            let angle = -0.85 + (idx as f32 / zone_count) * 1.7;
            let radius = 6.2_f32;
            let upper = z.name.as_str().to_ascii_uppercase();
            let kind = if upper.contains("WAN") {
                "zone_wan"
            } else if upper.contains("DMZ") {
                "zone_dmz"
            } else if upper.contains("VPN") {
                "zone_vpn"
            } else {
                "zone_lan"
            };
            let node_id = format!("zone-{}", z.name.as_str().to_ascii_lowercase());
            let ifaces = z.members.join(", ");
            nodes.push(TopologyNode {
                id: node_id.clone(),
                label: format!("Zone {}", z.name),
                kind: kind.to_owned(),
                zone: z.name.to_string(),
                endpoint: if ifaces.is_empty() {
                    "virtual".to_owned()
                } else {
                    ifaces.clone()
                },
                subnet: format!("bogons_blocked={}", z.block_bogons),
                status: "Configured".to_owned(),
                illustrative: false,
                x: radius * angle.cos(),
                y: -0.4,
                z: radius * angle.sin(),
                details: vec![
                    ("Members".to_owned(), ifaces),
                    (
                        "Intra-Zone Action".to_owned(),
                        z.intra_zone_action.to_string(),
                    ),
                    ("Block Bogons".to_owned(), z.block_bogons.to_string()),
                    ("uRPF Mode".to_owned(), format!("{:?}", z.rpf_mode)),
                    (
                        "Allow Mgmt Input".to_owned(),
                        z.allow_mgmt_input.to_string(),
                    ),
                ],
            });
            edges.push(TopologyEdge {
                id: format!("link-{node_id}"),
                from: "detona-gw".to_owned(),
                to: node_id,
                label: format!("Zone {}", z.name),
                protocol: "zone".to_owned(),
                cipher: "L3 Segmented".to_owned(),
                rtt_ms: 1,
                rtt_estimated: true,
                is_backup: false,
                active: true,
                illustrative: false,
            });
        }

        // 3. WireGuard Tunnels & Peers positioned in front-left quadrant (-X, +Z)
        for (t_idx, wg) in cfg.vpn.wireguard.iter().enumerate() {
            let wg_id = format!("wg-{}", wg.iface);
            let base_x = -5.6_f32;
            let base_z = 2.6 + (t_idx as f32) * 3.0;
            nodes.push(TopologyNode {
                id: wg_id.clone(),
                label: format!("WG {}", wg.iface),
                kind: "wireguard".to_owned(),
                zone: wg.zone.to_string(),
                endpoint: wg.external_endpoint.clone(),
                subnet: wg.address.to_string(),
                status: "Configured".to_owned(),
                illustrative: false,
                x: base_x,
                y: 1.1,
                z: base_z,
                details: vec![
                    ("Protocol".to_owned(), "WireGuard (Noise_IKpsk2)".to_owned()),
                    ("Cipher".to_owned(), "X25519 + ChaCha20-Poly1305".to_owned()),
                    ("Listen Port".to_owned(), format!("UDP/{}", wg.listen_port)),
                    ("Tunnel Subnet".to_owned(), wg.address.to_string()),
                    ("Role".to_owned(), format!("{:?}", wg.role)),
                    ("Peers".to_owned(), wg.peers.len().to_string()),
                ],
            });
            edges.push(TopologyEdge {
                id: format!("edge-{wg_id}"),
                from: "detona-gw".to_owned(),
                to: wg_id.clone(),
                label: format!("{} ({:?})", wg.iface, wg.role),
                protocol: "wireguard".to_owned(),
                cipher: "X25519 / ChaCha20".to_owned(),
                rtt_ms: 8,
                rtt_estimated: true,
                is_backup: false,
                active: true,
                illustrative: false,
            });

            // Peer satellites orbiting their WireGuard hub
            for (p_idx, peer) in wg.peers.iter().enumerate() {
                let peer_id = format!("peer-{}", peer.id);
                let px = base_x - 3.0;
                let pz = base_z + (p_idx as f32 - 0.5) * 2.2;
                let allowed = peer
                    .allowed_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                nodes.push(TopologyNode {
                    id: peer_id.clone(),
                    label: peer.name.clone(),
                    kind: "wireguard_peer".to_owned(),
                    zone: wg.zone.to_string(),
                    endpoint: format!("keepalive {}s", peer.persistent_keepalive.unwrap_or(25)),
                    subnet: allowed.clone(),
                    status: if peer.enabled { "Enabled" } else { "Disabled" }.to_owned(),
                    illustrative: false,
                    x: px,
                    y: 0.4,
                    z: pz,
                    details: vec![
                        ("Peer ID".to_owned(), peer.id.clone()),
                        ("Public Key".to_owned(), peer.public_key.clone()),
                        ("AllowedIPs".to_owned(), allowed),
                        ("Enabled".to_owned(), peer.enabled.to_string()),
                    ],
                });
                edges.push(TopologyEdge {
                    id: format!("edge-{peer_id}"),
                    from: wg_id.clone(),
                    to: peer_id,
                    label: format!("Peer {}", peer.name),
                    protocol: "wireguard".to_owned(),
                    cipher: "X25519".to_owned(),
                    rtt_ms: 14,
                    rtt_estimated: true,
                    is_backup: false,
                    active: peer.enabled,
                    illustrative: false,
                });
            }
        }

        // 4. IPsec Site-to-Site WAN-to-WAN Tunnels positioned in back-left quadrant (-X, -Z)
        for (i_idx, ipsec) in cfg.vpn.ipsec.iter().enumerate() {
            let site_id = format!("ipsec-{}", ipsec.name);
            let sx = -6.0_f32;
            let sz = -2.8 - (i_idx as f32) * 3.2;
            let (proto, mode_desc) = match &ipsec.mode {
                IpsecMode::RouteBasedVti {
                    xfrm_iface,
                    if_id,
                    tunnel_address,
                } => (
                    "ipsec_vti",
                    format!("XFRM VTI {xfrm_iface} (if_id={if_id}, {tunnel_address})"),
                ),
                IpsecMode::PolicyBased => ("ipsec_policy", "Policy-Based Selectors".to_owned()),
            };
            let remotes = ipsec
                .remote_subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let locals = ipsec
                .local_subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");

            nodes.push(TopologyNode {
                id: site_id.clone(),
                label: format!("IPsec {}", ipsec.name),
                kind: "ipsec_site".to_owned(),
                zone: ipsec.zone.to_string(),
                endpoint: ipsec.remote_gateway.clone(),
                subnet: remotes.clone(),
                status: if ipsec.enabled { "Enabled" } else { "Disabled" }.to_owned(),
                illustrative: false,
                x: sx,
                y: 1.4,
                z: sz,
                details: vec![
                    ("Mode".to_owned(), mode_desc),
                    ("Primary WAN".to_owned(), ipsec.local_wan_iface.clone()),
                    (
                        "Backup WAN".to_owned(),
                        ipsec
                            .backup_wan_iface
                            .clone()
                            .unwrap_or_else(|| "none".to_owned()),
                    ),
                    ("Remote Gateway".to_owned(), ipsec.remote_gateway.clone()),
                    ("Local Subnets".to_owned(), locals),
                    ("Remote Subnets".to_owned(), remotes),
                    ("IKEv2 Proposal".to_owned(), ipsec.ike_proposals.clone()),
                    ("ESP Proposal".to_owned(), ipsec.esp_proposals.clone()),
                ],
            });

            edges.push(TopologyEdge {
                id: format!("edge-{site_id}-primary"),
                from: "detona-gw".to_owned(),
                to: site_id.clone(),
                label: format!("{} via {}", ipsec.name, ipsec.local_wan_iface),
                protocol: proto.to_owned(),
                cipher: "IKEv2 AES-256-GCM".to_owned(),
                rtt_ms: 22,
                rtt_estimated: true,
                is_backup: false,
                active: ipsec.enabled,
                illustrative: false,
            });

            if let Some(backup_wan) = &ipsec.backup_wan_iface {
                edges.push(TopologyEdge {
                    id: format!("edge-{site_id}-backup"),
                    from: "detona-gw".to_owned(),
                    to: site_id,
                    label: format!("{} Failover ({backup_wan})", ipsec.name),
                    protocol: proto.to_owned(),
                    cipher: "IKEv2 Standby".to_owned(),
                    rtt_ms: 48,
                    rtt_estimated: true,
                    is_backup: true,
                    active: ipsec.enabled,
                    illustrative: false,
                });
            }
        }

        // 5. Illustrative OpenVPN fallback: there is no `[vpn.openvpn]` schema yet, so this is always flagged as a sample
        nodes.push(TopologyNode {
            id: "ovpn-fallback".to_owned(),
            label: "OpenVPN TCP/443".to_owned(),
            kind: "openvpn".to_owned(),
            zone: "VPN_REMOTE".to_owned(),
            endpoint: "TCP/443 Fallback".to_owned(),
            subnet: "10.251.0.0/24".to_owned(),
            status: "Not configured".to_owned(),
            illustrative: true,
            x: -1.8,
            y: 2.3,
            z: 5.2,
            details: vec![
                ("Provider".to_owned(), "VpnBackendKind::OpenVpn".to_owned()),
                ("Transport".to_owned(), "TCP/443".to_owned()),
                ("Cipher".to_owned(), "TLS 1.3 + AES-256-GCM".to_owned()),
            ],
        });
        edges.push(TopologyEdge {
            id: "edge-ovpn-fallback".to_owned(),
            from: "detona-gw".to_owned(),
            to: "ovpn-fallback".to_owned(),
            label: "OpenVPN Fallback (TCP/443)".to_owned(),
            protocol: "openvpn".to_owned(),
            cipher: "TLS 1.3 / AES-256-GCM".to_owned(),
            rtt_ms: 19,
            rtt_estimated: true,
            is_backup: true,
            active: false,
            illustrative: true,
        });

        Self {
            gateway_name: "Detona Edge GW".to_owned(),
            nodes,
            edges,
        }
    }
}

/// Renders the VPN topology view with `selected` (or the gateway) open in the inspector.
#[must_use]
pub fn render_vpn_topology_panel(graph: &VpnTopologyGraph, selected: Option<&str>) -> String {
    let current = selected
        .and_then(|id| graph.nodes.iter().find(|n| n.id == id))
        .or_else(|| graph.nodes.first());
    let inspector = current.map_or_else(String::new, render_node_inspector_card);

    let mut node_buttons = String::new();
    let mut legend = String::new();
    let mut seen_kinds: Vec<&str> = Vec::new();
    for node in &graph.nodes {
        let is_current = current.is_some_and(|c| c.id == node.id);
        node_buttons.push_str(&format!(
            r##"<button type="button" class="node-btn" data-node-id="{id}" aria-pressed="{is_current}" hx-get="/ui/vpn-topology/node/{url}" hx-target="#vpn-node-inspector" hx-swap="innerHTML">{glyph}{lbl}</button>"##,
            id = esc(&node.id),
            url = url_encode(&node.id),
            glyph = shape_glyph(&node.kind),
            lbl = esc(&node.label),
        ));
        if !seen_kinds.contains(&node.kind.as_str()) {
            seen_kinds.push(&node.kind);
            legend.push_str(&format!(
                "<li>{}{}</li>",
                shape_glyph(&node.kind),
                node.kind_label()
            ));
        }
    }

    let mut edge_rows = String::new();
    for edge in &graph.edges {
        let rtt = if edge.rtt_estimated {
            format!(
                r#"<span data-sample="true">~{} ms</span> {}"#,
                edge.rtt_ms,
                config_preview_badge()
            )
        } else {
            format!("{} ms", edge.rtt_ms)
        };
        edge_rows.push_str(&format!(
            r#"<tr{sample}>
  <th scope="row">{label}</th>
  <td>{proto}</td>
  <td><code>{cipher}</code></td>
  <td class="num">{rtt}</td>
  <td>{role}</td>
  <td>{state}</td>
</tr>"#,
            sample = if edge.illustrative { r#" data-sample="true""# } else { "" },
            label = esc(&edge.label),
            proto = badge(edge.protocol_label(), edge.tone()),
            cipher = esc(&edge.cipher),
            role = if edge.is_backup { "Backup" } else { "Primary" },
            state = if edge.illustrative {
                status_badge("Not configured", "muted")
            } else if edge.active {
                status_badge("Enabled", "allow")
            } else {
                status_badge("Disabled", "muted")
            },
        ));
    }

    format!(
        r##"<section class="panel-stack" data-view="vpn">
  <div class="page-head">
    <div><h1>VPN topology</h1><p class="muted">Drawn from configuration. Tunnel health and latency are not probed.</p></div>
    {preview}
  </div>

  <div class="topology-grid">
    <div class="card stage-card">
      <div id="vpn-3d-stage" class="vpn-3d-stage" data-topology-url="/api/v1/vpn/topology" role="application" tabindex="0" aria-label="3D VPN topology" aria-describedby="vpn-3d-help">
        <div id="vpn-3d-labels" class="vpn-3d-labels" aria-hidden="true"></div>
      </div>
      <div class="stage-toolbar" role="toolbar" aria-label="3D view controls">
        <button type="button" class="btn btn-secondary" data-3d="zoom-in" aria-label="Zoom in">+</button>
        <button type="button" class="btn btn-secondary" data-3d="zoom-out" aria-label="Zoom out">&minus;</button>
        <button type="button" class="btn btn-secondary" data-3d="left" aria-label="Rotate left">&larr;</button>
        <button type="button" class="btn btn-secondary" data-3d="right" aria-label="Rotate right">&rarr;</button>
        <button type="button" class="btn btn-secondary" data-3d="up" aria-label="Tilt up">&uarr;</button>
        <button type="button" class="btn btn-secondary" data-3d="down" aria-label="Tilt down">&darr;</button>
        <button type="button" class="btn btn-secondary" data-3d="orbit" aria-pressed="false">Auto-rotate</button>
        <button type="button" class="btn btn-secondary" data-3d="packets" aria-pressed="false">Animate links</button>
        <button type="button" class="btn btn-secondary" data-3d="reset">Reset view</button>
      </div>
      <p class="muted" id="vpn-3d-help">Focus the scene, then use arrow keys to rotate and + or - to zoom. Moving dots are illustrative, not live traffic.</p>
      <ul class="legend" aria-label="Shape legend">{legend}</ul>
      <div class="node-list" role="group" aria-label="Inspect a node">{node_buttons}</div>
    </div>
    <section class="card" id="vpn-node-inspector" aria-label="Node details" aria-live="polite" tabindex="-1">{inspector}</section>
  </div>

  <div class="card">
    <h2>Tunnel paths</h2>
    {schematic}
  </div>

  <div class="card">
    <div class="row-between"><h2>Links</h2><span class="badge badge-slate">{edge_count} total</span></div>
    <div class="table-wrap" role="region" aria-label="Links table" tabindex="0"><table>
      <thead><tr><th scope="col">Link</th><th scope="col">Protocol</th><th scope="col">Cryptography</th><th scope="col" class="num">Estimated RTT</th><th scope="col">Path</th><th scope="col">Config state</th></tr></thead>
      <tbody>{edge_rows}</tbody>
    </table></div>
  </div>
</section>"##,
        preview = config_preview_badge(),
        schematic = render_vpn_tunnel_schematic_svg(graph),
        edge_count = graph.edges.len(),
    )
}

/// Renders the HTMX node inspector detail card returned by `GET /ui/vpn-topology/node/{id}`.
#[must_use]
pub fn render_node_inspector_card(node: &TopologyNode) -> String {
    let mut rows = String::new();
    let summary = [
        ("Zone", node.zone.as_str()),
        ("Endpoint", node.endpoint.as_str()),
        ("Scope", node.subnet.as_str()),
    ];
    let details = node.details.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    for (key, value) in summary.into_iter().chain(details) {
        rows.push_str(&format!(
            r#"<div class="kv-row"><dt>{}</dt><dd><code>{}</code></dd></div>"#,
            esc(key),
            esc(if value.is_empty() { "none" } else { value }),
        ));
    }
    let state = match node.status.as_str() {
        "Configured" | "Enabled" => status_badge(&node.status, "allow"),
        _ => status_badge(&node.status, "muted"),
    };

    format!(
        r#"<div class="inspector-body" data-inspected-node="{id}"{sample}>
  <p class="inspector-kind">{glyph}{kind}</p>
  <h2>{label}</h2>
  <div class="btn-group">{state}{preview}</div>
  <dl class="kv-list">{rows}</dl>
</div>"#,
        id = esc(&node.id),
        sample = if node.illustrative { r#" data-sample="true""# } else { "" },
        glyph = shape_glyph(&node.kind),
        kind = node.kind_label(),
        label = esc(&node.label),
        preview = if node.illustrative { config_preview_badge() } else { "" },
    )
}
