//! Inline SVG icon set (24×24 grid, 1.75 stroke, `currentColor`) and topology shape glyphs.
//!
//! Icons are always decorative (`aria-hidden="true"`): the accessible name lives in adjacent text.

/// Returns a decorative stroke icon. Unknown names render an empty, still valid, `<svg>`.
#[must_use]
pub fn icon(name: &str) -> String {
    let body = match name {
        "overview" => r#"<path d="M4 13h6V4H4zM14 20h6V4h-6zM4 20h6v-3H4z"/>"#,
        "topology" => {
            r#"<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M10.8 7.2 6.2 16.8M13.2 7.2l4.6 9.6M7.5 19h9"/>"#
        }
        "metrics" => r#"<path d="M4 4v16h16M8 16v-4M12 16V8M16 16v-6"/>"#,
        "policies" => r#"<path d="M4 6h10M4 12h16M4 18h7M17 4v4M14 16v4"/>"#,
        "feeds" => r#"<path d="M12 3 5 6v5c0 4.6 2.9 8.2 7 10 4.1-1.8 7-5.4 7-10V6zM12 8v4M12 15.5v.5"/>"#,
        "users" => {
            r#"<circle cx="9" cy="8" r="3.5"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 5a3.5 3.5 0 0 1 0 6.5M18 14.6c1.8.9 3 2.9 3 5.4"/>"#
        }
        "menu" => r#"<path d="M4 7h16M4 12h16M4 17h16"/>"#,
        "close" => r#"<path d="m6 6 12 12M18 6 6 18"/>"#,
        "search" => r#"<circle cx="11" cy="11" r="6"/><path d="m20 20-4.6-4.6"/>"#,
        "sun" => {
            r#"<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4"/>"#
        }
        "moon" => r#"<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>"#,
        "check" => r#"<path d="m5 12.5 4.5 4.5L19 7.5"/>"#,
        "block" => r#"<circle cx="12" cy="12" r="8.5"/><path d="m6 6 12 12"/>"#,
        "warn" => r#"<path d="M12 4 2.8 20h18.4zM12 10v4M12 17v.5"/>"#,
        "minus" => r#"<path d="M6 12h12"/>"#,
        "lock" => r#"<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#,
        "zone" => r#"<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 10h16M10 10v10"/>"#,
        _ => "",
    };
    format!(
        r#"<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">{body}</svg>"#
    )
}

/// Returns the 2D hardware silhouette glyph matching the procedural Three.js model for a topology node `kind`.
#[must_use]
pub fn shape_glyph(kind: &str) -> String {
    let body = match kind {
        // NGFW 2U chassis + floating core diamond
        "gateway" => {
            r#"<path d="M8 1.5 11.2 4.7 8 7.9 4.8 4.7z"/><rect x="2" y="9.5" width="12" height="4.5" rx="1"/>"#
        }
        // Hexagonal crypto hub + transceiver mast
        "wireguard" => {
            r#"<path d="M8 1.5v3M4.8 5.5h6.4L13.5 9.8 11.2 14H4.8L2.5 9.8z"/><circle cx="8" cy="1.5" r="1"/>"#
        }
        // Laptop / admin endpoint silhouette
        "wireguard_peer" => {
            r#"<rect x="3" y="3" width="10" height="7" rx="1"/><path d="M1.5 12h13l-1.2 1.8H2.7z"/>"#
        }
        // 3U server rack tower + vault arch
        "ipsec_site" => {
            r#"<path d="M6 4V2.8a2 2 0 0 1 4 0V4"/><rect x="3" y="4" width="10" height="3"/><rect x="3" y="7.8" width="10" height="3"/><rect x="3" y="11.6" width="10" height="2.8"/>"#
        }
        // Concentric TLS portal ring + core
        "openvpn" => {
            r#"<circle class="glyph-ring" cx="8" cy="7.5" r="5"/><circle cx="8" cy="7.5" r="1.6"/><path d="M4 14h8"/>"#
        }
        // Geodesic WAN globe
        "zone_wan" => {
            r#"<circle class="glyph-ring" cx="8" cy="8" r="6"/><ellipse class="glyph-ring" cx="8" cy="8" rx="2.8" ry="6"/><path d="M2.2 8h11.6"/>"#
        }
        // Dual DMZ server blades
        "zone_dmz" => {
            r#"<rect x="1.5" y="4" width="13" height="3.4" rx="0.8"/><rect x="1.5" y="8.8" width="13" height="3.4" rx="0.8"/>"#
        }
        // Enterprise switch chassis
        _ => r#"<rect x="1.5" y="5.2" width="13" height="5.6" rx="1"/><circle cx="4.2" cy="8" r="0.9"/><circle cx="7" cy="8" r="0.9"/><circle cx="9.8" cy="8" r="0.9"/>"#,
    };
    format!(
        r#"<svg class="glyph glyph-{kind}" viewBox="0 0 16 16" aria-hidden="true" focusable="false">{body}</svg>"#,
        kind = super::esc(kind)
    )
}
