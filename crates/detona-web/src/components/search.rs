//! Command palette search across views, rules, feeds, zones, and VPN tunnels (Spec 17 §4).

use crate::components::icons::icon;
use crate::components::vpn_topology::VpnTopologyGraph;
use crate::components::{NAV_GROUPS, WORKSPACE_SWAP, dom_slug, esc, url_encode};
use detona_core::PolicyRule;
use detona_intel::ThreatFeedConfig;

const MAX_RESULTS: usize = 12;

struct Hit {
    icon: &'static str,
    label: String,
    context: String,
    url: String,
    /// DOM id revealed and focused after the destination view is swapped in.
    jump: Option<String>,
}

/// Renders palette results for `query`; an empty query lists every view.
#[must_use]
pub fn render_search_results(
    query: &str,
    policies: &[PolicyRule],
    feeds: &[ThreatFeedConfig],
    graph: &VpnTopologyGraph,
) -> String {
    let needle = query.trim().to_lowercase();
    let matches = |haystack: &str| haystack.to_lowercase().contains(&needle);

    let mut hits: Vec<Hit> = NAV_GROUPS
        .iter()
        .flat_map(|(_, items)| items.iter())
        .filter(|item| matches(item.label))
        .map(|item| Hit {
            icon: item.icon,
            label: item.label.to_owned(),
            context: "View".to_owned(),
            url: item.url.to_owned(),
            jump: None,
        })
        .collect();

    if !needle.is_empty() {
        hits.extend(
            policies
                .iter()
                .filter(|p| matches(&format!("#{} {} {}", p.id, p.name, p.action)))
                .map(|p| Hit {
                    icon: "policies",
                    label: p.name.clone(),
                    context: format!("Rule #{} · {}", p.id, p.action),
                    url: "/ui/policies".to_owned(),
                    jump: Some(format!("policy-row-{}", p.id)),
                }),
        );
        hits.extend(
            graph
                .nodes
                .iter()
                .filter(|n| matches(&format!("{} {} {}", n.label, n.endpoint, n.subnet)))
                .map(|n| Hit {
                    icon: if n.kind.starts_with("zone") {
                        "zone"
                    } else {
                        "topology"
                    },
                    label: n.label.clone(),
                    context: n.kind_label().to_owned(),
                    url: format!("/ui/vpn-topology?node={}", url_encode(&n.id)),
                    jump: Some("vpn-node-inspector".to_owned()),
                }),
        );
        hits.extend(
            feeds
                .iter()
                .filter(|f| matches(&format!("{} {}", f.name, f.profile)))
                .map(|f| Hit {
                    icon: "feeds",
                    label: f.name.clone(),
                    context: format!("Feed · {}", f.profile),
                    url: "/ui/feeds".to_owned(),
                    jump: Some(format!("feed-row-{}", dom_slug(&f.name))),
                }),
        );
    }

    if hits.is_empty() {
        return format!(
            r#"<p class="palette-status" role="status">No matches for “{}”. Try a rule ID, zone, or feed name.</p>"#,
            esc(query.trim())
        );
    }

    let total = hits.len();
    let mut items = String::new();
    for hit in hits.iter().take(MAX_RESULTS) {
        let jump = hit
            .jump
            .as_ref()
            .map_or_else(String::new, |id| format!(r#" data-jump="{}""#, esc(id)));
        items.push_str(&format!(
            r#"<li><button type="button" class="palette-item" data-palette-item{jump} hx-get="{url}" {WORKSPACE_SWAP}>{icon}<span class="palette-label">{label}</span><span class="muted">{context}</span></button></li>"#,
            url = esc(&hit.url),
            icon = icon(hit.icon),
            label = esc(&hit.label),
            context = esc(&hit.context),
        ));
    }
    let status = if total > MAX_RESULTS {
        format!("Showing {MAX_RESULTS} of {total} results")
    } else {
        format!("{total} result{}", if total == 1 { "" } else { "s" })
    };
    format!(r#"<ul>{items}</ul><p class="palette-status" role="status">{status}</p>"#)
}
