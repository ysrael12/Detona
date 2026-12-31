//! Threat Intelligence Feeds HTMX component with dynamic profile filtering (Spec 08).

use crate::components::{
    WORKSPACE_SWAP, badge, dom_slug, esc, render_empty_state, status_badge,
};
use detona_intel::ThreatFeedConfig;

/// Formats a refresh interval in the largest unit that divides it exactly.
fn human_interval(secs: u64) -> String {
    match secs {
        s if s > 0 && s % 86_400 == 0 => format!("{} d", s / 86_400),
        s if s > 0 && s % 3_600 == 0 => format!("{} h", s / 3_600),
        s if s > 0 && s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

/// Renders the Threat Feeds panel with HTMX profile filter buttons.
#[must_use]
pub fn render_feeds_panel(feeds: &[ThreatFeedConfig], active_profile: Option<&str>) -> String {
    let profiles = [
        (None, "All feeds"),
        (Some("security_core"), "Security core"),
        (Some("privacy_and_ads"), "Privacy and ads"),
        (Some("aggressive"), "Aggressive"),
    ];

    let mut filter_btns = String::new();
    for (prof, label) in profiles {
        let url = prof.map_or_else(
            || "/ui/feeds".to_owned(),
            |p| format!("/ui/feeds?profile={p}"),
        );
        filter_btns.push_str(&format!(
            r#"<button type="button" id="feed-filter-{id}" class="btn btn-secondary" aria-pressed="{pressed}" hx-get="{url}" {WORKSPACE_SWAP}>{label}</button>"#,
            id = prof.unwrap_or("all"),
            pressed = active_profile == prof,
        ));
    }

    let filtered: Vec<&ThreatFeedConfig> = feeds
        .iter()
        .filter(|f| active_profile.is_none_or(|p| f.profile == p))
        .collect();

    let mut rows = String::new();
    for f in &filtered {
        rows.push_str(&format!(
            r#"<tr id="feed-row-{slug}" tabindex="-1">
  <th scope="row">{name}</th>
  <td>{prof}</td>
  <td><code>{fmt:?}</code></td>
  <td><code>{dir:?}</code></td>
  <td class="num">{refresh}</td>
  <td class="num">{max}</td>
  <td>{act}</td>
</tr>"#,
            slug = dom_slug(&f.name),
            name = esc(&f.name),
            prof = badge(&f.profile, "slate"),
            fmt = f.format,
            dir = f.direction,
            refresh = human_interval(f.refresh_interval_secs),
            max = f.max_entries,
            act = status_badge(&f.action.to_string(), "drop"),
        ));
    }

    let content = if filtered.is_empty() {
        let (body, action) = if active_profile.is_some() {
            (
                "No configured feed uses this profile.",
                format!(
                    r#"<button type="button" class="btn btn-primary" hx-get="/ui/feeds" {WORKSPACE_SWAP}>Show all feeds</button>"#
                ),
            )
        } else {
            (
                "Start the console with a feed presets file to load threat intelligence sources.",
                String::new(),
            )
        };
        render_empty_state("feeds", "No threat feeds", body, &action)
    } else {
        format!(
            r#"<div class="table-wrap" role="region" aria-label="Threat feeds table" tabindex="0"><table>
<thead><tr><th scope="col">Feed</th><th scope="col">Profile</th><th scope="col">Format</th><th scope="col">Direction</th><th scope="col" class="num">Refresh</th><th scope="col" class="num">Max entries</th><th scope="col">Action</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
        )
    };

    format!(
        r#"<section class="panel-stack" data-view="feeds">
  <div class="page-head">
    <div><h1>Threat feeds</h1><p class="muted">Addresses in <code>always_exclude</code> are removed from every feed to prevent lockout.</p></div>
    <span class="badge badge-slate">{count} shown</span>
  </div>
  <div class="btn-group" role="group" aria-label="Filter by profile">{filter_btns}</div>
  <div class="card">{content}</div>
</section>"#,
        count = filtered.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_are_humanized_and_empty_state_is_rendered() {
        assert_eq!(human_interval(21_600), "6 h");
        assert_eq!(human_interval(90), "90 s");
        assert_eq!(human_interval(0), "0 s");
        assert!(render_feeds_panel(&[], None).contains("empty-state"));
        assert!(render_feeds_panel(&[], Some("aggressive")).contains("Show all feeds"));
    }
}
