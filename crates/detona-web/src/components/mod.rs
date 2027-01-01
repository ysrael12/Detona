//! Composable Server-Side HTML + HTMX UI components (Spec 16 & 17 / ADR-0007).
//!
//! Every dynamic string passes through [`esc`] to prevent XSS, and all assets
//! (HTMX + Three.js + CSS/JS) are embedded locally via `rust-embed` so strict
//! `Content-Security-Policy: default-src 'self'` works offline over WireGuard VPN.
//! Markup must therefore never carry inline styles, inline scripts, or event attributes.

pub mod auth;
pub mod feeds;
pub mod icons;
pub mod metrics;
pub mod network_art;
pub mod overview;
pub mod policies;
pub mod rbac;
pub mod search;
pub mod vpn_topology;

use crate::auth::SessionInfo;
use crate::http::CSRF_HEADER;
use chrono::Utc;
use icons::icon;

/// Navigation destination rendered in the sidebar, mobile drawer, and command palette.
#[derive(Debug, Clone, Copy)]
pub struct NavItem {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub icon: &'static str,
}

/// Sidebar groups in display order.
pub const NAV_GROUPS: [(&str, &[NavItem]); 3] = [
    (
        "Monitor",
        &[
            NavItem {
                id: "overview",
                label: "Overview",
                url: "/ui/overview",
                icon: "overview",
            },
            NavItem {
                id: "vpn",
                label: "VPN topology",
                url: "/ui/vpn-topology",
                icon: "topology",
            },
            NavItem {
                id: "metrics",
                label: "Metrics",
                url: "/ui/metrics",
                icon: "metrics",
            },
        ],
    ),
    (
        "Security",
        &[
            NavItem {
                id: "policies",
                label: "Policies",
                url: "/ui/policies",
                icon: "policies",
            },
            NavItem {
                id: "feeds",
                label: "Threat feeds",
                url: "/ui/feeds",
                icon: "feeds",
            },
        ],
    ),
    (
        "Admin",
        &[NavItem {
            id: "rbac",
            label: "Users and roles",
            url: "/ui/rbac",
            icon: "users",
        }],
    ),
];

/// HTMX attributes shared by every control that replaces the main workspace.
pub(crate) const WORKSPACE_SWAP: &str = r##"hx-target="#workspace" hx-swap="innerHTML" hx-indicator="#workspace-loading" hx-sync="#workspace:replace""##;

/// Escapes HTML special characters to guarantee XSS-safe server-side rendering.
#[must_use]
pub fn esc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Percent-encodes a single URL path segment or query value (RFC 3986 unreserved set).
#[must_use]
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Converts arbitrary text into a fragment safe to use inside an HTML `id`.
#[must_use]
pub fn dom_slug(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Truncates `input` to `max` characters, appending an ellipsis when shortened.
#[must_use]
pub fn truncate(input: &str, max: usize) -> String {
    if input.chars().count() <= max {
        return input.to_owned();
    }
    let mut out: String = input.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Formats a measurement, or a dash when nothing measures it.
#[must_use]
pub fn measured<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "—".to_owned(), |v| v.to_string())
}

/// Renders a neutral or toned text badge (`accent`, `wg`, `warn`, `allow`, `drop`, `slate`).
#[must_use]
pub fn badge(label: &str, tone: &str) -> String {
    format!(
        r#"<span class="badge badge-{}">{}</span>"#,
        esc(tone),
        esc(label)
    )
}

/// Renders a status badge pairing tone with a distinct icon so color is never the only signal.
#[must_use]
pub fn status_badge(label: &str, tone: &str) -> String {
    let glyph = match tone {
        "allow" => "check",
        "drop" => "block",
        "warn" => "warn",
        _ => "minus",
    };
    format!(
        r#"<span class="badge badge-{}">{}{}</span>"#,
        esc(tone),
        icon(glyph),
        esc(label)
    )
}

/// Marks values derived from static configuration instead of live telemetry.
#[must_use]
pub fn config_preview_badge() -> &'static str {
    r#"<span class="badge badge-preview" data-sample="true">Config Preview</span>"#
}

/// Renders a reusable KPI metric card component.
#[must_use]
pub fn kpi_card(label: &str, value: &str, subtitle: &str, tone: &str) -> String {
    format!(
        r#"<div class="kpi">
  <dt class="kpi-label">{label}</dt>
  <dd class="kpi-value tone-{tone}">{value}</dd>
  <dd class="kpi-sub">{sub}</dd>
</div>"#,
        tone = esc(tone),
        label = esc(label),
        value = esc(value),
        sub = esc(subtitle),
    )
}

/// Renders an HTMX toast notification (`hx-swap-oob="beforeend"`), toned `allow` or `drop`.
#[must_use]
pub fn toast_oob(message: &str, tone: &str) -> String {
    format!(
        r#"<div id="toast-stack" hx-swap-oob="beforeend"><div class="toast toast-{tone}">{glyph}<span>{msg}</span><button type="button" class="icon-btn" data-dismiss-toast aria-label="Dismiss notification">{close}</button></div></div>"#,
        tone = esc(tone),
        glyph = icon(if tone == "drop" { "block" } else { "check" }),
        msg = esc(message),
        close = icon("close"),
    )
}

/// Renders the shared `empty` state: icon, title, one sentence, and at most one action.
#[must_use]
pub fn render_empty_state(icon_name: &str, title: &str, body: &str, action_html: &str) -> String {
    format!(
        r#"<div class="empty-state">{}<h3>{}</h3><p class="muted">{}</p>{action_html}</div>"#,
        icon(icon_name),
        esc(title),
        esc(body),
    )
}

/// Renders the static `loading` skeleton used behind `.htmx-indicator`.
#[must_use]
pub fn render_skeleton_table(rows: usize) -> String {
    format!(
        r#"<div class="skeleton" aria-hidden="true"><div class="skeleton-head"></div>{}</div>"#,
        r#"<div class="skeleton-row"></div>"#.repeat(rows)
    )
}

/// One entry in an error summary, optionally linked to the invalid control's `id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field_id: &'static str,
    pub message: String,
}

/// Renders the focusable `error` banner with links to each invalid field and an optional Retry.
#[must_use]
pub fn render_error_banner(
    id: &str,
    title: &str,
    errors: &[FieldError],
    retry_url: Option<&str>,
) -> String {
    let mut items = String::new();
    for err in errors {
        items.push_str(&if err.field_id.is_empty() {
            format!("<li>{}</li>", esc(&err.message))
        } else {
            format!(
                r##"<li><a href="#{}">{}</a></li>"##,
                esc(err.field_id),
                esc(&err.message)
            )
        });
    }
    let list = if items.is_empty() {
        String::new()
    } else {
        format!("<ul>{items}</ul>")
    };
    let retry = retry_url.map_or_else(String::new, |url| {
        format!(
            r#"<button type="button" class="btn btn-secondary" data-retry hx-get="{}" {WORKSPACE_SWAP}>Retry</button>"#,
            esc(url)
        )
    });
    format!(
        r#"<div class="error-banner" id="{id}" role="alert" tabindex="-1" data-focus-on-swap>{glyph}<div><p class="error-title">{title}</p>{list}{retry}</div></div>"#,
        id = esc(id),
        glyph = icon("block"),
        title = esc(title),
    )
}

/// Renders the freshness, state, and pause controls for a view containing `#live-region`.
#[must_use]
pub fn render_telemetry_bar(refresh_url: &str) -> String {
    format!(
        r##"<div class="telemetry-bar" data-live-bar>
  <span class="badge badge-allow" data-live-state role="status">Live</span>
  <span class="muted">Updated <time data-live-time>{now}</time> UTC</span>
  <button type="button" class="btn btn-secondary" data-live-toggle aria-pressed="false">Pause Live Updates</button>
  <button type="button" class="btn btn-secondary" id="live-refresh" hx-get="{url}" hx-target="#live-region" hx-swap="outerHTML">Refresh now</button>
</div>"##,
        now = utc_clock(),
        url = esc(refresh_url),
    )
}

/// Wraps polled content; `assets/console.js` cancels polls while hidden or paused.
#[must_use]
pub fn render_live_region(url: &str, inner: &str) -> String {
    format!(
        r#"<div id="live-region" class="panel-stack" data-live data-updated="{now}" hx-get="{url}" hx-trigger="every 5s" hx-swap="outerHTML">{inner}</div>"#,
        now = utc_clock(),
        url = esc(url),
    )
}

fn utc_clock() -> String {
    Utc::now().format("%H:%M:%S").to_string()
}

fn theme_toggle() -> String {
    format!(
        r#"<button type="button" class="icon-btn" data-theme-toggle aria-label="Switch color theme">{}{}</button>"#,
        icon("sun"),
        icon("moon")
    )
}

fn brand() -> String {
    r#"<div class="brand"><svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M3 3h11l7 9-7 9H3z"/><path class="brand-cut" d="M3 12h11"/></svg><span class="brand-name">DETONA</span></div>"#
        .to_owned()
}

/// Renders the full HTML5 document loading only same-origin embedded assets.
#[must_use]
pub fn render_page_shell(
    session: Option<&SessionInfo>,
    initial_body: &str,
    simulation: bool,
) -> String {
    let app_inner = match session {
        Some(sess) => render_authenticated_layout(sess, "overview", initial_body, simulation),
        None => render_auth_layout(initial_body),
    };

    // htmx ignores 4xx bodies by default, which would hide every validation and auth error.
    // Its indicator <style> injection and eval() support are both incompatible with the strict CSP.
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="htmx-config" content='{{"includeIndicatorStyles":false,"allowEval":false,"timeout":15000,"responseHandling":[{{"code":"204","swap":false}},{{"code":"[234]..","swap":true}},{{"code":"5..","swap":false,"error":true}}]}}' />
  <title>Detona firewall console</title>
  <link rel="icon" type="image/svg+xml" href="/assets/favicon.svg" />
  <script src="/assets/theme.js"></script>
  <link rel="stylesheet" href="/assets/style.css" />
  <script src="/assets/vendor/htmx.min.js" defer></script>
  <script src="/assets/vendor/three.min.js" defer></script>
  <script src="/assets/console.js" defer></script>
  <script src="/assets/vpn-topology-3d.js" defer></script>
</head>
<body>
  <a class="skip-link" href="#workspace">Skip to main content</a>
  <div id="app-root">{app_inner}</div>
  <div id="toast-stack" class="toast-stack" role="status" aria-live="polite"></div>
  <div id="sr-announcer" class="sr-only" role="status" aria-live="polite"></div>
</body>
</html>"##
    )
}

/// Renders the signed-out layout hosting the login and MFA cards.
#[must_use]
pub fn render_auth_layout(card_html: &str) -> String {
    format!(
        r#"<div class="auth-shell">
  <header class="topbar">{brand}<div class="topbar-actions">{theme}</div></header>
  <main id="workspace" class="workspace" tabindex="-1"><div id="auth-container">{card_html}</div></main>
  {footer}
</div>"#,
        brand = brand(),
        theme = theme_toggle(),
        footer = render_footer(),
    )
}

fn render_footer() -> String {
    format!(
        r#"<footer class="app-footer"><span>detona-web v{}</span><span><code>table inet detona</code></span></footer>"#,
        env!("CARGO_PKG_VERSION")
    )
}

fn render_nav(active: &str, label: &str) -> String {
    let mut groups = String::new();
    for (group, items) in NAV_GROUPS {
        let mut links = String::new();
        for item in items {
            let current = if item.id == active {
                r#" aria-current="page""#
            } else {
                ""
            };
            links.push_str(&format!(
                r#"<li><button type="button" class="nav-btn" data-nav="{id}" data-label="{label}"{current} hx-get="{url}" {WORKSPACE_SWAP}>{icon}<span class="nav-label">{label}</span></button></li>"#,
                id = item.id,
                url = item.url,
                icon = icon(item.icon),
                label = item.label,
            ));
        }
        groups.push_str(&format!(
            r#"<details class="nav-group" open><summary>{group}</summary><ul>{links}</ul></details>"#
        ));
    }
    format!(r#"<nav aria-label="{}">{groups}</nav>"#, esc(label))
}

/// Renders the authenticated two-track shell: sidebar, solid topbar, scrolling workspace, footer.
#[must_use]
pub fn render_authenticated_layout(
    session: &SessionInfo,
    active_tab: &str,
    workspace_html: &str,
    simulation: bool,
) -> String {
    let crumb = NAV_GROUPS
        .iter()
        .flat_map(|(_, items)| items.iter())
        .find(|item| item.id == active_tab)
        .map_or("Overview", |item| item.label);

    format!(
        r##"<div class="app-shell" hx-headers="{csrf_header}">
  <aside class="sidebar" aria-label="Primary navigation">
    {brand}
    {nav}
  </aside>
  <header class="topbar">
    <button type="button" class="icon-btn mobile-only" data-open-dialog="mobile-nav-drawer" aria-haspopup="dialog" aria-label="Open navigation">{menu}</button>
    <p class="crumb"><span class="crumb-root">Console / </span><span data-crumb>{crumb}</span></p>
    {mode}
    <div class="topbar-actions">
      <button type="button" class="btn btn-secondary search-trigger" data-open-dialog="cmd-palette" aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K" aria-label="Search the console">{search}<span class="search-text">Search</span><kbd>Ctrl K</kbd></button>
      {theme}
      <span class="session-user"><span class="session-name">{user}</span>{role}</span>
      <button type="button" class="btn btn-secondary" hx-post="/ui/auth/logout" hx-target="#app-root" hx-swap="innerHTML">Sign out</button>
    </div>
  </header>
  <main id="workspace" class="workspace" tabindex="-1">{workspace_html}</main>
  <div id="workspace-loading" class="workspace-loading htmx-indicator"><span class="sr-only">Loading view</span>{skeleton}</div>
  {footer}
</div>
<dialog id="mobile-nav-drawer" class="drawer" aria-label="Navigation">
  <div class="drawer-head">{brand}<button type="button" class="icon-btn" data-close-dialog aria-label="Close navigation">{close}</button></div>
  {drawer_nav}
</dialog>
<dialog id="cmd-palette" class="palette" aria-label="Search the console">
  <div class="palette-head">
    <label class="sr-only" for="cmd-input">Search views, rules, feeds, zones, and tunnels</label>
    {search}<input id="cmd-input" name="q" type="search" autocomplete="off" spellcheck="false" placeholder="Rule, feed, zone, or tunnel" hx-get="/ui/search" hx-trigger="input changed delay:200ms, palette:open" hx-target="#cmd-results" hx-swap="innerHTML" hx-sync="this:replace" />
    <button type="button" class="icon-btn" data-close-dialog aria-label="Close search">{close}</button>
  </div>
  <div id="cmd-results" class="palette-results"></div>
</dialog>
<template id="tpl-network-error">{net_error}</template>"##,
        brand = brand(),
        nav = render_nav(active_tab, "Console sections"),
        drawer_nav = render_nav(active_tab, "Console sections, mobile"),
        menu = icon("menu"),
        search = icon("search"),
        close = icon("close"),
        theme = theme_toggle(),
        user = esc(&session.username),
        role = badge(session.role.label(), "slate"),
        csrf_header = esc(&serde_json::json!({ CSRF_HEADER: session.csrf_token }).to_string()),
        mode = if simulation {
            status_badge("Simulation", "warn")
        } else {
            String::new()
        },
        skeleton = render_skeleton_table(6),
        footer = render_footer(),
        net_error = render_error_banner(
            "network-error",
            "This view could not be loaded. Check the VPN connection, then retry.",
            &[],
            Some("/ui/overview"),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_escape_encode_and_truncate() {
        assert_eq!(
            esc(r#"<a b="c">'&"#),
            "&lt;a b=&quot;c&quot;&gt;&#x27;&amp;"
        );
        assert_eq!(url_encode("a/b c?é"), "a%2Fb%20c%3F%C3%A9");
        assert_eq!(dom_slug("feed one/2"), "feed-one-2");
        assert_eq!(truncate("matriz", 6), "matriz");
        assert_eq!(truncate("matriz-filial", 6), "matri…");
    }

    #[test]
    fn error_banner_links_fields_and_escapes_messages() {
        let html = render_error_banner(
            "e",
            "Fix",
            &[FieldError {
                field_id: "policy-port",
                message: "<bad>".to_owned(),
            }],
            Some("/ui/policies"),
        );
        assert!(html.contains(r##"href="#policy-port""##));
        assert!(html.contains("&lt;bad&gt;"));
        assert!(html.contains(r#"role="alert" tabindex="-1""#));
        assert!(html.contains("data-retry"));
    }
}
