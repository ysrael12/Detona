//! Firewall Policies CRUD HTMX component with RBAC gating and Safe Apply controls (Spec 05, 16 & 17).

use crate::auth::UserRole;
use crate::components::icons::icon;
use crate::components::{
    FieldError, badge, esc, render_empty_state, render_error_banner, status_badge,
};
use crate::policy_draft::{CONFIRM_WINDOW_SECS, DraftStatus};
use detona_core::{Action, MatchList, PolicyRule};

/// Submitted (or default) values of the policy creation form plus any validation errors.
#[derive(Debug, Clone, Default)]
pub struct PolicyFormView {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub dst_port: String,
    pub action: String,
    pub log: bool,
    pub errors: Vec<FieldError>,
}

impl PolicyFormView {
    /// Creates a blank form suggesting the next free rule ID.
    #[must_use]
    pub fn blank(policies: &[PolicyRule]) -> Self {
        let next = policies.iter().map(|p| p.id).max().unwrap_or(0) + 10;
        Self {
            id: next.min(65_000).to_string(),
            protocol: "tcp".to_owned(),
            action: "accept".to_owned(),
            log: true,
            ..Self::default()
        }
    }

    fn error_for(&self, field_id: &str) -> Option<&FieldError> {
        self.errors.iter().find(|e| e.field_id == field_id)
    }

    /// Returns `(aria attributes, inline message)` for `field_id`.
    fn error_markup(&self, field_id: &str) -> (String, String) {
        self.error_for(field_id).map_or_else(Default::default, |e| {
            (
                format!(r#" aria-invalid="true" aria-describedby="{field_id}-error""#),
                format!(
                    r#"<p class="field-error" id="{field_id}-error">{}</p>"#,
                    esc(&e.message)
                ),
            )
        })
    }
}

fn describe_list(list: &MatchList<String>) -> Option<String> {
    (!list.is_any()).then(|| {
        format!(
            "{}{}",
            if list.invert { "not " } else { "" },
            list.items.join(", ")
        )
    })
}

/// Describes the service match, including named services that carry no inline protocol or port.
fn describe_service(rule: &PolicyRule) -> String {
    let mut parts = Vec::new();
    parts.extend(describe_list(&rule.services));
    let port = rule.destination_port.map(|p| {
        if p.start() == p.end() {
            p.start().to_string()
        } else {
            format!("{}-{}", p.start(), p.end())
        }
    });
    match (rule.protocol, port) {
        (Some(proto), Some(port)) => parts.push(format!("{proto}/{port}")),
        (Some(proto), None) => parts.push(proto.to_string()),
        (None, Some(port)) => parts.push(format!("port {port}")),
        (None, None) => {}
    }
    if parts.is_empty() {
        "any".to_owned()
    } else {
        parts.join(" + ")
    }
}

fn describe_endpoint(zone: Option<String>, addr: &MatchList<String>, ip: Option<String>) -> String {
    let mut parts = Vec::new();
    parts.extend(zone);
    parts.extend(describe_list(addr));
    parts.extend(ip);
    if parts.is_empty() {
        "any".to_owned()
    } else {
        parts.join(" · ")
    }
}

/// Renders a single policy table row (`<tr>`).
#[must_use]
pub fn render_policy_row(rule: &PolicyRule, role: UserRole) -> String {
    let action_tone = match rule.action {
        Action::Accept => "allow",
        Action::Drop => "drop",
        Action::Reject { .. } => "warn",
    };
    let name = esc(&rule.name);
    let id = rule.id;
    let controls = if role.can_write_policy() {
        let toggle = if rule.enabled { "Disable" } else { "Enable" };
        format!(
            r##"<div class="btn-group">
  <button type="button" class="btn btn-secondary" id="policy-toggle-{id}" aria-label="{toggle} rule {id}, {name}" hx-post="/ui/policies/{id}/toggle" hx-target="#policies-table" hx-swap="outerHTML">{toggle}</button>
  <button type="button" class="btn btn-danger" aria-label="Delete rule {id}, {name}" hx-delete="/ui/policies/{id}" hx-target="#policies-table" hx-swap="outerHTML" hx-confirm="Delete rule {id} ({name})? You can still discard the change before confirming it.">Delete</button>
</div>"##
        )
    } else {
        r#"<span class="muted">Read-only</span>"#.to_owned()
    };

    format!(
        r#"<tr id="policy-row-{id}" tabindex="-1">
  <td class="num">{id}</td>
  <th scope="row">{name}</th>
  <td>{from}</td>
  <td>{to}</td>
  <td><code>{service}</code></td>
  <td>{action}</td>
  <td>{log}</td>
  <td>{status}</td>
  <td>{controls}</td>
</tr>"#,
        from = esc(&describe_endpoint(
            rule.src_zone.as_ref().map(ToString::to_string),
            &rule.src_addr,
            rule.origin_ip.as_ref().map(ToString::to_string),
        )),
        to = esc(&describe_endpoint(
            rule.dst_zone.as_ref().map(ToString::to_string),
            &rule.dst_addr,
            rule.destination_ip.as_ref().map(ToString::to_string),
        )),
        service = esc(&describe_service(rule)),
        action = status_badge(&rule.action.to_string(), action_tone),
        log = if rule.log { "Yes" } else { "No" },
        status = if rule.enabled {
            status_badge("Enabled", "allow")
        } else {
            status_badge("Disabled", "muted")
        },
    )
}

fn oob(enabled: bool) -> &'static str {
    if enabled { r#" hx-swap-oob="true""# } else { "" }
}

/// Renders the `#policies-table` card, or its empty state.
#[must_use]
pub fn render_policies_table(policies: &[PolicyRule], role: UserRole, as_oob: bool) -> String {
    let content = if policies.is_empty() {
        let (body, action) = if role.can_write_policy() {
            (
                "Only the default action applies until you add a rule.",
                r##"<a class="btn btn-primary" href="#policy-name">Create the first rule</a>"##,
            )
        } else {
            ("Only the default action applies.", "")
        };
        render_empty_state("policies", "No policies configured", body, action)
    } else {
        let rows: String = policies.iter().map(|r| render_policy_row(r, role)).collect();
        format!(
            r#"<div class="table-wrap" role="region" aria-label="Policies table" tabindex="0"><table>
<thead><tr><th scope="col" class="num">ID</th><th scope="col">Name</th><th scope="col">From</th><th scope="col">To</th><th scope="col">Service</th><th scope="col">Action</th><th scope="col">Log</th><th scope="col">State</th><th scope="col">Controls</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
        )
    };
    format!(
        r#"<div class="card" id="policies-table"{oob}><div class="row-between"><h2>Rules</h2>{count}</div>{content}</div>"#,
        oob = oob(as_oob),
        count = badge(&format!("{} total", policies.len()), "slate"),
    )
}

/// Renders the uncommitted-change bar and, while confirming, its countdown `<dialog>`.
#[must_use]
pub fn render_pending_bar(
    status: DraftStatus,
    role: UserRole,
    open_dialog: bool,
    as_oob: bool,
) -> String {
    let swap = r##"hx-target="#workspace" hx-swap="innerHTML""##;
    let can_write = role.can_write_policy();
    let inner = match status {
        DraftStatus::Clean => String::new(),
        DraftStatus::Dirty => {
            let controls = if can_write {
                format!(
                    r##"<div class="btn-group"><button type="button" class="btn btn-secondary" hx-post="/ui/policies/revert" {swap}>Discard changes</button><button type="button" class="btn btn-primary" hx-post="/ui/policies/safe-apply" hx-target="#policy-pending" hx-swap="outerHTML">Safe Apply ({CONFIRM_WINDOW_SECS}s)</button></div>"##
                )
            } else {
                String::new()
            };
            format!(
                r#"<div class="pending-bar">{}<p><strong>Uncommitted Changes</strong> Review the rules, then use Safe Apply to keep them.</p>{controls}</div>"#,
                icon("warn")
            )
        }
        DraftStatus::Confirming { seconds_left } => {
            let countdown = format!(
                r#"<span class="num" role="timer" data-countdown="{seconds_left}">{seconds_left}</span>"#
            );
            let controls = if can_write {
                format!(
                    r#"<button type="button" class="btn btn-primary" data-open-dialog="safe-apply-dialog" aria-haspopup="dialog">Review and confirm</button>
</div><dialog id="safe-apply-dialog" class="modal" aria-labelledby="safe-apply-title" aria-describedby="safe-apply-desc"{autoopen}>
  <h2 id="safe-apply-title">Keep these policy changes?</h2>
  <p class="countdown">{countdown} seconds left</p>
  <p id="safe-apply-desc">Without confirmation, the previous rules return automatically. Changes stay in this console's memory: they are not written to <code>detona.toml</code> or loaded into nftables.</p>
  <div class="btn-group"><button type="button" class="btn btn-secondary" hx-post="/ui/policies/revert" {swap}>Revert now</button><button type="button" class="btn btn-primary" hx-post="/ui/policies/confirm" {swap}>Confirm changes</button></div>
</dialog>"#,
                    autoopen = if open_dialog { " data-autoopen" } else { "" },
                )
            } else {
                "</div>".to_owned()
            };
            format!(
                r#"<div class="pending-bar">{}<p><strong>Confirmation pending</strong> Changes revert in {countdown} seconds.</p>{controls}"#,
                icon("warn")
            )
        }
    };
    format!(
        r#"<div id="policy-pending"{}>{inner}</div>"#,
        oob(as_oob)
    )
}

fn select_options(options: &[(&str, &str)], selected: &str) -> String {
    options
        .iter()
        .map(|(value, label)| {
            format!(
                r#"<option value="{value}"{}>{label}</option>"#,
                if *value == selected { " selected" } else { "" }
            )
        })
        .collect()
}

/// Renders the Admin policy creation form, preserving input and linking validation errors.
#[must_use]
pub fn render_policy_form(view: &PolicyFormView) -> String {
    let banner = if view.errors.is_empty() {
        String::new()
    } else {
        render_error_banner("policy-form-error", "The rule was not added", &view.errors, None)
    };
    let (id_attr, id_err) = view.error_markup("policy-id");
    let (name_attr, name_err) = view.error_markup("policy-name");
    let (proto_attr, proto_err) = view.error_markup("policy-protocol");
    let (port_attr, port_err) = view.error_markup("policy-port");
    let (action_attr, action_err) = view.error_markup("policy-action");

    format!(
        r##"<div class="card" id="policy-form-card">
  <h2>Add a rule</h2>
  {banner}
  <form class="form-grid" hx-post="/ui/policies" hx-target="#policy-form-card" hx-swap="outerHTML" hx-disabled-elt="find button">
    <div class="field"><label for="policy-id">Rule ID</label><input id="policy-id" name="id" type="number" min="1" max="65000" value="{id}" required{id_attr} />{id_err}</div>
    <div class="field field-wide"><label for="policy-name">Name</label><input id="policy-name" name="name" type="text" maxlength="120" value="{name}" required{name_attr} />{name_err}</div>
    <div class="field"><label for="policy-protocol">Protocol</label><select id="policy-protocol" name="protocol"{proto_attr}>{protocols}</select>{proto_err}</div>
    <div class="field"><label for="policy-port">Destination port</label><input id="policy-port" name="dst_port" type="number" min="1" max="65535" value="{port}"{port_attr} /><p class="muted">Leave empty for any port.</p>{port_err}</div>
    <div class="field"><label for="policy-action">Action</label><select id="policy-action" name="action"{action_attr}>{actions}</select>{action_err}</div>
    <div class="form-actions"><button type="submit" class="btn btn-primary">Add rule</button>
      <label class="checkbox-inline"><input name="log" type="checkbox" value="true"{log} /> Log matches</label></div>
  </form>
</div>"##,
        id = esc(&view.id),
        name = esc(&view.name),
        port = esc(&view.dst_port),
        protocols = select_options(
            &[("tcp", "TCP"), ("udp", "UDP"), ("icmp", "ICMP"), ("any", "Any")],
            &view.protocol
        ),
        actions = select_options(
            &[("accept", "Accept"), ("drop", "Drop"), ("reject", "Reject")],
            &view.action
        ),
        log = if view.log { " checked" } else { "" },
    )
}

/// Renders the complete Policies panel including the Admin creation form.
#[must_use]
pub fn render_policies_panel(
    policies: &[PolicyRule],
    role: UserRole,
    status: DraftStatus,
) -> String {
    let form = if role.can_write_policy() {
        render_policy_form(&PolicyFormView::blank(policies))
    } else {
        r#"<p class="notice">Your role can view policies but not change them.</p>"#.to_owned()
    };
    format!(
        r#"<section class="panel-stack" data-view="policies">
  <div class="page-head"><div><h1>Policies</h1><p class="muted">Edits here stay in this console's memory. They are not written to <code>detona.toml</code> or loaded into nftables.</p></div></div>
  {pending}
  {table}
  {form}
</section>"#,
        pending = render_pending_bar(status, role, false, false),
        table = render_policies_table(policies, role, false),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_services_are_not_reported_as_any() {
        let mut rule = PolicyRule::minimal(10, "telnet", Action::Drop);
        assert_eq!(describe_service(&rule), "any");
        rule.services = MatchList::of(vec!["telnet".to_owned()]);
        assert_eq!(describe_service(&rule), "telnet");
    }

    #[test]
    fn empty_table_and_read_only_role_have_dedicated_states() {
        assert!(render_policies_table(&[], UserRole::Admin, false).contains("Create the first rule"));
        let html = render_policies_panel(&[], UserRole::Auditor, DraftStatus::Clean);
        assert!(!html.contains("hx-post"));
    }
}
