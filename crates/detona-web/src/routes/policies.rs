//! Policy editor: draft changes, then apply them through Safe Apply.

use crate::auth::{SessionInfo, UserRole};
use crate::components::policies::{
    PendingView, PolicyFormView, render_pending_bar, render_policies_panel, render_policies_table,
    render_policy_form,
};
use crate::components::{FieldError, toast_oob};
use crate::http::{PolicyWriter, Session, html_response, toast_only};
use crate::policy_draft::{DraftStatus, PolicyDraft};
use crate::state::WebState;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Form, Router};
use detona_core::{
    Action, Direction, FirewallConfig, PolicyRule, PortRange, Protocol, RejectMode, ZoneName,
};
use detona_obs::{ObsError, render_line_diff};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/ui/policies", get(view_handler).post(create_handler))
        .route("/ui/policies/{id}", delete(delete_handler))
        .route("/ui/policies/{id}/toggle", post(toggle_handler))
        .route("/ui/policies/discard", post(discard_handler))
        .route("/ui/policies/safe-apply", post(apply_handler))
        .route("/ui/policies/confirm", post(confirm_handler))
        .route("/ui/policies/revert", post(revert_handler))
}

async fn view_handler(State(state): State<Arc<WebState>>, Session(session): Session) -> Response {
    html_response(StatusCode::OK, policies_panel(&state, session.role))
}

/// Raw form values. Everything is a string so malformed input becomes a field error, not a bare 422.
#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct PolicyForm {
    id: String,
    name: String,
    direction: String,
    src_zone: String,
    dst_zone: String,
    protocol: String,
    dst_port: String,
    action: String,
    log: Option<String>,
}

/// Parses `443` or `443-444`.
fn parse_ports(raw: &str) -> Option<PortRange> {
    let (start, end) = raw.split_once('-').unwrap_or((raw, raw));
    let port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p > 0);
    PortRange::new(port(start)?, port(end)?).ok()
}

/// Builds a rule from `form`, reporting every invalid field at once.
fn parse_policy_form(
    form: &PolicyForm,
    cfg: &FirewallConfig,
    rules: &[PolicyRule],
) -> Result<PolicyRule, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut fail = |field_id: &'static str, message: String| {
        errors.push(FieldError { field_id, message });
    };

    let id = form
        .id
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|id| (1..=65_000).contains(id));
    match id {
        None => fail(
            "policy-id",
            "Rule ID must be a number from 1 to 65000.".to_owned(),
        ),
        Some(id) if rules.iter().any(|p| p.id == id) => {
            fail("policy-id", format!("Rule ID {id} already exists."));
        }
        Some(_) => {}
    }

    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        fail(
            "policy-name",
            "Name must have 1 to 120 characters.".to_owned(),
        );
    }

    let direction = match form.direction.as_str() {
        "input" => Some(Direction::Input),
        "forward" => Some(Direction::Forward),
        "output" => Some(Direction::Output),
        "any" => None,
        _ => {
            fail("policy-direction", "Choose a direction.".to_owned());
            None
        }
    };

    // "Any" must be chosen: a forgotten zone would open the rule to every zone.
    let mut zone = |field_id, label: &str, value: &str| -> Option<ZoneName> {
        if value == "any" {
            return None;
        }
        let known = cfg
            .zones
            .iter()
            .find(|z| z.name.as_str() == value)
            .map(|z| z.name.clone());
        if known.is_none() {
            fail(field_id, format!("Choose a {label} zone, or Any zone."));
        }
        known
    };
    let src_zone = zone("policy-src-zone", "source", &form.src_zone);
    let dst_zone = zone("policy-dst-zone", "destination", &form.dst_zone);

    let protocol = match form.protocol.as_str() {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        "icmp" => Some(Protocol::Icmp),
        "any" => None,
        _ => {
            fail("policy-protocol", "Choose a listed protocol.".to_owned());
            None
        }
    };

    // A bad port must never be dropped: the rule would silently match every port.
    let raw_port = form.dst_port.trim();
    let ports = if raw_port.is_empty() {
        None
    } else {
        parse_ports(raw_port)
    };
    if !raw_port.is_empty() {
        if ports.is_none() {
            fail(
                "policy-port",
                "Destination port must be a number from 1 to 65535, or a range such as 443-444."
                    .to_owned(),
            );
        } else if !matches!(protocol, Some(Protocol::Tcp | Protocol::Udp)) {
            fail(
                "policy-port",
                "A destination port requires TCP or UDP.".to_owned(),
            );
        }
    }

    let action = match form.action.as_str() {
        "accept" => Some(Action::Accept),
        "drop" => Some(Action::Drop),
        "reject" => Some(Action::Reject {
            // A TCP reset is only valid for TCP; other protocols need an ICMP error.
            mode: if protocol == Some(Protocol::Tcp) {
                RejectMode::TcpReset
            } else {
                RejectMode::IcmpPortUnreachable
            },
        }),
        _ => {
            fail("policy-action", "Choose an action.".to_owned());
            None
        }
    };

    let (Some(id), Some(action), true) = (id, action, errors.is_empty()) else {
        return Err(errors);
    };
    let mut rule = PolicyRule::minimal(id, name, action);
    rule.log = form.log.is_some();
    rule.direction = direction;
    rule.src_zone = src_zone;
    rule.dst_zone = dst_zone;
    rule.protocol = protocol;
    rule.destination_port = ports;
    let mut candidate = rules.to_vec();
    candidate.push(rule.clone());
    match with_policies(cfg, &candidate).validate() {
        Ok(()) => Ok(rule),
        Err(err) => Err(vec![FieldError {
            field_id: "",
            message: err.to_string(),
        }]),
    }
}

async fn create_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
    Form(form): Form<PolicyForm>,
) -> Response {
    let cfg = state.active();
    let mut draft = state.draft();
    if let Some(resp) = reject_while_applying(&state, &draft, &cfg) {
        return resp;
    }
    let rule = match parse_policy_form(&form, &cfg, draft.rules(&cfg.policies)) {
        Ok(rule) => rule,
        Err(errors) => {
            let view = PolicyFormView {
                id: form.id,
                name: form.name,
                direction: form.direction,
                src_zone: form.src_zone,
                dst_zone: form.dst_zone,
                protocol: form.protocol,
                dst_port: form.dst_port,
                action: form.action,
                log: form.log.is_some(),
                errors,
            };
            return html_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                render_policy_form(&view, &cfg.zones),
            );
        }
    };
    let message = format!("Rule {} added to the draft", rule.id);
    draft.edit(&cfg.policies, |rules| rules.push(rule));
    let rules = draft.rules(&cfg.policies);
    let html = [
        render_policy_form(&PolicyFormView::blank(rules), &cfg.zones),
        render_policies_table(rules, session.role, true),
        render_pending_bar(
            &pending_view(&state, &draft, &cfg, session.role),
            false,
            true,
        ),
        toast_oob(&message, "allow"),
    ]
    .concat();
    html_response(StatusCode::OK, html)
}

async fn toggle_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
    AxumPath(id): AxumPath<u32>,
) -> Response {
    edit_rule(&state, session.role, id, |rules, idx| {
        let rule = &mut rules[idx];
        rule.enabled = !rule.enabled;
        let verb = if rule.enabled { "enabled" } else { "disabled" };
        format!("Rule {id} {verb} in the draft")
    })
}

async fn delete_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
    AxumPath(id): AxumPath<u32>,
) -> Response {
    edit_rule(&state, session.role, id, |rules, idx| {
        rules.remove(idx);
        format!("Rule {id} deleted from the draft")
    })
}

/// Changes the rule with `id` in the draft and returns the refreshed table, pending bar, and toast.
fn edit_rule(
    state: &WebState,
    role: UserRole,
    id: u32,
    change: impl FnOnce(&mut Vec<PolicyRule>, usize) -> String,
) -> Response {
    let cfg = state.active();
    let mut draft = state.draft();
    if let Some(resp) = reject_while_applying(state, &draft, &cfg) {
        return resp;
    }
    let Some(idx) = draft.rules(&cfg.policies).iter().position(|p| p.id == id) else {
        return toast_only(
            StatusCode::NOT_FOUND,
            &format!("Rule {id} no longer exists. Reload the view."),
        );
    };
    let message = draft.edit(&cfg.policies, |rules| change(rules, idx));
    let html = [
        render_policies_table(draft.rules(&cfg.policies), role, false),
        render_pending_bar(&pending_view(state, &draft, &cfg, role), false, true),
        toast_oob(&message, "allow"),
    ]
    .concat();
    html_response(StatusCode::OK, html)
}

async fn discard_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
) -> Response {
    let outcome = {
        let cfg = state.active();
        let mut draft = state.draft();
        if let Some(resp) = reject_while_applying(&state, &draft, &cfg) {
            return resp;
        }
        if draft.discard() {
            Ok("Draft discarded")
        } else {
            Err("There are no changes to discard.".to_owned())
        }
    };
    finished(&state, session.role, outcome)
}

async fn apply_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
) -> Response {
    let toml = {
        let cfg = state.active();
        let draft = state.draft();
        if let Some(resp) = reject_while_applying(&state, &draft, &cfg) {
            return resp;
        }
        if draft.changes(&cfg.policies) == 0 {
            return toast_only(StatusCode::CONFLICT, "There are no new changes to apply.");
        }
        if draft.is_stale(&cfg.policies) {
            return toast_only(
                StatusCode::CONFLICT,
                "The active rules changed after you started editing. Discard the draft and start again.",
            );
        }
        let candidate = with_policies(&cfg, draft.rules(&cfg.policies));
        match candidate_toml(confirmed_toml(&state).as_deref(), &candidate) {
            Ok(toml) => toml,
            Err(err) => return toast_only(StatusCode::UNPROCESSABLE_ENTITY, &err),
        }
    };
    let SessionInfo { username, role, .. } = session;
    match state.safe_apply(toml, username).await {
        Ok(_) => {
            let cfg = state.active();
            let view = pending_view(&state, &state.draft(), &cfg, role);
            html_response(StatusCode::OK, render_pending_bar(&view, true, false))
        }
        Err(err) => {
            let status = match err {
                ObsError::ConfirmationPending => StatusCode::CONFLICT,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            };
            eprintln!("detona-web: apply failed: {err}");
            toast_only(status, &format!("Nothing changed on the firewall: {err}"))
        }
    }
}

async fn confirm_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
) -> Response {
    let actor = session.username;
    let outcome = match state.with_control(move |c| c.confirm(&actor)).await {
        Ok(_) => Ok("Policy changes confirmed"),
        Err(ObsError::NothingPending) => {
            Err("The confirmation window closed. Previous rules were restored.".to_owned())
        }
        Err(err) => Err(format!("Not confirmed: {err}")),
    };
    finished(&state, session.role, outcome)
}

async fn revert_handler(
    State(state): State<Arc<WebState>>,
    PolicyWriter(session): PolicyWriter,
) -> Response {
    let actor = session.username;
    let outcome = match state.with_control(move |c| c.revert(&actor)).await {
        Ok(()) => Ok("Previous rules restored. Your edits are still in the draft."),
        Err(ObsError::NothingPending) => Err("There is nothing to revert.".to_owned()),
        Err(err) => Err(err.to_string()),
    };
    finished(&state, session.role, outcome)
}

/// Re-renders the whole Policies view with the outcome.
fn finished(state: &WebState, role: UserRole, outcome: Result<&str, String>) -> Response {
    let (status, toast) = match outcome {
        Ok(message) => (StatusCode::OK, toast_oob(message, "allow")),
        Err(message) => (StatusCode::CONFLICT, toast_oob(&message, "drop")),
    };
    html_response(status, policies_panel(state, role) + &toast)
}

fn policies_panel(state: &WebState, role: UserRole) -> String {
    let cfg = state.active();
    let draft = state.draft();
    render_policies_panel(
        draft.rules(&cfg.policies),
        &cfg.zones,
        &pending_view(state, &draft, &cfg, role),
    )
}

fn pending_view(
    state: &WebState,
    draft: &PolicyDraft,
    cfg: &FirewallConfig,
    role: UserRole,
) -> PendingView {
    let status = state.draft_status(draft, &cfg.policies);
    let mut view = PendingView {
        status,
        role,
        diff: String::new(),
        warnings: Vec::new(),
        stale: draft.is_stale(&cfg.policies),
        simulation: state.simulation,
    };
    if matches!(status, DraftStatus::Dirty { .. }) {
        let rules = draft.rules(&cfg.policies);
        view.diff = rules_diff(&cfg.policies, rules);
        view.warnings = match with_policies(cfg, rules).validate_with_warnings() {
            Ok(report) => report.warnings,
            Err(err) => vec![err.to_string()],
        };
    }
    view
}

/// Shows each changed rule under its own ID, since a bare `enabled = false` says nothing.
fn rules_diff(active: &[PolicyRule], draft: &[PolicyRule]) -> String {
    let text = |rules: &[PolicyRule], id: u32| {
        rules
            .iter()
            .find(|rule| rule.id == id)
            .and_then(|rule| policies_toml(std::slice::from_ref(rule)).ok())
            .unwrap_or_default()
    };
    let added = draft.iter().filter(|d| active.iter().all(|a| a.id != d.id));
    let mut out = String::new();
    for rule in active.iter().chain(added) {
        let (old, new) = (text(active, rule.id), text(draft, rule.id));
        if old != new {
            let label = |state| format!("{state} rule {}: {}", rule.id, rule.name);
            out += &render_line_diff(&label("active"), &old, &label("draft"), &new);
        }
    }
    if out.is_empty() && active != draft {
        out.push_str("The rule order changed.\n");
    }
    out
}

/// Freezes edits while a confirmation is pending, so what is confirmed is what was reviewed.
fn reject_while_applying(
    state: &WebState,
    draft: &PolicyDraft,
    cfg: &FirewallConfig,
) -> Option<Response> {
    let message = match state.draft_status(draft, &cfg.policies) {
        DraftStatus::Confirming { .. } => "Confirm or revert the pending changes before editing.",
        DraftStatus::RollingBack => "Wait until the previous rules are restored.",
        DraftStatus::Clean | DraftStatus::Dirty { .. } => return None,
    };
    Some(toast_only(StatusCode::CONFLICT, message))
}

fn with_policies(cfg: &FirewallConfig, rules: &[PolicyRule]) -> FirewallConfig {
    FirewallConfig {
        policies: rules.to_vec(),
        ..cfg.clone()
    }
}

fn policies_toml(policies: &[PolicyRule]) -> Result<String, toml::ser::Error> {
    #[derive(Serialize)]
    struct Section<'a> {
        #[serde(skip_serializing_if = "<[_]>::is_empty")]
        policies: &'a [PolicyRule],
    }
    toml::to_string_pretty(&Section { policies })
}

fn confirmed_toml(state: &WebState) -> Option<String> {
    let revisions = state.control.revisions();
    let confirmed = revisions.confirmed().ok()??;
    revisions.load_content(&confirmed.id).ok()
}

/// Renders `candidate` as TOML. Only the rules of `base` are rewritten, so comments and layout in
/// the rest of the operator's file survive.
fn candidate_toml(base: Option<&str>, candidate: &FirewallConfig) -> Result<String, String> {
    let rewritten = base.and_then(|base| {
        let mut doc = base.parse::<toml_edit::DocumentMut>().ok()?;
        doc.remove("policies");
        doc.remove("rules");
        let text = format!(
            "{}\n{}",
            doc.to_string().trim_end(),
            policies_toml(&candidate.policies).ok()?
        );
        // Never apply something other than what was reviewed.
        (FirewallConfig::from_toml_str(&text).ok()? == *candidate).then_some(text)
    });
    match rewritten {
        Some(text) => Ok(text),
        None => toml::to_string_pretty(candidate).map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_accept_single_values_and_ranges_only() {
        assert_eq!(parse_ports("443"), Some(PortRange::single(443)));
        assert_eq!(parse_ports("443-444"), PortRange::new(443, 444).ok());
        for bad in ["0", "70000", "abc", "444-443", "1-2-3", "-1", "1-"] {
            assert_eq!(parse_ports(bad), None, "{bad}");
        }
    }

    #[test]
    fn rewriting_rules_keeps_the_rest_of_the_operator_file() {
        let base = include_str!("../../../../configs/detona.edge.example.toml");
        let cfg = FirewallConfig::from_toml_str(base).unwrap();
        for rules in [&cfg.policies[1..], &[]] {
            let candidate = with_policies(&cfg, rules);
            let text = candidate_toml(Some(base), &candidate).unwrap();
            assert!(text.contains("# ── NAT & Port Forwarding"));
            assert_eq!(FirewallConfig::from_toml_str(&text).unwrap(), candidate);
        }
    }
}
