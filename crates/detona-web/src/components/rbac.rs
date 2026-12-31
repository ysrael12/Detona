//! Multi-user RBAC management HTMX component (Phase 4 / Spec 16).

use crate::auth::{UserRole, UserSummary};
use crate::components::{badge, esc, render_empty_state, status_badge};

fn capability(allowed: bool) -> String {
    if allowed {
        status_badge("Yes", "allow")
    } else {
        status_badge("No", "muted")
    }
}

/// Renders the RBAC Users & Permissions Matrix panel.
#[must_use]
pub fn render_rbac_panel(users: &[UserSummary], current_role: UserRole) -> String {
    let mut rows = String::new();
    for u in users {
        rows.push_str(&format!(
            r#"<tr>
  <th scope="row">{user}</th>
  <td>{role}</td>
  <td>{mfa}</td>
  <td class="num">{fails}</td>
  <td>{status}</td>
</tr>"#,
            user = esc(&u.username),
            role = badge(u.role.label(), "slate"),
            mfa = if u.mfa_enrolled {
                status_badge("Enrolled", "allow")
            } else {
                status_badge("Not enrolled", "warn")
            },
            fails = u.failed_attempts,
            status = if u.locked {
                status_badge("Locked", "drop")
            } else {
                status_badge("Active", "allow")
            },
        ));
    }
    let accounts = if users.is_empty() {
        render_empty_state(
            "users",
            "No accounts enrolled",
            "Run detona setup on the host to enroll the first administrator.",
            "",
        )
    } else {
        format!(
            r#"<div class="table-wrap" role="region" aria-label="Accounts table" tabindex="0"><table>
<thead><tr><th scope="col">Username</th><th scope="col">Role</th><th scope="col">MFA</th><th scope="col" class="num">Failed attempts</th><th scope="col">State</th></tr></thead>
<tbody>{rows}</tbody></table></div>"#
        )
    };

    let mut matrix = String::new();
    for role in [UserRole::Admin, UserRole::SecOpsReadOnly, UserRole::Auditor] {
        matrix.push_str(&format!(
            r#"<tr><th scope="row">{}</th><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
            role.label(),
            capability(role.can_write_policy()),
            capability(role.can_manage_vpn()),
            capability(role.can_manage_users()),
            capability(role.can_view_audit()),
        ));
    }

    format!(
        r#"<section class="panel-stack" data-view="rbac">
  <div class="page-head"><h1>Users and roles</h1><p class="muted">Your role: <strong>{role_lbl}</strong></p></div>
  <div class="card"><h2>Accounts</h2>{accounts}</div>
  <div class="card"><h2>Role capabilities</h2>
    <div class="table-wrap" role="region" aria-label="Role capabilities table" tabindex="0"><table>
      <thead><tr><th scope="col">Role</th><th scope="col">Edit policies</th><th scope="col">Manage VPN</th><th scope="col">Manage users</th><th scope="col">View audit data</th></tr></thead>
      <tbody>{matrix}</tbody>
    </table></div>
  </div>
</section>"#,
        role_lbl = esc(current_role.label()),
    )
}
