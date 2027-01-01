//! 2-Step Authentication + MFA TOTP HTMX components (Spec 16 / ADR-0007).

use crate::components::{FieldError, esc, render_error_banner};

fn error_parts(field_id: &'static str, error: Option<&str>) -> (String, &'static str) {
    error.map_or_else(
        || (String::new(), ""),
        |msg| {
            let banner = render_error_banner(
                "auth-error",
                "Sign-in did not complete",
                &[FieldError {
                    field_id,
                    message: msg.to_owned(),
                }],
                None,
            );
            (
                banner,
                r#" aria-invalid="true" aria-describedby="auth-error""#,
            )
        },
    )
}

/// Renders Step 1 login card (`hx-post="/ui/auth/login"`).
#[must_use]
pub fn render_login_card(error: Option<&str>) -> String {
    let (banner, invalid) = error_parts("login-username", error);
    format!(
        r##"<section class="card auth-card" data-title="Sign in">
  <p class="muted">Step 1 of 2</p>
  <h1>Sign in to the firewall</h1>
  {banner}
  <form class="stack" hx-post="/ui/auth/login" hx-target="#auth-container" hx-swap="innerHTML" hx-disabled-elt="find button">
    <div class="field"><label for="login-username">Username</label>
      <input id="login-username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required{invalid} /></div>
    <div class="field"><label for="login-password">Password</label>
      <input id="login-password" name="password" type="password" autocomplete="current-password" required{invalid} /></div>
    <button type="submit" class="btn btn-primary">Continue</button>
  </form>
  <p class="muted">If MFA is enrolled, you will need your authenticator app or a recovery code.</p>
</section>"##
    )
}

/// Renders Step 2 MFA verification card (`hx-post="/ui/auth/mfa/verify"`).
#[must_use]
pub fn render_mfa_card(challenge_token: &str, username: &str, error: Option<&str>) -> String {
    let (banner, invalid) = error_parts("mfa-code", error);
    format!(
        r##"<section class="card auth-card" data-title="Verify identity">
  <p class="muted">Step 2 of 2 · {user}</p>
  <h1>Enter your verification code</h1>
  {banner}
  <form class="stack" hx-post="/ui/auth/mfa/verify" hx-target="#app-root" hx-swap="innerHTML" hx-disabled-elt="find button">
    <input type="hidden" name="mfa_challenge_token" value="{token}" />
    <div class="field"><label for="mfa-code">Authenticator or recovery code</label>
      <input id="mfa-code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" autofocus required{invalid} />
      <p class="muted">Six digits from your app, or a single-use recovery code.</p></div>
    <button type="submit" class="btn btn-primary">Verify and sign in</button>
  </form>
</section>"##,
        user = esc(username),
        token = esc(challenge_token),
    )
}
