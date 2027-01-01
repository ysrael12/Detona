//! Two-step sign-in and sign-out, for the console and the JSON API.

use super::views::overview_html;
use crate::auth::{AuthError, LoginStep1Result, SessionGrant, SessionInfo};
use crate::components::auth::{render_login_card, render_mfa_card};
use crate::components::{render_auth_layout, render_authenticated_layout};
use crate::http::{
    ClientIp, CsrfSession, extract_session_cookie, html_response, json_response, retarget,
    set_session_cookie,
};
use crate::state::{WebState, now_unix};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::{Form, Json, Router};
use serde::Deserialize;
use std::sync::Arc;

pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/ui/auth/login", post(ui_login_handler))
        .route("/ui/auth/mfa/verify", post(ui_mfa_handler))
        .route("/ui/auth/logout", post(ui_logout_handler))
        .route("/api/v1/auth/login", post(api_login_handler))
        .route("/api/v1/auth/mfa/verify", post(api_mfa_handler))
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct MfaVerifyRequest {
    mfa_challenge_token: String,
    code: String,
}

async fn login(
    state: &WebState,
    client: ClientIp,
    req: LoginRequest,
) -> Result<LoginStep1Result, AuthError> {
    if !state.allow_login(client.0) {
        return Err(AuthError::LockedOut);
    }
    state
        .authenticate(move |auth| auth.login_step1(&req.username, &req.password, now_unix()))
        .await
        .inspect_err(report_operational)
}

async fn verify_mfa(
    state: &WebState,
    client: ClientIp,
    req: MfaVerifyRequest,
) -> Result<SessionGrant, AuthError> {
    if !state.allow_login(client.0) {
        return Err(AuthError::LockedOut);
    }
    state
        .authenticate(move |auth| auth.verify_mfa(&req.mfa_challenge_token, &req.code, now_unix()))
        .await
        .inspect_err(report_operational)
}

/// Logs failures that are the server's fault, since the caller only sees a generic message.
fn report_operational(err: &AuthError) {
    if matches!(
        err,
        AuthError::Io(_) | AuthError::Crypto(_) | AuthError::MfaNotEnrolled
    ) {
        eprintln!("detona-web: sign-in refused: {err}");
    }
}

/// Returns the status, API error code, and message shown for `err`.
const fn describe(err: &AuthError) -> (StatusCode, &'static str, &'static str) {
    match err {
        AuthError::LockedOut => (
            StatusCode::TOO_MANY_REQUESTS,
            "account_locked",
            "Too many attempts. Wait a few minutes, then try again.",
        ),
        AuthError::TotpReplay => (
            StatusCode::UNAUTHORIZED,
            "totp_replay",
            "That code was already used. Sign in again with the next 30-second code.",
        ),
        AuthError::MfaNotEnrolled => (
            StatusCode::FORBIDDEN,
            "mfa_not_enrolled",
            "This account has no second factor. Run `detona setup` to enroll it.",
        ),
        AuthError::Io(_) | AuthError::Crypto(_) => (
            StatusCode::CONFLICT,
            "auth_store_unavailable",
            "Sign-in could not be recorded on the firewall. Check the service log.",
        ),
        _ => (
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "Invalid username or password.",
        ),
    }
}

async fn ui_login_handler(
    State(state): State<Arc<WebState>>,
    client: ClientIp,
    Form(payload): Form<LoginRequest>,
) -> Response {
    let username = payload.username.clone();
    match login(&state, client, payload).await {
        Ok(LoginStep1Result {
            session: Some(grant),
            ..
        }) => signed_in_response(&state, grant),
        Ok(res) => {
            let token = res.mfa_challenge_token.unwrap_or_default();
            html_response(StatusCode::OK, render_mfa_card(&token, &username, None))
        }
        Err(err) => {
            let (status, _, message) = describe(&err);
            auth_failure(status, message)
        }
    }
}

async fn ui_mfa_handler(
    State(state): State<Arc<WebState>>,
    client: ClientIp,
    Form(payload): Form<MfaVerifyRequest>,
) -> Response {
    match verify_mfa(&state, client, payload).await {
        Ok(grant) => signed_in_response(&state, grant),
        // The challenge is single-use, so a failed code always restarts at step 1.
        Err(AuthError::InvalidCredentials | AuthError::InvalidChallenge) => auth_failure(
            StatusCode::UNAUTHORIZED,
            "Invalid or expired verification code. Sign in again.",
        ),
        Err(err) => {
            let (status, _, message) = describe(&err);
            auth_failure(status, message)
        }
    }
}

async fn ui_logout_handler(
    State(state): State<Arc<WebState>>,
    _: CsrfSession,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = extract_session_cookie(&headers) {
        state.auth.logout(&token);
    }
    let mut resp = html_response(StatusCode::OK, render_auth_layout(&render_login_card(None)));
    set_session_cookie(&mut resp, None);
    resp
}

async fn api_login_handler(
    State(state): State<Arc<WebState>>,
    client: ClientIp,
    Json(payload): Json<LoginRequest>,
) -> Response {
    match login(&state, client, payload).await {
        Ok(LoginStep1Result {
            session: Some(grant),
            ..
        }) => api_signed_in(&grant),
        Ok(res) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "mfa_required": true,
                "mfa_challenge_token": res.mfa_challenge_token,
            }),
        ),
        Err(err) => api_failure(&err),
    }
}

async fn api_mfa_handler(
    State(state): State<Arc<WebState>>,
    client: ClientIp,
    Json(payload): Json<MfaVerifyRequest>,
) -> Response {
    match verify_mfa(&state, client, payload).await {
        Ok(grant) => api_signed_in(&grant),
        Err(err) => api_failure(&err),
    }
}

/// The session token travels only in the `HttpOnly` cookie, never in a body scripts can read.
fn api_signed_in(grant: &SessionGrant) -> Response {
    let mut resp = json_response(
        StatusCode::OK,
        serde_json::json!({
            "authenticated": true,
            "mfa_required": false,
            "username": grant.username,
            "role": grant.role,
            "csrf_token": grant.csrf_token,
        }),
    );
    set_session_cookie(&mut resp, Some(&grant.session_token));
    resp
}

fn api_failure(err: &AuthError) -> Response {
    let (status, code, _) = describe(err);
    json_response(status, serde_json::json!({ "error": code }))
}

/// Issues the session cookie and replaces the whole app root, wherever the request came from.
fn signed_in_response(state: &WebState, grant: SessionGrant) -> Response {
    let session = SessionInfo {
        username: grant.username,
        csrf_token: grant.csrf_token,
        role: grant.role,
    };
    let html = render_authenticated_layout(
        &session,
        "overview",
        &overview_html(state),
        state.simulation,
    );
    let mut resp = retarget(
        html_response(StatusCode::OK, html),
        "#app-root",
        "innerHTML",
    );
    set_session_cookie(&mut resp, Some(&grant.session_token));
    resp
}

/// Re-renders step 1 inside `#auth-container` with a focusable error.
fn auth_failure(status: StatusCode, message: &str) -> Response {
    retarget(
        html_response(status, render_login_card(Some(message))),
        "#auth-container",
        "innerHTML",
    )
}
