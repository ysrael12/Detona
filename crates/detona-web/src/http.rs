//! Response helpers and the extractors that enforce sessions, CSRF, and roles.
//!
//! A handler that takes [`PolicyWriter`] cannot run without all three checks, and one that takes no
//! session extractor is visibly public.

use crate::auth::SessionInfo;
use crate::components::auth::render_login_card;
use crate::components::{render_auth_layout, toast_oob};
use crate::state::{WebState, now_unix};
use crate::tls::ClientAddr;
use axum::Json;
use axum::extract::FromRequestParts;
use axum::extract::connect_info::ConnectInfo;
use axum::http::header::{
    CONTENT_SECURITY_POLICY, COOKIE, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) const SESSION_COOKIE_NAME: &str = "detona_session";
pub(crate) const CSRF_HEADER: &str = "x-csrf-token";

/// Signed-in caller of an HTMX view. Rejects with the login screen.
pub(crate) struct Session(pub SessionInfo);

/// Signed-in caller of the JSON API. Rejects with `401` JSON.
pub(crate) struct ApiSession;

/// Signed-in caller that also proved the request came from the console itself.
pub(crate) struct CsrfSession(pub SessionInfo);

/// Caller allowed to change policies: valid session, CSRF token, and role.
pub(crate) struct PolicyWriter(pub SessionInfo);

/// Peer address, absent only when the router is driven without a socket.
pub(crate) struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<Arc<WebState>> for Session {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebState>,
    ) -> Result<Self, Response> {
        current_session(state, &parts.headers)
            .map(Self)
            .ok_or_else(session_expired)
    }
}

impl FromRequestParts<Arc<WebState>> for ApiSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebState>,
    ) -> Result<Self, Response> {
        current_session(state, &parts.headers)
            .map(|_| Self)
            .ok_or_else(|| {
                json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "error": "authentication_required" }),
                )
            })
    }
}

impl FromRequestParts<Arc<WebState>> for CsrfSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebState>,
    ) -> Result<Self, Response> {
        let Session(session) = Session::from_request_parts(parts, state).await?;
        let token = parts
            .headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if session.csrf_matches(token) {
            Ok(Self(session))
        } else {
            Err(toast_only(
                StatusCode::FORBIDDEN,
                "This page is out of date. Reload it, then try again.",
            ))
        }
    }
}

impl FromRequestParts<Arc<WebState>> for PolicyWriter {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebState>,
    ) -> Result<Self, Response> {
        let CsrfSession(session) = CsrfSession::from_request_parts(parts, state).await?;
        if session.role.can_write_policy() {
            Ok(Self(session))
        } else {
            Err(toast_only(
                StatusCode::FORBIDDEN,
                "Your role cannot change policies. Ask an Admin.",
            ))
        }
    }
}

impl<S: Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<ClientAddr>>()
                .map(|info| info.0.0.ip()),
        ))
    }
}

pub(crate) fn current_session(state: &WebState, headers: &HeaderMap) -> Option<SessionInfo> {
    let token = extract_session_cookie(headers)?;
    state.auth.validate_session_info(&token, now_unix())
}

pub(crate) fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE_NAME).then(|| value.to_owned())
    })
}

/// Sets the session cookie, or clears it when `token` is `None`.
pub(crate) fn set_session_cookie(response: &mut Response, token: Option<&str>) {
    let (value, expiry) = token.map_or(("", "; Max-Age=0"), |t| (t, ""));
    let cookie =
        format!("{SESSION_COOKIE_NAME}={value}; HttpOnly; Secure; SameSite=Strict; Path=/{expiry}");
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(SET_COOKIE, val);
    }
}

pub(crate) fn html_response(status: StatusCode, body: String) -> Response {
    with_security_headers((status, Html(body)).into_response())
}

pub(crate) fn json_response(status: StatusCode, body: impl serde::Serialize) -> Response {
    with_security_headers((status, Json(body)).into_response())
}

/// Replaces the whole app with the login layout so expired sessions never nest a login card.
fn session_expired() -> Response {
    let card = render_login_card(Some("Your session expired. Sign in again."));
    retarget(
        html_response(StatusCode::UNAUTHORIZED, render_auth_layout(&card)),
        "#app-root",
        "innerHTML",
    )
}

/// Returns only an error toast, leaving the triggering element's target untouched.
pub(crate) fn toast_only(status: StatusCode, message: &str) -> Response {
    retarget(
        html_response(status, toast_oob(message, "drop")),
        "#toast-stack",
        "none",
    )
}

/// Overrides the HTMX target and swap style chosen by the triggering element.
pub(crate) fn retarget(mut resp: Response, target: &'static str, swap: &'static str) -> Response {
    let headers = resp.headers_mut();
    headers.insert("hx-retarget", HeaderValue::from_static(target));
    headers.insert("hx-reswap", HeaderValue::from_static(swap));
    resp
}

pub(crate) fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'"),
    );
    resp
}
