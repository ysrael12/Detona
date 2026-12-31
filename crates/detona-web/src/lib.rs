//! Management Web UI API (`axum`), Argon2id authentication, RFC 6238 TOTP MFA, and VPN-only bind enforcement (Spec 16 / ADR-0007).

pub mod auth;
pub mod server;

pub use auth::{
    AdminEnrollment, AdminUserRecord, AuthError, Authenticator, LoginStep1Result, SessionGrant,
    generate_totp_code, verify_totp_at,
};
pub use server::{WebError, WebState, build_router, resolve_bind_addrs, serve};
