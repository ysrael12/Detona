//! Management Web UI (`axum`), Composable HTMX Components, Three.js 3D VPN Topology, Argon2id + MFA TOTP + RBAC (Spec 16 / ADR-0007).

pub mod auth;
pub mod components;
mod http;
pub mod policy_draft;
mod routes;
pub mod server;
pub mod state;
#[cfg(test)]
mod tests;
mod throttle;
pub mod tls;

pub use auth::{
    AdminEnrollment, AdminUserRecord, AuthError, Authenticator, LoginStep1Result, SessionGrant,
    SessionInfo, UserRole, UserSummary, generate_totp_code, verify_totp_at,
};
pub use components::vpn_topology::{TopologyEdge, TopologyNode, VpnTopologyGraph};
pub use server::{WebError, build_router, resolve_bind_addrs, serve};
pub use state::WebState;
pub use tls::load_tls;
