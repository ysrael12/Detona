//! Management plane schemas: Web UI, Auth/MFA policy, and VPN (WireGuard v1) configs (Specs 15 & 16).

use crate::types::{IpMatch, ZoneName};
use crate::zones::ZoneRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

/// Bind restriction policy for the Web UI listener (ADR-0007).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiBindPolicy {
    /// Listen exclusively on the WireGuard management tunnel IP (`wg-mgmt`).
    #[default]
    VpnOnly,
    /// Listen on both `wg-mgmt` and a dedicated local `MGMT` zone interface.
    VpnAndMgmt,
}

const fn default_ui_port() -> u16 {
    8443
}
const fn default_true() -> bool {
    true
}
const fn default_idle_timeout() -> u64 {
    900
}
const fn default_max_lifetime() -> u64 {
    28_800
}
const fn default_max_failed() -> u8 {
    5
}
const fn default_lockout() -> u64 {
    600
}
fn default_cert_path() -> String {
    "/var/lib/detona/certs/ui.crt".to_owned()
}
fn default_key_path() -> String {
    "/var/lib/detona/certs/ui.key".to_owned()
}
fn default_totp_issuer() -> String {
    "Detona Firewall".to_owned()
}
const fn default_wg_port() -> u16 {
    51820
}
const fn default_wg_mtu() -> u16 {
    1420
}

/// Web UI HTTPS server configuration (Spec 16 / ADR-0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebUiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ui_port")]
    pub port: u16,
    #[serde(default)]
    pub bind_policy: UiBindPolicy,
    #[serde(default = "default_cert_path")]
    pub tls_cert_path: String,
    #[serde(default = "default_key_path")]
    pub tls_key_path: String,
    #[serde(default = "default_idle_timeout")]
    pub session_idle_timeout_secs: u64,
    #[serde(default = "default_max_lifetime")]
    pub session_max_lifetime_secs: u64,
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_ui_port(),
            bind_policy: UiBindPolicy::VpnOnly,
            tls_cert_path: default_cert_path(),
            tls_key_path: default_key_path(),
            session_idle_timeout_secs: default_idle_timeout(),
            session_max_lifetime_secs: default_max_lifetime(),
        }
    }
}

/// Authentication & MFA TOTP policy configuration (Spec 16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicyConfig {
    #[serde(default = "default_true")]
    pub mfa_required: bool,
    #[serde(default = "default_max_failed")]
    pub max_failed_logins: u8,
    #[serde(default = "default_lockout")]
    pub lockout_duration_secs: u64,
    #[serde(default = "default_totp_issuer")]
    pub totp_issuer: String,
}

impl Default for AuthPolicyConfig {
    fn default() -> Self {
        Self {
            mfa_required: true,
            max_failed_logins: default_max_failed(),
            lockout_duration_secs: default_lockout(),
            totp_issuer: default_totp_issuer(),
        }
    }
}

/// Role played by a VPN tunnel inside the edge firewall (Spec 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelRole {
    Management,
    RemoteAccess,
    SiteToSite,
}

/// Configured WireGuard peer (public key only; private key is never persisted on the firewall).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeerConfig {
    pub id: String,
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key_ref: Option<String>,
    pub allowed_ips: Vec<IpMatch>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at_unix: u64,
}

/// Declarative WireGuard tunnel definition (Spec 15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardTunnelConfig {
    pub iface: String,
    pub role: TunnelRole,
    pub zone: ZoneName,
    #[serde(default = "default_wg_port")]
    pub listen_port: u16,
    pub address: IpMatch,
    pub external_endpoint: String,
    #[serde(default = "default_wg_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    pub private_key_path: String,
    #[serde(default)]
    pub peers: Vec<WireGuardPeerConfig>,
}

/// Top-level `[vpn]` configuration section (WireGuard in v1, OpenVPN planned for Phase 4).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    #[serde(default)]
    pub wireguard: Vec<WireGuardTunnelConfig>,
}

/// Validates `[web_ui]`, `[auth]`, and `[vpn]` against defined Security Zones.
#[must_use]
pub fn validate_management(
    web_ui: &WebUiConfig,
    auth: &AuthPolicyConfig,
    vpn: &VpnConfig,
    zones: &ZoneRegistry,
) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if web_ui.port == 0 {
        errors.push("web_ui.port must be in 1..=65535".to_owned());
    }
    if auth.max_failed_logins == 0 {
        errors.push("auth.max_failed_logins must be >= 1".to_owned());
    }
    if web_ui.enabled && !auth.mfa_required {
        warnings.push("web_ui is enabled with auth.mfa_required = false (ADR-0007 recommends MFA required)".to_owned());
    }

    let mut seen_ifaces = HashSet::new();
    let mut has_mgmt_tunnel = false;

    for tunnel in &vpn.wireguard {
        if tunnel.iface.trim().is_empty() {
            errors.push("vpn.wireguard tunnel must have a non-empty iface".to_owned());
        } else if !seen_ifaces.insert(tunnel.iface.as_str()) {
            errors.push(format!("duplicate wireguard tunnel iface `{}`", tunnel.iface));
        }
        if tunnel.listen_port == 0 {
            errors.push(format!(
                "wireguard tunnel `{}` listen_port must be >= 1",
                tunnel.iface
            ));
        }
        if tunnel.private_key_path.trim().is_empty() {
            errors.push(format!(
                "wireguard tunnel `{}` must set private_key_path",
                tunnel.iface
            ));
        }
        if !zones.contains_zone(&tunnel.zone) {
            errors.push(format!(
                "wireguard tunnel `{}` references unknown zone `{}`",
                tunnel.iface, tunnel.zone
            ));
        }
        if tunnel.role == TunnelRole::Management {
            has_mgmt_tunnel = true;
        }

        let mut seen_peer_ids = HashSet::new();
        let mut seen_allowed_nets = Vec::new();
        for peer in &tunnel.peers {
            if !seen_peer_ids.insert(peer.id.as_str()) {
                errors.push(format!(
                    "wireguard tunnel `{}` has duplicate peer id `{}`",
                    tunnel.iface, peer.id
                ));
            }
            if peer.public_key.trim().is_empty() {
                errors.push(format!(
                    "wireguard peer `{}` in `{}` has empty public_key",
                    peer.id, tunnel.iface
                ));
            }
            for allowed in &peer.allowed_ips {
                let net = allowed.net();
                if seen_allowed_nets.iter().any(|existing: &ipnet::IpNet| {
                    existing.contains(&net.network()) || net.contains(&existing.network())
                }) {
                    errors.push(format!(
                        "wireguard tunnel `{}` has overlapping allowed_ips `{net}` in peer `{}`",
                        tunnel.iface, peer.id
                    ));
                }
                seen_allowed_nets.push(net);
            }
        }
    }

    if web_ui.enabled && web_ui.bind_policy == UiBindPolicy::VpnOnly && !has_mgmt_tunnel {
        warnings.push(
            "web_ui.enabled = true with bind_policy = vpn_only, but no WireGuard tunnel with role = management is configured"
                .to_owned(),
        );
    }

    (errors, warnings)
}
