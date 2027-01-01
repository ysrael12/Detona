//! Management plane schemas: Web UI, Auth/MFA policy, and VPN (WireGuard v1) configs (Specs 15 & 16).

use crate::types::{
    IpMatch, ZoneName, is_safe_config_value, is_valid_interface_name, is_valid_tunnel_name,
};
use crate::zones::ZoneRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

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

/// Authentication method for an IPsec Site-to-Site (IKEv2) tunnel (Spec 15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpsecAuthMode {
    /// Pre-shared key stored in a `0600` file (never plaintext in `detona.toml`).
    Psk { psk_path: String },
    /// Mutual X.509 certificate authentication.
    Certificate {
        local_cert_path: String,
        local_key_path: String,
        ca_cert_path: String,
    },
}

/// Action taken by Dead Peer Detection (DPD) when the remote WAN stops responding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpdAction {
    #[default]
    Restart,
    Clear,
    Hold,
}

const fn default_dpd_delay() -> u32 {
    30
}
const fn default_dpd_timeout() -> u32 {
    120
}

/// Dead Peer Detection (DPD) timers for WAN-to-WAN tunnel liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecDpdConfig {
    #[serde(default = "default_dpd_delay")]
    pub delay_secs: u32,
    #[serde(default = "default_dpd_timeout")]
    pub timeout_secs: u32,
    #[serde(default)]
    pub action: DpdAction,
}

impl Default for IpsecDpdConfig {
    fn default() -> Self {
        Self {
            delay_secs: default_dpd_delay(),
            timeout_secs: default_dpd_timeout(),
            action: DpdAction::Restart,
        }
    }
}

/// Encapsulation mode for IPsec Site-to-Site tunnels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpsecMode {
    /// Route-Based VPN via Linux XFRM interface (pfSense VTI / FortiGate interface-mode).
    RouteBasedVti {
        xfrm_iface: String,
        if_id: u32,
        tunnel_address: IpMatch,
    },
    /// Classic Policy-Based IPsec matching explicit local/remote traffic selectors.
    PolicyBased,
}

const fn default_ike_version() -> u8 {
    2
}
fn default_ike_proposals() -> String {
    "aes256gcm16-prfsha384-ecp384".to_owned()
}
fn default_esp_proposals() -> String {
    "aes256gcm16-ecp384".to_owned()
}

/// Declarative IPsec Site-to-Site (WAN-to-WAN) tunnel definition (Spec 15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecTunnelConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub zone: ZoneName,
    /// Primary local WAN interface anchoring the tunnel (e.g. `eth0`).
    pub local_wan_iface: String,
    /// Optional backup local WAN interface for Multi-WAN IPsec failover (e.g. `eth1`).
    #[serde(default)]
    pub backup_wan_iface: Option<String>,
    pub local_id: String,
    pub remote_gateway: String,
    pub remote_id: String,
    pub local_subnets: Vec<IpMatch>,
    pub remote_subnets: Vec<IpMatch>,
    #[serde(default = "default_ike_version")]
    pub ike_version: u8,
    #[serde(default = "default_ike_proposals")]
    pub ike_proposals: String,
    #[serde(default = "default_esp_proposals")]
    pub esp_proposals: String,
    #[serde(default = "default_true")]
    pub nat_traversal: bool,
    #[serde(default = "default_true")]
    pub mss_clamping: bool,
    pub mode: IpsecMode,
    pub auth: IpsecAuthMode,
    #[serde(default)]
    pub dpd: IpsecDpdConfig,
}

/// Top-level `[vpn]` configuration section (WireGuard + IPsec Site-to-Site in v1; OpenVPN in Phase 4).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    #[serde(default)]
    pub wireguard: Vec<WireGuardTunnelConfig>,
    #[serde(default)]
    pub ipsec: Vec<IpsecTunnelConfig>,
    #[serde(default)]
    pub openvpn: Vec<OpenVpnTunnelConfig>,
}

/// Transport of an OpenVPN listener. TCP on port 443 passes most restrictive networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenVpnProtocol {
    #[default]
    Udp,
    Tcp,
}

/// OpenVPN remote-access server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnTunnelConfig {
    pub name: String,
    pub iface: String,
    pub zone: ZoneName,
    #[serde(default)]
    pub protocol: OpenVpnProtocol,
    pub listen_port: u16,
    /// Public host name or address that clients connect to, without the port.
    pub external_host: String,
    pub subnet: IpMatch,
    /// Networks routed through the tunnel on clients.
    #[serde(default)]
    pub split_routes: Vec<IpMatch>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// Directory holding the certificate authority. Defaults to `/var/lib/detona/pki/<name>`.
    #[serde(default)]
    pub pki_dir: Option<String>,
}

impl OpenVpnTunnelConfig {
    /// Returns the directory holding this tunnel's certificate authority.
    #[must_use]
    pub fn pki_path(&self) -> PathBuf {
        match &self.pki_dir {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from("/var/lib/detona/pki").join(&self.name),
        }
    }

    fn validate(&self, zones: &ZoneRegistry) -> Vec<String> {
        let mut errors = Vec::new();
        let mut fail = |msg: &str| errors.push(format!("openvpn tunnel {:?} {msg}", self.name));
        if !is_valid_tunnel_name(&self.name) || !is_valid_interface_name(&self.iface) {
            fail("has an invalid name or iface");
        }
        if !zones.contains_zone(&self.zone) {
            fail(&format!("references unknown zone `{}`", self.zone));
        }
        if self.listen_port == 0 {
            fail("needs a listen_port");
        }
        let host_ok = |c: char| c.is_ascii_alphanumeric() || ".-:".contains(c);
        if self.external_host.is_empty() || !self.external_host.chars().all(host_ok) {
            fail("has an invalid external_host");
        }
        if self
            .pki_dir
            .as_ref()
            .is_some_and(|d| !d.starts_with('/') || !is_safe_config_value(d))
        {
            fail("needs an absolute pki_dir without special characters");
        }
        let prefix = self.subnet.net().prefix_len();
        let usable = if self.subnet.net().addr().is_ipv4() {
            prefix <= 29
        } else {
            (64..=112).contains(&prefix)
        };
        if !usable {
            fail(&format!("cannot serve clients from {}", self.subnet.net()));
        }
        errors
    }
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
        warnings.push(
            "web_ui is enabled with auth.mfa_required = false (ADR-0007 recommends MFA required)"
                .to_owned(),
        );
    }

    let mut seen_ifaces = HashSet::new();
    let mut has_mgmt_tunnel = false;

    for tunnel in &vpn.wireguard {
        if tunnel.iface.trim().is_empty() {
            errors.push("vpn.wireguard tunnel must have a non-empty iface".to_owned());
        } else if !is_valid_interface_name(&tunnel.iface) {
            errors.push(format!("invalid wireguard tunnel iface {:?}", tunnel.iface));
        } else if !seen_ifaces.insert(tunnel.iface.as_str()) {
            errors.push(format!(
                "duplicate wireguard tunnel iface `{}`",
                tunnel.iface
            ));
        }
        if tunnel.listen_port == 0 {
            errors.push(format!(
                "wireguard tunnel `{}` listen_port must be >= 1",
                tunnel.iface
            ));
        }
        if tunnel.external_endpoint.chars().any(char::is_control) {
            errors.push(format!(
                "wireguard tunnel `{}` has control characters in external_endpoint",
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
            if [&peer.id, &peer.name]
                .iter()
                .any(|v| v.chars().any(char::is_control))
            {
                errors.push(format!(
                    "wireguard tunnel `{}` has a peer with control characters in its id or name",
                    tunnel.iface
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

    let mut seen_ipsec_names = HashSet::new();
    let mut seen_xfrm_ifaces = HashSet::new();
    let mut seen_xfrm_ids = HashSet::new();

    for ipsec in &vpn.ipsec {
        if ipsec.name.trim().is_empty() {
            errors.push("vpn.ipsec tunnel must have a non-empty name".to_owned());
        } else if !is_valid_tunnel_name(&ipsec.name) {
            errors.push(format!("invalid ipsec tunnel name {:?}", ipsec.name));
        } else if !seen_ipsec_names.insert(ipsec.name.as_str()) {
            errors.push(format!("duplicate ipsec tunnel name `{}`", ipsec.name));
        }
        if !zones.contains_zone(&ipsec.zone) {
            errors.push(format!(
                "ipsec tunnel `{}` references unknown zone `{}`",
                ipsec.name, ipsec.zone
            ));
        }
        if ipsec.local_wan_iface.trim().is_empty() {
            errors.push(format!(
                "ipsec tunnel `{}` must set local_wan_iface",
                ipsec.name
            ));
        }
        for wan in std::iter::once(&ipsec.local_wan_iface).chain(&ipsec.backup_wan_iface) {
            if !wan.trim().is_empty() && !is_valid_interface_name(wan) {
                errors.push(format!(
                    "ipsec tunnel `{}` has invalid WAN interface name {wan:?}",
                    ipsec.name
                ));
            }
        }
        if ipsec.remote_gateway.trim().is_empty() {
            errors.push(format!(
                "ipsec tunnel `{}` must set remote_gateway",
                ipsec.name
            ));
        }
        let mut texts = vec![
            ("local_id", &ipsec.local_id),
            ("remote_id", &ipsec.remote_id),
            ("remote_gateway", &ipsec.remote_gateway),
            ("ike_proposals", &ipsec.ike_proposals),
            ("esp_proposals", &ipsec.esp_proposals),
        ];
        match &ipsec.auth {
            IpsecAuthMode::Psk { psk_path } => texts.push(("auth.psk_path", psk_path)),
            IpsecAuthMode::Certificate {
                local_cert_path,
                local_key_path,
                ca_cert_path,
            } => {
                texts.push(("auth.local_cert_path", local_cert_path));
                texts.push(("auth.local_key_path", local_key_path));
                texts.push(("auth.ca_cert_path", ca_cert_path));
            }
        }
        for (field, value) in texts {
            if !value.trim().is_empty() && !is_safe_config_value(value) {
                errors.push(format!(
                    "ipsec tunnel `{}` has unsupported characters in {field}: {value:?}",
                    ipsec.name
                ));
            }
        }
        if ipsec.ike_version != 2 {
            errors.push(format!(
                "ipsec tunnel `{}` uses unsupported ike_version {} (only IKEv2 is allowed)",
                ipsec.name, ipsec.ike_version
            ));
        }
        if ipsec.local_subnets.is_empty() || ipsec.remote_subnets.is_empty() {
            errors.push(format!(
                "ipsec tunnel `{}` must define at least one local_subnet and remote_subnet",
                ipsec.name
            ));
        }
        if ipsec.dpd.delay_secs == 0 || ipsec.dpd.timeout_secs < ipsec.dpd.delay_secs {
            errors.push(format!(
                "ipsec tunnel `{}` has invalid DPD timers (delay={}s, timeout={}s)",
                ipsec.name, ipsec.dpd.delay_secs, ipsec.dpd.timeout_secs
            ));
        }
        match &ipsec.auth {
            IpsecAuthMode::Psk { psk_path } if psk_path.trim().is_empty() => {
                errors.push(format!(
                    "ipsec tunnel `{}` must set non-empty auth.psk_path",
                    ipsec.name
                ));
            }
            IpsecAuthMode::Certificate {
                local_cert_path,
                local_key_path,
                ca_cert_path,
            } if local_cert_path.trim().is_empty()
                || local_key_path.trim().is_empty()
                || ca_cert_path.trim().is_empty() =>
            {
                errors.push(format!(
                    "ipsec tunnel `{}` certificate auth requires local_cert_path, local_key_path, and ca_cert_path",
                    ipsec.name
                ));
            }
            _ => {}
        }
        if let IpsecMode::RouteBasedVti {
            xfrm_iface, if_id, ..
        } = &ipsec.mode
        {
            if xfrm_iface.trim().is_empty() {
                errors.push(format!(
                    "ipsec tunnel `{}` route_based_vti requires non-empty xfrm_iface",
                    ipsec.name
                ));
            } else if !is_valid_interface_name(xfrm_iface) {
                errors.push(format!("invalid ipsec xfrm_iface {xfrm_iface:?}"));
            } else if !seen_xfrm_ifaces.insert(xfrm_iface.as_str()) {
                errors.push(format!("duplicate ipsec xfrm_iface `{xfrm_iface}`"));
            }
            if *if_id == 0 {
                errors.push(format!(
                    "ipsec tunnel `{}` route_based_vti if_id must be >= 1",
                    ipsec.name
                ));
            } else if !seen_xfrm_ids.insert(*if_id) {
                errors.push(format!("duplicate ipsec xfrm if_id {if_id}"));
            }
        }
    }

    let mut openvpn_ids = HashSet::new();
    for tunnel in &vpn.openvpn {
        errors.extend(tunnel.validate(zones));
        if !openvpn_ids.insert(tunnel.name.as_str()) || !seen_ifaces.insert(tunnel.iface.as_str()) {
            errors.push(format!(
                "openvpn tunnel `{}` repeats a tunnel name or iface",
                tunnel.name
            ));
        }
    }

    (errors, warnings)
}
