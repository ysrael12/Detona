//! Extensible `VpnProvider` contract (WireGuard default in v1, OpenVPN planned for Phase 4 — Spec 15 / ADR-0007).

use crate::crypto::{CryptoError, generate_x25519_keypair, render_qr_unicode};
use detona_core::{IpMatch, TunnelRole, WireGuardPeerConfig, WireGuardTunnelConfig};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Supported VPN backend technologies (WireGuard + IPsec Site-to-Site in v1; OpenVPN in Phase 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnBackendKind {
    WireGuard,
    Ipsec,
    OpenVpn,
}

/// Errors raised during tunnel setup, peer provisioning, or revocation.
#[derive(Debug, Error)]
pub enum VpnError {
    /// Underlying crypto or secret-storage failure.
    #[error("vpn crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Referenced tunnel was not found.
    #[error("vpn tunnel `{0}` not found")]
    TunnelNotFound(String),

    /// Referenced peer was not found.
    #[error("vpn peer `{peer_id}` not found in tunnel `{tunnel}`")]
    PeerNotFound { tunnel: String, peer_id: String },

    /// Requested peer address collides with the server or an existing peer.
    #[error("peer IP `{0}` is already assigned or outside tunnel subnet")]
    IpConflict(IpAddr),

    /// Tunnel address space has no remaining host IP addresses.
    #[error("tunnel `{0}` has no available host IP addresses")]
    SubnetExhausted(String),
}

/// Input parameters for provisioning a new VPN peer.
#[derive(Debug, Clone)]
pub struct PeerProvisionRequest {
    pub id: String,
    pub name: String,
    /// Optional explicit peer IP; if `None`, allocates the next free host IP inside the tunnel subnet.
    pub client_ip: Option<IpAddr>,
    pub persistent_keepalive: Option<u16>,
}

/// One-time client onboarding artifact displayed in TUI/Web UI (private key is NEVER persisted on server!).
#[derive(Debug, Clone)]
pub struct ClientProfileBundle {
    pub peer_config: WireGuardPeerConfig,
    pub client_config_text: String,
    pub qr_code_unicode: String,
}

/// Runtime health snapshot for a VPN tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub iface: String,
    pub kind: VpnBackendKind,
    pub listen_port: u16,
    pub active_peers: usize,
    pub total_peers: usize,
}

/// Extensible VPN provider contract (Spec 15).
pub trait VpnProvider: Send + Sync {
    /// Identifies the VPN technology implemented by this provider.
    fn kind(&self) -> VpnBackendKind;

    /// Synchronizes a declarative tunnel definition.
    ///
    /// # Errors
    /// Returns [`VpnError`] if tunnel registration fails.
    fn sync_tunnel(
        &mut self,
        cfg: &WireGuardTunnelConfig,
        server_public_key: String,
    ) -> Result<(), VpnError>;

    /// Provisions a new peer, returning its one-time client `.conf` and QR code.
    ///
    /// # Errors
    /// Returns [`VpnError`] if the tunnel does not exist or IP allocation fails.
    fn add_peer(
        &mut self,
        tunnel: &str,
        req: &PeerProvisionRequest,
    ) -> Result<ClientProfileBundle, VpnError>;

    /// Immediately revokes `peer_id` from `tunnel`.
    ///
    /// # Errors
    /// Returns [`VpnError::TunnelNotFound`] or [`VpnError::PeerNotFound`].
    fn revoke_peer(&mut self, tunnel: &str, peer_id: &str) -> Result<(), VpnError>;

    /// Returns current tunnel status.
    ///
    /// # Errors
    /// Returns [`VpnError::TunnelNotFound`] if the tunnel is unknown.
    fn status(&self, tunnel: &str) -> Result<TunnelStatus, VpnError>;

    /// Removes `tunnel` state managed by this provider.
    ///
    /// # Errors
    /// Returns [`VpnError::TunnelNotFound`] if the tunnel is unknown.
    fn teardown(&mut self, tunnel: &str) -> Result<(), VpnError>;
}

struct ManagedWgTunnel {
    config: WireGuardTunnelConfig,
    server_public_key: String,
}

/// Default v1 WireGuard VPN provider managing `wg-mgmt` and Remote Access / Site-to-Site tunnels.
#[derive(Default)]
pub struct WireGuardProvider {
    tunnels: HashMap<String, ManagedWgTunnel>,
}

impl WireGuardProvider {
    /// Creates an empty [`WireGuardProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            tunnels: HashMap::new(),
        }
    }

    /// Returns the updated [`WireGuardTunnelConfig`] after peer additions/revocations.
    #[must_use]
    pub fn tunnel_config(&self, iface: &str) -> Option<&WireGuardTunnelConfig> {
        self.tunnels.get(iface).map(|t| &t.config)
    }
}

impl VpnProvider for WireGuardProvider {
    fn kind(&self) -> VpnBackendKind {
        VpnBackendKind::WireGuard
    }

    fn sync_tunnel(
        &mut self,
        cfg: &WireGuardTunnelConfig,
        server_public_key: String,
    ) -> Result<(), VpnError> {
        self.tunnels.insert(
            cfg.iface.clone(),
            ManagedWgTunnel {
                config: cfg.clone(),
                server_public_key,
            },
        );
        Ok(())
    }

    fn add_peer(
        &mut self,
        tunnel: &str,
        req: &PeerProvisionRequest,
    ) -> Result<ClientProfileBundle, VpnError> {
        let managed = self
            .tunnels
            .get_mut(tunnel)
            .ok_or_else(|| VpnError::TunnelNotFound(tunnel.to_owned()))?;

        let server_net = managed.config.address.net();
        let server_ip = server_net.addr();
        let assigned_ip = match req.client_ip {
            Some(ip) => {
                if !server_net.contains(&ip) || ip == server_ip || is_ip_taken(&managed.config, ip)
                {
                    return Err(VpnError::IpConflict(ip));
                }
                ip
            }
            None => allocate_next_host_ip(&managed.config, server_net)
                .ok_or_else(|| VpnError::SubnetExhausted(tunnel.to_owned()))?,
        };

        let peer_keys = generate_x25519_keypair();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let peer_config = WireGuardPeerConfig {
            id: req.id.clone(),
            name: req.name.clone(),
            public_key: peer_keys.public_key_b64().to_owned(),
            preshared_key_ref: None,
            allowed_ips: vec![IpMatch::from_addr(assigned_ip)],
            persistent_keepalive: req.persistent_keepalive.or(Some(25)),
            enabled: true,
            created_at_unix: now,
        };

        // Management tunnels default to split-tunnel targeting only the firewall management IP!
        let client_allowed_ips = match managed.config.role {
            TunnelRole::Management => IpNet::from(server_ip).to_string(),
            TunnelRole::RemoteAccess | TunnelRole::SiteToSite => "0.0.0.0/0, ::/0".to_owned(),
        };

        let mut conf = String::with_capacity(512);
        writeln!(conf, "# Detona WireGuard Client Profile — {}", req.name).ok();
        writeln!(conf, "[Interface]").ok();
        writeln!(conf, "PrivateKey = {}", peer_keys.private_key_b64()).ok();
        writeln!(conf, "Address = {}", IpNet::from(assigned_ip)).ok();
        if !managed.config.dns_servers.is_empty() {
            let dns = managed
                .config
                .dns_servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(conf, "DNS = {dns}").ok();
        }
        writeln!(conf, "MTU = {}", managed.config.mtu).ok();
        writeln!(conf).ok();
        writeln!(conf, "[Peer]").ok();
        writeln!(conf, "PublicKey = {}", managed.server_public_key).ok();
        writeln!(conf, "Endpoint = {}", managed.config.external_endpoint).ok();
        writeln!(conf, "AllowedIPs = {client_allowed_ips}").ok();
        if let Some(ka) = peer_config.persistent_keepalive {
            writeln!(conf, "PersistentKeepalive = {ka}").ok();
        }

        let qr_code_unicode = render_qr_unicode(&conf)?;
        managed.config.peers.push(peer_config.clone());

        Ok(ClientProfileBundle {
            peer_config,
            client_config_text: conf,
            qr_code_unicode,
        })
    }

    fn revoke_peer(&mut self, tunnel: &str, peer_id: &str) -> Result<(), VpnError> {
        let managed = self
            .tunnels
            .get_mut(tunnel)
            .ok_or_else(|| VpnError::TunnelNotFound(tunnel.to_owned()))?;
        let before = managed.config.peers.len();
        managed.config.peers.retain(|p| p.id != peer_id);
        if managed.config.peers.len() == before {
            return Err(VpnError::PeerNotFound {
                tunnel: tunnel.to_owned(),
                peer_id: peer_id.to_owned(),
            });
        }
        Ok(())
    }

    fn status(&self, tunnel: &str) -> Result<TunnelStatus, VpnError> {
        let managed = self
            .tunnels
            .get(tunnel)
            .ok_or_else(|| VpnError::TunnelNotFound(tunnel.to_owned()))?;
        let active_peers = managed.config.peers.iter().filter(|p| p.enabled).count();
        Ok(TunnelStatus {
            iface: managed.config.iface.clone(),
            kind: VpnBackendKind::WireGuard,
            listen_port: managed.config.listen_port,
            active_peers,
            total_peers: managed.config.peers.len(),
        })
    }

    fn teardown(&mut self, tunnel: &str) -> Result<(), VpnError> {
        self.tunnels
            .remove(tunnel)
            .map(|_| ())
            .ok_or_else(|| VpnError::TunnelNotFound(tunnel.to_owned()))
    }
}

fn is_ip_taken(cfg: &WireGuardTunnelConfig, ip: IpAddr) -> bool {
    cfg.peers
        .iter()
        .any(|peer| peer.allowed_ips.iter().any(|m| m.contains(ip)))
}

fn allocate_next_host_ip(cfg: &WireGuardTunnelConfig, net: IpNet) -> Option<IpAddr> {
    let server_ip = net.addr();
    net.hosts()
        .find(|&candidate| candidate != server_ip && !is_ip_taken(cfg, candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_core::ZoneName;

    #[test]
    fn provisions_management_peer_with_split_tunnel_and_revokes_cleanly() {
        let server_keys = generate_x25519_keypair();
        let tunnel_cfg = WireGuardTunnelConfig {
            iface: "wg-mgmt".to_owned(),
            role: TunnelRole::Management,
            zone: ZoneName::new("VPN_MGMT").unwrap(),
            listen_port: 51820,
            address: "10.250.0.1/24".parse().unwrap(),
            external_endpoint: "203.0.113.10:51820".to_owned(),
            mtu: 1420,
            dns_servers: vec![],
            private_key_path: "/var/lib/detona/secrets/wg-mgmt.key".to_owned(),
            peers: vec![],
        };

        let mut provider = WireGuardProvider::new();
        provider
            .sync_tunnel(&tunnel_cfg, server_keys.public_key_b64().to_owned())
            .unwrap();

        let bundle = provider
            .add_peer(
                "wg-mgmt",
                &PeerProvisionRequest {
                    id: "peer-admin-01".to_owned(),
                    name: "ysrael-laptop".to_owned(),
                    client_ip: None,
                    persistent_keepalive: Some(25),
                },
            )
            .unwrap();

        // Management tunnel uses split-tunnel AllowedIPs = 10.250.0.1/32
        assert!(bundle.client_config_text.contains("Address = 10.250.0.2/32"));
        assert!(bundle.client_config_text.contains("AllowedIPs = 10.250.0.1/32"));
        assert!(!bundle.qr_code_unicode.is_empty());

        // Stored peer keeps ONLY public key, never client private key
        let stored = provider.tunnel_config("wg-mgmt").unwrap();
        assert_eq!(stored.peers.len(), 1);
        assert_eq!(stored.peers[0].public_key.len(), 44);

        // Revocation removes peer immediately
        provider.revoke_peer("wg-mgmt", "peer-admin-01").unwrap();
        assert_eq!(provider.status("wg-mgmt").unwrap().total_peers, 0);
    }
}
