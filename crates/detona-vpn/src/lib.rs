//! Native VPN gateway management: `VpnProvider` trait, WireGuard X25519 keygen, `.conf` & QR Code provisioning (Spec 15).

pub mod crypto;
pub mod provider;

pub use crypto::{KeyPair, generate_x25519_keypair, render_qr_unicode, write_secret_file_0600};
pub use provider::{
    ClientProfileBundle, PeerProvisionRequest, TunnelStatus, VpnBackendKind, VpnError, VpnProvider,
    WireGuardProvider,
};
