//! Native VPN gateway management: WireGuard (`wg-mgmt`), IPsec Site-to-Site (WAN-to-WAN IKEv2/XFRM), and future OpenVPN (Spec 15).

pub mod crypto;
pub mod ipsec;
pub mod provider;

pub use crypto::{KeyPair, generate_x25519_keypair, render_qr_unicode, write_secret_file_0600};
pub use ipsec::{IpsecRenderedPlan, IpsecSiteToSiteCompiler, PreSharedKey, generate_ipsec_psk};
pub use provider::{
    ClientProfileBundle, PeerProvisionRequest, TunnelStatus, VpnBackendKind, VpnError, VpnProvider,
    WireGuardProvider,
};
