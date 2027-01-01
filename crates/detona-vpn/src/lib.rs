//! Native VPN gateway management: WireGuard (`wg-mgmt`), IPsec Site-to-Site (WAN-to-WAN IKEv2/XFRM), and experimental OpenVPN server config (Spec 15).

pub mod crypto;
pub mod ipsec;
pub mod openvpn;
pub mod provider;

pub use crypto::{KeyPair, generate_x25519_keypair, render_qr_unicode, write_secret_file_0600};
pub use ipsec::{
    IpsecRenderedPlan, IpsecSiteToSiteCompiler, PreSharedKey, generate_ipsec_psk, read_psk_secret,
};
pub use openvpn::{OpenVpnClient, OpenVpnPki, render_openvpn_server};
pub use provider::{
    ClientProfileBundle, PeerProvisionRequest, TunnelStatus, VpnError, WireGuardProvider,
};
