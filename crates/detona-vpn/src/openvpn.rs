//! OpenVPN remote access: server configuration, certificate authority, and client profiles (Spec 15).
//!
//! OpenVPN itself runs outside Detona, for example as `openvpn-server@<name>`.

use crate::provider::VpnError;
use chrono::{Datelike, Utc};
use detona_core::{OpenVpnProtocol, OpenVpnTunnelConfig, is_valid_tunnel_name};
use detona_obs::write_atomic;
use ipnet::IpNet;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384, RevocationReason, RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Lifetime of certificates and of the revocation list. OpenVPN refuses every client once the
/// revocation list expires, so it must not expire before the certificates do.
const VALID_YEARS: i32 = 10;

/// Renders a hardened `server.conf` (TLS 1.3, AEAD ciphers, `tls-crypt`).
///
/// # Errors
/// Returns [`VpnError::InvalidConfig`] if the subnet is too small for a server.
pub fn render_openvpn_server(cfg: &OpenVpnTunnelConfig) -> Result<String, VpnError> {
    let subnet = cfg.subnet.net().trunc();
    let server = match subnet {
        IpNet::V4(net) if net.prefix_len() <= 29 => {
            format!("server {} {}", net.network(), net.netmask())
        }
        IpNet::V6(net) if (64..=112).contains(&net.prefix_len()) => format!("server-ipv6 {net}"),
        _ => {
            return Err(VpnError::InvalidConfig(format!(
                "openvpn tunnel `{}` cannot serve clients from {subnet}",
                cfg.name
            )));
        }
    };
    let proto = match cfg.protocol {
        OpenVpnProtocol::Udp => "udp",
        OpenVpnProtocol::Tcp => "tcp-server",
    };
    let pki = cfg.pki_path();
    let pki = pki.display();
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "# Detona Hardened OpenVPN Server — {}", cfg.name);
    let _ = writeln!(out, "dev {}", cfg.iface);
    let _ = writeln!(out, "dev-type tun");
    let _ = writeln!(out, "proto {}", proto);
    let _ = writeln!(out, "port {}", cfg.listen_port);
    let _ = writeln!(out, "topology subnet");
    let _ = writeln!(out, "{server}");
    let _ = writeln!(out, "tls-version-min 1.3");
    let _ = writeln!(out, "data-ciphers AES-256-GCM:CHACHA20-POLY1305");
    let _ = writeln!(out, "auth SHA384");
    let _ = writeln!(out, "tls-crypt \"{pki}/ta.key\"");
    let _ = writeln!(out, "ca \"{pki}/ca.crt\"");
    let _ = writeln!(out, "cert \"{pki}/server.crt\"");
    let _ = writeln!(out, "key \"{pki}/server.key\"");
    let _ = writeln!(out, "crl-verify \"{pki}/crl.pem\"");
    let _ = writeln!(out, "dh none");
    let _ = writeln!(out, "tls-groups secp384r1");
    let _ = writeln!(out, "remote-cert-tls client");
    let _ = writeln!(out, "keepalive 10 60");
    let _ = writeln!(out, "persist-tun");
    for route in &cfg.split_routes {
        let _ = match route.net().trunc() {
            IpNet::V4(net) => writeln!(out, "push \"route {} {}\"", net.network(), net.netmask()),
            IpNet::V6(net) => writeln!(out, "push \"route-ipv6 {net}\""),
        };
    }
    for dns in &cfg.dns_servers {
        let _ = writeln!(out, "push \"dhcp-option DNS {dns}\"");
    }
    Ok(out)
}

/// A certificate issued to a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVpnClient {
    pub name: String,
    pub serial: String,
    pub issued_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_unix: Option<i64>,
}

/// Certificate authority of one OpenVPN tunnel, stored in its `pki_dir`.
///
/// Client private keys are only written to the profile handed out, never kept here.
pub struct OpenVpnPki {
    dir: PathBuf,
    tunnel: String,
}

impl OpenVpnPki {
    /// Opens the authority created by [`Self::init`].
    ///
    /// # Errors
    /// Returns [`VpnError::Pki`] if it does not exist.
    pub fn open(cfg: &OpenVpnTunnelConfig) -> Result<Self, VpnError> {
        let pki = Self {
            dir: cfg.pki_path(),
            tunnel: cfg.name.clone(),
        };
        if !pki.dir.join("ca.key").exists() {
            return Err(VpnError::Pki(format!(
                "`{}` has no certificate authority; create it with `detona vpn openvpn init`",
                pki.dir.display()
            )));
        }
        Ok(pki)
    }

    /// Creates the authority, the server certificate, the `tls-crypt` key, and an empty revocation
    /// list.
    ///
    /// # Errors
    /// Returns [`VpnError::Pki`] if one already exists, since replacing it would lock out every
    /// client, or if it cannot be written.
    pub fn init(cfg: &OpenVpnTunnelConfig) -> Result<Self, VpnError> {
        let pki = Self {
            dir: cfg.pki_path(),
            tunnel: cfg.name.clone(),
        };
        if pki.dir.join("ca.key").exists() {
            return Err(VpnError::Pki(format!(
                "`{}` already has a certificate authority",
                pki.dir.display()
            )));
        }
        let ca_key = new_key()?;
        let ca_cert = ca_params(&pki.tunnel)?.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca_params(&pki.tunnel)?, ca_key);
        let server_key = new_key()?;
        let server_cert = leaf_params(
            &pki.server_name(),
            ExtendedKeyUsagePurpose::ServerAuth,
            &random_serial(),
        )?
        .signed_by(&server_key, &issuer)?;

        pki.write("server.crt", &server_cert.pem(), 0o644)?;
        pki.write("server.key", &server_key.serialize_pem(), 0o600)?;
        pki.write("ta.key", &new_tls_crypt_key(), 0o600)?;
        pki.write("ca.crt", &ca_cert.pem(), 0o644)?;
        pki.write_crl(&issuer, &[])?;
        // Written last: its presence marks a complete authority.
        pki.write("ca.key", &issuer.key().serialize_pem(), 0o600)?;
        Ok(pki)
    }

    /// Issues a certificate for `name` and returns a self-contained `.ovpn` profile.
    ///
    /// # Errors
    /// Returns [`VpnError::Pki`] if the name is invalid or already has a valid certificate.
    pub fn add_client(
        &self,
        cfg: &OpenVpnTunnelConfig,
        name: &str,
    ) -> Result<Zeroizing<String>, VpnError> {
        if !is_valid_tunnel_name(name) {
            return Err(VpnError::Pki(format!("invalid client name {name:?}")));
        }
        let mut clients = self.clients()?;
        if clients
            .iter()
            .any(|c| c.name == name && c.revoked_unix.is_none())
        {
            return Err(VpnError::Pki(format!(
                "client `{name}` already has a certificate"
            )));
        }
        let serial = random_serial();
        let key = new_key()?;
        let cert = leaf_params(name, ExtendedKeyUsagePurpose::ClientAuth, &serial)?
            .signed_by(&key, &self.issuer()?)?;
        // Recorded first, so a certificate can never exist without being revocable.
        clients.push(OpenVpnClient {
            name: name.to_owned(),
            serial,
            issued_unix: Utc::now().timestamp(),
            revoked_unix: None,
        });
        self.save_clients(&clients)?;

        let proto = match cfg.protocol {
            OpenVpnProtocol::Udp => "udp",
            OpenVpnProtocol::Tcp => "tcp-client",
        };
        let key_pem = Zeroizing::new(key.serialize_pem());
        let ta_key = Zeroizing::new(self.read("ta.key")?);
        Ok(Zeroizing::new(format!(
            "client\ndev tun\nproto {proto}\nremote {host} {port}\nresolv-retry infinite\nnobind\n\
             persist-tun\nremote-cert-tls server\nverify-x509-name {server} name\n\
             tls-version-min 1.3\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth SHA384\n\
             auth-nocache\n<ca>\n{ca}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n\
             <tls-crypt>\n{ta}</tls-crypt>\n",
            host = cfg.external_host,
            port = cfg.listen_port,
            server = self.server_name(),
            ca = self.read("ca.crt")?,
            cert = cert.pem(),
            key = key_pem.as_str(),
            ta = ta_key.as_str(),
        )))
    }

    /// Revokes the certificate of `name`. OpenVPN rereads the list on each new connection; a session
    /// already open lasts until its next renegotiation.
    ///
    /// # Errors
    /// Returns [`VpnError::Pki`] if the client is unknown or the list cannot be written. Repeating
    /// the call is safe and rewrites the list.
    pub fn revoke_client(&self, name: &str) -> Result<(), VpnError> {
        let mut clients = self.clients()?;
        if !clients.iter().any(|c| c.name == name) {
            return Err(VpnError::PeerNotFound {
                tunnel: self.tunnel.clone(),
                peer_id: name.to_owned(),
            });
        }
        let now = Utc::now().timestamp();
        for client in clients.iter_mut().filter(|c| c.name == name) {
            client.revoked_unix.get_or_insert(now);
        }
        self.save_clients(&clients)?;
        self.write_crl(&self.issuer()?, &clients)
    }

    /// Lists every certificate ever issued, oldest first.
    ///
    /// # Errors
    /// Returns [`VpnError::Pki`] if the record is unreadable.
    pub fn clients(&self) -> Result<Vec<OpenVpnClient>, VpnError> {
        match fs::read_to_string(self.dir.join("clients.json")) {
            Ok(raw) => serde_json::from_str(&raw).map_err(|e| VpnError::Pki(e.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(self.io_error("clients.json", &e)),
        }
    }

    fn save_clients(&self, clients: &[OpenVpnClient]) -> Result<(), VpnError> {
        let raw =
            serde_json::to_string_pretty(clients).map_err(|e| VpnError::Pki(e.to_string()))?;
        self.write("clients.json", &raw, 0o600)
    }

    fn issuer(&self) -> Result<Issuer<'static, KeyPair>, VpnError> {
        let pem = Zeroizing::new(self.read("ca.key")?);
        Ok(Issuer::new(
            ca_params(&self.tunnel)?,
            KeyPair::from_pem(&pem)?,
        ))
    }

    fn write_crl(
        &self,
        issuer: &Issuer<'_, KeyPair>,
        clients: &[OpenVpnClient],
    ) -> Result<(), VpnError> {
        let (not_before, not_after) = validity();
        let revoked_certs = clients
            .iter()
            .filter(|c| c.revoked_unix.is_some())
            .map(|c| {
                Ok(RevokedCertParams {
                    serial_number: parse_serial(&c.serial)?,
                    revocation_time: not_before,
                    reason_code: Some(RevocationReason::Unspecified),
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>, VpnError>>()?;
        let number = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(1);
        let crl = CertificateRevocationListParams {
            this_update: not_before,
            next_update: not_after,
            crl_number: SerialNumber::from(number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(issuer)?;
        self.write("crl.pem", &crl.pem()?, 0o644)
    }

    /// Name in the server certificate, which clients verify.
    fn server_name(&self) -> String {
        format!("detona-{}", self.tunnel)
    }

    fn read(&self, file: &str) -> Result<String, VpnError> {
        fs::read_to_string(self.dir.join(file)).map_err(|e| self.io_error(file, &e))
    }

    fn write(&self, file: &str, content: &str, mode: u32) -> Result<(), VpnError> {
        write_atomic(&self.dir.join(file), content.as_bytes(), mode)
            .map_err(|e| self.io_error(file, &e))
    }

    fn io_error(&self, file: &str, err: &io::Error) -> VpnError {
        VpnError::Pki(format!(
            "{}: {err}",
            Path::new(&self.dir).join(file).display()
        ))
    }
}

fn new_key() -> Result<KeyPair, VpnError> {
    Ok(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?)
}

fn validity() -> (time::OffsetDateTime, time::OffsetDateTime) {
    let year = Utc::now().year();
    // The first of January tolerates clients whose clock is behind.
    (
        rcgen::date_time_ymd(year, 1, 1),
        rcgen::date_time_ymd(year + VALID_YEARS, 1, 1),
    )
}

fn base_params(name: &str) -> Result<CertificateParams, VpnError> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    (params.not_before, params.not_after) = validity();
    Ok(params)
}

/// Parameters of the authority. The issuer is rebuilt from them, so they must stay the same.
fn ca_params(tunnel: &str) -> Result<CertificateParams, VpnError> {
    let mut params = base_params(&format!("Detona OpenVPN CA {tunnel}"))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params)
}

fn leaf_params(
    name: &str,
    usage: ExtendedKeyUsagePurpose,
    serial: &str,
) -> Result<CertificateParams, VpnError> {
    let mut params = base_params(name)?;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(parse_serial(serial)?);
    Ok(params)
}

/// Random 127-bit serial in hexadecimal. The top bits keep it positive and full length.
fn random_serial() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[0] = bytes[0] & 0x7f | 0x40;
    hex(&bytes)
}

fn parse_serial(serial: &str) -> Result<SerialNumber, VpnError> {
    u128::from_str_radix(serial, 16)
        .map(|n| SerialNumber::from_slice(&n.to_be_bytes()))
        .map_err(|_| VpnError::Pki(format!("invalid certificate serial {serial:?}")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn new_tls_crypt_key() -> String {
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new((0..256).map(|_| rand::random()).collect());
    let lines: Vec<String> = bytes.chunks(16).map(hex).collect();
    format!(
        "-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
        lines.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel() -> OpenVpnTunnelConfig {
        OpenVpnTunnelConfig {
            name: "ovpn-fallback".to_owned(),
            iface: "tun0".to_owned(),
            zone: "VPN".parse().unwrap(),
            external_host: "vpn.example.com".to_owned(),
            pki_dir: None,
            protocol: OpenVpnProtocol::Tcp,
            listen_port: 443,
            subnet: "10.251.0.1/24".parse().unwrap(),
            split_routes: vec![
                "10.250.0.1/32".parse().unwrap(),
                "192.168.10.0/24".parse().unwrap(),
                "2001:db8:1::/48".parse().unwrap(),
            ],
            dns_servers: vec!["10.250.0.1".parse().unwrap()],
        }
    }

    #[test]
    fn server_and_routes_carry_their_netmask() {
        let conf = render_openvpn_server(&tunnel()).unwrap();
        for line in [
            "proto tcp-server",
            "port 443",
            "server 10.251.0.0 255.255.255.0",
            "tls-version-min 1.3",
            "push \"route 10.250.0.1 255.255.255.255\"",
            "push \"route 192.168.10.0 255.255.255.0\"",
            "push \"route-ipv6 2001:db8:1::/48\"",
        ] {
            assert!(
                conf.lines().any(|l| l == line),
                "missing `{line}` in:\n{conf}"
            );
        }
    }

    #[test]
    fn ipv6_subnets_use_ipv6_directives_and_unusable_ones_are_rejected() {
        let mut cfg = tunnel();
        cfg.subnet = "2001:db8:51::/64".parse().unwrap();
        assert!(
            render_openvpn_server(&cfg)
                .unwrap()
                .contains("server-ipv6 2001:db8:51::/64\n")
        );
        cfg.subnet = "10.251.0.0/31".parse().unwrap();
        assert!(render_openvpn_server(&cfg).is_err());
    }

    #[test]
    fn installed_openvpn_accepts_every_option() {
        let conf = render_openvpn_server(&tunnel()).unwrap();
        let path = std::env::temp_dir().join(format!("detona-ovpn-{}.conf", std::process::id()));
        std::fs::write(&path, conf).unwrap();
        // The PKI files are missing, so it stops there: after parsing options, before any socket.
        let out = std::process::Command::new("openvpn")
            .arg("--config")
            .arg(&path)
            .output();
        std::fs::remove_file(&path).unwrap();
        let Ok(out) = out else {
            eprintln!("skipping: openvpn is not installed");
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            !text.contains("Unrecognized option") && !text.contains("error parsing"),
            "{text}"
        );
        assert!(
            text.contains("/var/lib/detona/pki/"),
            "expected to stop at the missing PKI:\n{text}"
        );
    }
}
