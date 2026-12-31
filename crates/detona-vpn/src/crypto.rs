//! Native X25519 keypair generation (`x25519-dalek`), `0600` secret persistence, and compact Unicode QR rendering.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use qrcode::QrCode;
use qrcode::render::unicode;
use rand::rngs::OsRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Cryptographic and secret-storage errors for VPN key material.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Failed encoding a QR code payload.
    #[error("failed to encode QR code: {0}")]
    Qr(String),

    /// Failed persisting or reading a secret file.
    #[error("secret file I/O error at `{path}`")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// WireGuard X25519 keypair whose private key is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyPair {
    private_key_b64: String,
    #[zeroize(skip)]
    public_key_b64: String,
}

impl KeyPair {
    /// Base64-encoded 32-byte X25519 private key (display once or write with mode `0600`).
    #[must_use]
    pub fn private_key_b64(&self) -> &str {
        &self.private_key_b64
    }

    /// Base64-encoded 32-byte X25519 public key (safe to store in `detona.toml`).
    #[must_use]
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }
}

/// Generates a cryptographically secure WireGuard X25519 keypair without external `wg` binaries.
#[must_use]
pub fn generate_x25519_keypair() -> KeyPair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let mut raw_secret = secret.to_bytes();
    let private_key_b64 = STANDARD.encode(raw_secret);
    raw_secret.zeroize();
    let public_key_b64 = STANDARD.encode(public.as_bytes());
    KeyPair {
        private_key_b64,
        public_key_b64,
    }
}

/// Writes `secret` to `path` creating parent directories and enforcing Unix mode `0600`.
///
/// # Errors
/// Returns [`CryptoError::Io`] if directory creation or writing fails.
pub fn write_secret_file_0600(path: impl AsRef<Path>, secret: &str) -> Result<(), CryptoError> {
    let path_ref = path.as_ref();
    if let Some(parent) = path_ref.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CryptoError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path_ref)
        .map_err(|source| CryptoError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
    file.write_all(secret.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|source| CryptoError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
    Ok(())
}

/// Renders `data` into a compact Unicode half-block QR code suitable for terminals (`ratatui`/CLI).
///
/// # Errors
/// Returns [`CryptoError::Qr`] if the payload exceeds QR capacity.
pub fn render_qr_unicode(data: &str) -> Result<String, CryptoError> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| CryptoError::Qr(e.to_string()))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_44_char_wireguard_base64_keys_and_qr() {
        let kp = generate_x25519_keypair();
        assert_eq!(kp.private_key_b64().len(), 44);
        assert_eq!(kp.public_key_b64().len(), 44);
        assert_ne!(kp.private_key_b64(), kp.public_key_b64());

        let qr = render_qr_unicode("[Interface]\nAddress = 10.250.0.2/32").unwrap();
        assert!(!qr.trim().is_empty());
        assert!(qr.lines().count() > 5);
    }
}
