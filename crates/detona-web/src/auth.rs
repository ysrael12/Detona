//! Argon2id password hashing, RFC 6238 TOTP MFA with anti-replay, single-use recovery codes, and brute-force lockout (Spec 16).

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use data_encoding::BASE32_NOPAD;
use detona_core::AuthPolicyConfig;
use hmac::{Hmac, Mac};
use qrcode::QrCode;
use qrcode::render::unicode;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;

const MIN_PASSWORD_LEN: usize = 12;
const TOTP_STEP_SECS: u64 = 30;
const CHALLENGE_TTL_SECS: u64 = 120;
const RECOVERY_CODE_COUNT: usize = 8;

/// Errors raised during admin enrollment, login, MFA verification, or persistence.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// Username was blank or invalid.
    #[error("username must not be empty")]
    InvalidUsername,

    /// Password does not meet minimum strength requirements.
    #[error("password must be at least {MIN_PASSWORD_LEN} characters long")]
    WeakPassword,

    /// Supplied credentials or MFA code were invalid.
    #[error("invalid credentials or MFA code")]
    InvalidCredentials,

    /// MFA challenge token was missing, expired, or already consumed.
    #[error("invalid or expired MFA challenge")]
    InvalidChallenge,

    /// Account is temporarily locked after repeated failed login attempts.
    #[error("account temporarily locked due to repeated failed attempts")]
    LockedOut,

    /// TOTP code was already consumed within the current time step (anti-replay).
    #[error("TOTP code already used (replay rejected)")]
    TotpReplay,

    /// Cryptographic hashing or encoding failure.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Filesystem persistence error.
    #[error("auth store I/O error: {0}")]
    Io(String),
}

/// Persisted administrator credentials (stored with Unix permissions `0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub username: String,
    pub password_argon2_hash: String,
    pub totp_secret_base32: String,
    pub recovery_code_hashes: Vec<String>,
    pub mfa_enrolled: bool,
    pub last_used_totp_step: Option<u64>,
    pub failed_attempts: u8,
    pub locked_until_unix: Option<u64>,
    pub updated_at_unix: u64,
}

/// One-time enrollment bundle shown to the administrator in the TUI Setup Wizard.
#[derive(Debug, Clone)]
pub struct AdminEnrollment {
    pub record: AdminUserRecord,
    pub otpauth_uri: String,
    pub totp_qr_unicode: String,
    pub recovery_codes_plain: Vec<String>,
}

/// Result of step 1 (`POST /api/v1/auth/login`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStep1Result {
    pub mfa_required: bool,
    pub mfa_challenge_token: Option<String>,
    pub session: Option<SessionGrant>,
}

/// Authenticated session credentials returned after completing MFA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionGrant {
    pub session_token: String,
    pub csrf_token: String,
    pub username: String,
}

#[derive(Debug, Clone)]
struct ChallengeEntry {
    username: String,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    username: String,
    csrf_token: String,
    created_at: u64,
    last_seen: u64,
}

/// Stateful authenticator enforcing Argon2id, RFC 6238 TOTP anti-replay, recovery codes, and lockout.
pub struct Authenticator {
    policy: AuthPolicyConfig,
    idle_timeout_secs: u64,
    max_lifetime_secs: u64,
    admin: Mutex<Option<AdminUserRecord>>,
    challenges: DashMap<String, ChallengeEntry>,
    sessions: DashMap<String, SessionEntry>,
}

impl Authenticator {
    /// Creates an [`Authenticator`] with `policy` and session timeout bounds.
    #[must_use]
    pub fn new(
        policy: AuthPolicyConfig,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
        admin: Option<AdminUserRecord>,
    ) -> Self {
        Self {
            policy,
            idle_timeout_secs,
            max_lifetime_secs,
            admin: Mutex::new(admin),
            challenges: DashMap::new(),
            sessions: DashMap::new(),
        }
    }

    /// Enrolls a new admin user, generating Argon2id hash, 160-bit TOTP secret, QR code, and 8 recovery codes.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidUsername`], [`AuthError::WeakPassword`], or [`AuthError::Crypto`].
    pub fn enroll_admin(
        username: &str,
        password: &str,
        issuer: &str,
        now_unix: u64,
    ) -> Result<AdminEnrollment, AuthError> {
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return Err(AuthError::InvalidUsername);
        }
        if password.len() < MIN_PASSWORD_LEN {
            return Err(AuthError::WeakPassword);
        }

        let password_argon2_hash = hash_argon2id(password)?;
        let mut raw_secret = [0u8; 20]; // 160-bit TOTP secret
        OsRng.fill_bytes(&mut raw_secret);
        let totp_secret_base32 = BASE32_NOPAD.encode(&raw_secret);
        raw_secret.zeroize();

        let mut recovery_codes_plain = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut recovery_code_hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let code = generate_recovery_code();
            let hashed = hash_argon2id(&code)?;
            recovery_codes_plain.push(code);
            recovery_code_hashes.push(hashed);
        }

        let otpauth_uri = format!(
            "otpauth://totp/{}:{trimmed}?secret={totp_secret_base32}&issuer={}&digits=6&period={TOTP_STEP_SECS}",
            percent_encode_simple(issuer),
            percent_encode_simple(issuer)
        );
        let totp_qr_unicode = render_totp_qr(&otpauth_uri)?;

        let record = AdminUserRecord {
            username: trimmed.to_owned(),
            password_argon2_hash,
            totp_secret_base32,
            recovery_code_hashes,
            mfa_enrolled: true,
            last_used_totp_step: None,
            failed_attempts: 0,
            locked_until_unix: None,
            updated_at_unix: now_unix,
        };

        Ok(AdminEnrollment {
            record,
            otpauth_uri,
            totp_qr_unicode,
            recovery_codes_plain,
        })
    }

    /// Saves `record` to disk enforcing Unix mode `0600`.
    ///
    /// # Errors
    /// Returns [`AuthError::Io`] on serialization or filesystem errors.
    pub fn save_record_0600(path: impl AsRef<Path>, record: &AdminUserRecord) -> Result<(), AuthError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| AuthError::Io(e.to_string()))?;
        }
        let json = serde_json::to_string_pretty(record).map_err(|e| AuthError::Io(e.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path_ref)
            .map_err(|e| AuthError::Io(e.to_string()))?;
        file.write_all(json.as_bytes())
            .map_err(|e| AuthError::Io(e.to_string()))?;
        Ok(())
    }

    /// Loads an [`AdminUserRecord`] from disk.
    ///
    /// # Errors
    /// Returns [`AuthError::Io`] on read or JSON parsing errors.
    pub fn load_record(path: impl AsRef<Path>) -> Result<AdminUserRecord, AuthError> {
        let raw = fs::read_to_string(path).map_err(|e| AuthError::Io(e.to_string()))?;
        serde_json::from_str(&raw).map_err(|e| AuthError::Io(e.to_string()))
    }

    /// Step 1 of authentication: verifies username + Argon2id password, returning an MFA challenge.
    ///
    /// # Errors
    /// Returns [`AuthError::LockedOut`] or [`AuthError::InvalidCredentials`].
    pub fn login_step1(
        &self,
        username: &str,
        password: &str,
        now_unix: u64,
    ) -> Result<LoginStep1Result, AuthError> {
        let mut guard = self.admin.lock().expect("admin lock poisoned");
        let Some(record) = guard.as_mut() else {
            return Err(AuthError::InvalidCredentials);
        };

        if let Some(until) = record.locked_until_unix {
            if now_unix < until {
                return Err(AuthError::LockedOut);
            }
            record.locked_until_unix = None;
            record.failed_attempts = 0;
        }

        let user_ok = bool::from(record.username.as_bytes().ct_eq(username.as_bytes()));
        let pass_ok = verify_argon2id(&record.password_argon2_hash, password);

        if !(user_ok && pass_ok) {
            record.failed_attempts = record.failed_attempts.saturating_add(1);
            if record.failed_attempts >= self.policy.max_failed_logins {
                record.locked_until_unix =
                    Some(now_unix.saturating_add(self.policy.lockout_duration_secs));
                return Err(AuthError::LockedOut);
            }
            return Err(AuthError::InvalidCredentials);
        }

        record.failed_attempts = 0;
        let user = record.username.clone();
        let require_mfa = self.policy.mfa_required && record.mfa_enrolled;
        drop(guard);

        if require_mfa {
            let challenge = random_token();
            self.challenges.insert(
                challenge.clone(),
                ChallengeEntry {
                    username: user,
                    expires_at: now_unix.saturating_add(CHALLENGE_TTL_SECS),
                },
            );
            Ok(LoginStep1Result {
                mfa_required: true,
                mfa_challenge_token: Some(challenge),
                session: None,
            })
        } else {
            let grant = self.issue_session(user, now_unix);
            Ok(LoginStep1Result {
                mfa_required: false,
                mfa_challenge_token: None,
                session: Some(grant),
            })
        }
    }

    /// Step 2 of authentication: verifies a 6-digit TOTP (with anti-replay) or single-use recovery code.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidChallenge`], [`AuthError::TotpReplay`], or [`AuthError::InvalidCredentials`].
    pub fn verify_mfa(
        &self,
        challenge_token: &str,
        code: &str,
        now_unix: u64,
    ) -> Result<SessionGrant, AuthError> {
        let Some((_, entry)) = self.challenges.remove(challenge_token) else {
            return Err(AuthError::InvalidChallenge);
        };
        if now_unix > entry.expires_at {
            return Err(AuthError::InvalidChallenge);
        }

        let mut guard = self.admin.lock().expect("admin lock poisoned");
        let Some(record) = guard.as_mut() else {
            return Err(AuthError::InvalidCredentials);
        };
        if record.username != entry.username {
            return Err(AuthError::InvalidCredentials);
        }

        let cleaned = code.trim();
        // 1. Check 6-digit TOTP first
        if cleaned.len() == 6
            && cleaned.bytes().all(|b| b.is_ascii_digit())
            && let Some(matched_step) = verify_totp_at(&record.totp_secret_base32, cleaned, now_unix)
        {
            if record.last_used_totp_step.is_some_and(|last| matched_step <= last) {
                return Err(AuthError::TotpReplay);
            }
            record.last_used_totp_step = Some(matched_step);
            let user = record.username.clone();
            drop(guard);
            return Ok(self.issue_session(user, now_unix));
        }

        // 2. Fallback: check single-use recovery codes (and burn immediately on match!)
        let normalized = cleaned.to_ascii_uppercase();
        if let Some(pos) = record
            .recovery_code_hashes
            .iter()
            .position(|hash| verify_argon2id(hash, &normalized))
        {
            record.recovery_code_hashes.remove(pos);
            let user = record.username.clone();
            drop(guard);
            return Ok(self.issue_session(user, now_unix));
        }

        Err(AuthError::InvalidCredentials)
    }

    /// Validates an active session cookie token, checking idle and absolute timeouts.
    #[must_use]
    pub fn validate_session(&self, session_token: &str, now_unix: u64) -> Option<(String, String)> {
        let mut entry = self.sessions.get_mut(session_token)?;
        let idle = now_unix.saturating_sub(entry.last_seen);
        let age = now_unix.saturating_sub(entry.created_at);
        if idle > self.idle_timeout_secs || age > self.max_lifetime_secs {
            drop(entry);
            self.sessions.remove(session_token);
            return None;
        }
        entry.last_seen = now_unix;
        Some((entry.username.clone(), entry.csrf_token.clone()))
    }

    fn issue_session(&self, username: String, now_unix: u64) -> SessionGrant {
        let session_token = random_token();
        let csrf_token = random_token();
        self.sessions.insert(
            session_token.clone(),
            SessionEntry {
                username: username.clone(),
                csrf_token: csrf_token.clone(),
                created_at: now_unix,
                last_seen: now_unix,
            },
        );
        SessionGrant {
            session_token,
            csrf_token,
            username,
        }
    }
}

/// Computes an RFC 6238 6-digit TOTP code for `secret_base32` at `unix_secs`.
///
/// # Errors
/// Returns [`AuthError::Crypto`] if `secret_base32` is invalid Base32.
pub fn generate_totp_code(secret_base32: &str, unix_secs: u64) -> Result<String, AuthError> {
    let secret = BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .map_err(|e| AuthError::Crypto(e.to_string()))?;
    let step = unix_secs / TOTP_STEP_SECS;
    Ok(hotp_sha1(&secret, step))
}

/// Verifies `code` against `secret_base32` within a ±1 step (±30s) window, returning the matched step.
#[must_use]
pub fn verify_totp_at(secret_base32: &str, code: &str, unix_secs: u64) -> Option<u64> {
    let secret = BASE32_NOPAD.decode(secret_base32.as_bytes()).ok()?;
    let current_step = unix_secs / TOTP_STEP_SECS;
    for delta in [-1_i64, 0, 1] {
        let Ok(step) = u64::try_from(i64::try_from(current_step).ok()?.checked_add(delta)?) else {
            continue;
        };
        let expected = hotp_sha1(&secret, step);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            return Some(step);
        }
    }
    None
}

fn hotp_sha1(secret: &[u8], counter: u64) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

fn hash_argon2id(secret: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Crypto(e.to_string()))
}

fn verify_argon2id(encoded_hash: &str, candidate: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn generate_recovery_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(9);
    for (i, b) in raw.iter().enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(ALPHABET[usize::from(*b) % ALPHABET.len()] as char);
    }
    out
}

fn render_totp_qr(uri: &str) -> Result<String, AuthError> {
    let code = QrCode::new(uri.as_bytes()).map_err(|e| AuthError::Crypto(e.to_string()))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

fn percent_encode_simple(s: &str) -> String {
    s.replace(' ', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_password_strength_totp_antireplay_recovery_and_lockout() {
        let now = 1_798_640_000_u64;
        assert_eq!(
            Authenticator::enroll_admin("admin", "short", "Detona", now).unwrap_err(),
            AuthError::WeakPassword
        );

        let enrolled =
            Authenticator::enroll_admin("netadmin", "Sup3rStr0ng!Pass", "Detona Firewall", now)
                .unwrap();
        assert_eq!(enrolled.recovery_codes_plain.len(), 8);
        assert!(enrolled.otpauth_uri.starts_with("otpauth://totp/Detona%20Firewall:netadmin"));

        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, Some(enrolled.record.clone()));

        // Step 1 valid password -> MFA challenge
        let step1 = auth.login_step1("netadmin", "Sup3rStr0ng!Pass", now).unwrap();
        assert!(step1.mfa_required);
        let challenge1 = step1.mfa_challenge_token.unwrap();

        // Step 2 valid TOTP -> session granted
        let code = generate_totp_code(&enrolled.record.totp_secret_base32, now).unwrap();
        let grant = auth.verify_mfa(&challenge1, &code, now).unwrap();
        assert!(auth.validate_session(&grant.session_token, now + 10).is_some());

        // Replaying the EXACT same TOTP code in the same 30s window must fail (TotpReplay)
        let step1_b = auth.login_step1("netadmin", "Sup3rStr0ng!Pass", now + 1).unwrap();
        let challenge2 = step1_b.mfa_challenge_token.unwrap();
        assert_eq!(
            auth.verify_mfa(&challenge2, &code, now + 1).unwrap_err(),
            AuthError::TotpReplay
        );

        // Single-use recovery code works ONCE and fails the second time
        let rec = &enrolled.recovery_codes_plain[0];
        let c3 = auth
            .login_step1("netadmin", "Sup3rStr0ng!Pass", now + 2)
            .unwrap()
            .mfa_challenge_token
            .unwrap();
        assert!(auth.verify_mfa(&c3, rec, now + 2).is_ok());

        let c4 = auth
            .login_step1("netadmin", "Sup3rStr0ng!Pass", now + 3)
            .unwrap()
            .mfa_challenge_token
            .unwrap();
        assert_eq!(
            auth.verify_mfa(&c4, rec, now + 3).unwrap_err(),
            AuthError::InvalidCredentials
        );

        // 5 consecutive failed logins trigger lockout
        for attempt in 0..4 {
            assert_eq!(
                auth.login_step1("netadmin", "wrong-password-123", now + 10 + attempt)
                    .unwrap_err(),
                AuthError::InvalidCredentials
            );
        }
        assert_eq!(
            auth.login_step1("netadmin", "wrong-password-123", now + 15)
                .unwrap_err(),
            AuthError::LockedOut
        );
    }
}
