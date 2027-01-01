//! Argon2id password hashing, RFC 6238 TOTP MFA with anti-replay, single-use recovery codes, and brute-force lockout (Spec 16).

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use data_encoding::BASE32_NOPAD;
use detona_core::AuthPolicyConfig;
use detona_obs::write_atomic;
use hmac::{Hmac, Mac};
use qrcode::QrCode;
use qrcode::render::unicode;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;

const MIN_PASSWORD_LEN: usize = 12;
const TOTP_STEP_SECS: u64 = 30;
const CHALLENGE_TTL_SECS: u64 = 120;
const RECOVERY_CODE_COUNT: usize = 8;
const RECOVERY_CODE_LEN: usize = 9;
const STORE_VERSION: u32 = 2;

/// Hash verified when the account is unknown or locked, so both cost the same as a wrong password.
static DECOY_HASH: LazyLock<String> =
    LazyLock::new(|| hash_argon2id("detona-decoy-password").unwrap_or_default());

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

    /// Policy requires MFA but this account never enrolled a second factor.
    #[error("this account has no MFA enrolled and auth.mfa_required is set")]
    MfaNotEnrolled,

    /// Cryptographic hashing or encoding failure.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Filesystem persistence error.
    #[error("auth store I/O error: {0}")]
    Io(String),
}

/// Role-Based Access Control (RBAC) roles for multi-user Web UI management (Phase 4 / Spec 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    /// Full firewall, VPN, user, and Safe Apply administration.
    #[default]
    Admin,
    /// Read-only visibility into policies, threat feeds, VPN topology, and live metrics.
    SecOpsReadOnly,
    /// Audit logs, revisions, diffs, and compliance reporting.
    Auditor,
}

impl UserRole {
    #[must_use]
    pub const fn can_write_policy(self) -> bool {
        matches!(self, Self::Admin)
    }

    #[must_use]
    pub const fn can_manage_vpn(self) -> bool {
        matches!(self, Self::Admin)
    }

    #[must_use]
    pub const fn can_manage_users(self) -> bool {
        matches!(self, Self::Admin)
    }

    #[must_use]
    pub const fn can_view_audit(self) -> bool {
        matches!(self, Self::Admin | Self::Auditor | Self::SecOpsReadOnly)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Admin => "Admin",
            Self::SecOpsReadOnly => "SecOps Read-Only",
            Self::Auditor => "Auditor",
        }
    }
}

/// Safe public view of a user account (never exposes Argon2id hashes or TOTP secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub username: String,
    pub role: UserRole,
    pub mfa_enrolled: bool,
    pub failed_attempts: u8,
    pub locked: bool,
}

/// Persisted administrator credentials (stored with Unix permissions `0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub username: String,
    #[serde(default)]
    pub role: UserRole,
    pub password_argon2_hash: String,
    pub totp_secret_base32: String,
    pub recovery_code_hashes: Vec<String>,
    pub mfa_enrolled: bool,
    pub last_used_totp_step: Option<u64>,
    pub failed_attempts: u8,
    pub locked_until_unix: Option<u64>,
    pub updated_at_unix: u64,
}

impl AdminUserRecord {
    fn is_locked(&self, now_unix: u64) -> bool {
        self.locked_until_unix.is_some_and(|until| now_unix < until)
    }
}

/// On-disk credential store: `{ "version": 2, "users": [...] }`.
#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    users: Vec<AdminUserRecord>,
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
    pub role: UserRole,
}

/// Active validated session metadata attached to authenticated HTTP/HTMX handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub username: String,
    pub csrf_token: String,
    pub role: UserRole,
}

#[derive(Debug, Clone)]
struct ChallengeEntry {
    username: String,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    username: String,
    role: UserRole,
    csrf_token: String,
    created_at: u64,
    last_seen: u64,
}

/// Stateful authenticator enforcing Argon2id, RFC 6238 TOTP anti-replay, recovery codes, RBAC, and lockout.
pub struct Authenticator {
    policy: AuthPolicyConfig,
    idle_timeout_secs: u64,
    max_lifetime_secs: u64,
    users: Mutex<Vec<AdminUserRecord>>,
    /// File kept in sync with `users`, or `None` for in-memory development accounts.
    store: Option<PathBuf>,
    challenges: DashMap<String, ChallengeEntry>,
    sessions: DashMap<String, SessionEntry>,
}

impl Authenticator {
    /// Creates an [`Authenticator`] with `policy`, session timeout bounds, and an optional primary admin.
    #[must_use]
    pub fn new(
        policy: AuthPolicyConfig,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
        admin: Option<AdminUserRecord>,
    ) -> Self {
        let users = admin.into_iter().collect();
        Self::with_users(policy, idle_timeout_secs, max_lifetime_secs, users)
    }

    /// Creates an [`Authenticator`] pre-populated with multiple RBAC users.
    #[must_use]
    pub fn with_users(
        policy: AuthPolicyConfig,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
        users: Vec<AdminUserRecord>,
    ) -> Self {
        // Computed now, so the first login for an unknown user is not measurably slower.
        LazyLock::force(&DECOY_HASH);
        Self {
            policy,
            idle_timeout_secs,
            max_lifetime_secs,
            users: Mutex::new(users),
            store: None,
            challenges: DashMap::new(),
            sessions: DashMap::new(),
        }
    }

    /// Opens the credential store at `path` and writes every later change back to it, so used
    /// recovery codes, the last TOTP step, and lockouts survive a restart.
    ///
    /// # Errors
    /// Returns [`AuthError::Io`] if the store cannot be read, or holds no user.
    pub fn open(
        path: impl Into<PathBuf>,
        policy: AuthPolicyConfig,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
    ) -> Result<Self, AuthError> {
        let path = path.into();
        let users = Self::load_users(&path)?;
        if users.is_empty() {
            return Err(AuthError::Io(format!("`{}` has no users", path.display())));
        }
        let mut auth = Self::with_users(policy, idle_timeout_secs, max_lifetime_secs, users);
        auth.store = Some(path);
        Ok(auth)
    }

    /// Returns safe, secret-free summaries of all enrolled RBAC users.
    #[must_use]
    pub fn list_users(&self, now_unix: u64) -> Vec<UserSummary> {
        let guard = self.users.lock().expect("users lock poisoned");
        guard
            .iter()
            .map(|u| UserSummary {
                username: u.username.clone(),
                role: u.role,
                mfa_enrolled: u.mfa_enrolled,
                failed_attempts: u.failed_attempts,
                locked: u.is_locked(now_unix),
            })
            .collect()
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
        Self::enroll_user(username, password, UserRole::Admin, issuer, now_unix)
    }

    /// Enrolls a new user with an explicit RBAC [`UserRole`].
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidUsername`], [`AuthError::WeakPassword`], or [`AuthError::Crypto`].
    pub fn enroll_user(
        username: &str,
        password: &str,
        role: UserRole,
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
            role,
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

    /// Atomically saves `users` to `path` with mode `0600`.
    ///
    /// # Errors
    /// Returns [`AuthError::Io`] on serialization or filesystem errors.
    pub fn save_users(path: &Path, users: &[AdminUserRecord]) -> Result<(), AuthError> {
        let file = StoreFile {
            version: STORE_VERSION,
            users: users.to_vec(),
        };
        let json = serde_json::to_vec_pretty(&file).map_err(|e| AuthError::Io(e.to_string()))?;
        write_atomic(path, &json, 0o600)
            .map_err(|e| AuthError::Io(format!("{}: {e}", path.display())))
    }

    /// Loads every user from `path`, also accepting the single-record format of older versions.
    ///
    /// # Errors
    /// Returns [`AuthError::Io`] on read, format, or version errors.
    pub fn load_users(path: &Path) -> Result<Vec<AdminUserRecord>, AuthError> {
        let fail = |e: String| AuthError::Io(format!("{}: {e}", path.display()));
        let raw = fs::read_to_string(path).map_err(|e| fail(e.to_string()))?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| fail(e.to_string()))?;
        if value.get("version").is_none() {
            let record = serde_json::from_value(value).map_err(|e| fail(e.to_string()))?;
            return Ok(vec![record]);
        }
        let file: StoreFile = serde_json::from_value(value).map_err(|e| fail(e.to_string()))?;
        if file.version != STORE_VERSION {
            return Err(fail(format!("unsupported store version {}", file.version)));
        }
        Ok(file.users)
    }

    fn lock_users(&self) -> MutexGuard<'_, Vec<AdminUserRecord>> {
        self.users.lock().expect("users lock poisoned")
    }

    fn persist(&self, users: &[AdminUserRecord]) -> Result<(), AuthError> {
        self.store
            .as_deref()
            .map_or(Ok(()), |path| Self::save_users(path, users))
    }

    /// Runs `edit` on `username` and saves the result. On a failed save, memory is left unchanged.
    fn update_user<R>(
        &self,
        username: &str,
        edit: impl FnOnce(&mut AdminUserRecord) -> Result<R, AuthError>,
    ) -> Result<R, AuthError> {
        let mut users = self.lock_users();
        let record = users
            .iter_mut()
            .find(|u| u.username == username)
            .ok_or(AuthError::InvalidCredentials)?;
        let before = record.clone();
        let outcome = edit(record)?;
        if let Err(err) = self.persist(&users) {
            if let Some(record) = users.iter_mut().find(|u| u.username == username) {
                *record = before;
            }
            return Err(err);
        }
        Ok(outcome)
    }

    /// Counts one wrong password or MFA code, locking the account at the policy limit.
    fn record_failure(&self, username: &str, now_unix: u64) -> AuthError {
        self.update_user(username, |record| {
            record.failed_attempts = record.failed_attempts.saturating_add(1);
            if record.failed_attempts < self.policy.max_failed_logins {
                return Ok(AuthError::InvalidCredentials);
            }
            record.failed_attempts = 0;
            record.locked_until_unix =
                Some(now_unix.saturating_add(self.policy.lockout_duration_secs));
            Ok(AuthError::LockedOut)
        })
        .unwrap_or_else(|err| err)
    }

    /// Step 1 of authentication: verifies username + Argon2id password, returning an MFA challenge.
    ///
    /// This is CPU-heavy by design: call it from a blocking thread. No lock is held while hashing.
    ///
    /// # Errors
    /// Returns [`AuthError::LockedOut`], [`AuthError::InvalidCredentials`],
    /// [`AuthError::MfaNotEnrolled`], or [`AuthError::Io`] if the outcome cannot be saved.
    pub fn login_step1(
        &self,
        username: &str,
        password: &str,
        now_unix: u64,
    ) -> Result<LoginStep1Result, AuthError> {
        let record = self
            .lock_users()
            .iter()
            .find(|u| u.username == username)
            .cloned();
        let locked = record.as_ref().is_some_and(|r| r.is_locked(now_unix));
        let hash = match &record {
            Some(record) if !locked => record.password_argon2_hash.as_str(),
            _ => DECOY_HASH.as_str(),
        };
        let pass_ok = verify_argon2id(hash, password);
        let Some(record) = record else {
            return Err(AuthError::InvalidCredentials);
        };
        if locked {
            return Err(AuthError::LockedOut);
        }
        if !pass_ok {
            return Err(self.record_failure(username, now_unix));
        }

        if !self.policy.mfa_required {
            let grant = self.complete_login(username, now_unix, |_| Ok(()))?;
            return Ok(LoginStep1Result {
                mfa_required: false,
                mfa_challenge_token: None,
                session: Some(grant),
            });
        }
        if !record.mfa_enrolled {
            return Err(AuthError::MfaNotEnrolled);
        }
        // The failure counter is kept until MFA succeeds: otherwise a known password would allow
        // unlimited guesses at the six-digit code.
        let challenge = random_token();
        self.challenges.insert(
            challenge.clone(),
            ChallengeEntry {
                username: record.username,
                expires_at: now_unix.saturating_add(CHALLENGE_TTL_SECS),
            },
        );
        Ok(LoginStep1Result {
            mfa_required: true,
            mfa_challenge_token: Some(challenge),
            session: None,
        })
    }

    /// Step 2 of authentication: verifies a 6-digit TOTP (with anti-replay) or single-use recovery code.
    ///
    /// Recovery codes are Argon2id hashes, so call this from a blocking thread too.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidChallenge`], [`AuthError::TotpReplay`], [`AuthError::LockedOut`],
    /// [`AuthError::InvalidCredentials`], or [`AuthError::Io`] if the used code cannot be saved.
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
        let username = entry.username.as_str();
        let Some(record) = self
            .lock_users()
            .iter()
            .find(|u| u.username == username)
            .cloned()
        else {
            return Err(AuthError::InvalidCredentials);
        };
        if record.is_locked(now_unix) {
            return Err(AuthError::LockedOut);
        }

        let cleaned = code.trim();
        // 1. Six-digit TOTP
        if cleaned.len() == 6 && cleaned.bytes().all(|b| b.is_ascii_digit()) {
            let Some(step) = verify_totp_at(&record.totp_secret_base32, cleaned, now_unix) else {
                return Err(self.record_failure(username, now_unix));
            };
            // Compared again under the lock, so two concurrent requests cannot share one code.
            return self.complete_login(username, now_unix, |record| {
                if record.last_used_totp_step.is_some_and(|last| step <= last) {
                    return Err(AuthError::TotpReplay);
                }
                record.last_used_totp_step = Some(step);
                Ok(())
            });
        }

        // 2. Recovery code, burned on use. Anything of another shape is not worth hashing.
        let normalized = cleaned.to_ascii_uppercase();
        let used = (normalized.len() == RECOVERY_CODE_LEN)
            .then(|| {
                record
                    .recovery_code_hashes
                    .iter()
                    .find(|hash| verify_argon2id(hash, &normalized))
            })
            .flatten();
        let Some(used) = used else {
            return Err(self.record_failure(username, now_unix));
        };
        self.complete_login(username, now_unix, |record| {
            let pos = record
                .recovery_code_hashes
                .iter()
                .position(|hash| hash == used)
                .ok_or(AuthError::InvalidCredentials)?;
            record.recovery_code_hashes.remove(pos);
            Ok(())
        })
    }

    /// Consumes the second factor with `consume`, clears failures, and opens a session.
    fn complete_login(
        &self,
        username: &str,
        now_unix: u64,
        consume: impl FnOnce(&mut AdminUserRecord) -> Result<(), AuthError>,
    ) -> Result<SessionGrant, AuthError> {
        let role = self.update_user(username, |record| {
            consume(record)?;
            record.failed_attempts = 0;
            record.locked_until_unix = None;
            Ok(record.role)
        })?;
        Ok(self.issue_session(username.to_owned(), role, now_unix))
    }

    /// Drops expired MFA challenges and sessions, which are otherwise only removed when used.
    pub fn sweep_expired(&self, now_unix: u64) {
        self.challenges.retain(|_, c| now_unix <= c.expires_at);
        self.sessions
            .retain(|_, s| !self.is_session_expired(s, now_unix));
    }

    fn is_session_expired(&self, entry: &SessionEntry, now_unix: u64) -> bool {
        now_unix.saturating_sub(entry.last_seen) > self.idle_timeout_secs
            || now_unix.saturating_sub(entry.created_at) > self.max_lifetime_secs
    }

    /// Validates an active session cookie token, checking idle and absolute timeouts.
    #[must_use]
    pub fn validate_session(&self, session_token: &str, now_unix: u64) -> Option<(String, String)> {
        self.validate_session_info(session_token, now_unix)
            .map(|info| (info.username, info.csrf_token))
    }

    /// Validates an active session cookie token and returns full RBAC [`SessionInfo`].
    #[must_use]
    pub fn validate_session_info(&self, session_token: &str, now_unix: u64) -> Option<SessionInfo> {
        let mut entry = self.sessions.get_mut(session_token)?;
        if self.is_session_expired(&entry, now_unix) {
            drop(entry);
            self.sessions.remove(session_token);
            return None;
        }
        entry.last_seen = now_unix;
        Some(SessionInfo {
            username: entry.username.clone(),
            csrf_token: entry.csrf_token.clone(),
            role: entry.role,
        })
    }

    /// Terminates an active session immediately.
    pub fn logout(&self, session_token: &str) {
        self.sessions.remove(session_token);
    }

    fn issue_session(&self, username: String, role: UserRole, now_unix: u64) -> SessionGrant {
        let session_token = random_token();
        let csrf_token = random_token();
        self.sessions.insert(
            session_token.clone(),
            SessionEntry {
                username: username.clone(),
                role,
                csrf_token: csrf_token.clone(),
                created_at: now_unix,
                last_seen: now_unix,
            },
        );
        SessionGrant {
            session_token,
            csrf_token,
            username,
            role,
        }
    }
}

impl SessionInfo {
    /// Compares `token` with this session's CSRF token in constant time.
    #[must_use]
    pub fn csrf_matches(&self, token: &str) -> bool {
        self.csrf_token.as_bytes().ct_eq(token.as_bytes()).into()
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
        assert!(
            enrolled
                .otpauth_uri
                .starts_with("otpauth://totp/Detona%20Firewall:netadmin")
        );

        let auth = Authenticator::new(
            AuthPolicyConfig::default(),
            900,
            28_800,
            Some(enrolled.record.clone()),
        );

        // Step 1 valid password -> MFA challenge
        let step1 = auth
            .login_step1("netadmin", "Sup3rStr0ng!Pass", now)
            .unwrap();
        assert!(step1.mfa_required);
        let challenge1 = step1.mfa_challenge_token.unwrap();

        // Step 2 valid TOTP -> session granted
        let code = generate_totp_code(&enrolled.record.totp_secret_base32, now).unwrap();
        let grant = auth.verify_mfa(&challenge1, &code, now).unwrap();
        assert!(
            auth.validate_session(&grant.session_token, now + 10)
                .is_some()
        );

        // Replaying the EXACT same TOTP code in the same 30s window must fail (TotpReplay)
        let step1_b = auth
            .login_step1("netadmin", "Sup3rStr0ng!Pass", now + 1)
            .unwrap();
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

        // The burned recovery code above already counts as one failure, so 4 more reach the limit of 5.
        for attempt in 0..3 {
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

    const PASSWORD: &str = "Sup3rStr0ng!Pass";

    fn challenge(auth: &Authenticator, now: u64) -> String {
        auth.login_step1("admin", PASSWORD, now)
            .unwrap()
            .mfa_challenge_token
            .unwrap()
    }

    #[test]
    fn wrong_mfa_codes_lock_the_account_even_with_the_right_password() {
        let now = 1_798_640_000;
        let user = Authenticator::enroll_admin("admin", PASSWORD, "Detona", now).unwrap();
        let auth = Authenticator::new(
            AuthPolicyConfig::default(),
            900,
            28_800,
            Some(user.record.clone()),
        );
        for attempt in 1..=5 {
            let token = challenge(&auth, now);
            let expected = if attempt < 5 {
                AuthError::InvalidCredentials
            } else {
                AuthError::LockedOut
            };
            assert_eq!(
                auth.verify_mfa(&token, "not-a-code", now).unwrap_err(),
                expected
            );
        }
        assert_eq!(
            auth.login_step1("admin", PASSWORD, now).unwrap_err(),
            AuthError::LockedOut
        );
        assert!(auth.login_step1("admin", PASSWORD, now + 601).is_ok());
    }

    #[test]
    fn mfa_is_never_skipped_for_an_account_that_did_not_enroll() {
        let now = 1_798_640_000;
        let mut user = Authenticator::enroll_admin("admin", PASSWORD, "Detona", now).unwrap();
        user.record.mfa_enrolled = false;
        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, Some(user.record));
        assert_eq!(
            auth.login_step1("admin", PASSWORD, now).unwrap_err(),
            AuthError::MfaNotEnrolled
        );
    }

    #[test]
    fn store_survives_restart_with_used_codes_and_lockout() {
        let dir = std::env::temp_dir().join(format!("detona-auth-{}", std::process::id()));
        let path = dir.join("auth.db");
        let now = 1_798_640_000;
        let user = Authenticator::enroll_admin("admin", PASSWORD, "Detona", now).unwrap();
        // Format written by versions that supported a single user.
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, serde_json::to_string(&user.record).unwrap()).unwrap();
        let open = || Authenticator::open(&path, AuthPolicyConfig::default(), 900, 28_800).unwrap();

        let auth = open();
        let token = challenge(&auth, now);
        let code = user.recovery_codes_plain[0].to_lowercase();
        auth.verify_mfa(&token, &code, now).unwrap();
        let totp = generate_totp_code(&user.record.totp_secret_base32, now).unwrap();
        auth.verify_mfa(&challenge(&auth, now), &totp, now).unwrap();

        let auth = open();
        let reused = auth
            .verify_mfa(&challenge(&auth, now), &code, now)
            .unwrap_err();
        assert_eq!(reused, AuthError::InvalidCredentials);
        let replayed = auth
            .verify_mfa(&challenge(&auth, now), &totp, now)
            .unwrap_err();
        assert_eq!(replayed, AuthError::TotpReplay);
        for _ in 0..4 {
            let _ = auth.login_step1("admin", "wrong", now);
        }
        assert_eq!(
            open().login_step1("admin", PASSWORD, now).unwrap_err(),
            AuthError::LockedOut
        );

        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn login_fails_closed_when_a_used_code_cannot_be_saved() {
        let now = 1_798_640_000;
        let user = Authenticator::enroll_admin("admin", PASSWORD, "Detona", now).unwrap();
        let mut auth = Authenticator::new(
            AuthPolicyConfig::default(),
            900,
            28_800,
            Some(user.record.clone()),
        );
        auth.store = Some(PathBuf::from("/proc/detona-cannot-write/auth.db"));
        let totp = generate_totp_code(&user.record.totp_secret_base32, now).unwrap();
        let token = challenge(&auth, now);
        assert!(matches!(
            auth.verify_mfa(&token, &totp, now),
            Err(AuthError::Io(_))
        ));
        assert!(auth.sessions.is_empty());
    }

    #[test]
    fn sweep_removes_expired_sessions_and_challenges() {
        let now = 1_798_640_000;
        let user = Authenticator::enroll_admin("admin", PASSWORD, "Detona", now).unwrap();
        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, Some(user.record));
        challenge(&auth, now);
        auth.issue_session("admin".to_owned(), UserRole::Admin, now);
        auth.sweep_expired(now + 100);
        assert_eq!((auth.challenges.len(), auth.sessions.len()), (1, 1));
        auth.sweep_expired(now + 901);
        assert!(auth.challenges.is_empty() && auth.sessions.is_empty());
    }
}
