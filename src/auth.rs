//! Passwords (Argon2id + pepper), session cookies, Origin checks, lockout.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, header};
use rand_core::OsRng;

use crate::api::AppState;
use crate::db::{self, Session, User};
use crate::error::ApiError;
use crate::keys::{self, Keys};
use crate::now;

pub const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_CHARS: usize = 1024;

fn argon(keys: &Keys) -> Argon2<'_> {
    // 64 MiB, 3 passes, 1 lane (as Kutup's KSF); the pepper is Argon2's secret input
    let params = Params::new(64 * 1024, 3, 1, None).expect("valid argon2 params");
    Argon2::new_with_secret(&keys.pepper, Algorithm::Argon2id, Version::V0x13, params).expect("pepper length is fine")
}

pub fn hash_password(keys: &Keys, password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon(keys).hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| anyhow::anyhow!("hashing failed: {e}"))
}

pub fn verify_password(keys: &Keys, password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| argon(keys).verify_password(password.as_bytes(), &h).is_ok())
}

pub async fn hash_password_async(st: &AppState, password: String) -> Result<String, ApiError> {
    let keys = st.keys.clone();
    tokio::task::spawn_blocking(move || hash_password(&keys, &password))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(ApiError::Internal)
}

/// `None` hash: unknown user or passkey-only account — still costs one Argon2 run.
pub async fn verify_password_async(st: &AppState, password: String, phc: Option<String>) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let keys = st.keys.clone();
    tokio::task::spawn_blocking(move || {
        let dummy = DUMMY.get_or_init(|| hash_password(&keys, "dummy password for timing").expect("hash"));
        let ok = verify_password(&keys, &password, phc.as_deref().unwrap_or(dummy));
        ok && phc.is_some()
    })
    .await
    .unwrap_or(false)
}

pub fn check_new_password(p: &str) -> Result<(), ApiError> {
    let n = p.chars().count();
    if n < MIN_PASSWORD_CHARS {
        return Err(ApiError::BadRequest(format!("passphrase needs at least {MIN_PASSWORD_CHARS} characters")));
    }
    if n > MAX_PASSWORD_CHARS {
        return Err(ApiError::BadRequest("passphrase is too long".into()));
    }
    Ok(())
}

/// 1-32 chars: letters, digits, '.', '_', '-'.
pub fn check_username(u: &str) -> Result<(), ApiError> {
    let ok = (1..=32).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok { Ok(()) } else { Err(ApiError::BadRequest("username: 1-32 characters, letters, digits, '.', '_' or '-'".into())) }
}

pub fn new_token() -> String {
    keys::hex(&keys::random_bytes::<32>())
}

pub fn hash_token(token: &str) -> String {
    keys::sha256_hex(token.as_bytes())
}

pub fn new_uuid() -> String {
    let mut b = keys::random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = keys::hex(&b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn uuid_bytes(uuid: &str) -> Option<[u8; 16]> {
    let h: String = uuid.chars().filter(|c| *c != '-').collect();
    if h.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub fn uuid_string(b: &[u8; 16]) -> String {
    let h = keys::hex(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

// --- cookies ---

/// `__Host-` cookies require Secure; plain names for http testing.
pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-kutup_accounts" } else { "kutup_accounts" }
}
pub fn known_cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-kutup_known" } else { "kutup_known" }
}
pub fn gate_cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-kutup_gate" } else { "kutup_gate" }
}

/// Lax so the cookie comes along when an app redirects here (OIDC, gate).
pub fn cookie(name: &str, value: &str, max_age: i64, secure: bool) -> String {
    let s = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{s}")
}

pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

/// State-changing requests must come from the account app itself.
pub fn check_origin(method: &Method, headers: &HeaderMap, public_url: &str) -> Result<(), ApiError> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(o) if o == public_url => Ok(()),
        Some(_) => Err(ApiError::Forbidden("origin not allowed")),
        None => Err(ApiError::Forbidden("missing Origin header")),
    }
}

/// Client address: the proxy (Caddy) appends it last to X-Forwarded-For.
pub fn client_ip(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 64)
}

pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(300).collect())
}

// --- lockout ---

pub const PER_IP_FAILURES: usize = 5;
pub const PER_ACCOUNT_FAILURES: usize = 20;
pub const WINDOW_SECS: i64 = 15 * 60;

/// Sliding windows of failed sign-ins, by key ("ip:<user>:<addr>", "acct:<user>").
#[derive(Default)]
pub struct Limiter {
    failures: HashMap<String, VecDeque<i64>>,
}

impl Limiter {
    pub fn count(&mut self, key: &str, now: i64) -> usize {
        let Some(q) = self.failures.get_mut(key) else { return 0 };
        while q.front().is_some_and(|t| *t <= now - WINDOW_SECS) {
            q.pop_front();
        }
        let n = q.len();
        if n == 0 {
            self.failures.remove(key);
        }
        n
    }
    pub fn fail(&mut self, key: &str, now: i64) {
        self.failures.entry(key.to_string()).or_default().push_back(now);
    }
    pub fn clear(&mut self, key: &str) {
        self.failures.remove(key);
    }
    /// Locked for this (username, address)? Clients without the account's known-client cookie also
    /// share a per-account ceiling.
    pub fn locked(&mut self, user: &str, ip: &str, known: bool, now: i64) -> bool {
        let user = user.to_ascii_lowercase();
        self.count(&format!("ip:{user}:{ip}"), now) >= PER_IP_FAILURES
            || (!known && self.count(&format!("acct:{user}"), now) >= PER_ACCOUNT_FAILURES)
    }
    pub fn record_failure(&mut self, user: &str, ip: &str, known: bool, now: i64) {
        let user = user.to_ascii_lowercase();
        self.fail(&format!("ip:{user}:{ip}"), now);
        if !known {
            self.fail(&format!("acct:{user}"), now);
        }
    }
    pub fn record_success(&mut self, user: &str, ip: &str) {
        self.clear(&format!("ip:{}:{ip}", user.to_ascii_lowercase()));
    }
}

/// The known-client cookie value for a user: a MAC only this server can make.
pub fn known_mark(keys: &Keys, user_uuid: &str) -> String {
    keys.mac_hex("known-client", user_uuid.as_bytes())
}

// --- extractors ---

/// A signed-in account session (cookie). Enforces the Origin check on writes.
pub struct Signed {
    pub user: User,
    pub session: Session,
}

impl FromRequestParts<AppState> for Signed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        check_origin(&parts.method, &parts.headers, &st.cfg.public_url)?;
        current(st, &parts.headers).await?.ok_or(ApiError::Unauthorized)
    }
}

/// The session behind the request's cookie, if any (no Origin check; for redirects).
pub async fn current(st: &AppState, headers: &HeaderMap) -> Result<Option<Signed>, ApiError> {
    let Some(token) = read_cookie(headers, session_cookie_name(st.cfg.cookie_secure)) else { return Ok(None) };
    let now = now();
    let Some(session) = db::session_by_token(&st.pool, &hash_token(&token), now).await? else { return Ok(None) };
    let Some(user) = db::user_by_id(&st.pool, session.user_id).await? else { return Ok(None) };
    if now - session.last_seen > 600 {
        db::touch_session(&st.pool, session.id, now, now + st.session_secs(), client_ip(headers).as_deref()).await?;
    }
    Ok(Some(Signed { user, session }))
}

pub struct Admin(pub Signed);

impl FromRequestParts<AppState> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let s = Signed::from_request_parts(parts, st).await?;
        if !s.user.is_admin {
            return Err(ApiError::Forbidden("admins only"));
        }
        Ok(Admin(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pepper_matters() {
        let k = Keys::for_tests();
        let h = hash_password(&k, "correct horse battery").unwrap();
        assert!(verify_password(&k, "correct horse battery", &h));
        assert!(!verify_password(&k, "wrong", &h));
        // same hash checked without the pepper fails: a database copy alone is useless
        let plain = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(64 * 1024, 3, 1, None).unwrap());
        assert!(plain.verify_password(b"correct horse battery", &PasswordHash::new(&h).unwrap()).is_err());
    }

    #[test]
    fn lockout_windows() {
        let mut l = Limiter::default();
        for _ in 0..PER_IP_FAILURES {
            assert!(!l.locked("Alice", "1.2.3.4", false, 100));
            l.record_failure("alice", "1.2.3.4", false, 100);
        }
        assert!(l.locked("alice", "1.2.3.4", false, 100));
        assert!(!l.locked("alice", "5.6.7.8", false, 100), "other address");
        assert!(!l.locked("alice", "1.2.3.4", false, 100 + WINDOW_SECS), "window passed");
        // unknown clients share a per-account ceiling; the known client does not
        let mut l = Limiter::default();
        for i in 0..PER_ACCOUNT_FAILURES {
            l.record_failure("alice", &format!("10.0.0.{i}"), false, 100);
        }
        assert!(l.locked("alice", "10.9.9.9", false, 100));
        assert!(!l.locked("alice", "10.9.9.9", true, 100));
    }

    #[test]
    fn helpers() {
        let u = new_uuid();
        assert_eq!(uuid_string(&uuid_bytes(&u).unwrap()), u);
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.9, 192.0.2.50".parse().unwrap());
        assert_eq!(client_ip(&h).as_deref(), Some("192.0.2.50"));
        h.insert(header::COOKIE, "a=1; __Host-kutup_accounts=tok".parse().unwrap());
        assert_eq!(read_cookie(&h, "__Host-kutup_accounts").as_deref(), Some("tok"));
        assert!(check_origin(&Method::POST, &h, "https://a.example").is_err());
        h.insert(header::ORIGIN, "https://a.example".parse().unwrap());
        assert!(check_origin(&Method::POST, &h, "https://a.example").is_ok());
    }
}
