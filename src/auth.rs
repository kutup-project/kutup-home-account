//! Passwords (Argon2id + pepper), session cookies, Origin checks, client addresses, lockout.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use rand_core::OsRng;

use crate::api::AppState;
use crate::db::{self, Session, User};
use crate::error::ApiError;
use crate::keys::{self, Keys};
use crate::now;

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_CHARS: usize = 1024;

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

/// One of the `max_parallel_hashes` slots: every Argon2 run needs 64 MiB, so they are rationed.
/// The permit travels into the blocking task and is held until the hash is done, even when the
/// request that asked for it has gone away.
async fn hash_slot(st: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    match tokio::time::timeout(st.hash_wait, st.hashing.clone().acquire_owned()).await {
        Ok(Ok(p)) => Ok(p),
        _ => Err(ApiError::Busy),
    }
}

pub async fn hash_password_async(st: &AppState, password: String) -> Result<String, ApiError> {
    let slot = hash_slot(st).await?;
    let keys = st.keys.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        hash_password(&keys, &password)
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(ApiError::Internal)
}

/// `None` hash: unknown user or passkey-only account — still costs one Argon2 run.
pub async fn verify_password_async(st: &AppState, password: String, phc: Option<String>) -> Result<bool, ApiError> {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let slot = hash_slot(st).await?;
    let keys = st.keys.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let dummy = DUMMY.get_or_init(|| hash_password(&keys, "dummy password for timing").expect("hash"));
        let ok = verify_password(&keys, &password, phc.as_deref().unwrap_or(dummy));
        ok && phc.is_some()
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))
}

pub fn check_new_password(p: &str) -> Result<(), ApiError> {
    let n = p.chars().count();
    if n < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad("password_too_short", format!("passphrase needs at least {MIN_PASSWORD_CHARS} characters")).param("min", MIN_PASSWORD_CHARS));
    }
    if n > MAX_PASSWORD_CHARS {
        return Err(ApiError::bad("password_too_long", "passphrase is too long"));
    }
    Ok(())
}

/// 1-32 chars: letters, digits, '.', '_', '-'.
pub fn check_username(u: &str) -> Result<(), ApiError> {
    let ok = (1..=32).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok { Ok(()) } else { Err(ApiError::bad("username_invalid", "username: 1-32 characters, letters, digits, '.', '_' or '-'").param("max", 32)) }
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

/// On a gated host, from the redirect to the account app until the callback.
pub fn gate_state_cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-kutup_gate_state" } else { "kutup_gate_state" }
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
        Some(_) => Err(ApiError::forbidden("origin_not_allowed", "origin not allowed")),
        None => Err(ApiError::forbidden("origin_missing", "missing Origin header")),
    }
}

// --- client address ---

const FORWARDED_FOR: &str = "x-forwarded-for";
/// Headers only a trusted proxy may set; from anyone else they are removed before routing.
const PROXY_HEADERS: [&str; 6] = [FORWARDED_FOR, "x-forwarded-host", "x-forwarded-proto", "x-forwarded-uri", "x-forwarded-method", "forwarded"];

/// The address a request really comes from: the connection's peer, or — when that peer is one of
/// `trusted` — the right-most X-Forwarded-For entry that is not itself a trusted proxy.
pub fn resolve_client(peer: Option<IpAddr>, forwarded_for: &str, trusted: &[crate::config::Net]) -> Option<IpAddr> {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    let peer = peer.map(|p| p.to_canonical())?;
    if !is_trusted(peer) {
        return Some(peer);
    }
    for entry in forwarded_for.rsplit(',').map(str::trim).filter(|e| !e.is_empty()) {
        match entry.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            Ok(ip) if is_trusted(ip) => continue,
            Ok(ip) => return Some(ip),
            Err(_) => break,
        }
    }
    Some(peer)
}

/// Runs before everything else. Forwarded headers are believed only when the connection comes
/// from one of `trusted_proxies`; from any other peer they are dropped. X-Forwarded-For is then
/// rewritten to the one address we resolved, so the rest of the code reads a value it can trust.
pub async fn forwarded_layer(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let trusted = peer.is_some_and(|p| st.cfg.trusted_proxies.iter().any(|n| n.contains(p)));
    let chain = req.headers().get_all(FORWARDED_FOR).iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
    let client = resolve_client(peer, &chain, &st.cfg.trusted_proxies);
    let h = req.headers_mut();
    if trusted {
        h.remove(FORWARDED_FOR);
    } else {
        for name in PROXY_HEADERS {
            h.remove(name);
        }
    }
    if let Some(v) = client.and_then(|ip| HeaderValue::from_str(&ip.to_string()).ok()) {
        h.insert(FORWARDED_FOR, v);
    }
    next.run(req).await
}

/// Client address, as resolved by `forwarded_layer`.
pub fn client_ip(headers: &HeaderMap) -> Option<String> {
    headers.get(FORWARDED_FOR).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<IpAddr>().ok()).map(|ip| ip.to_string())
}

pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(300).collect())
}

// --- lockout ---

pub const PER_IP_FAILURES: usize = 5;
pub const PER_ACCOUNT_FAILURES: usize = 20;
/// Failed sign-ins from one address, whatever the usernames.
pub const PER_ADDRESS_FAILURES: usize = 30;
pub const WINDOW_SECS: i64 = 15 * 60;
/// Wrong second-step codes per account: a short window and a daily ceiling, from any address.
pub const SECOND_FACTOR_FAILURES: usize = 5;
pub const SECOND_FACTOR_DAILY: usize = 20;
pub const DAY_SECS: i64 = 86_400;
/// Passkey sign-ins one address may start.
pub const CEREMONIES_PER_ADDRESS: usize = 30;
pub const CEREMONY_SECS: i64 = 300;
/// Keys the limiter keeps at most; beyond that the one idle the longest goes.
pub const MAX_LIMITER_KEYS: usize = 20_000;

/// What a limit is counted by: one IPv4 address, or the /64 an IPv6 address is in.
pub fn address_bucket(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V6(a)) => format!("{}/64", std::net::Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX))),
        Ok(a) => a.to_string(),
        Err(_) => "-".into(),
    }
}

/// At most `limit` counted attempts per `window` seconds under `key`.
#[derive(Debug, Clone)]
pub struct Rule {
    pub key: String,
    pub limit: usize,
    pub window: i64,
}

fn rule(key: String, limit: usize, window: i64) -> Rule {
    Rule { key, limit, window }
}

pub fn pair_key(user: &str, ip: &str) -> String {
    format!("ip:{}:{}", user.to_ascii_lowercase(), address_bucket(ip))
}

/// Browsers that carry the account's known-client cookie are counted apart from all others, so
/// someone guessing from elsewhere cannot lock the owner's own devices out.
pub fn second_factor_key(user_id: i64, known: bool) -> String {
    format!("2fa:{}:{user_id}", if known { "known" } else { "other" })
}

/// A passphrase guess: per (username, address), per address, and — for clients without the
/// account's known-client cookie — a ceiling per account.
pub fn password_rules(user: &str, ip: &str, known: bool) -> Vec<Rule> {
    let mut r = vec![
        rule(pair_key(user, ip), PER_IP_FAILURES, WINDOW_SECS),
        rule(format!("addr:{}", address_bucket(ip)), PER_ADDRESS_FAILURES, WINDOW_SECS),
    ];
    if !known {
        r.push(rule(format!("acct:{}", user.to_ascii_lowercase()), PER_ACCOUNT_FAILURES, WINDOW_SECS));
    }
    r
}

/// A second-step guess (authenticator or recovery code). Whoever gets here knows the passphrase,
/// so the count is per account and does not depend on the address or on any pending token.
pub fn second_factor_rules(user_id: i64, ip: &str, known: bool) -> Vec<Rule> {
    vec![
        rule(second_factor_key(user_id, known), SECOND_FACTOR_FAILURES, WINDOW_SECS),
        rule(format!("2fa-day:{}:{user_id}", if known { "known" } else { "other" }), SECOND_FACTOR_DAILY, DAY_SECS),
        rule(format!("addr:{}", address_bucket(ip)), PER_ADDRESS_FAILURES, WINDOW_SECS),
    ]
}

pub fn ceremony_rules(ip: &str) -> Vec<Rule> {
    vec![rule(format!("pk:{}", address_bucket(ip)), CEREMONIES_PER_ADDRESS, CEREMONY_SECS)]
}

struct Counter {
    window: i64,
    times: VecDeque<i64>,
}

/// Sliding windows of counted attempts. An attempt is counted *before* its (slow) check runs and
/// taken back if it succeeds, so requests running in parallel cannot go past a limit.
#[derive(Default)]
pub struct Limiter {
    counters: HashMap<String, Counter>,
}

impl Limiter {
    fn live(&mut self, key: &str, now: i64) -> usize {
        let Some(c) = self.counters.get_mut(key) else { return 0 };
        while c.times.front().is_some_and(|t| *t <= now - c.window) {
            c.times.pop_front();
        }
        let n = c.times.len();
        if n == 0 {
            self.counters.remove(key);
        }
        n
    }

    /// Counts one attempt under every rule — unless one of them is at its limit: then nothing is
    /// counted and the attempt must not go ahead.
    pub fn begin(&mut self, rules: &[Rule], now: i64) -> bool {
        if rules.iter().any(|r| self.live(&r.key, now) >= r.limit) {
            return false;
        }
        for r in rules {
            if !self.counters.contains_key(&r.key) && self.counters.len() >= MAX_LIMITER_KEYS {
                self.make_room(now);
            }
            let c = self.counters.entry(r.key.clone()).or_insert_with(|| Counter { window: r.window, times: VecDeque::new() });
            c.times.push_back(now);
        }
        true
    }

    /// The attempt counted at `at` succeeded: take it back.
    pub fn forgive(&mut self, rules: &[Rule], at: i64) {
        for r in rules {
            let Some(c) = self.counters.get_mut(&r.key) else { continue };
            if let Some(i) = c.times.iter().rposition(|t| *t == at) {
                c.times.remove(i);
            }
            if c.times.is_empty() {
                self.counters.remove(&r.key);
            }
        }
    }

    pub fn clear(&mut self, key: &str) {
        self.counters.remove(key);
    }

    /// Drops everything that has left its window.
    pub fn prune(&mut self, now: i64) {
        self.counters.retain(|_, c| c.times.back().is_some_and(|t| *t > now - c.window));
    }

    fn make_room(&mut self, now: i64) {
        self.prune(now);
        while self.counters.len() >= MAX_LIMITER_KEYS {
            let Some(oldest) = self.counters.iter().min_by_key(|(_, c)| c.times.back().copied().unwrap_or(0)).map(|(k, _)| k.clone()) else { break };
            self.counters.remove(&oldest);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.counters.len()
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

/// A session counts as freshly authenticated for this long after sign-in.
pub const RECENT_AUTH_SECS: i64 = 10 * 60;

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
            return Err(ApiError::forbidden("admins_only", "admins only"));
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
        let rules = password_rules("Alice", "192.0.2.4", false);
        for _ in 0..PER_IP_FAILURES {
            assert!(l.begin(&rules, 100));
        }
        assert!(!l.begin(&password_rules("alice", "192.0.2.4", false), 100), "same user, any case");
        assert!(l.begin(&password_rules("alice", "192.0.2.8", false), 100), "other address");
        assert!(l.begin(&rules, 100 + WINDOW_SECS), "window passed");
        // a success is taken back and does not use up the limit
        let mut l = Limiter::default();
        for _ in 0..50 {
            assert!(l.begin(&rules, 100));
            l.forgive(&rules, 100);
        }
        assert_eq!(l.len(), 0);
        // unknown clients share a per-account ceiling; the known client does not
        let mut l = Limiter::default();
        for i in 0..PER_ACCOUNT_FAILURES {
            assert!(l.begin(&password_rules("alice", &format!("192.0.2.{i}"), false), 100));
        }
        assert!(!l.begin(&password_rules("alice", "198.51.100.9", false), 100));
        assert!(l.begin(&password_rules("alice", "198.51.100.9", true), 100));
        // one address is limited whatever usernames it tries; a refused attempt counts nowhere
        let mut l = Limiter::default();
        for i in 0..PER_ADDRESS_FAILURES {
            assert!(l.begin(&password_rules(&format!("u{i}"), "192.0.2.4", false), 100));
        }
        let before = l.len();
        assert!(!l.begin(&password_rules("someone-else", "192.0.2.4", false), 100));
        assert_eq!(l.len(), before);
        // an IPv6 client cannot get a fresh count by moving inside its /64
        assert_eq!(address_bucket("2001:db8:1:2:aaaa::1"), address_bucket("2001:db8:1:2:bbbb::2"));
        assert_ne!(address_bucket("2001:db8:1:2::1"), address_bucket("2001:db8:1:3::1"));
        assert_eq!(address_bucket("::ffff:192.0.2.4"), "192.0.2.4");
    }

    #[test]
    fn second_factor_limits_do_not_depend_on_the_address() {
        let mut l = Limiter::default();
        for i in 0..SECOND_FACTOR_FAILURES {
            assert!(l.begin(&second_factor_rules(7, &format!("192.0.2.{i}"), false), 100));
        }
        assert!(!l.begin(&second_factor_rules(7, "198.51.100.1", false), 100));
        assert!(l.begin(&second_factor_rules(8, "198.51.100.1", false), 100), "another account");
        assert!(l.begin(&second_factor_rules(7, "198.51.100.1", true), 100), "the owner's own browser is counted apart");
        // the daily ceiling holds across the short windows
        let mut l = Limiter::default();
        let mut counted = 0;
        for round in 0..10 {
            for _ in 0..SECOND_FACTOR_FAILURES {
                counted += usize::from(l.begin(&second_factor_rules(7, "192.0.2.1", false), 100 + round * WINDOW_SECS));
            }
        }
        assert_eq!(counted, SECOND_FACTOR_DAILY);
    }

    #[test]
    fn limiter_memory_is_bounded() {
        let mut l = Limiter::default();
        for i in 0..MAX_LIMITER_KEYS + 500 {
            l.begin(&[rule(format!("k{i}"), 5, WINDOW_SECS)], 100 + i as i64 / 1000);
        }
        assert_eq!(l.len(), MAX_LIMITER_KEYS);
        l.prune(200 + WINDOW_SECS);
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn client_address() {
        let nets: Vec<crate::config::Net> = ["127.0.0.1", "192.0.2.0/24"].iter().map(|s| s.parse().unwrap()).collect();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        // not from a trusted proxy: the header is ignored
        assert_eq!(resolve_client(ip("203.0.113.7"), "198.51.100.1", &nets), ip("203.0.113.7"));
        // from the proxy: the last entry that is not a proxy; what the client wrote before it is ignored
        assert_eq!(resolve_client(ip("127.0.0.1"), "203.0.113.99, 198.51.100.1", &nets), ip("198.51.100.1"));
        assert_eq!(resolve_client(ip("127.0.0.1"), "198.51.100.1, 192.0.2.50", &nets), ip("198.51.100.1"));
        assert_eq!(resolve_client(ip("::ffff:127.0.0.1"), "198.51.100.1", &nets), ip("198.51.100.1"));
        assert_eq!(resolve_client(ip("127.0.0.1"), "", &nets), ip("127.0.0.1"));
        assert_eq!(resolve_client(ip("127.0.0.1"), "198.51.100.1, junk", &nets), ip("127.0.0.1"));
        assert_eq!(resolve_client(None, "198.51.100.1", &nets), None);
    }

    #[test]
    fn helpers() {
        let u = new_uuid();
        assert_eq!(uuid_string(&uuid_bytes(&u).unwrap()), u);
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "192.0.2.50".parse().unwrap());
        assert_eq!(client_ip(&h).as_deref(), Some("192.0.2.50"));
        h.insert(header::COOKIE, "a=1; __Host-kutup_accounts=tok".parse().unwrap());
        assert_eq!(read_cookie(&h, "__Host-kutup_accounts").as_deref(), Some("tok"));
        assert!(check_origin(&Method::POST, &h, "https://a.example").is_err());
        h.insert(header::ORIGIN, "https://a.example".parse().unwrap());
        assert!(check_origin(&Method::POST, &h, "https://a.example").is_ok());
    }
}
