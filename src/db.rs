use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{FromRow, SqlitePool};

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(dir).await?;
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!().run(&pool).await?;
    Ok(pool)
}

#[cfg(test)]
pub async fn test_pool() -> SqlitePool {
    use std::str::FromStr;
    let opts = SqliteConnectOptions::from_str("sqlite::memory:").unwrap().foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await.unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    pool
}

// --- users ---

#[derive(Debug, Clone, FromRow)]
pub struct User {
    pub id: i64,
    pub uuid: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password_hash: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
    pub groups: String,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

impl User {
    pub fn groups(&self) -> Vec<String> {
        serde_json::from_str(&self.groups).unwrap_or_default()
    }
    /// Groups as apps see them: the stored ones plus "admins" for admins.
    pub fn claim_groups(&self) -> Vec<String> {
        let mut g = self.groups();
        if self.is_admin && !g.iter().any(|x| x == "admins") {
            g.push("admins".into());
        }
        g
    }
    pub fn name(&self) -> &str {
        if self.display_name.is_empty() { &self.username } else { &self.display_name }
    }
}

const USER_COLS: &str = "id, uuid, username, display_name, email, password_hash, is_admin, disabled, groups, created_at, last_login_at";

pub async fn user_count(pool: &SqlitePool) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(pool).await
}

pub struct NewUser<'a> {
    pub uuid: &'a str,
    pub username: &'a str,
    pub display_name: &'a str,
    pub email: Option<&'a str>,
    pub password_hash: Option<&'a str>,
    pub is_admin: bool,
    pub groups: &'a [String],
}

/// `None` when the username is taken.
pub async fn create_user(pool: &SqlitePool, u: &NewUser<'_>, now: i64) -> sqlx::Result<Option<i64>> {
    let r = sqlx::query(
        "INSERT INTO users (uuid, username, display_name, email, password_hash, is_admin, groups, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(username) DO NOTHING",
    )
    .bind(u.uuid)
    .bind(u.username)
    .bind(u.display_name)
    .bind(u.email)
    .bind(u.password_hash)
    .bind(u.is_admin)
    .bind(serde_json::to_string(u.groups).unwrap_or_else(|_| "[]".into()))
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok((r.rows_affected() == 1).then(|| r.last_insert_rowid()))
}

pub async fn user_by_name(pool: &SqlitePool, username: &str) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!("SELECT {USER_COLS} FROM users WHERE username = ?")).bind(username).fetch_optional(pool).await
}

pub async fn user_by_id(pool: &SqlitePool, id: i64) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!("SELECT {USER_COLS} FROM users WHERE id = ?")).bind(id).fetch_optional(pool).await
}

pub async fn list_users(pool: &SqlitePool) -> sqlx::Result<Vec<User>> {
    sqlx::query_as(&format!("SELECT {USER_COLS} FROM users ORDER BY username COLLATE NOCASE")).fetch_all(pool).await
}

pub struct UserPatch {
    pub display_name: Option<String>,
    pub email: Option<Option<String>>,
    pub is_admin: Option<bool>,
    pub disabled: Option<bool>,
    pub groups: Option<Vec<String>>,
}

pub async fn update_user(pool: &SqlitePool, id: i64, p: &UserPatch, now: i64) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    if let Some(v) = &p.display_name {
        sqlx::query("UPDATE users SET display_name = ? WHERE id = ?").bind(v).bind(id).execute(&mut *tx).await?;
    }
    if let Some(v) = &p.email {
        sqlx::query("UPDATE users SET email = ? WHERE id = ?").bind(v).bind(id).execute(&mut *tx).await?;
    }
    if let Some(v) = p.is_admin {
        sqlx::query("UPDATE users SET is_admin = ? WHERE id = ?").bind(v).bind(id).execute(&mut *tx).await?;
    }
    if let Some(v) = p.disabled {
        sqlx::query("UPDATE users SET disabled = ? WHERE id = ?").bind(v).bind(id).execute(&mut *tx).await?;
        if v {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(id).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM access_tokens WHERE user_id = ?").bind(id).execute(&mut *tx).await?;
        }
    }
    if let Some(v) = &p.groups {
        sqlx::query("UPDATE users SET groups = ? WHERE id = ?")
            .bind(serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE users SET updated_at = ? WHERE id = ?").bind(now).bind(id).execute(&mut *tx).await?;
    tx.commit().await
}

pub async fn delete_user(pool: &SqlitePool, id: i64) -> sqlx::Result<bool> {
    Ok(sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(pool).await?.rows_affected() == 1)
}

pub async fn set_password(pool: &SqlitePool, id: i64, hash: Option<&str>, now: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE users SET password_hash = ?, password_scheme = 'argon2id-pepper-v1', updated_at = ? WHERE id = ?")
        .bind(hash)
        .bind(now)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn admin_count(pool: &SqlitePool) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0").fetch_one(pool).await
}

// --- sessions ---

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Session {
    pub id: i64,
    #[serde(skip)]
    pub user_id: i64,
    pub method: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
}

pub struct NewSession<'a> {
    pub token_hash: &'a str,
    pub user_id: i64,
    pub method: &'a str,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub expires_at: i64,
}

pub async fn create_session(pool: &SqlitePool, s: &NewSession<'_>, now: i64) -> sqlx::Result<i64> {
    let mut tx = pool.begin().await?;
    let id = sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, method, ip, user_agent, created_at, last_seen, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(s.token_hash)
    .bind(s.user_id)
    .bind(s.method)
    .bind(s.ip)
    .bind(s.user_agent.map(|u| u.chars().take(300).collect::<String>()))
    .bind(now)
    .bind(now)
    .bind(s.expires_at)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?").bind(now).bind(s.user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}

/// The live session for a cookie token hash (user enabled, not expired).
pub async fn session_by_token(pool: &SqlitePool, token_hash: &str, now: i64) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "SELECT s.id, s.user_id, s.method, s.ip, s.user_agent, s.created_at, s.last_seen, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0",
    )
    .bind(token_hash)
    .bind(now)
    .fetch_optional(pool)
    .await
}

pub async fn session_by_id(pool: &SqlitePool, id: i64, now: i64) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "SELECT s.id, s.user_id, s.method, s.ip, s.user_agent, s.created_at, s.last_seen, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ? AND u.disabled = 0",
    )
    .bind(id)
    .bind(now)
    .fetch_optional(pool)
    .await
}

pub async fn touch_session(pool: &SqlitePool, id: i64, now: i64, expires: i64, ip: Option<&str>) -> sqlx::Result<()> {
    sqlx::query("UPDATE sessions SET last_seen = ?, expires_at = ?, ip = COALESCE(?, ip) WHERE id = ?")
        .bind(now)
        .bind(expires)
        .bind(ip)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_sessions(pool: &SqlitePool, user_id: i64, now: i64) -> sqlx::Result<Vec<Session>> {
    sqlx::query_as(
        "SELECT id, user_id, method, ip, user_agent, created_at, last_seen, expires_at FROM sessions
         WHERE user_id = ? AND expires_at > ? ORDER BY last_seen DESC",
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(pool)
    .await
}

/// Ends a session and everything that hangs off it (gate sessions, codes, access tokens).
pub async fn delete_session(pool: &SqlitePool, user_id: i64, id: i64) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM access_tokens WHERE session_id = ?").bind(id).execute(&mut *tx).await?;
    let n = sqlx::query("DELETE FROM sessions WHERE id = ? AND user_id = ?").bind(id).bind(user_id).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

/// Signs a user out everywhere except `keep`.
pub async fn delete_other_sessions(pool: &SqlitePool, user_id: i64, keep: Option<i64>) -> sqlx::Result<u64> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM access_tokens WHERE user_id = ? AND (session_id IS NULL OR session_id != ?)")
        .bind(user_id)
        .bind(keep.unwrap_or(-1))
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id != ?").bind(user_id).bind(keep.unwrap_or(-1)).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(n)
}

pub async fn prune(pool: &SqlitePool, now: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?").bind(now).execute(pool).await?;
    sqlx::query("DELETE FROM oidc_codes WHERE expires_at <= ?").bind(now).execute(pool).await?;
    sqlx::query("DELETE FROM access_tokens WHERE expires_at <= ?").bind(now).execute(pool).await?;
    sqlx::query("DELETE FROM gate_codes WHERE expires_at <= ?").bind(now).execute(pool).await?;
    sqlx::query("DELETE FROM security_events WHERE created_at <= ?").bind(now - 365 * 86_400).execute(pool).await?;
    Ok(())
}

// --- passkeys ---

#[derive(Debug, Clone, FromRow)]
pub struct Passkey {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub credential_id: Vec<u8>,
    pub transports: Vec<u8>,
    pub static_state: Vec<u8>,
    pub dynamic_state: Vec<u8>,
    pub compromised: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

const PASSKEY_COLS: &str = "id, user_id, name, credential_id, transports, static_state, dynamic_state, compromised, created_at, last_used_at";

pub async fn list_passkeys(pool: &SqlitePool, user_id: i64) -> sqlx::Result<Vec<Passkey>> {
    sqlx::query_as(&format!("SELECT {PASSKEY_COLS} FROM passkeys WHERE user_id = ? ORDER BY created_at")).bind(user_id).fetch_all(pool).await
}

pub async fn passkey_by_credential(pool: &SqlitePool, credential_id: &[u8]) -> sqlx::Result<Option<Passkey>> {
    sqlx::query_as(&format!("SELECT {PASSKEY_COLS} FROM passkeys WHERE credential_id = ?")).bind(credential_id).fetch_optional(pool).await
}

pub struct NewPasskey<'a> {
    pub user_id: i64,
    pub name: &'a str,
    pub credential_id: &'a [u8],
    pub transports: &'a [u8],
    pub static_state: &'a [u8],
    pub dynamic_state: &'a [u8],
    pub sign_count: u32,
    pub aaguid: &'a [u8],
}

pub async fn add_passkey(pool: &SqlitePool, k: &NewPasskey<'_>, now: i64) -> sqlx::Result<i64> {
    let r = sqlx::query(
        "INSERT INTO passkeys (user_id, name, credential_id, transports, static_state, dynamic_state, sign_count, aaguid, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(k.user_id)
    .bind(k.name)
    .bind(k.credential_id)
    .bind(k.transports)
    .bind(k.static_state)
    .bind(k.dynamic_state)
    .bind(i64::from(k.sign_count))
    .bind(k.aaguid)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(r.last_insert_rowid())
}

pub async fn passkey_used(pool: &SqlitePool, id: i64, dynamic_state: &[u8], sign_count: u32, now: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE passkeys SET dynamic_state = ?, sign_count = ?, last_used_at = ? WHERE id = ?")
        .bind(dynamic_state)
        .bind(i64::from(sign_count))
        .bind(now)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn passkey_compromised(pool: &SqlitePool, id: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE passkeys SET compromised = 1 WHERE id = ?").bind(id).execute(pool).await?;
    Ok(())
}

pub async fn rename_passkey(pool: &SqlitePool, user_id: i64, id: i64, name: &str) -> sqlx::Result<bool> {
    let r = sqlx::query("UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?").bind(name).bind(id).bind(user_id).execute(pool).await?;
    Ok(r.rows_affected() == 1)
}

pub async fn delete_passkey(pool: &SqlitePool, user_id: i64, id: i64) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?").bind(id).bind(user_id).execute(pool).await?;
    Ok(r.rows_affected() == 1)
}

// --- TOTP and recovery codes ---

#[derive(Debug, Clone, FromRow)]
pub struct Totp {
    pub secret: Vec<u8>,
    pub confirmed: bool,
}

pub async fn get_totp(pool: &SqlitePool, user_id: i64) -> sqlx::Result<Option<Totp>> {
    sqlx::query_as("SELECT secret, confirmed FROM totp WHERE user_id = ?").bind(user_id).fetch_optional(pool).await
}

/// A new, unconfirmed secret (replaces an unconfirmed one; a confirmed one must be removed first).
pub async fn start_totp(pool: &SqlitePool, user_id: i64, sealed: &[u8], now: i64) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO totp (user_id, secret, confirmed, last_step, created_at) VALUES (?, ?, 0, 0, ?)
         ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, created_at = excluded.created_at WHERE totp.confirmed = 0",
    )
    .bind(user_id)
    .bind(sealed)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Records a used step; false when it is not newer than the last one (a replay).
pub async fn use_totp_step(pool: &SqlitePool, user_id: i64, step: i64, confirm: bool) -> sqlx::Result<bool> {
    let r = sqlx::query("UPDATE totp SET last_step = ?, confirmed = confirmed OR ? WHERE user_id = ? AND last_step < ?")
        .bind(step)
        .bind(confirm)
        .bind(user_id)
        .bind(step)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn delete_totp(pool: &SqlitePool, user_id: i64) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    let n = sqlx::query("DELETE FROM totp WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?.rows_affected();
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(n == 1)
}

pub async fn set_recovery_codes(pool: &SqlitePool, user_id: i64, macs: &[String]) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    for m in macs {
        sqlx::query("INSERT OR IGNORE INTO recovery_codes (user_id, code_mac) VALUES (?, ?)").bind(user_id).bind(m).execute(&mut *tx).await?;
    }
    tx.commit().await
}

pub async fn use_recovery_code(pool: &SqlitePool, user_id: i64, mac: &str, now: i64) -> sqlx::Result<bool> {
    let r = sqlx::query("UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_mac = ? AND used_at IS NULL")
        .bind(now)
        .bind(user_id)
        .bind(mac)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn recovery_codes_left(pool: &SqlitePool, user_id: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL").bind(user_id).fetch_one(pool).await
}

// --- OIDC ---

#[derive(Debug, Clone, FromRow)]
pub struct OidcCode {
    pub client_id: String,
    pub user_id: i64,
    pub session_id: i64,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub auth_time: i64,
    pub amr: String,
    pub expires_at: i64,
}

pub async fn put_code(pool: &SqlitePool, code_hash: &str, c: &OidcCode) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO oidc_codes (code_hash, client_id, user_id, session_id, redirect_uri, scope, nonce, code_challenge, auth_time, amr, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(code_hash)
    .bind(&c.client_id)
    .bind(c.user_id)
    .bind(c.session_id)
    .bind(&c.redirect_uri)
    .bind(&c.scope)
    .bind(&c.nonce)
    .bind(&c.code_challenge)
    .bind(c.auth_time)
    .bind(&c.amr)
    .bind(c.expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Takes a code (single use): it is deleted whether or not it is still valid.
pub async fn take_code(pool: &SqlitePool, code_hash: &str) -> sqlx::Result<Option<OidcCode>> {
    sqlx::query_as(
        "DELETE FROM oidc_codes WHERE code_hash = ?
         RETURNING client_id, user_id, session_id, redirect_uri, scope, nonce, code_challenge, auth_time, amr, expires_at",
    )
    .bind(code_hash)
    .fetch_optional(pool)
    .await
}

pub async fn put_access_token(
    pool: &SqlitePool,
    token_hash: &str,
    client_id: &str,
    user_id: i64,
    session_id: i64,
    scope: &str,
    expires_at: i64,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO access_tokens (token_hash, client_id, user_id, session_id, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(token_hash)
        .bind(client_id)
        .bind(user_id)
        .bind(session_id)
        .bind(scope)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow)]
pub struct AccessToken {
    pub client_id: String,
    pub user_id: i64,
    pub scope: String,
}

pub async fn access_token(pool: &SqlitePool, token_hash: &str, now: i64) -> sqlx::Result<Option<AccessToken>> {
    sqlx::query_as(
        "SELECT t.client_id, t.user_id, t.scope FROM access_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ? AND t.expires_at > ? AND u.disabled = 0",
    )
    .bind(token_hash)
    .bind(now)
    .fetch_optional(pool)
    .await
}

// --- gate ---

pub async fn put_gate_code(pool: &SqlitePool, code_hash: &str, host: &str, session_id: i64, expires_at: i64) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO gate_codes (code_hash, host, session_id, expires_at) VALUES (?, ?, ?, ?)")
        .bind(code_hash)
        .bind(host)
        .bind(session_id)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

/// (host, session id, expires_at) — deleted on read.
pub async fn take_gate_code(pool: &SqlitePool, code_hash: &str) -> sqlx::Result<Option<(String, i64, i64)>> {
    sqlx::query_as("DELETE FROM gate_codes WHERE code_hash = ? RETURNING host, session_id, expires_at")
        .bind(code_hash)
        .fetch_optional(pool)
        .await
}

pub async fn put_gate_session(pool: &SqlitePool, token_hash: &str, host: &str, session_id: i64, now: i64) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO gate_sessions (token_hash, host, session_id, created_at) VALUES (?, ?, ?, ?)")
        .bind(token_hash)
        .bind(host)
        .bind(session_id)
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

/// The account session behind a gate cookie on `host` (alive, user enabled).
pub async fn gate_session(pool: &SqlitePool, token_hash: &str, host: &str, now: i64) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "SELECT s.id, s.user_id, s.method, s.ip, s.user_agent, s.created_at, s.last_seen, s.expires_at
         FROM gate_sessions g JOIN sessions s ON s.id = g.session_id JOIN users u ON u.id = s.user_id
         WHERE g.token_hash = ? AND g.host = ? COLLATE NOCASE AND s.expires_at > ? AND u.disabled = 0",
    )
    .bind(token_hash)
    .bind(host)
    .bind(now)
    .fetch_optional(pool)
    .await
}

// --- security log ---

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Event {
    pub id: i64,
    pub user_id: Option<i64>,
    pub username: Option<String>,
    pub kind: String,
    pub detail: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: i64,
}

pub struct NewEvent<'a> {
    pub user_id: Option<i64>,
    pub username: Option<&'a str>,
    pub kind: &'a str,
    pub detail: Option<String>,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

pub async fn log_event(pool: &SqlitePool, e: NewEvent<'_>, now: i64) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO security_events (user_id, username, kind, detail, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(e.user_id)
        .bind(e.username)
        .bind(e.kind)
        .bind(e.detail)
        .bind(e.ip)
        .bind(e.user_agent.map(|u| u.chars().take(300).collect::<String>()))
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

/// One user's events, or everyone's (`user_id = None`), newest first.
pub async fn events(pool: &SqlitePool, user_id: Option<i64>, before: Option<i64>, limit: i64) -> sqlx::Result<Vec<Event>> {
    sqlx::query_as(
        "SELECT id, user_id, username, kind, detail, ip, user_agent, created_at FROM security_events
         WHERE (?1 IS NULL OR user_id = ?1) AND (?2 IS NULL OR id < ?2) ORDER BY id DESC LIMIT ?3",
    )
    .bind(user_id)
    .bind(before)
    .bind(limit)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    pub async fn user(pool: &SqlitePool, name: &str) -> i64 {
        let u = NewUser { uuid: &format!("uuid-{name}"), username: name, display_name: "", email: None, password_hash: Some("h"), is_admin: false, groups: &[] };
        create_user(pool, &u, 1).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn session_tree() {
        let pool = test_pool().await;
        let uid = user(&pool, "alice").await;
        let ns = |t: &'static str| NewSession { token_hash: t, user_id: uid, method: "password", ip: None, user_agent: None, expires_at: 100 };
        let s1 = create_session(&pool, &ns("t1"), 1).await.unwrap();
        let s2 = create_session(&pool, &ns("t2"), 1).await.unwrap();
        put_gate_session(&pool, "g1", "media.example.com", s1, 1).await.unwrap();
        put_access_token(&pool, "a1", "books", uid, s1, "openid", 100).await.unwrap();
        assert!(gate_session(&pool, "g1", "MEDIA.example.com", 2).await.unwrap().is_some());
        assert!(gate_session(&pool, "g1", "other.example.com", 2).await.unwrap().is_none());
        // revoking the parent ends its gate sessions and tokens
        assert!(delete_session(&pool, uid, s1).await.unwrap());
        assert!(gate_session(&pool, "g1", "media.example.com", 2).await.unwrap().is_none());
        assert!(access_token(&pool, "a1", 2).await.unwrap().is_none());
        assert!(session_by_token(&pool, "t2", 2).await.unwrap().is_some());
        assert_eq!(delete_other_sessions(&pool, uid, None).await.unwrap(), 1);
        assert!(session_by_id(&pool, s2, 2).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn codes_are_single_use_and_totp_steps_move_forward() {
        let pool = test_pool().await;
        let uid = user(&pool, "alice").await;
        let sid = create_session(&pool, &NewSession { token_hash: "t", user_id: uid, method: "password", ip: None, user_agent: None, expires_at: 100 }, 1).await.unwrap();
        let c = OidcCode { client_id: "books".into(), user_id: uid, session_id: sid, redirect_uri: "r".into(), scope: "openid".into(), nonce: None, code_challenge: None, auth_time: 1, amr: "pwd".into(), expires_at: 61 };
        put_code(&pool, "c1", &c).await.unwrap();
        assert!(take_code(&pool, "c1").await.unwrap().is_some());
        assert!(take_code(&pool, "c1").await.unwrap().is_none());

        assert!(start_totp(&pool, uid, b"sealed", 1).await.unwrap());
        assert!(use_totp_step(&pool, uid, 10, true).await.unwrap());
        assert!(!use_totp_step(&pool, uid, 10, false).await.unwrap(), "replay");
        assert!(get_totp(&pool, uid).await.unwrap().unwrap().confirmed);
        assert!(!start_totp(&pool, uid, b"other", 2).await.unwrap(), "confirmed secret is not replaced");

        set_recovery_codes(&pool, uid, &["m1".into(), "m2".into()]).await.unwrap();
        assert!(use_recovery_code(&pool, uid, "m1", 3).await.unwrap());
        assert!(!use_recovery_code(&pool, uid, "m1", 3).await.unwrap());
        assert_eq!(recovery_codes_left(&pool, uid).await.unwrap(), 1);
        assert!(delete_totp(&pool, uid).await.unwrap());
        assert_eq!(recovery_codes_left(&pool, uid).await.unwrap(), 0);
    }
}
