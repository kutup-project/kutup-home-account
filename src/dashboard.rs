//! The home dashboard: service cards in groups, health
//! checks every `check_interval_secs`, 24 h uptime and hourly bars. Shown on the account app's
//! home page, filtered by the viewer's groups.
//!
//! A check is "up" when the service answers at all: any HTTP status below 500 (a redirect to a
//! login page or a 401 from the sign-in gate counts), or an open TCP port.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::bail;
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};
use tracing::{debug, info, warn};

use crate::api::AppState;
use crate::auth::Signed;
use crate::config::{self, Config};
use crate::now;

/// Hourly buckets kept in the status (last 24 hours, oldest first).
pub const HOURS: usize = 24;

// --- config ---

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    /// Who sees this group (empty = everyone; admins see everything).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default, rename = "service")]
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    /// Link opened when the card is clicked.
    pub url: Option<String>,
    pub desc: Option<String>,
    /// "http" (default when url is set: GET url), "none", "tcp:host:port" or a full http(s) URL.
    pub check: Option<String>,
    /// Machine that is often off on purpose: grey ("off") instead of red when down.
    #[serde(default)]
    pub optional: bool,
    /// Accept invalid/self-signed TLS certificates for the check.
    #[serde(default)]
    pub insecure: bool,
    /// Who sees this card (empty = whoever sees the group).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Http(String),
    Tcp(String),
    None,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub key: String,
    pub check: Check,
    pub insecure: bool,
}

impl Service {
    pub fn key(&self) -> String {
        slug(&self.name)
    }

    pub fn check(&self) -> anyhow::Result<Check> {
        Ok(match self.check.as_deref().map(str::trim) {
            None | Some("http") => match &self.url {
                Some(url) if url.starts_with("http://") || url.starts_with("https://") => Check::Http(url.clone()),
                Some(_) | None if self.check.is_some() => bail!("check = \"http\" needs an http(s) url"),
                _ => Check::None,
            },
            Some("none") => Check::None,
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => Check::Http(s.to_string()),
            Some(s) if s.starts_with("tcp:") => {
                let addr = &s[4..];
                if !addr.contains(':') {
                    bail!("tcp check needs host:port, got {addr:?}");
                }
                Check::Tcp(addr.to_string())
            }
            Some(other) => bail!("unknown check {other:?} (use http, none, tcp:host:port or a URL)"),
        })
    }
}

pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

pub fn validate(cfg: &Config) -> anyhow::Result<()> {
    if cfg.groups.is_empty() {
        return Ok(());
    }
    if cfg.check_interval_secs < 10 {
        bail!("check_interval_secs must be >= 10");
    }
    if cfg.check_timeout_secs == 0 || cfg.check_timeout_secs >= cfg.check_interval_secs {
        bail!("check_timeout_secs must be > 0 and < check_interval_secs");
    }
    let mut seen = HashSet::new();
    for s in cfg.groups.iter().flat_map(|g| &g.services) {
        let key = s.key();
        if key.is_empty() {
            bail!("service name {:?} gives an empty key", s.name);
        }
        if !seen.insert(key.clone()) {
            bail!("duplicate service {key:?} (names must be unique)");
        }
        s.check().map_err(|e| anyhow::anyhow!("service {:?}: {e}", s.name))?;
    }
    Ok(())
}

fn targets(cfg: &Config) -> Vec<Target> {
    cfg.groups
        .iter()
        .flat_map(|g| &g.services)
        .filter_map(|s| match s.check() {
            Ok(Check::None) | Err(_) => None,
            Ok(check) => Some(Target { key: s.key(), check, insecure: s.insecure }),
        })
        .collect()
}

// --- results ---

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub up: Option<bool>,
    pub latency_ms: Option<i64>,
    pub checked_at: Option<i64>,
    pub detail: Option<String>,
    pub uptime_24h: Option<f64>,
    pub hourly: Vec<Option<f64>>,
}

pub type SharedStatus = Arc<RwLock<HashMap<String, Status>>>;

#[derive(Debug, Clone)]
pub struct CheckRow {
    pub service: String,
    pub ts: i64,
    pub up: bool,
    pub latency_ms: Option<i64>,
    pub detail: Option<String>,
}

async fn insert(pool: &SqlitePool, rows: &[CheckRow]) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    for r in rows {
        sqlx::query("INSERT INTO checks (service, ts, up, latency_ms, detail) VALUES (?, ?, ?, ?, ?)")
            .bind(&r.service)
            .bind(r.ts)
            .bind(r.up)
            .bind(r.latency_ms)
            .bind(&r.detail)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

async fn latest(pool: &SqlitePool) -> sqlx::Result<Vec<CheckRow>> {
    let rows: Vec<(String, i64, bool, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT c.service, c.ts, c.up, c.latency_ms, c.detail FROM checks c
         JOIN (SELECT service, MAX(ts) AS ts FROM checks GROUP BY service) m ON m.service = c.service AND m.ts = c.ts",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(service, ts, up, latency_ms, detail)| CheckRow { service, ts, up, latency_ms, detail }).collect())
}

async fn uptime_since(pool: &SqlitePool, since: i64) -> sqlx::Result<HashMap<String, f64>> {
    let rows: Vec<(String, f64)> = sqlx::query_as("SELECT service, AVG(up) FROM checks WHERE ts >= ? GROUP BY service").bind(since).fetch_all(pool).await?;
    Ok(rows.into_iter().collect())
}

/// Uptime per hour for the last `HOURS` hours (index HOURS-1 = current hour); None = no data.
async fn hourly(pool: &SqlitePool, now: i64) -> sqlx::Result<HashMap<String, Vec<Option<f64>>>> {
    let first = now / 3600 - (HOURS as i64 - 1);
    let rows: Vec<(String, i64, f64)> = sqlx::query_as("SELECT service, ts / 3600 AS h, AVG(up) FROM checks WHERE ts >= ? GROUP BY service, h")
        .bind(first * 3600)
        .fetch_all(pool)
        .await?;
    let mut out: HashMap<String, Vec<Option<f64>>> = HashMap::new();
    for (service, h, avg) in rows {
        let idx = h - first;
        if (0..HOURS as i64).contains(&idx) {
            out.entry(service).or_insert_with(|| vec![None; HOURS])[idx as usize] = Some(avg);
        }
    }
    Ok(out)
}

async fn prune(pool: &SqlitePool, before: i64) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM checks WHERE ts < ?").bind(before).execute(pool).await?.rows_affected())
}

// --- checker ---

struct Clients {
    strict: reqwest::Client,
    insecure: reqwest::Client,
}

fn clients(limit: Duration) -> anyhow::Result<Clients> {
    let build = |insecure: bool| {
        reqwest::Client::builder()
            .timeout(limit)
            .connect_timeout(limit)
            // a redirect (e.g. to a login page) already means the service answers
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("kutup-home-accounts/", env!("CARGO_PKG_VERSION"), " (status check)"))
            .danger_accept_invalid_certs(insecure)
            .build()
    };
    Ok(Clients { strict: build(false)?, insecure: build(true)? })
}

/// Runs forever: checks every target each interval, stores results, refreshes `status`.
pub async fn run(cfg: Arc<Config>, pool: SqlitePool, status: SharedStatus) {
    let targets: Vec<Arc<Target>> = targets(&cfg).into_iter().map(Arc::new).collect();
    if targets.is_empty() {
        return;
    }
    let limit = Duration::from_secs(cfg.check_timeout_secs);
    let clients = match clients(limit) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            warn!("cannot build HTTP client, status checks off: {e:#}");
            return;
        }
    };
    info!(targets = targets.len(), interval_s = cfg.check_interval_secs, "status checks started");
    if let Err(e) = restore(&pool, &status).await {
        warn!("could not load previous check results: {e:#}");
    }
    let mut tick = interval(Duration::from_secs(cfg.check_interval_secs));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_prune = 0;
    loop {
        tick.tick().await;
        if let Err(e) = round(&pool, &status, &clients, &targets, limit).await {
            warn!("check round failed: {e:#}");
        }
        let ts = now();
        if ts - last_prune >= 3600 {
            last_prune = ts;
            if let Err(e) = prune(&pool, ts - i64::from(cfg.check_retention_days) * 86_400).await {
                warn!("check prune failed: {e:#}");
            }
        }
    }
}

async fn restore(pool: &SqlitePool, status: &SharedStatus) -> anyhow::Result<()> {
    let rows = latest(pool).await?;
    {
        let mut map = status.write().await;
        for r in rows {
            let s = map.entry(r.service).or_default();
            s.up = Some(r.up);
            s.latency_ms = r.latency_ms;
            s.checked_at = Some(r.ts);
            s.detail = r.detail;
        }
    }
    refresh_stats(pool, status, now()).await
}

async fn round(pool: &SqlitePool, status: &SharedStatus, clients: &Arc<Clients>, targets: &[Arc<Target>], limit: Duration) -> anyhow::Result<()> {
    let mut set = JoinSet::new();
    for t in targets {
        let (t, clients) = (t.clone(), clients.clone());
        set.spawn(async move { probe(&clients, &t, limit).await });
    }
    let mut rows = Vec::with_capacity(targets.len());
    while let Some(res) = set.join_next().await {
        match res {
            Ok(row) => rows.push(row),
            Err(e) => warn!("probe task failed: {e}"),
        }
    }
    insert(pool, &rows).await?;
    {
        let mut map = status.write().await;
        for r in &rows {
            let s = map.entry(r.service.clone()).or_default();
            s.up = Some(r.up);
            s.latency_ms = r.latency_ms;
            s.checked_at = Some(r.ts);
            s.detail = r.detail.clone();
        }
    }
    refresh_stats(pool, status, now()).await?;
    debug!(checked = rows.len(), down = rows.iter().filter(|r| !r.up).count(), "check round done");
    Ok(())
}

async fn refresh_stats(pool: &SqlitePool, status: &SharedStatus, now: i64) -> anyhow::Result<()> {
    let uptime = uptime_since(pool, now - 86_400).await?;
    let mut hourly = hourly(pool, now).await?;
    let mut map = status.write().await;
    for (key, s) in map.iter_mut() {
        s.uptime_24h = uptime.get(key).copied();
        s.hourly = hourly.remove(key).unwrap_or_else(|| vec![None; HOURS]);
    }
    Ok(())
}

async fn probe(clients: &Clients, t: &Target, limit: Duration) -> CheckRow {
    let ts = now();
    let start = Instant::now();
    let result: Result<String, String> = match &t.check {
        Check::Http(url) => {
            let client = if t.insecure { &clients.insecure } else { &clients.strict };
            match timeout(limit, client.get(url).send()).await {
                Ok(Ok(resp)) if resp.status().is_server_error() => Err(format!("HTTP {}", resp.status().as_u16())),
                Ok(Ok(resp)) => Ok(format!("HTTP {}", resp.status().as_u16())),
                Ok(Err(e)) => Err(http_error(&e)),
                Err(_) => Err("timeout".into()),
            }
        }
        Check::Tcp(addr) => match timeout(limit, TcpStream::connect(addr.as_str())).await {
            Ok(Ok(_)) => Ok("port open".into()),
            Ok(Err(e)) => Err(e.kind().to_string()),
            Err(_) => Err("timeout".into()),
        },
        Check::None => Err("not checked".into()),
    };
    let latency = start.elapsed().as_millis() as i64;
    let (up, detail) = match result {
        Ok(d) => (true, d),
        Err(d) => (false, d),
    };
    CheckRow { service: t.key.clone(), ts, up, latency_ms: up.then_some(latency), detail: Some(detail) }
}

fn http_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timeout".into()
    } else if e.is_connect() {
        if format!("{e:?}").to_lowercase().contains("certificate") { "TLS certificate error".into() } else { "connection failed".into() }
    } else {
        "request failed".into()
    }
}

// --- API ---

/// "https://nas.example.com:8443/ui" → "nas.example.com:8443"
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

#[derive(Serialize)]
struct ServiceOut {
    key: String,
    name: String,
    desc: Option<String>,
    url: Option<String>,
    host: Option<String>,
    checked: bool,
    optional: bool,
    /// "up", "down", "off" (optional machine down), "pending" (no result yet); null = not checked
    state: Option<&'static str>,
    latency_ms: Option<i64>,
    checked_at: Option<i64>,
    detail: Option<String>,
    uptime_24h: Option<f64>,
    hourly: Vec<Option<f64>>,
}

/// Layout and live state together, only the groups and cards this user may see.
pub async fn api(s: Signed, State(st): State<AppState>) -> Json<Value> {
    let groups = s.user.groups();
    let map = st.status.read().await;
    let mut out = Vec::new();
    for g in &st.cfg.groups {
        if !config::allowed(&g.allowed_groups, &groups, s.user.is_admin) {
            continue;
        }
        let services: Vec<ServiceOut> = g
            .services
            .iter()
            .filter(|svc| config::allowed(&svc.allowed_groups, &groups, s.user.is_admin))
            .map(|svc| {
                let key = svc.key();
                let checked = !matches!(svc.check(), Ok(Check::None));
                let cur = map.get(&key).cloned().unwrap_or_default();
                let state = checked.then_some(match cur.up {
                    None => "pending",
                    Some(true) => "up",
                    Some(false) if svc.optional => "off",
                    Some(false) => "down",
                });
                ServiceOut {
                    host: svc.url.as_deref().map(|u| host(u).to_string()),
                    name: svc.name.clone(),
                    desc: svc.desc.clone(),
                    url: svc.url.clone(),
                    checked,
                    optional: svc.optional,
                    state,
                    latency_ms: cur.latency_ms,
                    checked_at: cur.checked_at,
                    detail: cur.detail,
                    uptime_24h: cur.uptime_24h,
                    hourly: cur.hourly,
                    key,
                }
            })
            .collect();
        if !services.is_empty() {
            out.push(json!({ "name": g.name, "services": services }));
        }
    }
    Json(json!({ "generated_at": now(), "groups": out }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stats_and_prune() {
        let pool = crate::db::test_pool().await;
        let now = 1_000 * 3600 + 1800;
        let row = |s: &str, ts: i64, up: bool| CheckRow { service: s.into(), ts, up, latency_ms: Some(5), detail: None };
        insert(&pool, &[row("a", now - 60, true), row("a", now, false), row("b", now - 3600, true), row("a", 10, true)]).await.unwrap();
        let up = uptime_since(&pool, now - 86_400).await.unwrap();
        assert_eq!((up["a"], up["b"]), (0.5, 1.0));
        let h = hourly(&pool, now).await.unwrap();
        assert_eq!(h["a"][HOURS - 1], Some(0.5));
        assert_eq!(h["b"][HOURS - 2], Some(1.0));
        let l = latest(&pool).await.unwrap();
        assert!(l.iter().any(|r| r.service == "a" && !r.up && r.ts == now));
        assert_eq!(prune(&pool, now - 86_400).await.unwrap(), 1);
    }

    #[test]
    fn checks_and_keys() {
        let s = |url: Option<&str>, check: Option<&str>| Service {
            name: "NAS (main)".into(),
            url: url.map(str::to_string),
            desc: None,
            check: check.map(str::to_string),
            optional: false,
            insecure: false,
            allowed_groups: vec![],
        };
        assert_eq!(s(None, None).key(), "nas-main");
        assert_eq!(s(Some("https://x"), None).check().unwrap(), Check::Http("https://x".into()));
        assert_eq!(s(Some("smb://x/files"), None).check().unwrap(), Check::None);
        assert_eq!(s(Some("smb://x"), Some("tcp:192.0.2.1:445")).check().unwrap(), Check::Tcp("192.0.2.1:445".into()));
        assert!(s(None, Some("tcp:nohost")).check().is_err());
        assert_eq!(host("https://server1.example.com:8443/#v1"), "server1.example.com:8443");
    }
}
