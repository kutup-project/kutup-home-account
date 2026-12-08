//! kutup-home-account: one sign-in for the kutup-home apps.
//!
//! - account app (`web/`): sign in with password (+ TOTP) or a passkey, security settings, admin
//! - OIDC provider for our apps and third-party ones
//! - forward-auth gate for the reverse proxy (koru)
//!
//! Usage:
//!   kutup-home-account [CONFIG]                                run (default /etc/kutup-home-account/config.toml)
//!   kutup-home-account init [CONFIG]                           once: create missing key files and the database
//!   kutup-home-account create-user USERNAME [--admin] [CONFIG]   create a user (prompts for the passphrase)
//!   kutup-home-account reset-password USERNAME [CONFIG]        new passphrase, signed out everywhere
//!   kutup-home-account reset-2fa USERNAME [CONFIG]             remove TOTP and recovery codes
//!   kutup-home-account client-secret                           print a new client secret and its secret_sha256
//!   kutup-home-account licenses                                print the third-party licence notices
//!   kutup-home-account --version                               print the version

mod api;
mod apps;
mod auth;
mod config;
mod dashboard;
mod db;
mod error;
mod gate;
mod glyphs;
mod i18n;
mod keys;
mod oidc;
mod totp;
mod webauthn;

#[cfg(test)]
mod flows;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

const USAGE: &str = "usage: kutup-home-account [CONFIG]
       kutup-home-account init [CONFIG]
       kutup-home-account create-user USERNAME [--admin] [CONFIG]
       kutup-home-account reset-password USERNAME [CONFIG]
       kutup-home-account reset-2fa USERNAME [CONFIG]
       kutup-home-account client-secret
       kutup-home-account licenses
       kutup-home-account --help | --version";

/// Licences of the software built into this binary and the web UI (scripts/third-party-licenses.sh).
const THIRD_PARTY_LICENSES: &str = include_str!("../THIRD-PARTY-LICENSES.txt");

fn config_path(arg: Option<String>) -> PathBuf {
    arg.map(PathBuf::from)
        .or_else(|| std::env::var_os("KUTUP_HOME_ACCOUNT_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| "/etc/kutup-home-account/config.toml".into())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = || tokio::runtime::Builder::new_multi_thread().enable_all().build();
    match args.first().map(String::as_str) {
        Some("-h" | "--help") => {
            println!("{USAGE}");
            Ok(())
        }
        Some("-V" | "--version") => {
            println!("kutup-home-account {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("licenses") => {
            use std::io::Write as _;
            // a closed pipe (`… | head`) is not an error
            let _ = std::io::stdout().write_all(THIRD_PARTY_LICENSES.as_bytes());
            Ok(())
        }
        Some("client-secret") => {
            let secret = auth::new_token();
            println!("client secret (put it in the app's config):  {secret}");
            println!("secret_sha256 (put it in [[client]] here):   {}", keys::sha256_hex(secret.as_bytes()));
            Ok(())
        }
        Some("init") => rt()?.block_on(init(config_path(args.get(1).cloned()))),
        Some(cmd @ ("create-user" | "reset-password" | "reset-2fa")) => {
            let Some(username) = args.get(1).cloned() else { bail!("{USAGE}") };
            let rest: Vec<&String> = args.iter().skip(2).collect();
            let admin = rest.iter().any(|a| *a == "--admin");
            let path = config_path(rest.iter().find(|a| !a.starts_with("--")).map(|s| s.to_string()));
            rt()?.block_on(user_command(cmd, admin, username, path))
        }
        _ => rt()?.block_on(serve(config_path(args.first().cloned()))),
    }
}

fn prompt_new_password() -> anyhow::Result<String> {
    let p1 = rpassword::prompt_password("Passphrase: ")?;
    if let Err(e) = auth::check_new_password(&p1) {
        bail!("{e:?}");
    }
    let p2 = rpassword::prompt_password("Again: ")?;
    if p1 != p2 {
        bail!("passphrases do not match");
    }
    Ok(p1)
}

/// First-time setup (safe to repeat): the key files that are missing, and the database.
async fn init(path: PathBuf) -> anyhow::Result<()> {
    let cfg = config::load(&path)?;
    let made = keys::Keys::create_missing(&cfg.keys_dir).with_context(|| format!("creating key files in {}", cfg.keys_dir.display()))?;
    for p in &made {
        println!("created {}", p.display());
    }
    keys::Keys::load(&cfg.keys_dir)?;
    if made.is_empty() {
        println!("key files in {} are in place", cfg.keys_dir.display());
    } else {
        println!("back the key files up now, apart from the database: without them a database backup cannot be used");
    }
    let pool = db::open(&cfg.db_path()).await.with_context(|| format!("opening database {}", cfg.db_path().display()))?;
    println!("database {} is ready ({} users)", cfg.db_path().display(), db::user_count(&pool).await?);
    pool.close().await;
    Ok(())
}

async fn user_command(cmd: &str, admin: bool, username: String, path: PathBuf) -> anyhow::Result<()> {
    let cfg = config::load(&path)?;
    let keys = keys::Keys::load(&cfg.keys_dir)?;
    let pool = db::open(&cfg.db_path()).await?;
    let event = |kind: &'static str, user: Option<i64>| db::NewEvent {
        user_id: user,
        username: Some(&username),
        kind,
        detail: Some("{\"via\":\"cli\"}".into()),
        ip: None,
        user_agent: None,
    };
    match cmd {
        "create-user" => {
            if auth::check_username(&username).is_err() {
                bail!("username: 1-32 characters, letters, digits, '.', '_' or '-'");
            }
            let hash = auth::hash_password(&keys, &prompt_new_password()?)?;
            let uuid = auth::new_uuid();
            let nu = db::NewUser { uuid: &uuid, username: &username, display_name: "", email: None, email_verified: false, password_hash: Some(&hash), is_admin: admin, groups: &[] };
            let id = db::create_user(&pool, &nu, now()).await?.with_context(|| format!("user {username:?} already exists"))?;
            db::log_event(&pool, event("user_created", Some(id)), now()).await?;
            println!("user {username:?} created{}", if admin { " (admin)" } else { "" });
        }
        "reset-password" => {
            let u = db::user_by_name(&pool, &username).await?.with_context(|| format!("no user {username:?}"))?;
            let hash = auth::hash_password(&keys, &prompt_new_password()?)?;
            db::set_password(&pool, u.id, Some(&hash), now()).await?;
            db::delete_other_sessions(&pool, u.id, None).await?;
            db::log_event(&pool, event("admin_password_reset", Some(u.id)), now()).await?;
            println!("passphrase of {username:?} reset; signed out everywhere");
        }
        _ => {
            let u = db::user_by_name(&pool, &username).await?.with_context(|| format!("no user {username:?}"))?;
            db::delete_totp(&pool, u.id).await?;
            db::log_event(&pool, event("admin_totp_reset", Some(u.id)), now()).await?;
            println!("two-step sign-in of {username:?} removed");
        }
    }
    pool.close().await;
    Ok(())
}

async fn serve(path: PathBuf) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("kutup_home_account=info,tower_http=warn")))
        .init();
    let cfg = Arc::new(config::load(&path)?);
    let keys = Arc::new(keys::Keys::load(&cfg.keys_dir).context("loading keys")?);
    let pool = db::open(&cfg.db_path()).await.with_context(|| format!("opening database {}", cfg.db_path().display()))?;
    if db::user_count(&pool).await? == 0 {
        warn!("no users yet: create one with `kutup-home-account create-user USERNAME --admin`");
    }
    let rp = Arc::new(webauthn::RelyingParty::new(&cfg.rp_id(), vec![cfg.public_url.clone()]).map_err(|e| anyhow::anyhow!(e.0))?);
    let st = api::AppState::new(cfg.clone(), pool.clone(), keys, rp);
    tokio::spawn(dashboard::run(cfg.clone(), pool.clone(), st.status.clone()));
    let hk = st.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            if let Err(e) = db::prune(&hk.pool, now()).await {
                warn!("prune failed: {e}");
            }
            hk.prune_memory();
        }
    });
    let listener = TcpListener::bind(cfg.listen).await.with_context(|| format!("binding {}", cfg.listen))?;
    info!(listen = %cfg.listen, issuer = %cfg.public_url, clients = cfg.clients.len(), gates = cfg.gates.len(), "kutup-home-account running");
    if !cfg.listen.ip().is_loopback() {
        warn!(listen = %cfg.listen, "listening beyond this machine: only the reverse proxy should be able to reach this port");
        if cfg.trusted_proxies.iter().all(config::Net::is_loopback) {
            warn!("trusted_proxies lists no other machine: a reverse proxy elsewhere is not believed (client addresses, X-Forwarded-Host/-Uri); add its address");
        }
    }
    // the peer address decides whether X-Forwarded-* headers are believed (`trusted_proxies`)
    let app = api::router(st).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app).with_graceful_shutdown(shutdown()).await?;
    pool.close().await;
    info!("stopped");
    Ok(())
}

async fn shutdown() {
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    /// The notice shipped with the web UI is the one built into the binary, and it covers both.
    #[test]
    fn third_party_notices_ship_with_binary_and_web_ui() {
        let web = include_str!("../web/public/THIRD-PARTY-LICENSES.txt");
        assert!(super::THIRD_PARTY_LICENSES == web, "run scripts/third-party-licenses.sh");
        for needle in ["PART 1 — SERVER BINARY", "PART 2 — WEB UI", "SIL OPEN FONT LICENSE", "  axum ", "  react "] {
            assert!(web.contains(needle), "{needle}");
        }
    }
}
