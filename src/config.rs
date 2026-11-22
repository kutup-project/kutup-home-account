use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// The account app's public origin, e.g. "https://accounts.example.com" (also the OIDC issuer).
    pub public_url: String,
    /// Database (local disk).
    #[serde(default = "default_data")]
    pub data_dir: PathBuf,
    /// pepper.key, secret.key, oidc-es256.key — keep out of database copies, back up separately.
    #[serde(default = "default_keys")]
    pub keys_dir: PathBuf,
    /// Built frontend (web/dist).
    pub static_dir: Option<PathBuf>,
    /// WebAuthn RP id; defaults to the host of `public_url`.
    pub webauthn_rp_id: Option<String>,
    #[serde(default = "yes")]
    pub cookie_secure: bool,
    #[serde(default = "default_session_days")]
    pub session_days: u32,
    /// Shown in authenticator apps and on the sign-in page.
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(rename = "client", default)]
    pub clients: Vec<Client>,
    #[serde(rename = "gate", default)]
    pub gates: Vec<Gate>,
    /// Home dashboard: seconds between status checks.
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,
    #[serde(default = "default_check_timeout")]
    pub check_timeout_secs: u64,
    /// Days of check history kept.
    #[serde(default = "default_check_retention")]
    pub check_retention_days: u32,
    /// Home dashboard: groups of service cards.
    #[serde(rename = "group", default)]
    pub groups: Vec<crate::dashboard::Group>,
}

/// An OIDC relying party.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: String,
    pub name: String,
    /// Shown in the app launcher (optional).
    pub url: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// SHA-256 (hex) of the client secret; `kutup-home-accounts client-secret` makes one.
    pub secret_sha256: Option<String>,
    /// A public client (no secret) must use PKCE S256.
    #[serde(default)]
    pub public: bool,
    /// Empty: every user.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
}

/// A host protected by Caddy's forward_auth.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub host: String,
    pub name: String,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Show in the app launcher (default true).
    #[serde(default = "yes")]
    pub launcher: bool,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8098".parse().expect("valid address")
}
fn default_data() -> PathBuf {
    "/var/lib/kutup-home-accounts".into()
}
fn default_keys() -> PathBuf {
    "/etc/kutup-home-accounts/keys".into()
}
fn yes() -> bool {
    true
}
fn default_session_days() -> u32 {
    30
}
fn default_check_interval() -> u64 {
    60
}
fn default_check_timeout() -> u64 {
    5
}
fn default_check_retention() -> u32 {
    30
}
fn default_name() -> String {
    "Kutup Home".into()
}

fn is_origin(s: &str) -> bool {
    url::Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "https" | "http") && u.origin().ascii_serialization() == s)
}

impl Config {
    fn validate(&self) -> anyhow::Result<()> {
        if !is_origin(&self.public_url) {
            bail!("public_url must be a bare origin like https://accounts.example.com");
        }
        if self.session_days == 0 {
            bail!("session_days must be > 0");
        }
        let mut ids = HashSet::new();
        for c in &self.clients {
            if c.id.is_empty() || !c.id.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch)) {
                bail!("client id {:?}: letters, digits, '-', '_', '.'", c.id);
            }
            if !ids.insert(c.id.clone()) {
                bail!("duplicate client {:?}", c.id);
            }
            if c.redirect_uris.is_empty() {
                bail!("client {:?} needs redirect_uris", c.id);
            }
            for u in c.redirect_uris.iter().chain(&c.post_logout_redirect_uris) {
                let ok = url::Url::parse(u).is_ok_and(|p| p.fragment().is_none() && matches!(p.scheme(), "https" | "http"));
                if !ok {
                    bail!("client {:?}: {u:?} is not an absolute http(s) URL without a fragment", c.id);
                }
            }
            match (&c.secret_sha256, c.public) {
                (Some(h), false) if h.len() == 64 && h.chars().all(|ch| ch.is_ascii_hexdigit()) => {}
                (None, true) => {}
                _ => bail!("client {:?}: set either secret_sha256 (64 hex chars) or public = true", c.id),
            }
        }
        crate::dashboard::validate(self)?;
        let mut hosts = HashSet::new();
        for g in &self.gates {
            if g.host.is_empty() || g.host.contains(['/', ':']) || !hosts.insert(g.host.to_ascii_lowercase()) {
                bail!("gate host {:?} must be a unique bare host name", g.host);
            }
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("kutup-home-accounts.db")
    }
    pub fn host(&self) -> String {
        url::Url::parse(&self.public_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
    }
    pub fn rp_id(&self) -> String {
        self.webauthn_rp_id.clone().unwrap_or_else(|| self.host())
    }
    pub fn client(&self, id: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.id == id)
    }
    pub fn gate(&self, host: &str) -> Option<&Gate> {
        self.gates.iter().find(|g| g.host.eq_ignore_ascii_case(host))
    }
}

/// Members of `allowed` (empty = everyone); admins pass every group check.
pub fn allowed(allowed: &[String], groups: &[String], is_admin: bool) -> bool {
    allowed.is_empty() || is_admin || allowed.iter().any(|a| groups.iter().any(|g| g == a))
}

pub fn parse(text: &str) -> anyhow::Result<Config> {
    let cfg: Config = toml::from_str(text)?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn load(path: &Path) -> anyhow::Result<Config> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse(&text).with_context(|| format!("parsing {}", path.display()))
}

#[cfg(test)]
pub fn test_config() -> Config {
    parse(&format!(
        r#"
        public_url = "https://accounts.example.com"
        [[client]]
        id = "books"
        name = "Books"
        url = "https://books.example.com"
        redirect_uris = ["https://books.example.com/auth/callback"]
        post_logout_redirect_uris = ["https://books.example.com/"]
        secret_sha256 = "{}"
        [[client]]
        id = "spa"
        name = "SPA"
        redirect_uris = ["https://spa.example.com/cb"]
        public = true
        allowed_groups = ["family"]
        [[gate]]
        host = "media.example.com"
        name = "Media"
        allowed_groups = ["media"]
        "#,
        crate::keys::sha256_hex(b"books-secret")
    ))
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        let c = test_config();
        assert_eq!(c.rp_id(), "accounts.example.com");
        assert!(c.client("books").is_some() && c.gate("MEDIA.example.com").is_some());
        assert!(parse(r#"public_url = "https://a.example.com/""#).is_err());
        let bad = r#"public_url = "https://a.example.com"
            [[client]]
            id = "x"
            name = "X"
            redirect_uris = ["https://x/cb"]"#;
        assert!(parse(bad).is_err(), "neither secret nor public");
        assert!(allowed(&[], &[], false));
        assert!(allowed(&["media".into()], &["media".into()], false));
        assert!(!allowed(&["media".into()], &["family".into()], false));
        assert!(allowed(&["media".into()], &[], true));
    }
}
