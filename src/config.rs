use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where to listen. Loopback by default: only the reverse proxy should reach this service.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Reverse proxies (addresses or CIDR networks) whose X-Forwarded-* headers are believed.
    /// From every other peer those headers are dropped.
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<Net>,
    /// Argon2 runs (64 MiB each) allowed at the same time.
    #[serde(default = "default_parallel_hashes")]
    pub max_parallel_hashes: usize,
    /// The account app's public origin, e.g. "https://account.example.com" (also the OIDC issuer).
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
    /// Glyphs of the operator's own, beside the built-in ones.
    #[serde(rename = "glyph", default)]
    pub glyphs: Vec<OwnGlyph>,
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
    /// The app's address; with one, the app is listed in the launcher and the app switcher.
    pub url: Option<String>,
    /// Its glyph there (default: the name's first letter).
    pub icon: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// SHA-256 (hex) of the client secret; `kutup-home-account client-secret` makes one.
    pub secret_sha256: Option<String>,
    /// A public client (no secret) must use PKCE S256.
    #[serde(default)]
    pub public: bool,
    /// Empty: every user.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// May list the people and groups who may use it (`kutup_directory_endpoint`), for sharing
    /// with someone who has not signed in to it yet. Needs a secret.
    #[serde(default)]
    pub directory: bool,
}

/// A host protected by the reverse proxy's forward auth.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub host: String,
    pub name: String,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Show in the launcher and the app switcher (default true).
    #[serde(default = "yes")]
    pub launcher: bool,
    /// Its glyph there (default: the name's first letter).
    pub icon: Option<String>,
}

/// A glyph of the operator's own for the app switcher, used by its name as an `icon`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnGlyph {
    pub name: String,
    #[serde(flatten)]
    pub glyph: crate::apps::Glyph,
}

/// An address or a CIDR network ("192.0.2.10", "192.0.2.0/24", "2001:db8::/32").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl std::str::FromStr for Net {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
        let addr: IpAddr = a.trim().parse().map_err(|_| format!("{s:?} is not an IP address or CIDR network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => p.trim().parse::<u8>().ok().filter(|n| *n <= max).ok_or_else(|| format!("{s:?}: prefix length must be 0-{max}"))?,
        };
        Ok(Net { addr, prefix })
    }
}

impl TryFrom<String> for Net {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl Net {
    pub fn is_loopback(&self) -> bool {
        self.addr.is_loopback()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8098".parse().expect("valid address")
}
fn default_trusted_proxies() -> Vec<Net> {
    ["127.0.0.1", "::1"].iter().map(|s| s.parse().expect("valid address")).collect()
}
fn default_parallel_hashes() -> usize {
    4
}
fn default_data() -> PathBuf {
    "/var/lib/kutup-home-account".into()
}
fn default_keys() -> PathBuf {
    "/etc/kutup-home-account/keys".into()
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
            bail!("public_url must be a bare origin like https://account.example.com");
        }
        if self.session_days == 0 {
            bail!("session_days must be > 0");
        }
        if self.max_parallel_hashes == 0 {
            bail!("max_parallel_hashes must be > 0");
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
            if let Some(u) = &c.url {
                // it becomes a link in every app's menu
                if !url::Url::parse(u).is_ok_and(|p| matches!(p.scheme(), "https" | "http")) {
                    bail!("client {:?}: url {u:?} is not an absolute http(s) URL", c.id);
                }
            }
            match (&c.secret_sha256, c.public) {
                (Some(h), false) if h.len() == 64 && h.chars().all(|ch| ch.is_ascii_hexdigit()) => {}
                (None, true) => {}
                _ => bail!("client {:?}: set either secret_sha256 (64 hex chars) or public = true", c.id),
            }
            if c.directory && c.public {
                bail!("client {:?}: directory needs a client secret (a public client cannot prove who asks)", c.id);
            }
        }
        crate::dashboard::validate(self)?;
        let mut hosts = HashSet::new();
        for g in &self.gates {
            if g.host.is_empty() || g.host.contains(['/', ':']) || !hosts.insert(g.host.to_ascii_lowercase()) {
                bail!("gate host {:?} must be a unique bare host name", g.host);
            }
        }
        let mut names = HashSet::new();
        for g in &self.glyphs {
            let ok = !g.name.is_empty() && g.name.len() <= 32 && g.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !ok {
                bail!("glyph name {:?}: lowercase letters, digits and '-', at most 32", g.name);
            }
            if crate::apps::is_built_in(&g.name) || !names.insert(g.name.as_str()) {
                bail!("glyph {:?} already exists (built-in names cannot be redefined)", g.name);
            }
            if let Err(e) = g.glyph.check() {
                bail!("glyph {:?}: {e}", g.name);
            }
        }
        let icons = self.clients.iter().map(|c| (&c.name, &c.icon)).chain(self.gates.iter().map(|g| (&g.name, &g.icon)));
        for (name, icon) in icons {
            if let Some(i) = icon
                && !crate::apps::is_built_in(i)
                && !names.contains(i.as_str())
            {
                bail!("{name:?}: no glyph {i:?}; built-in: {}", crate::glyphs::BUILT_IN.iter().map(|(n, ..)| *n).collect::<Vec<_>>().join(", "));
            }
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("kutup-home-account.db")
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
        public_url = "https://account.example.com"
        [[client]]
        id = "books"
        name = "Books"
        url = "https://books.example.com"
        redirect_uris = ["https://books.example.com/auth/kutup/callback"]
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
        let app = |line: &str| parse(&format!("public_url = \"https://a.example.com\"\n[[client]]\nid = \"x\"\nname = \"X\"\npublic = true\nredirect_uris = [\"https://x.example.com/cb\"]\n{line}\n"));
        assert!(app("url = \"https://x.example.com/\"\nicon = \"book\"").is_ok());
        assert!(app("url = \"javascript:alert(1)\"").is_err(), "it becomes a link");
        assert!(app("icon = \"bok\"").is_err(), "a misspelled icon");
        assert_eq!(c.rp_id(), "account.example.com");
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

    #[test]
    fn defaults_and_networks() {
        let c = parse(r#"public_url = "https://a.example.com""#).unwrap();
        assert!(c.listen.ip().is_loopback(), "not reachable from other machines unless asked for");
        assert_eq!(c.trusted_proxies, default_trusted_proxies());
        assert_eq!(c.max_parallel_hashes, 4);
        let net = |s: &str| s.parse::<Net>().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(net("192.0.2.0/24").contains(ip("192.0.2.77")) && !net("192.0.2.0/24").contains(ip("192.0.3.1")));
        assert!(net("192.0.2.10").contains(ip("::ffff:192.0.2.10")) && !net("192.0.2.10").contains(ip("192.0.2.11")));
        assert!(net("2001:db8::/32").contains(ip("2001:db8:5::1")) && !net("2001:db8::/32").contains(ip("192.0.2.1")));
        assert!(net("0.0.0.0/0").contains(ip("198.51.100.1")));
        assert!("192.0.2.0/33".parse::<Net>().is_err() && "proxy.example.com".parse::<Net>().is_err());
        assert!(parse("public_url = \"https://a.example.com\"\ntrusted_proxies = [\"nope\"]").is_err());
        assert!(parse("public_url = \"https://a.example.com\"\nmax_parallel_hashes = 0").is_err());
    }

    /// The shipped example must load as it is, and with every commented-out setting switched on.
    #[test]
    fn example_config_parses() {
        let text = include_str!("../config.example.toml");
        let c = parse(text).unwrap();
        assert_eq!(c.public_url, "https://account.example.com");
        let all: String = text
            .lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(rest) if rest.starts_with('[') || rest.split_once(" = ").is_some_and(|(k, _)| !k.contains(' ')) => rest,
                _ => l,
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace("secret_sha256 = \"…\"", &format!("secret_sha256 = \"{}\"", "0".repeat(64)));
        let c = parse(&all).unwrap_or_else(|e| panic!("{e:#}\n{all}"));
        assert_eq!(c.clients[0].redirect_uris, ["https://books.example.com/auth/kutup/callback"]);
        assert_eq!((c.gates.len(), c.groups.len(), c.glyphs.len()), (1, 1, 1));
        assert_eq!(c.listen, default_listen());
    }
}
