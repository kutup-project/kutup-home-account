//! The apps an account may open. The one source of that list: the account page shows it, and
//! clients get it from `/oauth2/apps` for their app switcher.

use serde::{Deserialize, Serialize};

use crate::config::{self, Config};
use crate::db::User;

/// Id of this service's own entry. Client ids have no ':', so it cannot collide with one.
const ACCOUNT_ID: &str = "kutup:account";

/// A glyph of the app switcher: SVG path data on a 24x24 grid, drawn with a 2px round stroke in
/// the text colour; `fill` paths are filled too. Sent as data, never as an image address: the
/// apps' Content-Security-Policy allows no foreign images, and opening a menu must not call out to
/// other hosts. Apps draw these paths and nothing else, so a glyph cannot carry markup or script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Glyph {
    #[serde(default)]
    pub stroke: Vec<String>,
    #[serde(default)]
    pub fill: Vec<String>,
}

/// Limits a glyph keeps (`kutup-home-oidc-client` checks the same on its side).
pub const MAX_PATHS: usize = 32;
pub const MAX_PATH_LEN: usize = 4096;

impl Glyph {
    /// Path data only: SVG path commands, digits, separators. Nothing an app could mistake for
    /// markup, and small enough for a menu.
    pub fn check(&self) -> Result<(), String> {
        let count = self.stroke.len() + self.fill.len();
        if count == 0 || count > MAX_PATHS {
            return Err(format!("a glyph needs 1 to {MAX_PATHS} paths"));
        }
        for d in self.stroke.iter().chain(&self.fill) {
            let ok = !d.trim().is_empty() && d.len() <= MAX_PATH_LEN && d.chars().all(|c| c.is_ascii_digit() || "MmLlHhVvCcSsQqTtAaZz .,eE+-".contains(c));
            if !ok {
                return Err(format!("{:?} is not SVG path data (at most {MAX_PATH_LEN} characters)", d.chars().take(40).collect::<String>()));
            }
        }
        Ok(())
    }
}

/// The glyph the name stands for: one of the config's own, else a built-in one.
pub fn glyph(cfg: &Config, name: &str) -> Option<Glyph> {
    if let Some(own) = cfg.glyphs.iter().find(|g| g.name == name) {
        return Some(own.glyph.clone());
    }
    crate::glyphs::BUILT_IN.iter().find(|(n, ..)| *n == name).map(|(_, stroke, fill)| Glyph {
        stroke: stroke.iter().map(|d| d.to_string()).collect(),
        fill: fill.iter().map(|d| d.to_string()).collect(),
    })
}

pub fn is_built_in(name: &str) -> bool {
    crate::glyphs::BUILT_IN.iter().any(|(n, ..)| *n == name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Account,
    Oidc,
    Gate,
}

#[derive(Debug, Clone, Serialize)]
pub struct App {
    /// The client id, `gate:<host>`, or `kutup:account`.
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: Kind,
    /// The glyph's name, and the glyph itself, for the app to draw.
    pub icon: Option<String>,
    pub glyph: Option<Glyph>,
}

/// This service first, then the clients that have a `url`, then the gates, each in config order,
/// without what the account's groups do not allow.
pub fn for_user(cfg: &Config, user: &User) -> Vec<App> {
    let groups = user.groups();
    let allowed = |required: &[String]| config::allowed(required, &groups, user.is_admin);
    let app = |id: String, name: &str, url: String, kind: Kind, icon: Option<&str>| App {
        id,
        name: name.to_string(),
        url,
        kind,
        icon: icon.map(str::to_string),
        glyph: icon.and_then(|i| glyph(cfg, i)),
    };
    let account = app(ACCOUNT_ID.into(), &cfg.name, format!("{}/", cfg.public_url), Kind::Account, Some("account"));
    let clients = cfg
        .clients
        .iter()
        .filter(|c| allowed(&c.allowed_groups))
        .filter_map(|c| Some(app(c.id.clone(), &c.name, c.url.clone()?, Kind::Oidc, c.icon.as_deref())));
    let gates = cfg
        .gates
        .iter()
        .filter(|g| g.launcher && allowed(&g.allowed_groups))
        .map(|g| app(format!("gate:{}", g.host), &g.name, format!("https://{}/", g.host), Kind::Gate, g.icon.as_deref()));
    std::iter::once(account).chain(clients).chain(gates).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_glyphs_are_path_data() {
        let cfg = config::test_config();
        for (name, ..) in crate::glyphs::BUILT_IN {
            let g = glyph(&cfg, name).unwrap();
            assert_eq!(g.check(), Ok(()), "{name}");
        }
        assert!(is_built_in("drive") && !is_built_in("bok"));
        assert!(!glyph(&cfg, "photos").unwrap().fill.is_empty(), "the filled dots stay filled");
    }

    #[test]
    fn glyph_check() {
        let g = |d: &str| Glyph { stroke: vec![d.into()], fill: vec![] };
        assert!(g("M2 12h20a1 1 0 0 1-1 1z").check().is_ok());
        assert!(g("M1e-3 2E+2l.5-.5").check().is_ok());
        assert!(g("<script>").check().is_err());
        assert!(g("url(#x)").check().is_err());
        assert!(g(" ").check().is_err());
        assert!(g(&"M1 1".repeat(2000)).check().is_err(), "too long");
        assert!(Glyph { stroke: vec![], fill: vec![] }.check().is_err());
        assert!(Glyph { stroke: vec!["M1 1".into(); MAX_PATHS + 1], fill: vec![] }.check().is_err());
    }

    #[test]
    fn own_glyphs_and_the_list() {
        let base = r#"public_url = "https://a.example.com"
            [[client]]
            id = "drive"
            name = "Drive"
            url = "https://drive.example.com/"
            public = true
            redirect_uris = ["https://drive.example.com/cb"]
            icon = "drive"
            [[gate]]
            host = "media.example.com"
            name = "Media"
            icon = "jelly"
            "#;
        assert!(config::parse(base).is_err(), "jelly is not defined");
        let own = format!("{base}\n[[glyph]]\nname = \"jelly\"\nstroke = [\"M4 4h16v16H4z\"]\nfill = [\"M12 12h.01\"]\n");
        let cfg = config::parse(&own).unwrap();
        let user = User {
            id: 1,
            uuid: "u".into(),
            username: "a".into(),
            display_name: "A".into(),
            email: None,
            email_verified: false,
            password_hash: None,
            is_admin: false,
            disabled: false,
            groups: "[]".into(),
            created_at: 0,
            last_login_at: None,
        };
        let list = serde_json::to_value(for_user(&cfg, &user)).unwrap();
        assert_eq!(list[0]["icon"], "account");
        assert!(list[0]["glyph"]["stroke"].as_array().is_some_and(|a| !a.is_empty()));
        assert_eq!(list[1]["icon"], "drive");
        assert_eq!(list[1]["glyph"]["stroke"][1].as_str().map(|d| d.starts_with("M2.212")), Some(true));
        assert_eq!(list[2]["glyph"], serde_json::json!({ "stroke": ["M4 4h16v16H4z"], "fill": ["M12 12h.01"] }));

        let redefine = format!("{base}\n[[glyph]]\nname = \"drive\"\nstroke = [\"M1 1h1\"]\n");
        assert!(config::parse(&redefine).is_err(), "built-in names stay as they are");
        let markup = format!("{base}\n[[glyph]]\nname = \"jelly\"\nstroke = [\"<svg onload=x>\"]\n");
        assert!(config::parse(&markup).is_err());
    }
}
