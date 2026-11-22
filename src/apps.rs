//! The apps an account may open. The one source of that list: the account page shows it, and
//! clients get it from `/oauth2/apps` for their app switcher.

use serde::{Deserialize, Serialize};

use crate::config::{self, Config};
use crate::db::User;

/// Id of this service's own entry. Client ids have no ':', so it cannot collide with one.
const ACCOUNT_ID: &str = "kutup:account";

/// A glyph of the app switcher (`icon` of a client or gate). Names and not image addresses: the
/// apps' Content-Security-Policy allows no foreign images, and opening a menu must not call out
/// to other hosts. The web UI's app-switcher component draws each name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Icon {
    Account,
    Book,
    Chat,
    Code,
    Cpu,
    Download,
    Film,
    Files,
    Globe,
    Home,
    Music,
    Photos,
    Search,
    Server,
    Subtitles,
    Tv,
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
    pub icon: Option<Icon>,
}

/// This service first, then the clients that have a `url`, then the gates, each in config order,
/// without what the account's groups do not allow.
pub fn for_user(cfg: &Config, user: &User) -> Vec<App> {
    let groups = user.groups();
    let allowed = |required: &[String]| config::allowed(required, &groups, user.is_admin);
    let account = App {
        id: ACCOUNT_ID.into(),
        name: cfg.name.clone(),
        url: format!("{}/", cfg.public_url),
        kind: Kind::Account,
        icon: Some(Icon::Account),
    };
    let clients = cfg.clients.iter().filter(|c| allowed(&c.allowed_groups)).filter_map(|c| {
        Some(App { id: c.id.clone(), name: c.name.clone(), url: c.url.clone()?, kind: Kind::Oidc, icon: c.icon })
    });
    let gates = cfg.gates.iter().filter(|g| g.launcher && allowed(&g.allowed_groups)).map(|g| App {
        id: format!("gate:{}", g.host),
        name: g.name.clone(),
        url: format!("https://{}/", g.host),
        kind: Kind::Gate,
        icon: g.icon,
    });
    std::iter::once(account).chain(clients).chain(gates).collect()
}
