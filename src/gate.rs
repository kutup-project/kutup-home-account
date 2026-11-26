//! Forward-auth gate for the reverse proxy (koru's `[site.forward_auth]` with
//! `url = ".../gate/check"`).
//!
//! ```text
//! gated host ─ proxy → /gate/check (host-only cookie)
//!   missing/invalid → state cookie on the gated host + 302 account /gate/start?rd=<url>&state=<hash>
//!   → sign-in → one-time code (60 s, tied to the state)
//!   → https://<host>/.kutup-gate/callback?code=… (the proxy routes this path here)
//!   → the browser must hold the state cookie → gate cookie → rd
//! ```

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::json;

use crate::api::AppState;
use crate::config;
use crate::db::{self, User};
use crate::error::ApiError;
use crate::{auth, now};

const CODE_TTL: i64 = 60;
/// How long the browser keeps its state secret. It is reused by every flow started meanwhile
/// (several tabs, a slow sign-in), so it is not removed when one of them completes.
const STATE_TTL: i64 = 86_400;
pub const CALLBACK: &str = "/.kutup-gate/callback";

/// Everything but RFC 3986 "unreserved" characters is percent-encoded.
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

pub fn router() -> Router<AppState> {
    Router::new().route("/gate/check", get(check)).route("/gate/start", get(start)).route(CALLBACK, get(callback))
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
}

/// The host a request is about: the proxy's X-Forwarded-Host, else Host (port stripped).
fn request_host(h: &HeaderMap) -> Option<String> {
    let raw = header_str(h, "x-forwarded-host").or_else(|| header_str(h, "host"))?;
    let host = raw.split(',').next()?.trim();
    Some(host.rsplit_once(':').map_or(host, |(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host }).to_ascii_lowercase())
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{msg}\n")).into_response()
}

fn is_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A path on the same host, safe to redirect to: one leading `/` (not `//`), no backslash and no
/// control characters (browsers drop tabs and newlines and read `\` as `/`, which would turn
/// `/<tab>/evil.example` into another site).
fn local_path(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && !p.chars().any(char::is_control)
}

/// Printable ASCII: what may go into a header as it is.
fn plain_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// The identity headers of an allowed request. Every one of them is always present — empty when
/// there is nothing to say — so that the proxy overwrites whatever the client sent under these
/// names. All values are printable ASCII:
///
/// - `Remote-User`: the username.
/// - `Remote-Name`: the display name if it is printable ASCII, else the username.
/// - `Remote-Name-Encoded`: the display name as percent-encoded UTF-8 (RFC 3986 unreserved
///   characters as they are), whatever it contains.
/// - `Remote-Email`: the address, only if an admin confirmed it and it is printable ASCII.
/// - `Remote-Groups`: comma-separated.
pub fn identity_headers(user: &User) -> [(&'static str, String); 5] {
    let name = user.name();
    [
        ("remote-user", user.username.clone()),
        ("remote-name", if plain_ascii(name) { name.to_string() } else { user.username.clone() }),
        ("remote-name-encoded", utf8_percent_encode(name, ENCODE).to_string()),
        ("remote-email", user.verified_email().filter(|e| plain_ascii(e)).unwrap_or_default().to_string()),
        ("remote-groups", user.claim_groups().join(",")),
    ]
}

/// The proxy asks: may this request through?
async fn check(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let Some(host) = request_host(&headers) else { return Ok(plain(StatusCode::BAD_REQUEST, "no host")) };
    let Some(gate) = st.cfg.gate(&host) else { return Ok(plain(StatusCode::FORBIDDEN, "host is not gated")) };
    let now = now();
    let secure = st.cfg.cookie_secure;
    let session = match auth::read_cookie(&headers, auth::gate_cookie_name(secure)) {
        Some(t) => db::gate_session(&st.pool, &auth::hash_token(&t), &gate.host, now).await?,
        None => None,
    };
    if let Some(s) = session
        && let Some(user) = db::user_by_id(&st.pool, s.user_id).await?
        && config::allowed(&gate.allowed_groups, &user.groups(), user.is_admin)
    {
        let mut r = StatusCode::OK.into_response();
        for (k, v) in identity_headers(&user) {
            // cannot fail for what identity_headers returns; an empty value still replaces the client's
            r.headers_mut().insert(k, HeaderValue::from_str(&v).unwrap_or(HeaderValue::from_static("")));
        }
        return Ok(r);
    }
    // not signed in for this host: browsers go through the account app, other clients get 401
    let method = header_str(&headers, "x-forwarded-method").unwrap_or("GET");
    let wants_html = header_str(&headers, "accept").is_some_and(|a| a.contains("text/html"));
    if method.eq_ignore_ascii_case("GET") && wants_html {
        let proto = header_str(&headers, "x-forwarded-proto").unwrap_or("https");
        let uri = header_str(&headers, "x-forwarded-uri").filter(|u| local_path(u)).unwrap_or("/");
        let rd = format!("{proto}://{}{uri}", gate.host);
        // the flow belongs to this browser: a secret in a cookie on the gated host, its hash in the URL
        let state = auth::read_cookie(&headers, auth::gate_state_cookie_name(secure)).filter(|v| is_token(v)).unwrap_or_else(auth::new_token);
        let to = format!("{}/gate/start?rd={}&state={}", st.cfg.public_url, utf8_percent_encode(&rd, NON_ALPHANUMERIC), auth::hash_token(&state));
        let mut r = Redirect::to(&to).into_response();
        r.headers_mut().insert(header::SET_COOKIE, auth::cookie(auth::gate_state_cookie_name(secure), &state, STATE_TTL, secure).parse().expect("cookie"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(r);
    }
    Ok(plain(StatusCode::UNAUTHORIZED, "sign in required"))
}

#[derive(Deserialize)]
struct StartQuery {
    rd: String,
    state: Option<String>,
}

/// On the account host: signed in → one-time code back to the gated host.
async fn start(State(st): State<AppState>, headers: HeaderMap, uri: axum::http::Uri, Query(q): Query<StartQuery>) -> Result<Response, ApiError> {
    let Ok(rd) = url::Url::parse(&q.rd) else { return Ok(plain(StatusCode::BAD_REQUEST, "bad return address")) };
    let Some(gate) = rd.host_str().filter(|_| matches!(rd.scheme(), "https" | "http")).and_then(|h| st.cfg.gate(h)) else {
        return Ok(plain(StatusCode::BAD_REQUEST, "that host is not gated"));
    };
    let Some(state) = q.state.as_deref().filter(|s| is_token(s)) else {
        return Ok(plain(StatusCode::BAD_REQUEST, "sign-in link is incomplete; open the app again"));
    };
    let Some(s) = auth::current(&st, &headers).await? else {
        let next = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Ok(Redirect::to(&format!("/login?next={}", utf8_percent_encode(next, NON_ALPHANUMERIC))).into_response());
    };
    if !config::allowed(&gate.allowed_groups, &s.user.groups(), s.user.is_admin) {
        st.event(Some(&s.user), "app_denied", Some(json!({ "gate": gate.host })), &headers).await;
        return Ok(Redirect::to(&format!("/denied?app={}", utf8_percent_encode(&gate.name, NON_ALPHANUMERIC))).into_response());
    }
    let code = auth::new_token();
    db::put_gate_code(&st.pool, &auth::hash_token(&code), &gate.host, s.session.id, &state.to_ascii_lowercase(), now() + CODE_TTL).await?;
    st.event(Some(&s.user), "app_sign_in", Some(json!({ "gate": gate.host })), &headers).await;
    let path = Some(&rd[url::Position::BeforePath..]).filter(|p| local_path(p)).unwrap_or("/");
    let target = format!("https://{}{CALLBACK}?code={code}&rd={}", gate.host, utf8_percent_encode(path, NON_ALPHANUMERIC));
    Ok(Redirect::to(&target).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    rd: Option<String>,
}

/// On the gated host (routed here by the proxy): code → host-only cookie. Only for the browser that
/// started the flow: it holds the state cookie the code was issued for.
async fn callback(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Result<Response, ApiError> {
    let Some(host) = request_host(&headers) else { return Ok(plain(StatusCode::BAD_REQUEST, "no host")) };
    let Some(gate) = st.cfg.gate(&host) else { return Ok(plain(StatusCode::BAD_REQUEST, "host is not gated")) };
    let now = now();
    let secure = st.cfg.cookie_secure;
    let expired = || Ok(plain(StatusCode::BAD_REQUEST, "sign-in link expired; open the app again"));
    let Some((code_host, session_id, expires, state_hash)) = db::take_gate_code(&st.pool, &auth::hash_token(&q.code)).await? else {
        return expired();
    };
    if !code_host.eq_ignore_ascii_case(&gate.host) || expires <= now {
        return expired();
    }
    let state = auth::read_cookie(&headers, auth::gate_state_cookie_name(secure)).filter(|v| is_token(v));
    if !matches!((&state, &state_hash), (Some(s), Some(h)) if crate::oidc::ct_eq(&auth::hash_token(s), h)) {
        return expired();
    }
    let Some(parent) = db::session_by_id(&st.pool, session_id, now).await? else {
        return Ok(plain(StatusCode::BAD_REQUEST, "the account session has ended"));
    };
    let token = auth::new_token();
    db::put_gate_session(&st.pool, &auth::hash_token(&token), &gate.host, session_id, now).await?;
    // only a local path: never send the browser elsewhere from here
    let rd = q.rd.filter(|r| local_path(r)).unwrap_or_else(|| "/".into());
    let mut r = Redirect::to(&rd).into_response();
    let h = r.headers_mut();
    h.append(header::SET_COOKIE, auth::cookie(auth::gate_cookie_name(secure), &token, parent.expires_at - now, secure).parse().expect("cookie"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        let mut h = HeaderMap::new();
        h.insert("host", "account.example.com:8098".parse().unwrap());
        assert_eq!(request_host(&h).as_deref(), Some("account.example.com"));
        h.insert("x-forwarded-host", "Media.Example.com".parse().unwrap());
        assert_eq!(request_host(&h).as_deref(), Some("media.example.com"));
    }

    #[test]
    fn redirect_targets() {
        for ok in ["/", "/calendar?x=1", "/a/b#c", "/caf%C3%A9"] {
            assert!(local_path(ok), "{ok}");
        }
        for bad in ["", "calendar", "//evil.example", "/\\evil.example", "/a\\b", "/\t/evil.example", "/\n/evil.example", "/\r//evil.example", "https://evil.example/", "/\u{0}"] {
            assert!(!local_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn identity_headers_are_always_sendable() {
        let mut u = User {
            id: 1, uuid: "u".into(), username: "cagri".into(), display_name: "Çağrı Öz".into(), email: Some("cagri@example.com".into()), email_verified: false,
            password_hash: None, is_admin: true, disabled: false, groups: "[\"family\"]".into(), created_at: 0, last_login_at: None,
        };
        let get = |u: &User, k: &str| identity_headers(u).into_iter().find(|(n, _)| *n == k).unwrap().1;
        for (_, v) in identity_headers(&u) {
            assert!(HeaderValue::from_str(&v).is_ok() && plain_ascii(&v));
        }
        assert_eq!(get(&u, "remote-name"), "cagri", "ASCII fallback");
        assert_eq!(get(&u, "remote-name-encoded"), "%C3%87a%C4%9Fr%C4%B1%20%C3%96z");
        assert_eq!(get(&u, "remote-email"), "", "a self-set address is not passed on");
        assert_eq!(get(&u, "remote-groups"), "family,admins");
        u.email_verified = true;
        u.display_name = "Jane Doe".into();
        assert_eq!(get(&u, "remote-email"), "cagri@example.com");
        assert_eq!((get(&u, "remote-name"), get(&u, "remote-name-encoded")), ("Jane Doe".into(), "Jane%20Doe".into()));
        // rows written before input validation: nothing breaks the header, nothing is dropped
        u.display_name = "evil\r\nRemote-User: root".into();
        u.email = Some("ü@example.com".into());
        assert_eq!(identity_headers(&u).len(), 5);
        assert_eq!((get(&u, "remote-name"), get(&u, "remote-email")), ("cagri".into(), String::new()));
        assert_eq!(get(&u, "remote-name-encoded"), "evil%0D%0ARemote-User%3A%20root");
    }
}
