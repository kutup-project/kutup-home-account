//! Forward-auth gate for Caddy (`forward_auth … { uri /gate/check }`).
//!
//! ```text
//! gated host ─ Caddy → /gate/check (host-only cookie)
//!   missing/invalid → 302 accounts /gate/start?rd=<url> → sign-in → one-time code (60 s)
//!   → https://<host>/.kutup-gate/callback?code=… (Caddy routes this path here) → cookie → rd
//! ```

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use serde_json::json;

use crate::api::AppState;
use crate::config;
use crate::db;
use crate::error::ApiError;
use crate::{auth, now};

const CODE_TTL: i64 = 60;
pub const CALLBACK: &str = "/.kutup-gate/callback";

pub fn router() -> Router<AppState> {
    Router::new().route("/gate/check", get(check)).route("/gate/start", get(start)).route(CALLBACK, get(callback))
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
}

/// The host a request is about: Caddy's X-Forwarded-Host, else Host (port stripped).
fn request_host(h: &HeaderMap) -> Option<String> {
    let raw = header_str(h, "x-forwarded-host").or_else(|| header_str(h, "host"))?;
    let host = raw.split(',').next()?.trim();
    Some(host.rsplit_once(':').map_or(host, |(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host }).to_ascii_lowercase())
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{msg}\n")).into_response()
}

/// Caddy asks: may this request through?
async fn check(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let Some(host) = request_host(&headers) else { return Ok(plain(StatusCode::BAD_REQUEST, "no host")) };
    let Some(gate) = st.cfg.gate(&host) else { return Ok(plain(StatusCode::FORBIDDEN, "host is not gated")) };
    let now = now();
    let session = match auth::read_cookie(&headers, auth::gate_cookie_name(st.cfg.cookie_secure)) {
        Some(t) => db::gate_session(&st.pool, &auth::hash_token(&t), &gate.host, now).await?,
        None => None,
    };
    if let Some(s) = session
        && let Some(user) = db::user_by_id(&st.pool, s.user_id).await?
        && config::allowed(&gate.allowed_groups, &user.groups(), user.is_admin)
    {
        let mut r = StatusCode::OK.into_response();
        let h = r.headers_mut();
        let set = |h: &mut HeaderMap, k: &'static str, v: &str| {
            if let Ok(v) = HeaderValue::from_str(v) {
                h.insert(k, v);
            }
        };
        set(h, "remote-user", &user.username);
        set(h, "remote-name", user.name());
        set(h, "remote-email", user.email.as_deref().unwrap_or(""));
        set(h, "remote-groups", &user.claim_groups().join(","));
        return Ok(r);
    }
    // not signed in for this host: browsers go through the account app, other clients get 401
    let method = header_str(&headers, "x-forwarded-method").unwrap_or("GET");
    let wants_html = header_str(&headers, "accept").is_some_and(|a| a.contains("text/html"));
    if method.eq_ignore_ascii_case("GET") && wants_html {
        let proto = header_str(&headers, "x-forwarded-proto").unwrap_or("https");
        let uri = header_str(&headers, "x-forwarded-uri").unwrap_or("/");
        let rd = format!("{proto}://{}{}", gate.host, if uri.starts_with('/') { uri } else { "/" });
        let enc = percent_encoding::utf8_percent_encode(&rd, percent_encoding::NON_ALPHANUMERIC);
        return Ok(Redirect::to(&format!("{}/gate/start?rd={enc}", st.cfg.public_url)).into_response());
    }
    Ok(plain(StatusCode::UNAUTHORIZED, "sign in required"))
}

#[derive(Deserialize)]
struct StartQuery {
    rd: String,
}

/// On the account host: signed in → one-time code back to the gated host.
async fn start(State(st): State<AppState>, headers: HeaderMap, uri: axum::http::Uri, Query(q): Query<StartQuery>) -> Result<Response, ApiError> {
    let Ok(rd) = url::Url::parse(&q.rd) else { return Ok(plain(StatusCode::BAD_REQUEST, "bad return address")) };
    let Some(gate) = rd.host_str().and_then(|h| st.cfg.gate(h)) else { return Ok(plain(StatusCode::BAD_REQUEST, "that host is not gated")) };
    let Some(s) = auth::current(&st, &headers).await? else {
        let next = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Ok(Redirect::to(&format!("/login?next={}", percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC))).into_response());
    };
    if !config::allowed(&gate.allowed_groups, &s.user.groups(), s.user.is_admin) {
        st.event(Some(&s.user), "app_denied", Some(json!({ "gate": gate.host })), &headers).await;
        return Ok(Redirect::to(&format!("/denied?app={}", percent_encoding::utf8_percent_encode(&gate.name, percent_encoding::NON_ALPHANUMERIC))).into_response());
    }
    let code = auth::new_token();
    db::put_gate_code(&st.pool, &auth::hash_token(&code), &gate.host, s.session.id, now() + CODE_TTL).await?;
    st.event(Some(&s.user), "app_sign_in", Some(json!({ "gate": gate.host })), &headers).await;
    let path = &rd[url::Position::BeforePath..];
    let target = format!(
        "https://{}{CALLBACK}?code={code}&rd={}",
        gate.host,
        percent_encoding::utf8_percent_encode(path, percent_encoding::NON_ALPHANUMERIC)
    );
    Ok(Redirect::to(&target).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    rd: Option<String>,
}

/// On the gated host (routed here by Caddy): code → host-only cookie.
async fn callback(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Result<Response, ApiError> {
    let Some(host) = request_host(&headers) else { return Ok(plain(StatusCode::BAD_REQUEST, "no host")) };
    let Some(gate) = st.cfg.gate(&host) else { return Ok(plain(StatusCode::BAD_REQUEST, "host is not gated")) };
    let now = now();
    let Some((code_host, session_id, expires)) = db::take_gate_code(&st.pool, &auth::hash_token(&q.code)).await? else {
        return Ok(plain(StatusCode::BAD_REQUEST, "sign-in link expired; open the app again"));
    };
    if !code_host.eq_ignore_ascii_case(&gate.host) || expires <= now {
        return Ok(plain(StatusCode::BAD_REQUEST, "sign-in link expired; open the app again"));
    }
    let Some(parent) = db::session_by_id(&st.pool, session_id, now).await? else {
        return Ok(plain(StatusCode::BAD_REQUEST, "the account session has ended"));
    };
    let token = auth::new_token();
    db::put_gate_session(&st.pool, &auth::hash_token(&token), &gate.host, session_id, now).await?;
    // only a local path: never send the browser elsewhere from here
    let rd = q.rd.filter(|r| r.starts_with('/') && !r.starts_with("//") && !r.starts_with("/\\")).unwrap_or_else(|| "/".into());
    let secure = st.cfg.cookie_secure;
    let mut r = Redirect::to(&rd).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        auth::cookie(auth::gate_cookie_name(secure), &token, parent.expires_at - now, secure).parse().expect("cookie"),
    );
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        let mut h = HeaderMap::new();
        h.insert("host", "accounts.example.com:8098".parse().unwrap());
        assert_eq!(request_host(&h).as_deref(), Some("accounts.example.com"));
        h.insert("x-forwarded-host", "Media.Example.com".parse().unwrap());
        assert_eq!(request_host(&h).as_deref(), Some("media.example.com"));
    }
}
