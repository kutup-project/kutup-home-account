//! End-to-end HTTP tests through the real router: sign-in methods, OIDC, the gate.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

use crate::api::{self, AppState};
use crate::webauthn::soft::Authenticator;
use crate::{auth, config, db, keys, now, totp, webauthn};

mod compat;

const ORIGIN: &str = "https://account.example.com";

async fn setup() -> (Router, AppState) {
    let mut cfg = config::test_config();
    cfg.cookie_secure = true;
    let rp = Arc::new(webauthn::RelyingParty::new(&cfg.rp_id(), vec![cfg.public_url.clone()]).unwrap());
    let mut st = AppState::new(Arc::new(cfg), db::test_pool().await, Arc::new(keys::Keys::for_tests()), rp);
    st.fail_delay = std::time::Duration::from_millis(5);
    (api::router(st.clone()), st)
}

/// A user whose address (`<name>@example.com`) an admin set.
async fn add_user(st: &AppState, name: &str, password: &str, admin: bool, groups: &[&str]) -> i64 {
    let hash = auth::hash_password(&st.keys, password).unwrap();
    let uuid = auth::new_uuid();
    let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
    let email = format!("{name}@example.com");
    let nu = db::NewUser { uuid: &uuid, username: name, display_name: "", email: Some(&email), email_verified: true, password_hash: Some(&hash), is_admin: admin, groups: &groups };
    db::create_user(&st.pool, &nu, now()).await.unwrap().unwrap()
}

struct Res {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

impl Res {
    fn location(&self) -> String {
        self.headers.get(header::LOCATION).unwrap().to_str().unwrap().to_string()
    }
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| c.strip_prefix(&format!("{name}=")).map(|r| r.split(';').next().unwrap().to_string()))
    }
}

/// The connection comes from the reverse proxy (127.0.0.1, trusted by default), which reports the
/// client as 192.0.2.5. `("@peer", addr)` in `extra` makes it a direct connection from `addr`;
/// `("@client", addr)` changes the address the proxy reports; `("@origin", o)` the Origin of a write.
async fn call(app: &Router, method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>, extra: &[(&str, &str)]) -> Res {
    let find = |k: &str| extra.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
    let peer: std::net::IpAddr = find("@peer").unwrap_or("127.0.0.1").parse().unwrap();
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-forwarded-for", find("@client").unwrap_or("192.0.2.5"))
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(peer, 40000)));
    let extra: Vec<(&str, &str)> = extra.iter().copied().filter(|(k, _)| !k.starts_with('@')).collect();
    if method != "GET" {
        b = b.header(header::ORIGIN, find("@origin").unwrap_or(ORIGIN));
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    for (k, v) in extra {
        b = b.header(k, v);
    }
    let req = match body {
        Some(Value::String(form)) => b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(form)).unwrap(),
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    Res { status, headers, body }
}

async fn password_login(app: &Router, user: &str, pw: &str) -> String {
    let r = call(app, "POST", "/api/login", None, Some(json!({"username": user, "password": pw})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    format!("__Host-kutup_accounts={}", r.cookie("__Host-kutup_accounts").unwrap())
}

fn query_param(url: &str, k: &str) -> Option<String> {
    url::Url::parse(url).unwrap().query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn password_totp_and_lockout() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "alice", "correct horse battery", true, &[]).await;
    let c = password_login(&app, "alice", "correct horse battery").await;
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.body["username"], "alice");
    // writes need our Origin
    let mut no_origin = Request::builder().method("POST").uri("/api/me/sessions/revoke-others").header(header::COOKIE, &c).body(Body::empty()).unwrap();
    no_origin.headers_mut().remove(header::ORIGIN);
    assert_eq!(app.clone().oneshot(no_origin).await.unwrap().status(), StatusCode::FORBIDDEN);

    // turn TOTP on
    let r = call(&app, "POST", "/api/me/totp/start", Some(&c), Some(json!({})), &[]).await;
    let secret = st.keys.open(&db::get_totp(&st.pool, uid).await.unwrap().unwrap().secret).unwrap();
    assert!(r.body["qr_svg"].as_str().unwrap().contains("<svg"));
    let code_now = |offset: u64| totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret.clone()).generate(now() as u64 + offset);
    let r = call(&app, "POST", "/api/me/totp/confirm", Some(&c), Some(json!({"code": code_now(0)})), &[]).await;
    let recovery: Vec<String> = serde_json::from_value(r.body["recovery_codes"].clone()).unwrap();
    assert_eq!(recovery.len(), 10);

    // password now asks for the second step; the same code cannot be used again
    let r = call(&app, "POST", "/api/login", None, Some(json!({"username": "ALICE", "password": "correct horse battery"})), &[]).await;
    assert_eq!(r.body["second_factor"], "totp");
    let tok = r.body["token"].as_str().unwrap().to_string();
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": tok, "code": code_now(0)})), &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "replayed step");
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": tok, "code": code_now(30)})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // recovery code works once
    let tok = call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "correct horse battery"})), &[]).await.body["token"].as_str().unwrap().to_string();
    assert_eq!(call(&app, "POST", "/api/login/totp", None, Some(json!({"token": tok, "recovery_code": recovery[0]})), &[]).await.status, StatusCode::NO_CONTENT);
    let tok = call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "correct horse battery"})), &[]).await.body["token"].as_str().unwrap().to_string();
    assert_eq!(call(&app, "POST", "/api/login/totp", None, Some(json!({"token": tok, "recovery_code": recovery[0]})), &[]).await.status, StatusCode::UNAUTHORIZED);

    // lockout after 5 failures from one address (the TOTP failures above counted too)
    *st.limiter.lock().unwrap() = auth::Limiter::default();
    for _ in 0..auth::PER_IP_FAILURES {
        assert_eq!(call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "nope"})), &[]).await.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "correct horse battery"})), &[]).await.status, StatusCode::TOO_MANY_REQUESTS);
    let kinds: Vec<String> = db::events(&st.pool, Some(uid), None, 100).await.unwrap().into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&"totp_enabled".into()) && kinds.contains(&"recovery_code_used".into()) && kinds.contains(&"sign_in_failed".into()));
}

#[tokio::test]
async fn passkey_sign_in_without_username() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "alice", "correct horse battery", false, &[]).await;
    let c = password_login(&app, "alice", "correct horse battery").await;
    let uuid = db::user_by_id(&st.pool, uid).await.unwrap().unwrap().uuid;
    let mut a = Authenticator::new([4; 32], vec![5; 32], auth::uuid_bytes(&uuid).unwrap().to_vec());
    let opts = call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({})), &[]).await.body;
    let reg: Value = serde_json::from_slice(&a.register(&opts.to_string(), "account.example.com", ORIGIN)).unwrap();
    let r = call(&app, "POST", "/api/me/passkeys/finish", Some(&c), Some(json!({"response": reg, "name": "iPhone"})), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let opts = call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[]).await.body;
    let resp: Value = serde_json::from_slice(&a.assert(&opts.to_string(), "account.example.com", ORIGIN, true)).unwrap();
    let r = call(&app, "POST", "/api/login/passkey/finish", None, Some(json!({"response": resp.clone()})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let pc = format!("__Host-kutup_accounts={}", r.cookie("__Host-kutup_accounts").unwrap());
    assert_eq!(call(&app, "GET", "/api/me", Some(&pc), None, &[]).await.body["session_method"], "passkey");
    // the same answer again: its ceremony is gone
    assert_eq!(call(&app, "POST", "/api/login/passkey/finish", None, Some(json!({"response": resp})), &[]).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_code_flow_with_pkce() {
    let (app, st) = setup().await;
    add_user(&st, "alice", "correct horse battery", false, &["family"]).await;
    let redirect = "https://books.example.com/auth/kutup/callback";
    let authz = format!("/oauth2/authorize?client_id=books&redirect_uri={}&response_type=code&scope=openid%20profile%20email&state=xyz&nonce=n1", urlencode(redirect));

    // not signed in → our login page, coming back here
    let r = call(&app, "GET", &authz, None, None, &[]).await;
    assert!(r.location().starts_with("/login?next=%2Foauth2%2Fauthorize"));
    // unknown redirect URI → error page, never a redirect
    let bad = call(&app, "GET", "/oauth2/authorize?client_id=books&redirect_uri=https%3A%2F%2Fevil.com%2F&response_type=code&scope=openid", None, None, &[]).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let c = password_login(&app, "alice", "correct horse battery").await;
    let r = call(&app, "GET", &authz, Some(&c), None, &[]).await;
    let loc = r.location();
    assert!(loc.starts_with(redirect));
    assert_eq!(query_param(&loc, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(&loc, "iss").as_deref(), Some(ORIGIN));
    let code = query_param(&loc, "code").unwrap();

    let form = |code: &str, secret: &str| json!(format!("grant_type=authorization_code&code={code}&redirect_uri={}&client_id=books&client_secret={secret}", urlencode(redirect)));
    assert_eq!(call(&app, "POST", "/oauth2/token", None, Some(form(&code, "wrong")), &[]).await.status, StatusCode::UNAUTHORIZED);
    // a wrong secret did not burn the code? it did not reach the code at all
    let r = call(&app, "POST", "/oauth2/token", None, Some(form(&code, "books-secret")), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let recorded: Vec<String> = sqlx::query_scalar("SELECT client_id FROM app_accounts").fetch_all(&st.pool).await.unwrap();
    assert_eq!(recorded, ["books"], "the code exchange records who uses the client");
    let id_token = r.body["id_token"].as_str().unwrap();
    let claims = st.keys.verify_own_jwt(id_token).unwrap();
    assert_eq!(claims["aud"], "books");
    assert_eq!(claims["iss"], ORIGIN);
    assert_eq!(claims["nonce"], "n1");
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["groups"], json!(["family"]));
    assert_eq!(claims["amr"], json!(["pwd"]));
    // userinfo with the access token
    let at = r.body["access_token"].as_str().unwrap();
    let ui = call(&app, "GET", "/oauth2/userinfo", None, None, &[("authorization", &format!("Bearer {at}"))]).await;
    assert_eq!(ui.body["sub"], claims["sub"]);
    // single use
    assert_eq!(call(&app, "POST", "/oauth2/token", None, Some(form(&code, "books-secret")), &[]).await.status, StatusCode::BAD_REQUEST);
    // discovery + jwks
    let d = call(&app, "GET", "/.well-known/openid-configuration", None, None, &[]).await;
    assert_eq!(d.body["issuer"], ORIGIN);
    assert_eq!(call(&app, "GET", "/oauth2/jwks", None, None, &[]).await.body["keys"][0]["alg"], "ES256");

    // public client: PKCE required, group-restricted
    let spa = "https://spa.example.com/cb";
    let no_pkce = call(&app, "GET", &format!("/oauth2/authorize?client_id=spa&redirect_uri={}&response_type=code&scope=openid", urlencode(spa)), Some(&c), None, &[]).await;
    assert_eq!(query_param(&no_pkce.location(), "error").as_deref(), Some("invalid_request"));
    let verifier = "a".repeat(50);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let r = call(&app, "GET", &format!("/oauth2/authorize?client_id=spa&redirect_uri={}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256", urlencode(spa)), Some(&c), None, &[]).await;
    let code = query_param(&r.location(), "code").unwrap();
    let f = |v: &str| json!(format!("grant_type=authorization_code&code={code}&redirect_uri={}&client_id=spa&code_verifier={v}", urlencode(spa)));
    assert_eq!(call(&app, "POST", "/oauth2/token", None, Some(f(&"b".repeat(50))), &[]).await.status, StatusCode::BAD_REQUEST);

    // sign-out through the provider (with the ID token as proof) ends the session and returns to the registered URI
    let out = call(&app, "GET", &format!("/oauth2/logout?id_token_hint={id_token}&post_logout_redirect_uri={}&state=s1", urlencode("https://books.example.com/")), Some(&c), None, &[]).await;
    assert_eq!(out.location(), "https://books.example.com/?state=s1");
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn gate_flow_and_session_tree() {
    let (app, st) = setup().await;
    add_user(&st, "media", "correct horse battery", false, &["media"]).await;
    add_user(&st, "kid", "correct horse battery", false, &["family"]).await;
    let fwd = |cookie: &'static str| -> Vec<(&'static str, &'static str)> {
        vec![("x-forwarded-host", "media.example.com"), ("x-forwarded-uri", "/calendar?x=1"), ("x-forwarded-method", "GET"), ("x-forwarded-proto", "https"), ("accept", "text/html"), ("cookie", cookie)]
    };
    // no cookie → to the account app, with a state cookie left on the gated host
    let r = call(&app, "GET", "/gate/check", None, None, &fwd("")).await;
    let start = r.location();
    assert!(start.starts_with("https://account.example.com/gate/start?rd=https%3A%2F%2Fmedia"));
    let state = format!("__Host-kutup_gate_state={}", r.cookie("__Host-kutup_gate_state").unwrap());
    assert_eq!(query_param(&start, "state").unwrap(), auth::hash_token(state.split_once('=').unwrap().1));
    let start_path = start.trim_start_matches(ORIGIN).to_string();
    // a browser that already has a state keeps it (several tabs share one)
    let again = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("accept", "text/html"), ("cookie", &state)]).await;
    assert_eq!(again.cookie("__Host-kutup_gate_state"), r.cookie("__Host-kutup_gate_state"));
    // API clients get 401
    let api = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("accept", "application/json")]).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);

    // not in the group → denied page
    let kid = password_login(&app, "kid", "correct horse battery").await;
    assert!(call(&app, "GET", &start_path, Some(&kid), None, &[]).await.location().starts_with("/denied"));

    let c = password_login(&app, "media", "correct horse battery").await;
    let on_host = [("x-forwarded-host", "media.example.com"), ("cookie", state.as_str())];
    let new_code = || async { call(&app, "GET", &start_path, Some(&c), None, &[]).await.location().trim_start_matches("https://media.example.com").to_string() };
    let cb_path = new_code().await;
    assert!(cb_path.starts_with("/.kutup-gate/callback?code="));
    // the code only works on its own host
    let wrong = call(&app, "GET", &cb_path, Some(&state), None, &[("x-forwarded-host", "account.example.com")]).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    // … and only in the browser that started the flow (a link sent to someone else is useless)
    let no_state = call(&app, "GET", &new_code().await, None, None, &[("x-forwarded-host", "media.example.com")]).await;
    assert_eq!((no_state.status, no_state.cookie("__Host-kutup_gate")), (StatusCode::BAD_REQUEST, None));
    let other_state = format!("__Host-kutup_gate_state={}", auth::new_token());
    let other = call(&app, "GET", &new_code().await, None, None, &[("x-forwarded-host", "media.example.com"), ("cookie", &other_state)]).await;
    assert_eq!((other.status, other.cookie("__Host-kutup_gate")), (StatusCode::BAD_REQUEST, None));
    // a flow without a state is not started at all
    let stateless = call(&app, "GET", "/gate/start?rd=https%3A%2F%2Fmedia.example.com%2F", Some(&c), None, &[]).await;
    assert_eq!(stateless.status, StatusCode::BAD_REQUEST);
    // the return path cannot be turned into another site
    for evil in ["%2F%09%2Fevil.example", "%2F%2Fevil.example", "%2F%5Cevil.example", "https%3A%2F%2Fevil.example"] {
        let cb = new_code().await;
        let cb = format!("{}&rd={evil}", cb.split("&rd=").next().unwrap());
        assert_eq!(call(&app, "GET", &cb, None, None, &on_host).await.location(), "/", "{evil}");
    }
    let r = call(&app, "GET", &new_code().await, None, None, &on_host).await;
    assert_eq!(r.location(), "/calendar?x=1");
    let gate_cookie: &'static str = Box::leak(format!("__Host-kutup_gate={}", r.cookie("__Host-kutup_gate").unwrap()).into_boxed_str());
    let ok = call(&app, "GET", "/gate/check", None, None, &fwd(gate_cookie)).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.headers.get("remote-user").unwrap(), "media");
    assert_eq!(ok.headers.get("remote-groups").unwrap(), "media");
    assert_eq!(ok.headers.get("remote-email").unwrap(), "media@example.com");
    // the same cookie is not valid for another gated host name
    let other = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "account.example.com"), ("cookie", gate_cookie)]).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);

    // signing out of the account ends the gate session too
    assert_eq!(call(&app, "POST", "/api/logout", Some(&c), Some(json!({})), &[]).await.status, StatusCode::NO_CONTENT);
    assert_ne!(call(&app, "GET", "/gate/check", None, None, &fwd(gate_cookie)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn admin_guards() {
    let (app, st) = setup().await;
    let admin = add_user(&st, "root", "correct horse battery", true, &[]).await;
    let c = password_login(&app, "root", "correct horse battery").await;
    let r = call(&app, "POST", "/api/admin/users", Some(&c), Some(json!({"username": "kid", "password": "another long pass", "groups": ["Family", "family"]})), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let users = call(&app, "GET", "/api/admin/users", Some(&c), None, &[]).await.body;
    assert_eq!(users[0]["groups"], json!(["family"]));
    // the last admin cannot be demoted or deleted
    assert_eq!(call(&app, "PATCH", &format!("/api/admin/users/{admin}"), Some(&c), Some(json!({"is_admin": false})), &[]).await.status, StatusCode::BAD_REQUEST);
    // non-admins are refused
    let k = password_login(&app, "kid", "another long pass").await;
    assert_eq!(call(&app, "GET", "/api/admin/users", Some(&k), None, &[]).await.status, StatusCode::FORBIDDEN);
    let apps = call(&app, "GET", "/api/me", Some(&k), None, &[]).await.body["apps"].clone();
    let ids: Vec<&str> = apps.as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["kutup:account", "books"], "media needs the media group");
    let _ = totp::new_secret();
}

// --- security review regressions ---

const PW: &str = "correct horse battery";

/// Turns TOTP on for a signed-in user; returns a code generator (offset in seconds).
async fn enable_totp(app: &Router, st: &AppState, uid: i64, cookie: &str) -> impl Fn(u64) -> String + use<> {
    call(app, "POST", "/api/me/totp/start", Some(cookie), Some(json!({})), &[]).await;
    let secret = st.keys.open(&db::get_totp(&st.pool, uid).await.unwrap().unwrap().secret).unwrap();
    let code = move |offset: u64| totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret.clone()).generate(now() as u64 + offset);
    let r = call(app, "POST", "/api/me/totp/confirm", Some(cookie), Some(json!({"code": code(0)})), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    code
}

async fn second_step_token(app: &Router, user: &str) -> String {
    let r = call(app, "POST", "/api/login", None, Some(json!({"username": user, "password": PW})), &[]).await;
    assert_eq!(r.body["second_factor"], "totp", "{:?}", r.body);
    r.body["token"].as_str().unwrap().to_string()
}

async fn age_sessions(st: &AppState, secs: i64) {
    sqlx::query("UPDATE sessions SET created_at = created_at - ?").bind(secs).execute(&st.pool).await.unwrap();
}

/// A1: second-step guesses are bounded per account, not per token.
#[tokio::test]
async fn second_factor_guesses_are_bounded_across_tokens() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "alice", PW, false, &[]).await;
    let c = password_login(&app, "alice", PW).await;
    let code = enable_totp(&app, &st, uid, &c).await;

    // a new passphrase sign-in replaces the pending one: the old token is dead
    let first = second_step_token(&app, "alice").await;
    let second = second_step_token(&app, "alice").await;
    assert_eq!(st.pending.lock().unwrap().len(), 1);
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": first, "code": code(30)})), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "replaced token");

    // wrong guesses with a fresh token each time, from a different address each time
    let mut token = second;
    for i in 0..auth::SECOND_FACTOR_FAILURES {
        let client = format!("198.51.100.{i}");
        let body = if i % 2 == 0 { json!({"token": token, "code": "000000"}) } else { json!({"token": token, "recovery_code": "aaaa-bbbb-cccc"}) };
        let r = call(&app, "POST", "/api/login/totp", None, Some(body), &[("@client", &client)]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "guess {i}");
        token = second_step_token(&app, "alice").await;
    }
    // the account's second step is now closed for everyone, even with the right code
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": token, "code": code(30)})), &[("@client", "203.0.113.50")]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // … until the window has passed
    *st.limiter.lock().unwrap() = auth::Limiter::default();
    let token = second_step_token(&app, "alice").await;
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": token, "code": code(30)})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(st.pending.lock().unwrap().is_empty());
}

/// A2: an address a user types into their own profile is never passed on as verified.
#[tokio::test]
async fn self_set_email_is_not_verified() {
    let (app, st) = setup().await;
    let root = add_user(&st, "root", PW, true, &[]).await;
    let mallory = add_user(&st, "mallory", PW, false, &["media"]).await;
    let c = password_login(&app, "mallory", PW).await;
    let me = |c: String| { let app = app.clone(); async move { call(&app, "GET", "/api/me", Some(&c), None, &[]).await.body } };
    assert_eq!(me(c.clone()).await["email_verified"], true, "set by an admin");

    // somebody else's address, in any letter case: refused
    for taken in ["root@example.com", "ROOT@Example.COM"] {
        let r = call(&app, "PATCH", "/api/me", Some(&c), Some(json!({"email": taken})), &[]).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{taken}");
    }
    // saving the profile without touching the address keeps the admin's mark
    assert_eq!(call(&app, "PATCH", "/api/me", Some(&c), Some(json!({"display_name": "M", "email": "mallory@example.com"})), &[]).await.status, StatusCode::NO_CONTENT);
    assert_eq!(me(c.clone()).await["email_verified"], true);
    // a new one is accepted, as unverified
    assert_eq!(call(&app, "PATCH", "/api/me", Some(&c), Some(json!({"email": "ceo@example.org"})), &[]).await.status, StatusCode::NO_CONTENT);
    let m = me(c.clone()).await;
    assert_eq!((m["email"].as_str(), m["email_verified"].as_bool()), (Some("ceo@example.org"), Some(false)));

    // OIDC: the claim says so, in the ID token and at userinfo
    let redirect = "https://books.example.com/auth/kutup/callback";
    let authz = format!("/oauth2/authorize?client_id=books&redirect_uri={}&response_type=code&scope=openid%20email", urlencode(redirect));
    let code = query_param(&call(&app, "GET", &authz, Some(&c), None, &[]).await.location(), "code").unwrap();
    let form = json!(format!("grant_type=authorization_code&code={code}&redirect_uri={}&client_id=books&client_secret=books-secret", urlencode(redirect)));
    let tok = call(&app, "POST", "/oauth2/token", None, Some(form), &[]).await;
    let claims = st.keys.verify_own_jwt(tok.body["id_token"].as_str().unwrap()).unwrap();
    assert_eq!((claims["email"].as_str(), claims["email_verified"].as_bool()), (Some("ceo@example.org"), Some(false)));
    let ui = call(&app, "GET", "/oauth2/userinfo", None, None, &[("authorization", &format!("Bearer {}", tok.body["access_token"].as_str().unwrap()))]).await;
    assert_eq!(ui.body["email_verified"], false);

    // gate: Remote-Email is there but empty
    let gate_cookie = gate_sign_in(&app, &c).await;
    let ok = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("cookie", &gate_cookie)]).await;
    assert_eq!((ok.status, ok.headers.get("remote-email").unwrap().to_str().unwrap()), (StatusCode::OK, ""));

    // an admin saving the address confirms it
    let admin = password_login(&app, "root", PW).await;
    assert_eq!(call(&app, "PATCH", &format!("/api/admin/users/{mallory}"), Some(&admin), Some(json!({"email": "ceo@example.org"})), &[]).await.status, StatusCode::NO_CONTENT);
    let ok = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("cookie", &gate_cookie)]).await;
    assert_eq!(ok.headers.get("remote-email").unwrap(), "ceo@example.org");
    // … and an admin cannot give one address to two accounts either
    assert_eq!(call(&app, "PATCH", &format!("/api/admin/users/{root}"), Some(&admin), Some(json!({"email": "CEO@example.org"})), &[]).await.status, StatusCode::CONFLICT);
    let r = call(&app, "POST", "/api/admin/users", Some(&admin), Some(json!({"username": "eve", "email": "ceo@example.org"})), &[]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

/// Runs the gate flow for media.example.com with an account session; returns the gate cookie.
async fn gate_sign_in(app: &Router, account_cookie: &str) -> String {
    let r = call(app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("accept", "text/html")]).await;
    let state = format!("__Host-kutup_gate_state={}", r.cookie("__Host-kutup_gate_state").unwrap());
    let to_host = call(app, "GET", r.location().trim_start_matches(ORIGIN), Some(account_cookie), None, &[]).await.location();
    let r = call(app, "GET", to_host.trim_start_matches("https://media.example.com"), None, None, &[("x-forwarded-host", "media.example.com"), ("cookie", &state)]).await;
    format!("__Host-kutup_gate={}", r.cookie("__Host-kutup_gate").unwrap())
}

/// A3: every identity header is on every allowed answer, whatever the profile holds.
#[tokio::test]
async fn gate_identity_headers_are_complete() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "cagri", PW, false, &["media"]).await;
    let c = password_login(&app, "cagri", PW).await;
    // control characters never get into a profile
    for bad in [json!({"display_name": "a\r\nRemote-User: root"}), json!({"display_name": "tab\there"}), json!({"email": "a@b\u{7f}.example"}), json!({"email": "ü@example.com"}), json!({"email": "@example.com"})] {
        assert_eq!(call(&app, "PATCH", "/api/me", Some(&c), Some(bad.clone()), &[]).await.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(call(&app, "PATCH", "/api/me", Some(&c), Some(json!({"display_name": "Çağrı", "email": ""})), &[]).await.status, StatusCode::NO_CONTENT);
    let gate_cookie = gate_sign_in(&app, &c).await;
    // the client tries to bring its own identity along
    let spoof = [("x-forwarded-host", "media.example.com"), ("cookie", gate_cookie.as_str()), ("remote-user", "root"), ("remote-email", "root@example.com"), ("remote-name", "Root")];
    let ok = call(&app, "GET", "/gate/check", None, None, &spoof).await;
    assert_eq!(ok.status, StatusCode::OK);
    let h = |k: &str| ok.headers.get(k).unwrap_or_else(|| panic!("{k} missing")).to_str().unwrap().to_string();
    assert_eq!(h("remote-user"), "cagri");
    assert_eq!(h("remote-name"), "cagri", "printable ASCII stand-in for a name that is not");
    assert_eq!(h("remote-name-encoded"), "%C3%87a%C4%9Fr%C4%B1");
    assert_eq!(h("remote-email"), "", "present though there is no address");
    assert_eq!(h("remote-groups"), "media");
    let _ = uid;
}

/// A5: no work and no log rows for impossible usernames; limits hold under parallel requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_in_cannot_be_used_to_exhaust_the_server() {
    let (app, st) = setup().await;
    add_user(&st, "alice", PW, false, &[]).await;
    let events = || async { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_events").fetch_one(&st.pool).await.unwrap() };

    // names no account can have: answered at once, nothing stored, nothing counted
    let long = "a".repeat(5000);
    for name in [long.as_str(), "", "no spaces", "naïve", "a/b"] {
        let r = call(&app, "POST", "/api/login", None, Some(json!({"username": name, "password": "x"})), &[]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{name:?}");
    }
    let r = call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "x".repeat(2000)})), &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!((events().await, st.limiter.lock().unwrap().len()), (0, 0));

    // 20 wrong guesses at the same moment: exactly the limit gets as far as the passphrase check
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let app = app.clone();
        set.spawn(async move { call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": "wrong"})), &[]).await.status });
    }
    let statuses = set.join_all().await;
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count(), auth::PER_IP_FAILURES);
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 20 - auth::PER_IP_FAILURES);
    assert_eq!(events().await, auth::PER_IP_FAILURES as i64);

    // one address, many usernames: its own limit, and nothing more is stored once it is reached
    for i in 0..auth::PER_ADDRESS_FAILURES - auth::PER_IP_FAILURES {
        let r = call(&app, "POST", "/api/login", None, Some(json!({"username": format!("user{i}"), "password": "wrong"})), &[]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{i}");
    }
    let (rows, keys) = (events().await, st.limiter.lock().unwrap().len());
    for i in 0..10 {
        let r = call(&app, "POST", "/api/login", None, Some(json!({"username": format!("other{i}"), "password": "wrong"})), &[]).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!((events().await, st.limiter.lock().unwrap().len()), (rows, keys));
    // another address is not affected, and X-Forwarded-For from a peer that is not the proxy is ignored
    let direct = [("@peer", "203.0.113.7"), ("x-forwarded-for", "192.0.2.99")];
    assert_eq!(call(&app, "POST", "/api/login", None, Some(json!({"username": "bob", "password": "wrong"})), &direct).await.status, StatusCode::UNAUTHORIZED);
    let ip: Option<String> = sqlx::query_scalar("SELECT ip FROM security_events ORDER BY id DESC LIMIT 1").fetch_one(&st.pool).await.unwrap();
    assert_eq!(ip.as_deref(), Some("203.0.113.7"));
}

/// A5: Argon2 runs are rationed, and passkey ceremonies cannot pile up.
#[tokio::test]
async fn hashing_slots_and_ceremonies_are_bounded() {
    let (_, mut st) = setup().await;
    st.hash_wait = std::time::Duration::from_millis(50);
    let app = api::router(st.clone());
    add_user(&st, "alice", PW, false, &[]).await;
    assert_eq!(st.hashing.available_permits(), 4);
    // all slots taken: the request is turned away instead of starting another 64 MiB hash
    let all = st.hashing.clone().acquire_many_owned(4).await.unwrap();
    let r = call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": PW})), &[]).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(st.limiter.lock().unwrap().len(), 0, "not counted as a failed sign-in");
    drop(all);
    password_login(&app, "alice", PW).await;
    assert_eq!(st.hashing.available_permits(), 4);

    // each address may only have so many passkey sign-ins in progress
    for i in 0..auth::CEREMONIES_PER_ADDRESS {
        assert_eq!(call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[]).await.status, StatusCode::OK, "{i}");
    }
    assert_eq!(call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[]).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(st.ceremonies.lock().unwrap().len(), auth::CEREMONIES_PER_ADDRESS);
    // … and the whole table has a ceiling whatever the number of addresses
    {
        let mut c = st.ceremonies.lock().unwrap();
        for i in 0..api::MAX_CEREMONIES as u32 {
            c.insert(i.to_be_bytes().to_vec(), api::Ceremony { kind: api::CeremonyKind::Login, state: vec![], expires: now() + 100 + i64::from(i) });
        }
    }
    assert_eq!(call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[("@client", "198.51.100.77")]).await.status, StatusCode::OK);
    assert_eq!(st.ceremonies.lock().unwrap().len(), api::MAX_CEREMONIES);
}

/// A6: a link cannot sign anyone out.
#[tokio::test]
async fn provider_sign_out_needs_proof_or_confirmation() {
    let (app, st) = setup().await;
    let alice = add_user(&st, "alice", PW, false, &[]).await;
    let bob = add_user(&st, "bob", PW, false, &[]).await;
    let c = password_login(&app, "alice", PW).await;
    let signed_in = |c: String| { let app = app.clone(); async move { call(&app, "GET", "/api/me", Some(&c), None, &[]).await.status == StatusCode::OK } };
    let back = urlencode("https://books.example.com/");
    let hint = |uid: i64| { let st = st.clone(); async move {
        let uuid = db::user_by_id(&st.pool, uid).await.unwrap().unwrap().uuid;
        st.keys.sign_jwt(&json!({"iss": ORIGIN, "sub": uuid, "aud": "books"}))
    } };

    // no hint, a forged hint, a hint for somebody else: a page that asks; nobody is signed out
    let forged = format!("{}x", hint(alice).await);
    for q in [format!("client_id=books&post_logout_redirect_uri={back}"), String::new(), format!("id_token_hint={forged}"), format!("id_token_hint={}", hint(bob).await)] {
        let r = call(&app, "GET", &format!("/oauth2/logout?{q}"), Some(&c), None, &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{q}");
        let page = r.body.as_str().unwrap();
        assert!(page.contains("<form method=\"post\" action=\"/oauth2/logout\">") && r.cookie("__Host-kutup_accounts").is_none());
        assert!(signed_in(c.clone()).await, "{q}");
    }
    // what the page carries along is escaped
    let r = call(&app, "GET", "/oauth2/logout?state=%22%3E%3Cscript%3E", Some(&c), None, &[]).await;
    assert!(r.body.as_str().unwrap().contains("value=\"&quot;&gt;&lt;script&gt;\""));
    // the form only works from our own origin
    let form = json!(format!("client_id=books&post_logout_redirect_uri={back}&state=s"));
    let foreign = call(&app, "POST", "/oauth2/logout", Some(&c), Some(form.clone()), &[("@origin", "https://evil.example")]).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    assert!(signed_in(c.clone()).await);
    let r = call(&app, "POST", "/oauth2/logout", Some(&c), Some(form), &[]).await;
    assert_eq!(r.location(), "https://books.example.com/?state=s");
    assert!(!signed_in(c.clone()).await);

    // with the user's own ID token: at once; an unregistered return address is not followed
    let c = password_login(&app, "alice", PW).await;
    let r = call(&app, "GET", &format!("/oauth2/logout?id_token_hint={}&post_logout_redirect_uri={}", hint(alice).await, urlencode("https://evil.example/")), Some(&c), None, &[]).await;
    assert_eq!(r.location(), "/login?signed_out=1");
    assert!(!signed_in(c).await);
    // nobody signed in: nothing to ask
    let r = call(&app, "GET", &format!("/oauth2/logout?client_id=books&post_logout_redirect_uri={back}"), None, None, &[]).await;
    assert_eq!(r.location(), "https://books.example.com/");
}

/// A7: forwarded headers count only when the reverse proxy sends them.
#[tokio::test]
async fn forwarded_headers_only_from_trusted_proxies() {
    let (app, st) = setup().await;
    add_user(&st, "media", PW, false, &["media"]).await;
    let gate_cookie = gate_sign_in(&app, &password_login(&app, "media", PW).await).await;
    let fwd = [("x-forwarded-host", "media.example.com"), ("cookie", gate_cookie.as_str())];
    assert_eq!(call(&app, "GET", "/gate/check", None, None, &fwd).await.status, StatusCode::OK);
    // the same request straight from somewhere else: X-Forwarded-Host is dropped, Host decides
    let direct = [("@peer", "203.0.113.7"), ("host", "account.example.com"), ("x-forwarded-host", "media.example.com"), ("cookie", gate_cookie.as_str())];
    assert_eq!(call(&app, "GET", "/gate/check", None, None, &direct).await.status, StatusCode::FORBIDDEN);
}

/// A7: new ways to sign in need a recent sign-in or the passphrase; password resets end sessions.
#[tokio::test]
async fn changing_credentials_needs_recent_authentication() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "alice", PW, true, &[]).await;
    let c = password_login(&app, "alice", PW).await;
    // just signed in: fine
    assert_eq!(call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({})), &[]).await.status, StatusCode::OK);
    // a session that has been open for a while (left unlocked, or stolen) is not enough
    age_sessions(&st, auth::RECENT_AUTH_SECS + 5).await;
    let r = call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({})), &[]).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("confirm it is you")));
    assert_eq!(call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({"password": "not the passphrase"})), &[]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({"password": PW})), &[]).await.status, StatusCode::OK);
    // an account without a passphrase: setting the first one needs a fresh sign-in
    sqlx::query("UPDATE users SET password_hash = NULL WHERE id = ?").bind(uid).execute(&st.pool).await.unwrap();
    let r = call(&app, "POST", "/api/me/password", Some(&c), Some(json!({"current": null, "new": "a brand new passphrase"})), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", "/api/me/passkeys/start", Some(&c), Some(json!({"password": PW})), &[]).await.status, StatusCode::FORBIDDEN);
    age_sessions(&st, -(auth::RECENT_AUTH_SECS + 5)).await;
    let r = call(&app, "POST", "/api/me/password", Some(&c), Some(json!({"current": null, "new": "a brand new passphrase"})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    // an admin resetting their own passphrase signs their other devices out, and keeps this one
    let other = password_login(&app, "alice", "a brand new passphrase").await;
    let r = call(&app, "POST", &format!("/api/admin/users/{uid}/password"), Some(&c), Some(json!({"password": "yet another passphrase"})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.status, StatusCode::OK);
    assert_eq!(call(&app, "GET", "/api/me", Some(&other), None, &[]).await.status, StatusCode::UNAUTHORIZED);
    // signing in again in the same browser replaces its session instead of leaving one behind
    let r = call(&app, "POST", "/api/login", Some(&c), Some(json!({"username": "alice", "password": "yet another passphrase"})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.status, StatusCode::UNAUTHORIZED);
}

/// A7: a code used twice takes back what it gave; `prompt=login` and `max_age` are honoured.
#[tokio::test]
async fn oidc_code_reuse_and_reauthentication() {
    let (app, st) = setup().await;
    let uid = add_user(&st, "alice", PW, false, &[]).await;
    let c = password_login(&app, "alice", PW).await;
    let redirect = "https://books.example.com/auth/kutup/callback";
    let authz = format!("/oauth2/authorize?client_id=books&redirect_uri={}&response_type=code&scope=openid&state=xyz", urlencode(redirect));
    let code = query_param(&call(&app, "GET", &authz, Some(&c), None, &[]).await.location(), "code").unwrap();
    let form = json!(format!("grant_type=authorization_code&code={code}&redirect_uri={}&client_id=books&client_secret=books-secret", urlencode(redirect)));
    let tok = call(&app, "POST", "/oauth2/token", None, Some(form.clone()), &[]).await;
    let bearer = format!("Bearer {}", tok.body["access_token"].as_str().unwrap());
    assert_eq!(call(&app, "GET", "/oauth2/userinfo", None, None, &[("authorization", &bearer)]).await.status, StatusCode::OK);
    assert_eq!(call(&app, "POST", "/oauth2/token", None, Some(form), &[]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "GET", "/oauth2/userinfo", None, None, &[("authorization", &bearer)]).await.status, StatusCode::UNAUTHORIZED, "revoked");
    assert!(db::events(&st.pool, Some(uid), None, 10).await.unwrap().iter().any(|e| e.kind == "code_reused"));

    // prompt=login: to the sign-in page even though there is a session, and back with the time to beat
    let r = call(&app, "GET", &format!("{authz}&prompt=login"), Some(&c), None, &[]).await;
    let to_login = r.location();
    assert!(to_login.starts_with("/login?reauth=1&next="));
    let next = percent_encoding::percent_decode_str(to_login.split_once("next=").unwrap().1).decode_utf8().unwrap().to_string();
    assert!(next.starts_with("/oauth2/authorize?") && !next.contains("prompt=") && next.contains("state=xyz"));
    let after: i64 = query_param(&format!("{ORIGIN}{next}"), "login_after").unwrap().parse().unwrap();
    // the old session does not satisfy it …
    age_sessions(&st, 100).await;
    assert!(call(&app, "GET", &next, Some(&c), None, &[]).await.location().starts_with("/login?reauth=1"));
    // … a new sign-in does
    let fresh = password_login(&app, "alice", PW).await;
    assert!(call(&app, "GET", &next, Some(&fresh), None, &[]).await.location().starts_with(redirect));
    assert!(after <= now());

    // max_age: an older sign-in has to be repeated; prompt=none cannot, so it is an error
    age_sessions(&st, 500).await;
    assert!(call(&app, "GET", &format!("{authz}&max_age=3600"), Some(&fresh), None, &[]).await.location().starts_with(redirect));
    assert!(call(&app, "GET", &format!("{authz}&max_age=60"), Some(&fresh), None, &[]).await.location().starts_with("/login?reauth=1&next=%2Foauth2%2Fauthorize"));
    let r = call(&app, "GET", &format!("{authz}&max_age=60&prompt=none"), Some(&fresh), None, &[]).await;
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("login_required"));
    for bad in ["max_age=soon", "max_age=-1", "prompt=none%20login"] {
        let r = call(&app, "GET", &format!("{authz}&{bad}"), Some(&fresh), None, &[]).await;
        assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"), "{bad}");
    }
}

fn urlencode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[tokio::test]
async fn apps_endpoint() {
    let (app, st) = setup().await;
    let alice = add_user(&st, "alice", "correct horse battery", false, &["media"]).await;
    let carol = add_user(&st, "carol", "correct horse battery", false, &[]).await;
    let dave = add_user(&st, "dave", "correct horse battery", false, &[]).await;
    let subject = async |id| db::user_by_id(&st.pool, id).await.unwrap().unwrap().uuid;
    let (alice_sub, carol_sub, dave_sub) = (subject(alice).await, subject(carol).await, subject(dave).await);
    let ask = async |body: String| call(&app, "POST", "/oauth2/apps", None, Some(Value::String(body)), &[]).await;
    let of = async |sub: &str| ask(format!("client_id=books&client_secret=books-secret&sub={sub}")).await;
    let ids = |r: &Res| -> Vec<String> { r.body["apps"].as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap().to_string()).collect() };

    let discovery = call(&app, "GET", "/.well-known/openid-configuration", None, None, &[]).await.body;
    assert_eq!(discovery["kutup_apps_endpoint"], format!("{ORIGIN}/oauth2/apps"));

    // an account that never signed in to the asking client looks like one that does not exist
    let nobody = of("no-such-subject").await;
    assert_eq!((nobody.status, &nobody.body), (StatusCode::OK, &json!({ "apps": [] })));
    assert_eq!(of(&alice_sub).await.body, nobody.body);

    for id in [alice, carol] {
        db::record_app_sign_in(&st.pool, "books", id, now()).await.unwrap();
        db::record_app_sign_in(&st.pool, "books", id, now()).await.unwrap(); // every sign-in does
    }
    let r = of(&alice_sub).await;
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    // "spa" has no url and is not listed
    assert_eq!(ids(&r), ["kutup:account", "books", "gate:media.example.com"]);
    assert_eq!(ids(&of(&carol_sub).await), ["kutup:account", "books"], "the gate is for the group media");
    assert!(!r.body.to_string().contains("alice"), "nothing about the person");
    assert_eq!(of(&dave_sub).await.body, nobody.body);

    // the provider's own page shows the same list
    let cookie = password_login(&app, "alice", "correct horse battery").await;
    assert_eq!(call(&app, "GET", "/api/me", Some(&cookie), None, &[]).await.body["apps"], r.body["apps"]);

    for refused in ["client_id=books", "client_id=books&client_secret=wrong", "client_id=spa", "client_id=ghost&client_secret=x", ""] {
        assert_eq!(ask(format!("{refused}&sub={alice_sub}")).await.status, StatusCode::UNAUTHORIZED, "{refused}");
    }
    assert_eq!(ask("client_id=books&client_secret=books-secret".into()).await.status, StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE users SET groups = '[]' WHERE id = ?").bind(alice).execute(&st.pool).await.unwrap();
    assert_eq!(ids(&of(&alice_sub).await), ["kutup:account", "books"], "a group change shows at once");
    sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?").bind(alice).execute(&st.pool).await.unwrap();
    assert_eq!(of(&alice_sub).await.body, nobody.body);

    // the asking client's own groups hold as well
    let mut cfg = config::test_config();
    cfg.clients[0].allowed_groups = vec!["media".into()];
    let mut restricted = st.clone();
    restricted.cfg = Arc::new(cfg);
    let body = Some(Value::String(format!("client_id=books&client_secret=books-secret&sub={carol_sub}")));
    assert_eq!(call(&api::router(restricted), "POST", "/oauth2/apps", None, body, &[]).await.body, nobody.body);
}

#[tokio::test]
async fn directory_endpoint() {
    let (app, st) = setup().await;
    let alice = add_user(&st, "alice", "correct horse battery", false, &["media"]).await;
    let carol = add_user(&st, "carol", "correct horse battery", false, &["family"]).await;
    add_user(&st, "root", "correct horse battery", true, &[]).await;
    let ask = async |router: &Router, body: &str| call(router, "POST", "/oauth2/directory", None, Some(Value::String(body.into())), &[]).await;
    let creds = "client_id=books&client_secret=books-secret";

    let discovery = call(&app, "GET", "/.well-known/openid-configuration", None, None, &[]).await.body;
    assert_eq!(discovery["kutup_directory_endpoint"], format!("{ORIGIN}/oauth2/directory"));

    // off unless the client's config allows it
    assert_eq!(ask(&app, creds).await.status, StatusCode::FORBIDDEN);
    for refused in ["client_id=books", "client_id=books&client_secret=wrong", "client_id=spa", ""] {
        assert_eq!(ask(&app, refused).await.status, StatusCode::UNAUTHORIZED, "{refused}");
    }

    let with = |change: fn(&mut config::Config)| {
        let mut cfg = config::test_config();
        cfg.clients[0].directory = true;
        change(&mut cfg);
        let mut st = st.clone();
        st.cfg = Arc::new(cfg);
        api::router(st)
    };
    let open = with(|_| {});
    let r = ask(&open, creds).await;
    assert_eq!((r.status, &r.headers[header::CACHE_CONTROL]), (StatusCode::OK, &HeaderValue::from_static("no-store")));
    let alice_sub = db::user_by_id(&st.pool, alice).await.unwrap().unwrap().uuid;
    assert_eq!(r.body["users"][0], json!({ "sub": alice_sub, "username": "alice", "name": "alice", "groups": ["media"] }));
    let names = |r: &Res| -> Vec<String> { r.body["users"].as_array().unwrap().iter().map(|u| u["username"].as_str().unwrap().to_string()).collect() };
    assert_eq!(names(&r), ["alice", "carol", "root"], "people who never signed in to the app are listed too");
    assert_eq!(r.body["groups"], json!(["admins", "family", "media"]));
    assert!(!r.body.to_string().contains('@'), "no addresses");

    // the client's own groups hold, admins always pass; disabled accounts are left out
    let restricted = with(|cfg| cfg.clients[0].allowed_groups = vec!["family".into()]);
    assert_eq!(names(&ask(&restricted, creds).await), ["carol", "root"]);
    sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?").bind(carol).execute(&st.pool).await.unwrap();
    assert_eq!(names(&ask(&open, creds).await), ["alice", "root"]);

    // a public client cannot be given the directory
    let text = "public_url = \"https://a.example.com\"\n[[client]]\nid = \"x\"\nname = \"X\"\npublic = true\ndirectory = true\nredirect_uris = [\"https://x.example.com/cb\"]\n";
    assert!(config::parse(text).is_err());
}

#[tokio::test]
async fn app_accounts_are_filled_from_the_security_log() {
    let (_, st) = setup().await;
    let id = add_user(&st, "alice", "correct horse battery", false, &[]).await;
    for (kind, detail) in [("app_sign_in", r#"{"client":"books"}"#), ("app_sign_in", r#"{"gate":"media.example.com"}"#), ("app_denied", r#"{"client":"spa"}"#)] {
        sqlx::query("INSERT INTO security_events (user_id, kind, detail, created_at) VALUES (?, ?, ?, 7)").bind(id).bind(kind).bind(detail).execute(&st.pool).await.unwrap();
    }
    let backfill = include_str!("../migrations/0005_app_accounts.sql").split_once("INSERT OR IGNORE").unwrap().1;
    sqlx::query(sqlx::AssertSqlSafe(format!("INSERT OR IGNORE{backfill}"))).execute(&st.pool).await.unwrap();
    let rows: Vec<(String, i64, i64)> = sqlx::query_as("SELECT client_id, user_id, first_sign_in_at FROM app_accounts").fetch_all(&st.pool).await.unwrap();
    assert_eq!(rows, [("books".to_string(), id, 7)]);
}
