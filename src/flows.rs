//! End-to-end HTTP tests through the real router: sign-in methods, OIDC, the gate.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

use crate::api::{self, AppState};
use crate::webauthn::soft::Authenticator;
use crate::{auth, config, db, keys, now, totp, webauthn};

const ORIGIN: &str = "https://accounts.example.com";

async fn setup() -> (Router, AppState) {
    let mut cfg = config::test_config();
    cfg.cookie_secure = true;
    let st = AppState {
        rp: Arc::new(webauthn::RelyingParty::new(&cfg.rp_id(), vec![cfg.public_url.clone()]).unwrap()),
        cfg: Arc::new(cfg),
        pool: db::test_pool().await,
        keys: Arc::new(keys::Keys::for_tests()),
        limiter: Arc::default(),
        pending: Arc::default(),
        ceremonies: Arc::default(),
        status: Arc::default(),
    };
    (api::router(st.clone()), st)
}

async fn add_user(st: &AppState, name: &str, password: &str, admin: bool, groups: &[&str]) -> i64 {
    let hash = auth::hash_password(&st.keys, password).unwrap();
    let uuid = auth::new_uuid();
    let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
    db::create_user(&st.pool, &db::NewUser { uuid: &uuid, username: name, display_name: "", email: Some("alice@example.com"), password_hash: Some(&hash), is_admin: admin, groups: &groups }, now())
        .await
        .unwrap()
        .unwrap()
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

async fn call(app: &Router, method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>, extra: &[(&str, &str)]) -> Res {
    let mut b = Request::builder().method(method).uri(uri).header("x-forwarded-for", "10.0.0.5");
    if method != "GET" {
        b = b.header(header::ORIGIN, ORIGIN);
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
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
    let reg: Value = serde_json::from_slice(&a.register(&opts.to_string(), "accounts.example.com", ORIGIN)).unwrap();
    let r = call(&app, "POST", "/api/me/passkeys/finish", Some(&c), Some(json!({"response": reg, "name": "iPhone"})), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let opts = call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[]).await.body;
    let resp: Value = serde_json::from_slice(&a.assert(&opts.to_string(), "accounts.example.com", ORIGIN, true)).unwrap();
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
    let redirect = "https://books.example.com/auth/callback";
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
    let id_token = r.body["id_token"].as_str().unwrap();
    let claims = st.keys.verify_own_jwt(id_token).unwrap();
    assert_eq!(claims["aud"], "books");
    assert_eq!(claims["iss"], ORIGIN);
    assert_eq!(claims["nonce"], "n1");
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["groups"], json!(["family"]));
    assert_eq!(claims["amr"], json!(["pwd"]));
    // single use
    assert_eq!(call(&app, "POST", "/oauth2/token", None, Some(form(&code, "books-secret")), &[]).await.status, StatusCode::BAD_REQUEST);
    // userinfo with the access token
    let at = r.body["access_token"].as_str().unwrap();
    let ui = call(&app, "GET", "/oauth2/userinfo", None, None, &[("authorization", &format!("Bearer {at}"))]).await;
    assert_eq!(ui.body["sub"], claims["sub"]);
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

    // sign-out through the provider ends the session and returns to the registered URI
    let out = call(&app, "GET", &format!("/oauth2/logout?client_id=books&post_logout_redirect_uri={}", urlencode("https://books.example.com/")), Some(&c), None, &[]).await;
    assert_eq!(out.location(), "https://books.example.com/");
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
    // no cookie → to the account app
    let r = call(&app, "GET", "/gate/check", None, None, &fwd("")).await;
    let start = r.location();
    assert!(start.starts_with("https://accounts.example.com/gate/start?rd=https%3A%2F%2Fmedia"));
    let start_path = start.trim_start_matches(ORIGIN).to_string();
    // API clients get 401
    let api = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "media.example.com"), ("accept", "application/json")]).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);

    // not in the group → denied page
    let kid = password_login(&app, "kid", "correct horse battery").await;
    assert!(call(&app, "GET", &start_path, Some(&kid), None, &[]).await.location().starts_with("/denied"));

    let c = password_login(&app, "media", "correct horse battery").await;
    let to_host = call(&app, "GET", &start_path, Some(&c), None, &[]).await.location();
    assert!(to_host.starts_with("https://media.example.com/.kutup-gate/callback?code="));
    let cb_path = to_host.trim_start_matches("https://media.example.com").to_string();
    // the code only works on its own host
    let wrong = call(&app, "GET", &cb_path, None, None, &[("host", "accounts.example.com")]).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    let to_host = call(&app, "GET", &start_path, Some(&c), None, &[]).await.location();
    let cb_path = to_host.trim_start_matches("https://media.example.com").to_string();
    let r = call(&app, "GET", &cb_path, None, None, &[("host", "media.example.com")]).await;
    assert_eq!(r.location(), "/calendar?x=1");
    let gate_cookie: &'static str = Box::leak(format!("__Host-kutup_gate={}", r.cookie("__Host-kutup_gate").unwrap()).into_boxed_str());
    let ok = call(&app, "GET", "/gate/check", None, None, &fwd(gate_cookie)).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.headers.get("remote-user").unwrap(), "media");
    assert_eq!(ok.headers.get("remote-groups").unwrap(), "media");
    // the same cookie is not valid for another gated host name
    let other = call(&app, "GET", "/gate/check", None, None, &[("x-forwarded-host", "accounts.example.com"), ("cookie", gate_cookie)]).await;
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
    assert_eq!(apps.as_array().unwrap().len(), 1, "books only; media needs the media group: {apps}");
    let _ = totp::new_secret();
}

fn urlencode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}
