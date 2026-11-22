//! OpenID Connect provider: authorization code flow (+ PKCE), ES256 ID tokens, userinfo,
//! RP-initiated logout. Clients come from the config file.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::AppState;
use crate::config::{self, Client};
use crate::db::{self, OidcCode, User};
use crate::error::ApiError;
use crate::{auth, keys, now};

const CODE_TTL: i64 = 60;
const TOKEN_TTL: i64 = 3600;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth2/jwks", get(jwks))
        .route("/oauth2/authorize", get(authorize))
        .route("/oauth2/token", post(token))
        .route("/oauth2/userinfo", get(userinfo).post(userinfo))
        .route("/oauth2/logout", get(logout))
}

async fn discovery(State(st): State<AppState>) -> Json<Value> {
    let b = &st.cfg.public_url;
    Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/oauth2/authorize"),
        "token_endpoint": format!("{b}/oauth2/token"),
        "userinfo_endpoint": format!("{b}/oauth2/userinfo"),
        "jwks_uri": format!("{b}/oauth2/jwks"),
        "end_session_endpoint": format!("{b}/oauth2/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "groups"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "name", "preferred_username", "email", "email_verified", "groups"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(st): State<AppState>) -> impl IntoResponse {
    ([(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"))], Json(st.keys.jwks()))
}

/// Page shown when we cannot redirect back (unknown client or redirect URI).
fn error_page(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("Sign-in request refused: {msg}\n")).into_response()
}

fn redirect_with(uri: &str, params: &[(&str, &str)]) -> Response {
    let mut u = url::Url::parse(uri).expect("registered redirect URIs are valid");
    if !params.is_empty() {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    Redirect::to(u.as_str()).into_response()
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
}

/// `amr` values for the session's sign-in method (RFC 8176).
fn amr(method: &str) -> Vec<&'static str> {
    match method {
        "passkey" => vec!["hwk", "user", "mfa"],
        "password+totp" => vec!["pwd", "otp", "mfa"],
        "password+recovery" => vec!["pwd", "mfa"],
        _ => vec!["pwd"],
    }
}

async fn authorize(State(st): State<AppState>, headers: HeaderMap, uri: axum::http::Uri, Query(q): Query<AuthorizeQuery>) -> Result<Response, ApiError> {
    let Some(client) = q.client_id.as_deref().and_then(|id| st.cfg.client(id)) else { return Ok(error_page("unknown client_id")) };
    let Some(redirect_uri) = q.redirect_uri.as_deref().filter(|r| client.redirect_uris.iter().any(|x| x == r)) else {
        return Ok(error_page("redirect_uri is not registered for this client"));
    };
    let state = q.state.as_deref().unwrap_or("");
    let iss = st.cfg.public_url.as_str();
    let fail = |error: &str, desc: &str| {
        let mut p = vec![("error", error), ("error_description", desc), ("iss", iss)];
        if !state.is_empty() {
            p.push(("state", state));
        }
        redirect_with(redirect_uri, &p)
    };
    if q.response_type.as_deref() != Some("code") {
        return Ok(fail("unsupported_response_type", "only response_type=code"));
    }
    let scope = q.scope.unwrap_or_default();
    if !scope.split_whitespace().any(|s| s == "openid") {
        return Ok(fail("invalid_scope", "openid scope required"));
    }
    let challenge = match (q.code_challenge.as_deref(), q.code_challenge_method.as_deref()) {
        (Some(c), Some("S256")) if (43..=128).contains(&c.len()) => Some(c.to_string()),
        (Some(_), _) => return Ok(fail("invalid_request", "code_challenge_method must be S256")),
        (None, _) if client.public => return Ok(fail("invalid_request", "PKCE (S256) is required")),
        (None, _) => None,
    };
    if q.nonce.as_ref().is_some_and(|n| n.len() > 512) || state.len() > 1024 {
        return Ok(fail("invalid_request", "state/nonce too long"));
    }

    let Some(s) = auth::current(&st, &headers).await? else {
        if q.prompt.as_deref() == Some("none") {
            return Ok(fail("login_required", "not signed in"));
        }
        let next = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Ok(Redirect::to(&format!("/login?next={}", percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC))).into_response());
    };
    if !config::allowed(&client.allowed_groups, &s.user.groups(), s.user.is_admin) {
        st.event(Some(&s.user), "app_denied", Some(json!({ "client": client.id })), &headers).await;
        return Ok(fail("access_denied", "this account may not use this app"));
    }
    let code = auth::new_token();
    db::put_code(
        &st.pool,
        &auth::hash_token(&code),
        &OidcCode {
            client_id: client.id.clone(),
            user_id: s.user.id,
            session_id: s.session.id,
            redirect_uri: redirect_uri.to_string(),
            scope,
            nonce: q.nonce,
            code_challenge: challenge,
            auth_time: s.session.created_at,
            amr: s.session.method.clone(),
            expires_at: now() + CODE_TTL,
        },
    )
    .await?;
    st.event(Some(&s.user), "app_sign_in", Some(json!({ "client": client.id })), &headers).await;
    let mut p = vec![("code", code.as_str()), ("iss", iss)];
    if !state.is_empty() {
        p.push(("state", state));
    }
    Ok(redirect_with(redirect_uri, &p))
}

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

fn token_error(status: StatusCode, error: &str, desc: &str) -> Response {
    let mut r = (status, Json(json!({ "error": error, "error_description": desc }))).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"kutup-home-accounts\""));
    }
    r
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Client authentication: Basic, form secret, or none for public clients.
fn authenticate_client<'a>(st: &'a AppState, headers: &HeaderMap, f: &TokenForm) -> Option<&'a Client> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
        .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(u, p)| (url_decode(u), url_decode(p))));
    let (id, secret) = match basic {
        Some((u, p)) => (u, Some(p)),
        None => (f.client_id.clone()?, f.client_secret.clone()),
    };
    let client = st.cfg.client(&id)?;
    match (&client.secret_sha256, secret) {
        (Some(h), Some(s)) if ct_eq(&keys::sha256_hex(s.as_bytes()), &h.to_ascii_lowercase()) => Some(client),
        (None, _) if client.public => Some(client),
        _ => None,
    }
}

fn url_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned()
}

pub fn claims(st: &AppState, user: &User, scope: &str) -> serde_json::Map<String, Value> {
    let has = |s: &str| scope.split_whitespace().any(|x| x == s);
    let mut c = serde_json::Map::new();
    c.insert("sub".into(), json!(user.uuid));
    if has("profile") {
        c.insert("name".into(), json!(user.name()));
        c.insert("preferred_username".into(), json!(user.username));
    }
    if has("email")
        && let Some(e) = &user.email
    {
        c.insert("email".into(), json!(e));
        // set by an admin or the user; there is no mail verification in a home setup
        c.insert("email_verified".into(), json!(true));
    }
    if has("groups") || has("profile") {
        c.insert("groups".into(), json!(user.claim_groups()));
    }
    let _ = st;
    c
}

async fn token(State(st): State<AppState>, headers: HeaderMap, Form(f): Form<TokenForm>) -> Result<Response, ApiError> {
    let Some(client) = authenticate_client(&st, &headers, &f) else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed"));
    };
    if f.grant_type.as_deref() != Some("authorization_code") {
        return Ok(token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "only authorization_code"));
    }
    let invalid = |d: &str| token_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(code) = f.code.as_deref() else { return Ok(invalid("code missing")) };
    let Some(c) = db::take_code(&st.pool, &auth::hash_token(code)).await? else { return Ok(invalid("unknown or used code")) };
    let now = now();
    if c.client_id != client.id || c.expires_at <= now {
        return Ok(invalid("code expired or issued to another client"));
    }
    if f.redirect_uri.as_deref() != Some(c.redirect_uri.as_str()) {
        return Ok(invalid("redirect_uri does not match"));
    }
    if let Some(challenge) = &c.code_challenge {
        let ok = f.code_verifier.as_deref().is_some_and(|v| {
            (43..=128).contains(&v.len()) && ct_eq(&URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())), challenge)
        });
        if !ok {
            return Ok(invalid("PKCE verification failed"));
        }
    }
    // the account session must still be alive (signed out in between → no tokens)
    if db::session_by_id(&st.pool, c.session_id, now).await?.is_none() {
        return Ok(invalid("the sign-in session has ended"));
    }
    let Some(user) = db::user_by_id(&st.pool, c.user_id).await?.filter(|u| !u.disabled) else { return Ok(invalid("account unavailable")) };
    if !config::allowed(&client.allowed_groups, &user.groups(), user.is_admin) {
        return Ok(invalid("account may not use this app"));
    }

    let access = auth::new_token();
    db::put_access_token(&st.pool, &auth::hash_token(&access), &client.id, user.id, c.session_id, &c.scope, now + TOKEN_TTL).await?;
    let mut id = claims(&st, &user, &c.scope);
    id.insert("iss".into(), json!(st.cfg.public_url));
    id.insert("aud".into(), json!(client.id));
    id.insert("iat".into(), json!(now));
    id.insert("exp".into(), json!(now + TOKEN_TTL));
    id.insert("auth_time".into(), json!(c.auth_time));
    id.insert("amr".into(), json!(amr(&c.amr)));
    // at_hash: left half of SHA-256 of the access token (ES256)
    id.insert("at_hash".into(), json!(URL_SAFE_NO_PAD.encode(&Sha256::digest(access.as_bytes())[..16])));
    if let Some(n) = &c.nonce {
        id.insert("nonce".into(), json!(n));
    }
    let id_token = st.keys.sign_jwt(&Value::Object(id));
    let mut r = Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL,
        "id_token": id_token,
        "scope": c.scope,
    }))
    .into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn userinfo(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let bearer = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let unauthorized = || {
        (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")], Json(json!({ "error": "invalid_token" }))).into_response()
    };
    let Some(t) = bearer else { return Ok(unauthorized()) };
    let Some(at) = db::access_token(&st.pool, &auth::hash_token(t.trim()), now()).await? else { return Ok(unauthorized()) };
    let Some(user) = db::user_by_id(&st.pool, at.user_id).await? else { return Ok(unauthorized()) };
    let _ = at.client_id;
    Ok(Json(Value::Object(claims(&st, &user, &at.scope))).into_response())
}

#[derive(Deserialize)]
pub struct LogoutQuery {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
    state: Option<String>,
}

async fn logout(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<LogoutQuery>) -> Result<Response, ApiError> {
    let hinted = q.id_token_hint.as_deref().and_then(|t| st.keys.verify_own_jwt(t));
    let client_id = q.client_id.clone().or_else(|| hinted.as_ref().and_then(|c| c["aud"].as_str().map(str::to_string)));
    let target = q
        .post_logout_redirect_uri
        .as_deref()
        .filter(|u| client_id.as_deref().and_then(|id| st.cfg.client(id)).is_some_and(|c| c.post_logout_redirect_uris.iter().any(|x| x == u)));
    let secure = st.cfg.cookie_secure;
    let mut res = match target {
        Some(u) => {
            let s = q.state.as_deref().unwrap_or("");
            if s.is_empty() { redirect_with(u, &[]) } else { redirect_with(u, &[("state", s)]) }
        }
        None => Redirect::to("/login?signed_out=1").into_response(),
    };
    if let Some(s) = auth::current(&st, &headers).await? {
        db::delete_session(&st.pool, s.user.id, s.session.id).await?;
        st.event(Some(&s.user), "sign_out", Some(json!({ "via": client_id })), &headers).await;
        res.headers_mut().append(header::SET_COOKIE, auth::cookie(auth::session_cookie_name(secure), "", 0, secure).parse().expect("cookie"));
    }
    Ok(res)
}
