//! OpenID Connect provider: authorization code flow (+ PKCE), ES256 ID tokens, userinfo,
//! RP-initiated logout, and the apps endpoint of the app switcher. Clients come from the config
//! file.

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
use crate::db::{self, OidcCode, TakenCode, User};
use crate::error::ApiError;
use crate::{apps, auth, keys, now};

const CODE_TTL: i64 = 60;
const TOKEN_TTL: i64 = 3600;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth2/jwks", get(jwks))
        .route("/oauth2/authorize", get(authorize))
        .route("/oauth2/token", post(token))
        .route("/oauth2/userinfo", get(userinfo).post(userinfo))
        .route("/oauth2/logout", get(logout).post(logout_confirmed))
        .route("/oauth2/apps", post(client_apps))
        .route("/oauth2/directory", post(client_directory))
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
        // not standard, hence the prefix (OIDC Discovery allows other members)
        "kutup_apps_endpoint": format!("{b}/oauth2/apps"),
        "kutup_apps_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "kutup_directory_endpoint": format!("{b}/oauth2/directory"),
        "kutup_directory_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }))
}

async fn jwks(State(st): State<AppState>) -> impl IntoResponse {
    ([(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"))], Json(st.keys.jwks()))
}

/// Page shown when we cannot redirect back (unknown client or redirect URI).
/// A sign-in request from an app that cannot be answered safely. The reason is technical and
/// stays English; the line around it follows the reader's language.
fn error_page(headers: &HeaderMap, msg: &str) -> Response {
    let l = crate::i18n::pick(headers);
    (StatusCode::BAD_REQUEST, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{}: {msg}\n", l.request_refused)).into_response()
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
    max_age: Option<String>,
    /// Ours: set on the way to the sign-in page when `prompt=login` asked for a new sign-in; the
    /// session must be newer than this.
    login_after: Option<String>,
}

/// The sign-in page, asked to sign in again even if there is a session, then back to `next`.
fn reauth_redirect(next: &str) -> Response {
    Redirect::to(&format!("/login?reauth=1&next={}", percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC))).into_response()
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
    let Some(client) = q.client_id.as_deref().and_then(|id| st.cfg.client(id)) else { return Ok(error_page(&headers, "unknown client_id")) };
    let Some(redirect_uri) = q.redirect_uri.as_deref().filter(|r| client.redirect_uris.iter().any(|x| x == r)) else {
        return Ok(error_page(&headers, "redirect_uri is not registered for this client"));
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

    // prompt: `none` and `login` are honoured; there is no consent or account-selection screen
    let prompts: Vec<&str> = q.prompt.as_deref().unwrap_or("").split_whitespace().collect();
    let (prompt_none, prompt_login) = (prompts.contains(&"none"), prompts.contains(&"login"));
    if prompt_none && prompts.len() > 1 {
        return Ok(fail("invalid_request", "prompt=none cannot be combined"));
    }
    let seconds = |v: &Option<String>| v.as_deref().map(|m| m.parse::<i64>().ok().filter(|n| *n >= 0)).map(|n| n.ok_or(()));
    let (Ok(max_age), Ok(login_after)) = (seconds(&q.max_age).transpose(), seconds(&q.login_after).transpose()) else {
        return Ok(fail("invalid_request", "max_age must be a number of seconds"));
    };
    let this = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    if prompt_login {
        // sign in again, then come back without the prompt but with the time to beat
        let mut next = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()).filter(|(k, _)| k != "prompt" && k != "login_after") {
            next.append_pair(&k, &v);
        }
        let rest: Vec<&str> = prompts.iter().copied().filter(|p| *p != "login").collect();
        if !rest.is_empty() {
            next.append_pair("prompt", &rest.join(" "));
        }
        next.append_pair("login_after", &now().to_string());
        return Ok(reauth_redirect(&format!("{}?{}", uri.path(), next.finish())));
    }

    let Some(s) = auth::current(&st, &headers).await? else {
        if prompt_none {
            return Ok(fail("login_required", "not signed in"));
        }
        return Ok(Redirect::to(&format!("/login?next={}", percent_encoding::utf8_percent_encode(this, percent_encoding::NON_ALPHANUMERIC))).into_response());
    };
    // the sign-in must be recent enough (max_age) and newer than a requested re-authentication
    let signed_in = s.session.created_at;
    if max_age.is_some_and(|m| now() - signed_in > m) || login_after.is_some_and(|t| signed_in < t) {
        if prompt_none {
            return Ok(fail("login_required", "the sign-in is too old"));
        }
        return Ok(reauth_redirect(this));
    }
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
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"kutup-home-account\""));
    }
    r
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Client authentication: Basic, form secret, or none for public clients.
fn authenticate_client<'a>(st: &'a AppState, headers: &HeaderMap, form_id: Option<&str>, form_secret: Option<&str>) -> Option<&'a Client> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
        .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(u, p)| (url_decode(u), url_decode(p))));
    let (id, secret) = match basic {
        Some((u, p)) => (u, Some(p)),
        None => (form_id?.to_string(), form_secret.map(str::to_string)),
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

#[derive(Deserialize)]
struct AppsForm {
    sub: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Which apps may the account `sub` open? For a client's app switcher; shaped like token
/// introspection (RFC 7662): a form POST with client authentication, so neither the secret nor
/// the subject is in a URL. A client learns only about accounts that have signed in to it and
/// may still use it; for every other subject the list is empty, whether it exists or not.
async fn client_apps(State(st): State<AppState>, headers: HeaderMap, Form(f): Form<AppsForm>) -> Result<Response, ApiError> {
    let client = authenticate_client(&st, &headers, f.client_id.as_deref(), f.client_secret.as_deref());
    // a public client has nothing to prove who is asking
    let Some(client) = client.filter(|c| c.secret_sha256.is_some()) else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed"));
    };
    let Some(subject) = f.sub.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request", "sub missing"));
    };
    let list = match db::app_account(&st.pool, &client.id, subject).await? {
        Some(user) if config::allowed(&client.allowed_groups, &user.groups(), user.is_admin) => apps::for_user(&st.cfg, &user),
        _ => Vec::new(),
    };
    Ok(([(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))], Json(json!({ "apps": list }))).into_response())
}

#[derive(Deserialize)]
struct DirectoryForm {
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// The people who may use the asking client, and their groups: for sharing with someone who has
/// not signed in to the app yet, and for noticing who was disabled or removed. Only for a client
/// whose config says `directory = true`. Disabled accounts are left out; nothing but what sharing
/// needs is listed (no addresses, no sign-in details).
async fn client_directory(State(st): State<AppState>, headers: HeaderMap, Form(f): Form<DirectoryForm>) -> Result<Response, ApiError> {
    let client = authenticate_client(&st, &headers, f.client_id.as_deref(), f.client_secret.as_deref());
    let Some(client) = client.filter(|c| c.secret_sha256.is_some()) else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed"));
    };
    if !client.directory {
        return Ok(token_error(StatusCode::FORBIDDEN, "unauthorized_client", "this client may not list people (directory = true in its config)"));
    }
    let mut groups = std::collections::BTreeSet::new();
    let users: Vec<Value> = db::list_users(&st.pool)
        .await?
        .into_iter()
        .filter(|u| !u.disabled && config::allowed(&client.allowed_groups, &u.groups(), u.is_admin))
        .map(|u| {
            let g = u.claim_groups();
            groups.extend(g.iter().cloned());
            json!({ "sub": u.uuid, "username": u.username, "name": u.name(), "groups": g })
        })
        .collect();
    let body = json!({ "users": users, "groups": groups });
    Ok(([(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))], Json(body)).into_response())
}

pub fn claims(user: &User, scope: &str) -> serde_json::Map<String, Value> {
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
        // no mail is ever sent: an address counts as verified when an admin set it, and not
        // when the user typed it into their own profile
        c.insert("email_verified".into(), json!(user.email_verified));
    }
    if has("groups") || has("profile") {
        c.insert("groups".into(), json!(user.claim_groups()));
    }
    c
}

async fn token(State(st): State<AppState>, headers: HeaderMap, Form(f): Form<TokenForm>) -> Result<Response, ApiError> {
    let Some(client) = authenticate_client(&st, &headers, f.client_id.as_deref(), f.client_secret.as_deref()) else {
        return Ok(token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed"));
    };
    if f.grant_type.as_deref() != Some("authorization_code") {
        return Ok(token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "only authorization_code"));
    }
    let invalid = |d: &str| token_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(code) = f.code.as_deref() else { return Ok(invalid("code missing")) };
    let now = now();
    let code_hash = auth::hash_token(code);
    let c = match db::take_code(&st.pool, &code_hash, now).await? {
        TakenCode::Fresh(c) => c,
        TakenCode::Reused { client_id, user_id, revoked } => {
            // someone else has (or had) this code: what it gave is revoked
            let user = db::user_by_id(&st.pool, user_id).await?;
            st.event(user.as_ref(), "code_reused", Some(json!({ "client": client_id, "tokens_revoked": revoked })), &headers).await;
            return Ok(invalid("unknown or used code"));
        }
        TakenCode::Unknown => return Ok(invalid("unknown or used code")),
    };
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
    let token = db::NewAccessToken {
        token_hash: &auth::hash_token(&access),
        client_id: &client.id,
        user_id: user.id,
        session_id: c.session_id,
        scope: &c.scope,
        code_hash: &code_hash,
        expires_at: now + TOKEN_TTL,
    };
    db::put_access_token(&st.pool, &token).await?;
    db::record_app_sign_in(&st.pool, &client.id, user.id, now).await?;
    let mut id = claims(&user, &c.scope);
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
    Ok(Json(Value::Object(claims(&user, &at.scope))).into_response())
}

#[derive(Deserialize)]
pub struct LogoutQuery {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
    state: Option<String>,
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// "Sign out?" — shown when a sign-out request does not prove it comes from one of our apps.
fn confirm_page(headers: &HeaderMap, name: &str, q: &LogoutQuery) -> Response {
    let l = crate::i18n::pick(headers);
    let hidden: String = [("client_id", &q.client_id), ("post_logout_redirect_uri", &q.post_logout_redirect_uri), ("state", &q.state)]
        .iter()
        .filter_map(|(k, v)| v.as_deref().map(|v| format!("<input type=\"hidden\" name=\"{k}\" value=\"{}\">", html_escape(v))))
        .collect();
    let page = format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;max-width:24rem;margin:20vh auto;padding:0 1rem;line-height:1.5}}\
         button,a{{font:inherit;padding:.5rem 1rem;margin-right:.5rem}}</style></head><body>\
         <h1>{heading}</h1><p>{body}</p>\
         <form method=\"post\" action=\"/oauth2/logout\">{hidden}<button type=\"submit\">{button}</button><a href=\"/\">{stay}</a></form>\
         </body></html>",
        lang = l.code,
        title = html_escape(l.signout_title),
        heading = html_escape(&l.signout_heading.replace("{app}", name)),
        body = html_escape(l.signout_body),
        button = html_escape(l.signout_button),
        stay = html_escape(l.signout_stay),
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], page).into_response()
}

/// Where to go after signing out: a URI registered for the client, else our sign-in page.
fn after_logout(st: &AppState, q: &LogoutQuery, client_id: Option<&str>) -> Response {
    let target = q
        .post_logout_redirect_uri
        .as_deref()
        .filter(|u| client_id.and_then(|id| st.cfg.client(id)).is_some_and(|c| c.post_logout_redirect_uris.iter().any(|x| x == u)));
    match target {
        Some(u) => {
            let s = q.state.as_deref().unwrap_or("");
            if s.is_empty() { redirect_with(u, &[]) } else { redirect_with(u, &[("state", s)]) }
        }
        None => Redirect::to("/login?signed_out=1").into_response(),
    }
}

async fn end_session(st: &AppState, headers: &HeaderMap, s: &auth::Signed, client_id: Option<&str>, mut res: Response) -> Result<Response, ApiError> {
    let secure = st.cfg.cookie_secure;
    db::delete_session(&st.pool, s.user.id, s.session.id).await?;
    st.event(Some(&s.user), "sign_out", Some(json!({ "via": client_id })), headers).await;
    res.headers_mut().append(header::SET_COOKIE, auth::cookie(auth::session_cookie_name(secure), "", 0, secure).parse().expect("cookie"));
    Ok(res)
}

/// RP-initiated logout. A plain link must not be able to sign anyone out, so the session ends
/// without a question only when the request carries an ID token we issued to this very user
/// (`id_token_hint`); otherwise the user is asked, and the answer comes back as a POST.
async fn logout(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<LogoutQuery>) -> Result<Response, ApiError> {
    let hinted = q.id_token_hint.as_deref().and_then(|t| st.keys.verify_own_jwt(t));
    let hinted_client = hinted.as_ref().and_then(|c| c["aud"].as_str().map(str::to_string));
    if let (Some(a), Some(b)) = (&q.client_id, &hinted_client)
        && a != b
    {
        return Ok(error_page(&headers, "client_id does not match id_token_hint"));
    }
    let client_id = q.client_id.clone().or(hinted_client);
    let Some(s) = auth::current(&st, &headers).await? else { return Ok(after_logout(&st, &q, client_id.as_deref())) };
    if hinted.as_ref().is_some_and(|c| c["sub"].as_str() == Some(s.user.uuid.as_str())) {
        let res = after_logout(&st, &q, client_id.as_deref());
        return end_session(&st, &headers, &s, client_id.as_deref(), res).await;
    }
    Ok(confirm_page(&headers, &st.cfg.name, &LogoutQuery { client_id, ..q }))
}

/// The confirmation page's form: same-origin only.
async fn logout_confirmed(State(st): State<AppState>, headers: HeaderMap, Form(q): Form<LogoutQuery>) -> Result<Response, ApiError> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    let res = after_logout(&st, &q, q.client_id.as_deref());
    match auth::current(&st, &headers).await? {
        Some(s) => end_session(&st, &headers, &s, q.client_id.as_deref(), res).await,
        None => Ok(res),
    }
}
