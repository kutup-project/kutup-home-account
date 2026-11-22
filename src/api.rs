use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

use crate::auth::{self, Admin, Limiter, Rule, Signed};
use crate::config::{self, Config};
use crate::db::{self, NewEvent, User};
use crate::error::{ApiError, ApiResult};
use crate::keys::Keys;
use crate::webauthn::{self, RelyingParty};
use crate::{gate, now, oidc, totp};

/// A password sign-in waiting for its second factor.
pub struct Pending {
    pub user_id: i64,
    pub expires: i64,
    pub attempts: u32,
}

/// A WebAuthn ceremony in progress (keyed by challenge).
pub struct Ceremony {
    pub kind: CeremonyKind,
    pub state: Vec<u8>,
    pub expires: i64,
}

#[derive(PartialEq)]
pub enum CeremonyKind {
    Login,
    Register { user_id: i64 },
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub pool: SqlitePool,
    pub keys: Arc<Keys>,
    pub rp: Arc<RelyingParty>,
    pub limiter: Arc<Mutex<Limiter>>,
    /// One per user at most (a new passphrase sign-in replaces the earlier one).
    pub pending: Arc<Mutex<HashMap<String, Pending>>>,
    /// At most `MAX_CEREMONIES`.
    pub ceremonies: Arc<Mutex<HashMap<Vec<u8>, Ceremony>>>,
    /// Slots for Argon2 runs (`max_parallel_hashes`).
    pub hashing: Arc<tokio::sync::Semaphore>,
    /// How long a request waits for one of those slots before it is turned away.
    pub hash_wait: Duration,
    /// Pause before a failed sign-in is answered.
    pub fail_delay: Duration,
    pub status: crate::dashboard::SharedStatus,
}

/// WebAuthn ceremonies kept in memory at most; beyond that the one closest to expiry goes.
pub const MAX_CEREMONIES: usize = 4096;

/// An attempt counted by the limiter before its check ran; `forgive` takes it back on success.
pub struct Attempt {
    rules: Vec<Rule>,
    at: i64,
}

impl AppState {
    pub fn session_secs(&self) -> i64 {
        i64::from(self.cfg.session_days) * 86_400
    }

    pub async fn event(&self, user: Option<&User>, kind: &str, detail: Option<Value>, headers: &HeaderMap) {
        let (ip, ua) = (auth::client_ip(headers), auth::user_agent(headers));
        let e = NewEvent {
            user_id: user.map(|u| u.id),
            username: user.map(|u| u.username.as_str()),
            kind,
            detail: detail.map(|d| d.to_string()),
            ip: ip.as_deref(),
            user_agent: ua.as_deref(),
        };
        if let Err(err) = db::log_event(&self.pool, e, now()).await {
            tracing::warn!("security log write failed: {err}");
        }
    }

    pub fn new(cfg: Arc<Config>, pool: SqlitePool, keys: Arc<Keys>, rp: Arc<RelyingParty>) -> AppState {
        let hashing = Arc::new(tokio::sync::Semaphore::new(cfg.max_parallel_hashes));
        AppState { cfg, pool, keys, rp, limiter: Arc::default(), pending: Arc::default(), ceremonies: Arc::default(), hashing, hash_wait: Duration::from_secs(10), fail_delay: Duration::from_millis(800), status: Arc::default() }
    }

    pub fn prune_memory(&self) {
        let now = now();
        self.pending.lock().unwrap().retain(|_, p| p.expires > now);
        self.ceremonies.lock().unwrap().retain(|_, c| c.expires > now);
        self.limiter.lock().unwrap().prune(now);
    }

    /// Counts an attempt under `rules` before the check it guards; refused when a limit is reached.
    /// Checking and counting happen under one lock, so parallel requests cannot pass a limit.
    pub fn attempt(&self, rules: Vec<Rule>) -> ApiResult<Attempt> {
        let at = now();
        if self.limiter.lock().unwrap().begin(&rules, at) { Ok(Attempt { rules, at }) } else { Err(ApiError::TooManyRequests) }
    }

    pub fn forgive(&self, a: Attempt) {
        self.limiter.lock().unwrap().forgive(&a.rules, a.at);
    }

    /// Checks a passphrase guess for `user` under the sign-in limits (it counts unless it is right).
    pub async fn check_passphrase(&self, user: &User, headers: &HeaderMap, password: String) -> ApiResult<bool> {
        if password.chars().count() > auth::MAX_PASSWORD_CHARS {
            return Ok(false);
        }
        let ip = auth::client_ip(headers).unwrap_or_else(|| "-".into());
        let attempt = self.attempt(auth::password_rules(&user.username, &ip, known(self, headers, user)))?;
        let ok = match auth::verify_password_async(self, password, user.password_hash.clone()).await {
            Ok(ok) => ok,
            Err(e) => {
                self.forgive(attempt);
                return Err(e);
            }
        };
        if ok {
            self.forgive(attempt);
        }
        Ok(ok)
    }

    /// Changes to how an account is signed in to need a sign-in within the last
    /// `RECENT_AUTH_SECS`, or the current passphrase.
    pub async fn require_recent_auth(&self, s: &Signed, headers: &HeaderMap, password: Option<String>) -> ApiResult<()> {
        if now() - s.session.created_at <= auth::RECENT_AUTH_SECS {
            return Ok(());
        }
        match password.filter(|p| !p.is_empty()) {
            Some(p) if s.user.password_hash.is_some() => {
                if self.check_passphrase(&s.user, headers, p).await? { Ok(()) } else { Err(ApiError::WrongPassword) }
            }
            _ => Err(ApiError::ReauthRequired),
        }
    }
}

pub fn router(st: AppState) -> Router {
    let api = Router::new()
        .route("/info", get(info))
        .route("/dashboard", get(crate::dashboard::api))
        .route("/login", post(login))
        .route("/login/totp", post(login_totp))
        .route("/login/passkey/start", post(passkey_login_start))
        .route("/login/passkey/finish", post(passkey_login_finish))
        .route("/logout", post(logout))
        .route("/me", get(me).patch(update_me))
        .route("/me/password", post(change_password))
        .route("/me/sessions", get(sessions))
        .route("/me/sessions/{id}", delete(revoke_session))
        .route("/me/sessions/revoke-others", post(revoke_others))
        .route("/me/passkeys", get(passkeys))
        .route("/me/passkeys/start", post(passkey_add_start))
        .route("/me/passkeys/finish", post(passkey_add_finish))
        .route("/me/passkeys/{id}", delete(passkey_delete).patch(passkey_rename))
        .route("/me/totp/start", post(totp_start))
        .route("/me/totp/confirm", post(totp_confirm))
        .route("/me/totp", delete(totp_disable))
        .route("/me/recovery-codes", post(recovery_regenerate))
        .route("/me/events", get(my_events))
        .route("/admin/users", get(admin_users).post(admin_create_user))
        .route("/admin/users/{id}", axum::routing::patch(admin_update_user).delete(admin_delete_user))
        .route("/admin/users/{id}/password", post(admin_set_password))
        .route("/admin/users/{id}/totp", delete(admin_reset_totp))
        .route("/admin/events", get(admin_events))
        .route("/admin/apps", get(admin_apps))
        .fallback(|| async { ApiError::NotFound })
        .layer(SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(DefaultBodyLimit::max(64 * 1024));

    let mut app = Router::new().nest("/api", api).merge(oidc::router()).merge(gate::router()).route("/healthz", get(|| async { "ok" }));
    if let Some(dir) = &st.cfg.static_dir {
        let files = ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")));
        app = app.fallback_service(
            tower::ServiceBuilder::new()
                .layer(SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, HeaderValue::from_static("no-cache")))
                .service(files),
        );
    }
    app.with_state(st.clone())
        .layer(TraceLayer::new_for_http())
        .layer(header_layer(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; \
             object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ))
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::X_FRAME_OPTIONS, "DENY"))
        // outermost: decides which forwarded headers the handlers get to see
        .layer(axum::middleware::from_fn_with_state(st, auth::forwarded_layer))
}

fn header_layer(name: header::HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value))
}

fn user_json(u: &User) -> Value {
    json!({
        "id": u.id, "uuid": u.uuid, "username": u.username, "display_name": u.display_name, "email": u.email, "email_verified": u.email_verified,
        "is_admin": u.is_admin, "disabled": u.disabled, "groups": u.groups(), "has_password": u.password_hash.is_some(),
        "created_at": u.created_at, "last_login_at": u.last_login_at,
    })
}

/// Apps this user may open, for the launcher.
pub fn launcher(cfg: &Config, u: &User) -> Vec<Value> {
    let groups = u.groups();
    let mut apps: Vec<Value> = cfg
        .clients
        .iter()
        .filter(|c| c.url.is_some() && config::allowed(&c.allowed_groups, &groups, u.is_admin))
        .map(|c| json!({ "name": c.name, "url": c.url, "kind": "oidc" }))
        .collect();
    apps.extend(
        cfg.gates
            .iter()
            .filter(|g| g.launcher && config::allowed(&g.allowed_groups, &groups, u.is_admin))
            .map(|g| json!({ "name": g.name, "url": format!("https://{}/", g.host), "kind": "gate" })),
    );
    apps
}

async fn info(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "name": st.cfg.name, "version": env!("CARGO_PKG_VERSION") }))
}

// --- sign-in ---

fn known(st: &AppState, headers: &HeaderMap, user: &User) -> bool {
    auth::read_cookie(headers, auth::known_cookie_name(st.cfg.cookie_secure)).is_some_and(|v| v == auth::known_mark(&st.keys, &user.uuid))
}

/// Creates the account session; sets the session and known-client cookies. A session this
/// browser already had is ended: the new one takes its place.
async fn sign_in(st: &AppState, user: &User, method: &str, headers: &HeaderMap) -> ApiResult<Response> {
    if let Some(old) = auth::current(st, headers).await? {
        db::delete_session(&st.pool, old.user.id, old.session.id).await?;
    }
    let token = auth::new_token();
    let now = now();
    let ip = auth::client_ip(headers);
    let ua = auth::user_agent(headers);
    db::create_session(
        &st.pool,
        &db::NewSession {
            token_hash: &auth::hash_token(&token),
            user_id: user.id,
            method,
            ip: ip.as_deref(),
            user_agent: ua.as_deref(),
            expires_at: now + st.session_secs(),
        },
        now,
    )
    .await?;
    st.limiter.lock().unwrap().clear(&auth::pair_key(&user.username, ip.as_deref().unwrap_or("-")));
    st.event(Some(user), "sign_in", Some(json!({ "method": method })), headers).await;
    let secure = st.cfg.cookie_secure;
    let mut res = StatusCode::NO_CONTENT.into_response();
    let h = res.headers_mut();
    h.append(header::SET_COOKIE, auth::cookie(auth::session_cookie_name(secure), &token, st.session_secs(), secure).parse().expect("cookie"));
    h.append(
        header::SET_COOKIE,
        auth::cookie(auth::known_cookie_name(secure), &auth::known_mark(&st.keys, &user.uuid), 400 * 86_400, secure).parse().expect("cookie"),
    );
    Ok(res)
}

/// Logs a failed sign-in and slows the answer down. (The limiter counted the attempt before it ran.)
async fn failed(st: &AppState, user: Option<&User>, username: &str, why: &str, headers: &HeaderMap) -> ApiError {
    let (ip, ua) = (auth::client_ip(headers), auth::user_agent(headers));
    let e = NewEvent {
        user_id: user.map(|u| u.id),
        username: Some(username),
        kind: "sign_in_failed",
        detail: Some(json!({ "reason": why }).to_string()),
        ip: ip.as_deref(),
        user_agent: ua.as_deref(),
    };
    let _ = db::log_event(&st.pool, e, now()).await;
    tokio::time::sleep(st.fail_delay).await;
    ApiError::WrongPassword
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(State(st): State<AppState>, headers: HeaderMap, Json(b): Json<LoginBody>) -> ApiResult<Response> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    // nothing is looked up, hashed or logged for a name or passphrase no account can have
    let username = b.username.trim().to_string();
    if auth::check_username(&username).is_err() || b.password.chars().count() > auth::MAX_PASSWORD_CHARS {
        return Err(ApiError::WrongPassword);
    }
    let ip = auth::client_ip(&headers).unwrap_or_else(|| "-".into());
    let user = db::user_by_name(&st.pool, &username).await?;
    let is_known = user.as_ref().is_some_and(|u| known(&st, &headers, u));
    let attempt = st.attempt(auth::password_rules(&username, &ip, is_known))?;
    let ok = match auth::verify_password_async(&st, b.password, user.as_ref().and_then(|u| u.password_hash.clone())).await {
        Ok(ok) => ok,
        Err(e) => {
            st.forgive(attempt);
            return Err(e);
        }
    };
    let user = match user {
        Some(u) if ok && !u.disabled => u,
        u => return Err(failed(&st, u.as_ref(), &username, "password", &headers).await),
    };
    st.forgive(attempt);
    if db::get_totp(&st.pool, user.id).await?.is_some_and(|t| t.confirmed) {
        let token = auth::new_token();
        let now = now();
        let mut p = st.pending.lock().unwrap();
        // one live second step per user: starting again ends the earlier one
        p.retain(|_, x| x.user_id != user.id && x.expires > now);
        p.insert(auth::hash_token(&token), Pending { user_id: user.id, expires: now + 300, attempts: 0 });
        return Ok(Json(json!({ "second_factor": "totp", "token": token })).into_response());
    }
    sign_in(&st, &user, "password", &headers).await
}

#[derive(Deserialize)]
struct TotpLoginBody {
    token: String,
    code: Option<String>,
    recovery_code: Option<String>,
}

async fn login_totp(State(st): State<AppState>, headers: HeaderMap, Json(b): Json<TotpLoginBody>) -> ApiResult<Response> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    let code = b.code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let recovery = b.recovery_code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    if code.is_none() && recovery.is_none() {
        return Err(ApiError::BadRequest("code required".into()));
    }
    if code.or(recovery).is_some_and(|c| c.len() > 64) {
        return Err(ApiError::BadRequest("that is not a code".into()));
    }
    let key = auth::hash_token(&b.token);
    let user_id = {
        let mut p = st.pending.lock().unwrap();
        match p.get_mut(&key) {
            Some(x) if x.expires > now() && x.attempts < 5 => {
                x.attempts += 1;
                x.user_id
            }
            _ => {
                p.remove(&key);
                return Err(ApiError::BadRequest("sign-in expired, start again".into()));
            }
        }
    };
    let user = db::user_by_id(&st.pool, user_id).await?.filter(|u| !u.disabled).ok_or(ApiError::Unauthorized)?;
    let ip = auth::client_ip(&headers).unwrap_or_else(|| "-".into());
    // per account, whatever the token or address: asking for new tokens buys no extra guesses
    let is_known = known(&st, &headers, &user);
    let attempt = st.attempt(auth::second_factor_rules(user.id, &ip, is_known))?;
    let method = if let Some(code) = code {
        let t = db::get_totp(&st.pool, user.id).await?.filter(|t| t.confirmed).ok_or(ApiError::Unauthorized)?;
        let secret = st.keys.open(&t.secret)?;
        let step = totp::matching_step(&secret, code, now() as u64);
        match step {
            Some(s) if db::use_totp_step(&st.pool, user.id, s, false).await? => "password+totp",
            _ => return Err(failed(&st, Some(&user), &user.username, "totp", &headers).await),
        }
    } else if db::use_recovery_code(&st.pool, user.id, &totp::recovery_mac(&st.keys, recovery.unwrap_or_default()), now()).await? {
        st.event(Some(&user), "recovery_code_used", Some(json!({ "left": db::recovery_codes_left(&st.pool, user.id).await? })), &headers).await;
        "password+recovery"
    } else {
        return Err(failed(&st, Some(&user), &user.username, "recovery code", &headers).await);
    };
    st.forgive(attempt);
    st.limiter.lock().unwrap().clear(&auth::second_factor_key(user.id, is_known));
    st.pending.lock().unwrap().remove(&key);
    sign_in(&st, &user, method, &headers).await
}

#[derive(Deserialize)]
struct CeremonyBody {
    response: Value,
    name: Option<String>,
}

fn begin(st: &AppState, kind: CeremonyKind, started: webauthn::Started) -> Json<Value> {
    let now = now();
    let mut c = st.ceremonies.lock().unwrap();
    // one registration in progress per user; nothing expired is kept
    c.retain(|_, x| x.expires > now && !(matches!(x.kind, CeremonyKind::Register { .. }) && x.kind == kind));
    while c.len() >= MAX_CEREMONIES {
        let Some(oldest) = c.iter().min_by_key(|(_, x)| x.expires).map(|(k, _)| k.clone()) else { break };
        c.remove(&oldest);
    }
    c.insert(started.challenge, Ceremony { kind, state: started.state, expires: now + auth::CEREMONY_SECS });
    Json(serde_json::from_str::<Value>(&started.options_json).unwrap_or(Value::Null))
}

fn take_ceremony(st: &AppState, challenge: &[u8], kind: &CeremonyKind) -> ApiResult<Vec<u8>> {
    let c = st.ceremonies.lock().unwrap().remove(challenge);
    match c {
        Some(c) if c.expires > now() && &c.kind == kind => Ok(c.state),
        _ => Err(ApiError::BadRequest("passkey request expired, try again".into())),
    }
}

async fn passkey_login_start(State(st): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    // anyone may start one, so each address gets only so many per ceremony lifetime
    let ip = auth::client_ip(&headers).unwrap_or_else(|| "-".into());
    st.attempt(auth::ceremony_rules(&ip))?;
    let started = webauthn::start_login(&st.rp).map_err(|e| ApiError::Internal(anyhow::anyhow!(e.0)))?;
    Ok(begin(&st, CeremonyKind::Login, started))
}

async fn passkey_login_finish(State(st): State<AppState>, headers: HeaderMap, Json(b): Json<CeremonyBody>) -> ApiResult<Response> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    let raw = serde_json::to_vec(&b.response).unwrap_or_default();
    let resp = webauthn::LoginResponse::parse(&raw).map_err(|e| ApiError::BadRequest(format!("passkey answer: {e}")))?;
    let state = take_ceremony(&st, &resp.challenge().map_err(|e| ApiError::BadRequest(e.0))?, &CeremonyKind::Login)?;
    let key = db::passkey_by_credential(&st.pool, &resp.credential_id()).await?;
    let user = match &key {
        Some(k) => db::user_by_id(&st.pool, k.user_id).await?,
        None => None,
    };
    let (Some(key), Some(user)) = (key, user) else {
        st.event(None, "sign_in_failed", Some(json!({ "reason": "unknown passkey" })), &headers).await;
        return Err(ApiError::BadRequest("this passkey is not registered here".into()));
    };
    let handle = auth::uuid_bytes(&user.uuid).ok_or(ApiError::Internal(anyhow::anyhow!("bad uuid")))?;
    if user.disabled || key.compromised || resp.user_handle() != handle {
        return Err(failed(&st, Some(&user), &user.username, "passkey not usable", &headers).await);
    }
    let stored = webauthn::StoredKey { credential_id: &key.credential_id, user: handle, static_state: &key.static_state, dynamic_state: &key.dynamic_state };
    match webauthn::finish_login(&st.rp, &state, &resp, stored) {
        Ok(a) => {
            db::passkey_used(&st.pool, key.id, &a.dynamic_state, a.sign_count, now()).await?;
            sign_in(&st, &user, "passkey", &headers).await
        }
        Err(webauthn::Refusal::CounterWentBack) => {
            db::passkey_compromised(&st.pool, key.id).await?;
            st.event(Some(&user), "passkey_compromised", Some(json!({ "name": key.name })), &headers).await;
            Err(ApiError::BadRequest("this passkey looks cloned and was blocked".into()))
        }
        Err(webauthn::Refusal::Invalid(e)) => {
            tracing::info!("passkey sign-in refused: {e}");
            Err(failed(&st, Some(&user), &user.username, "passkey", &headers).await)
        }
    }
}

async fn logout(s: Signed, State(st): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    db::delete_session(&st.pool, s.user.id, s.session.id).await?;
    st.event(Some(&s.user), "sign_out", None, &headers).await;
    let secure = st.cfg.cookie_secure;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, auth::cookie(auth::session_cookie_name(secure), "", 0, secure))]).into_response())
}

// --- my account ---

async fn me(s: Signed, State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let totp = db::get_totp(&st.pool, s.user.id).await?.is_some_and(|t| t.confirmed);
    let mut v = user_json(&s.user);
    v["session_id"] = json!(s.session.id);
    v["session_method"] = json!(s.session.method);
    v["totp"] = json!(totp);
    v["recovery_codes_left"] = json!(if totp { db::recovery_codes_left(&st.pool, s.user.id).await? } else { 0 });
    v["passkeys"] = json!(db::list_passkeys(&st.pool, s.user.id).await?.len());
    v["apps"] = json!(launcher(&st.cfg, &s.user));
    v["name"] = json!(st.cfg.name);
    v["version"] = json!(env!("CARGO_PKG_VERSION"));
    Ok(Json(v))
}

#[derive(Deserialize)]
struct MeBody {
    display_name: Option<String>,
    email: Option<String>,
}

/// Display name: up to 80 characters, no control characters. Email: printable ASCII with an `@`
/// (it is sent on in HTTP headers and compared without regard to case).
fn check_profile(display_name: Option<&str>, email: Option<&str>) -> ApiResult<()> {
    if display_name.is_some_and(|d| d.chars().count() > 80 || d.chars().any(char::is_control)) {
        return Err(ApiError::BadRequest("display name: up to 80 characters, no control characters".into()));
    }
    let bad_email = |e: &str| {
        let at = e.find('@');
        e.len() > 254 || !e.chars().all(|c| c.is_ascii_graphic()) || at.is_none_or(|i| i == 0 || i == e.len() - 1)
    };
    if email.is_some_and(|e| !e.is_empty() && bad_email(e)) {
        return Err(ApiError::BadRequest("email address looks wrong".into()));
    }
    Ok(())
}

/// A database error from writing a user: an address that another account has is the user's
/// mistake, not ours.
fn user_write_error(e: sqlx::Error) -> ApiError {
    match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::Conflict("that email address belongs to another account"),
        e => e.into(),
    }
}

async fn update_me(s: Signed, State(st): State<AppState>, Json(b): Json<MeBody>) -> ApiResult<StatusCode> {
    let display_name = b.display_name.map(|d| d.trim().to_string());
    let email = b.email.map(|e| Some(e.trim().to_string()).filter(|e| !e.is_empty()));
    check_profile(display_name.as_deref(), email.as_ref().and_then(|e| e.as_deref()))?;
    let patch = db::UserPatch {
        display_name,
        // an address the user types is theirs to claim, not confirmed; one left as it is keeps its mark
        email: email.filter(|e| *e != s.user.email).map(|e| (e, false)),
        ..Default::default()
    };
    db::update_user(&st.pool, s.user.id, &patch, now()).await.map_err(user_write_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswordBody {
    current: Option<String>,
    new: String,
}

async fn change_password(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<PasswordBody>) -> ApiResult<StatusCode> {
    auth::check_new_password(&b.new)?;
    if s.user.password_hash.is_some() {
        if !st.check_passphrase(&s.user, &headers, b.current.unwrap_or_default()).await? {
            return Err(ApiError::WrongPassword);
        }
    } else {
        // a first passphrase is a new way in: only right after signing in (with a passkey)
        st.require_recent_auth(&s, &headers, None).await?;
    }
    let hash = auth::hash_password_async(&st, b.new).await?;
    db::set_password(&st.pool, s.user.id, Some(&hash), now()).await?;
    let ended = db::delete_other_sessions(&st.pool, s.user.id, Some(s.session.id)).await?;
    st.event(Some(&s.user), "password_changed", Some(json!({ "other_sessions_ended": ended })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn sessions(s: Signed, State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let list = db::list_sessions(&st.pool, s.user.id, now()).await?;
    Ok(Json(json!(list.iter().map(|x| {
        let mut v = json!(x);
        v["current"] = json!(x.id == s.session.id);
        v
    }).collect::<Vec<_>>())))
}

async fn revoke_session(s: Signed, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if !db::delete_session(&st.pool, s.user.id, id).await? {
        return Err(ApiError::NotFound);
    }
    st.event(Some(&s.user), "session_revoked", Some(json!({ "session": id })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_others(s: Signed, State(st): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let n = db::delete_other_sessions(&st.pool, s.user.id, Some(s.session.id)).await?;
    st.event(Some(&s.user), "session_revoked", Some(json!({ "others": n })), &headers).await;
    Ok(Json(json!({ "ended": n })))
}

// --- passkeys ---

async fn passkeys(s: Signed, State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let list = db::list_passkeys(&st.pool, s.user.id).await?;
    Ok(Json(json!(list.iter().map(|k| json!({
        "id": k.id, "name": k.name, "created_at": k.created_at, "last_used_at": k.last_used_at, "compromised": k.compromised,
    })).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct PasskeyStartBody {
    /// The current passphrase, when the sign-in is not recent.
    password: Option<String>,
}

async fn passkey_add_start(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<PasskeyStartBody>) -> ApiResult<Json<Value>> {
    st.require_recent_auth(&s, &headers, b.password).await?;
    let existing = db::list_passkeys(&st.pool, s.user.id).await?;
    if existing.len() >= 10 {
        return Err(ApiError::BadRequest("up to 10 passkeys".into()));
    }
    let refs: Vec<webauthn::KeyRef<'_>> = existing.iter().map(|k| webauthn::KeyRef { credential_id: &k.credential_id, transports: &k.transports }).collect();
    let handle = auth::uuid_bytes(&s.user.uuid).ok_or(ApiError::Internal(anyhow::anyhow!("bad uuid")))?;
    let started = webauthn::start_registration(&st.rp, handle, &s.user.username, &s.user.display_name, &refs).map_err(|e| ApiError::Internal(anyhow::anyhow!(e.0)))?;
    Ok(begin(&st, CeremonyKind::Register { user_id: s.user.id }, started))
}

async fn passkey_add_finish(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<CeremonyBody>) -> ApiResult<Json<Value>> {
    let raw = serde_json::to_vec(&b.response).unwrap_or_default();
    let challenge = webauthn::registration_challenge(&raw).map_err(|e| ApiError::BadRequest(format!("passkey answer: {e}")))?;
    let state = take_ceremony(&st, &challenge, &CeremonyKind::Register { user_id: s.user.id })?;
    let key = webauthn::finish_registration(&st.rp, &state, &raw).map_err(|e| ApiError::BadRequest(e.0))?;
    let name = b.name.map(|n| n.trim().chars().filter(|c| !c.is_control()).take(60).collect::<String>()).filter(|n| !n.is_empty()).unwrap_or_else(|| "Passkey".into());
    let id = db::add_passkey(
        &st.pool,
        &db::NewPasskey {
            user_id: s.user.id,
            name: &name,
            credential_id: &key.credential_id,
            transports: &key.transports,
            static_state: &key.static_state,
            dynamic_state: &key.dynamic_state,
            sign_count: key.sign_count,
            aaguid: &key.aaguid,
        },
        now(),
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::Conflict("this passkey is already registered"),
        e => e.into(),
    })?;
    st.event(Some(&s.user), "passkey_added", Some(json!({ "name": name })), &headers).await;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn passkey_rename(s: Signed, State(st): State<AppState>, Path(id): Path<i64>, Json(b): Json<NameBody>) -> ApiResult<StatusCode> {
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("name: 1-60 characters, no control characters".into()));
    }
    if db::rename_passkey(&st.pool, s.user.id, id, name).await? { Ok(StatusCode::NO_CONTENT) } else { Err(ApiError::NotFound) }
}

async fn passkey_delete(s: Signed, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let keys = db::list_passkeys(&st.pool, s.user.id).await?;
    let Some(k) = keys.iter().find(|k| k.id == id) else { return Err(ApiError::NotFound) };
    if s.user.password_hash.is_none() && keys.iter().filter(|x| !x.compromised).count() <= 1 && !k.compromised {
        return Err(ApiError::BadRequest("set a password first: this is your only way to sign in".into()));
    }
    db::delete_passkey(&st.pool, s.user.id, id).await?;
    st.event(Some(&s.user), "passkey_removed", Some(json!({ "name": k.name })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

// --- TOTP ---

async fn totp_start(s: Signed, State(st): State<AppState>) -> ApiResult<Json<Value>> {
    if s.user.password_hash.is_none() {
        return Err(ApiError::BadRequest("an authenticator code is a second step after a password; set a password first".into()));
    }
    let secret = totp::new_secret();
    if !db::start_totp(&st.pool, s.user.id, &st.keys.seal(&secret), now()).await? {
        return Err(ApiError::Conflict("two-step sign-in is already on"));
    }
    let url = totp::otpauth_url(&secret, &st.cfg.name, &s.user.username);
    Ok(Json(json!({ "secret": totp::secret_base32(&secret), "otpauth_url": url, "qr_svg": totp::qr_svg(&url) })))
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

async fn new_recovery_codes(st: &AppState, user: &User) -> ApiResult<Vec<String>> {
    let codes = totp::new_recovery_codes();
    let macs: Vec<String> = codes.iter().map(|c| totp::recovery_mac(&st.keys, c)).collect();
    db::set_recovery_codes(&st.pool, user.id, &macs).await?;
    Ok(codes)
}

async fn totp_confirm(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<CodeBody>) -> ApiResult<Json<Value>> {
    let t = db::get_totp(&st.pool, s.user.id).await?.ok_or(ApiError::BadRequest("start the setup first".into()))?;
    if t.confirmed {
        return Err(ApiError::Conflict("two-step sign-in is already on"));
    }
    let secret = st.keys.open(&t.secret)?;
    match totp::matching_step(&secret, &b.code, now() as u64) {
        Some(step) if db::use_totp_step(&st.pool, s.user.id, step, true).await? => {}
        _ => return Err(ApiError::BadRequest("that code does not match; check the device's clock".into())),
    }
    let codes = new_recovery_codes(&st, &s.user).await?;
    st.event(Some(&s.user), "totp_enabled", None, &headers).await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
struct PasswordConfirm {
    password: String,
}

async fn totp_disable(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<PasswordConfirm>) -> ApiResult<StatusCode> {
    if !st.check_passphrase(&s.user, &headers, b.password).await? {
        return Err(ApiError::WrongPassword);
    }
    if db::delete_totp(&st.pool, s.user.id).await? {
        st.event(Some(&s.user), "totp_disabled", None, &headers).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn recovery_regenerate(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<PasswordConfirm>) -> ApiResult<Json<Value>> {
    if !db::get_totp(&st.pool, s.user.id).await?.is_some_and(|t| t.confirmed) {
        return Err(ApiError::BadRequest("two-step sign-in is off".into()));
    }
    if !st.check_passphrase(&s.user, &headers, b.password).await? {
        return Err(ApiError::WrongPassword);
    }
    let codes = new_recovery_codes(&st, &s.user).await?;
    st.event(Some(&s.user), "recovery_codes_created", None, &headers).await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
struct EventsQuery {
    before: Option<i64>,
    user: Option<i64>,
}

async fn my_events(s: Signed, State(st): State<AppState>, Query(q): Query<EventsQuery>) -> ApiResult<Json<Value>> {
    Ok(Json(json!(db::events(&st.pool, Some(s.user.id), q.before, 100).await?)))
}

// --- admin ---

async fn admin_users(_a: Admin, State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let users = db::list_users(&st.pool).await?;
    let mut out = Vec::with_capacity(users.len());
    for u in &users {
        let mut v = user_json(u);
        v["totp"] = json!(db::get_totp(&st.pool, u.id).await?.is_some_and(|t| t.confirmed));
        v["passkeys"] = json!(db::list_passkeys(&st.pool, u.id).await?.len());
        out.push(v);
    }
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
struct NewUserBody {
    username: String,
    #[serde(default)]
    display_name: String,
    email: Option<String>,
    password: Option<String>,
    #[serde(default)]
    is_admin: bool,
    #[serde(default)]
    groups: Vec<String>,
}

fn check_groups(groups: &[String]) -> ApiResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for g in groups {
        let g = g.trim().to_ascii_lowercase();
        if g.is_empty() {
            continue;
        }
        if g.len() > 40 || !g.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(ApiError::BadRequest(format!("group {g:?}: letters, digits, '-', '_', '.'")));
        }
        if !out.contains(&g) {
            out.push(g);
        }
    }
    Ok(out)
}

async fn admin_create_user(a: Admin, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<NewUserBody>) -> ApiResult<Json<Value>> {
    let username = b.username.trim().to_string();
    auth::check_username(&username)?;
    let email = b.email.map(|e| e.trim().to_string()).filter(|e| !e.is_empty());
    check_profile(Some(&b.display_name), email.as_deref())?;
    let groups = check_groups(&b.groups)?;
    let hash = match b.password {
        Some(p) if !p.is_empty() => {
            auth::check_new_password(&p)?;
            Some(auth::hash_password_async(&st, p).await?)
        }
        _ => None,
    };
    let uuid = auth::new_uuid();
    let nu = db::NewUser {
        uuid: &uuid,
        username: &username,
        display_name: b.display_name.trim(),
        email: email.as_deref(),
        email_verified: true,
        password_hash: hash.as_deref(),
        is_admin: b.is_admin,
        groups: &groups,
    };
    let id = db::create_user(&st.pool, &nu, now()).await.map_err(user_write_error)?.ok_or(ApiError::Conflict("username is taken"))?;
    st.event(Some(&a.0.user), "user_created", Some(json!({ "username": username, "admin": b.is_admin })), &headers).await;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct UserPatchBody {
    display_name: Option<String>,
    email: Option<String>,
    is_admin: Option<bool>,
    disabled: Option<bool>,
    groups: Option<Vec<String>>,
}

async fn admin_update_user(a: Admin, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<UserPatchBody>) -> ApiResult<StatusCode> {
    let target = db::user_by_id(&st.pool, id).await?.ok_or(ApiError::NotFound)?;
    let email = b.email.map(|e| Some(e.trim().to_string()).filter(|e| !e.is_empty()));
    check_profile(b.display_name.as_deref(), email.as_ref().and_then(|e| e.as_deref()))?;
    let demoting = (b.is_admin == Some(false) || b.disabled == Some(true)) && target.is_admin && !target.disabled;
    if demoting && db::admin_count(&st.pool).await? <= 1 {
        return Err(ApiError::BadRequest("keep at least one active admin".into()));
    }
    if id == a.0.user.id && b.disabled == Some(true) {
        return Err(ApiError::BadRequest("you cannot disable yourself".into()));
    }
    let patch = db::UserPatch {
        display_name: b.display_name.map(|d| d.trim().to_string()),
        // an address an admin saves counts as confirmed
        email: email.map(|e| (e, true)),
        is_admin: b.is_admin,
        disabled: b.disabled,
        groups: b.groups.as_deref().map(check_groups).transpose()?,
    };
    db::update_user(&st.pool, id, &patch, now()).await.map_err(user_write_error)?;
    st.event(Some(&a.0.user), "user_updated", Some(json!({ "username": target.username })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_delete_user(a: Admin, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if id == a.0.user.id {
        return Err(ApiError::BadRequest("you cannot delete yourself".into()));
    }
    let target = db::user_by_id(&st.pool, id).await?.ok_or(ApiError::NotFound)?;
    if target.is_admin && db::admin_count(&st.pool).await? <= 1 {
        return Err(ApiError::BadRequest("keep at least one active admin".into()));
    }
    db::delete_user(&st.pool, id).await?;
    st.event(Some(&a.0.user), "user_deleted", Some(json!({ "username": target.username })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SetPasswordBody {
    password: String,
}

async fn admin_set_password(a: Admin, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<SetPasswordBody>) -> ApiResult<StatusCode> {
    auth::check_new_password(&b.password)?;
    let target = db::user_by_id(&st.pool, id).await?.ok_or(ApiError::NotFound)?;
    let hash = auth::hash_password_async(&st, b.password).await?;
    db::set_password(&st.pool, id, Some(&hash), now()).await?;
    // everyone signed in with the old passphrase is out; an admin changing their own keeps this session
    db::delete_other_sessions(&st.pool, id, (id == a.0.user.id).then_some(a.0.session.id)).await?;
    st.event(Some(&a.0.user), "admin_password_reset", Some(json!({ "username": target.username })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_reset_totp(a: Admin, State(st): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let target = db::user_by_id(&st.pool, id).await?.ok_or(ApiError::NotFound)?;
    db::delete_totp(&st.pool, id).await?;
    st.event(Some(&a.0.user), "admin_totp_reset", Some(json!({ "username": target.username })), &headers).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_events(_a: Admin, State(st): State<AppState>, Query(q): Query<EventsQuery>) -> ApiResult<Json<Value>> {
    Ok(Json(json!(db::events(&st.pool, q.user, q.before, 200).await?)))
}

async fn admin_apps(_a: Admin, State(st): State<AppState>) -> Json<Value> {
    let base = &st.cfg.public_url;
    Json(json!({
        "issuer": base,
        "discovery": format!("{base}/.well-known/openid-configuration"),
        "clients": st.cfg.clients.iter().map(|c| json!({
            "id": c.id, "name": c.name, "url": c.url, "redirect_uris": c.redirect_uris, "public": c.public, "allowed_groups": c.allowed_groups,
        })).collect::<Vec<_>>(),
        "gates": st.cfg.gates.iter().map(|g| json!({ "host": g.host, "name": g.name, "allowed_groups": g.allowed_groups })).collect::<Vec<_>>(),
    }))
}
