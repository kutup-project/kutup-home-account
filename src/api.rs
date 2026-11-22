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

use crate::auth::{self, Admin, Limiter, Signed};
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
    pub pending: Arc<Mutex<HashMap<String, Pending>>>,
    pub ceremonies: Arc<Mutex<HashMap<Vec<u8>, Ceremony>>>,
    pub status: crate::dashboard::SharedStatus,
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

    pub fn prune_memory(&self) {
        let now = now();
        self.pending.lock().unwrap().retain(|_, p| p.expires > now);
        self.ceremonies.lock().unwrap().retain(|_, c| c.expires > now);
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
    app.with_state(st)
        .layer(TraceLayer::new_for_http())
        .layer(header_layer(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; \
             object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ))
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::X_FRAME_OPTIONS, "DENY"))
}

fn header_layer(name: header::HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value))
}

fn user_json(u: &User) -> Value {
    json!({
        "id": u.id, "uuid": u.uuid, "username": u.username, "display_name": u.display_name, "email": u.email,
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

/// Creates the account session; sets the session and known-client cookies.
async fn sign_in(st: &AppState, user: &User, method: &str, headers: &HeaderMap) -> ApiResult<Response> {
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
    st.limiter.lock().unwrap().record_success(&user.username, ip.as_deref().unwrap_or("-"));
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

async fn failed(st: &AppState, user: Option<&User>, username: &str, ip: &str, is_known: bool, why: &str, headers: &HeaderMap) -> ApiError {
    st.limiter.lock().unwrap().record_failure(username, ip, is_known, now());
    let mut e = NewEvent {
        user_id: user.map(|u| u.id),
        username: Some(username),
        kind: "sign_in_failed",
        detail: Some(json!({ "reason": why }).to_string()),
        ip: Some(ip),
        user_agent: None,
    };
    let ua = auth::user_agent(headers);
    e.user_agent = ua.as_deref();
    let _ = db::log_event(&st.pool, e, now()).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    ApiError::WrongPassword
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(State(st): State<AppState>, headers: HeaderMap, Json(b): Json<LoginBody>) -> ApiResult<Response> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    let username = b.username.trim().to_string();
    let ip = auth::client_ip(&headers).unwrap_or_else(|| "-".into());
    let user = db::user_by_name(&st.pool, &username).await?;
    let is_known = user.as_ref().is_some_and(|u| known(&st, &headers, u));
    if st.limiter.lock().unwrap().locked(&username, &ip, is_known, now()) {
        return Err(ApiError::TooManyRequests);
    }
    let ok = auth::verify_password_async(&st, b.password, user.as_ref().and_then(|u| u.password_hash.clone())).await;
    let user = match user {
        Some(u) if ok && !u.disabled => u,
        u => return Err(failed(&st, u.as_ref(), &username, &ip, is_known, "password", &headers).await),
    };
    if db::get_totp(&st.pool, user.id).await?.is_some_and(|t| t.confirmed) {
        let token = auth::new_token();
        st.pending.lock().unwrap().insert(auth::hash_token(&token), Pending { user_id: user.id, expires: now() + 300, attempts: 0 });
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
    let method = if let Some(code) = b.code.as_deref().filter(|c| !c.trim().is_empty()) {
        let t = db::get_totp(&st.pool, user.id).await?.filter(|t| t.confirmed).ok_or(ApiError::Unauthorized)?;
        let secret = st.keys.open(&t.secret)?;
        let step = totp::matching_step(&secret, code, now() as u64);
        match step {
            Some(s) if db::use_totp_step(&st.pool, user.id, s, false).await? => "password+totp",
            _ => return Err(failed(&st, Some(&user), &user.username, &ip, known(&st, &headers, &user), "totp", &headers).await),
        }
    } else if let Some(code) = b.recovery_code.as_deref() {
        if db::use_recovery_code(&st.pool, user.id, &totp::recovery_mac(&st.keys, code), now()).await? {
            st.event(Some(&user), "recovery_code_used", Some(json!({ "left": db::recovery_codes_left(&st.pool, user.id).await? })), &headers).await;
            "password+recovery"
        } else {
            return Err(failed(&st, Some(&user), &user.username, &ip, known(&st, &headers, &user), "recovery code", &headers).await);
        }
    } else {
        return Err(ApiError::BadRequest("code required".into()));
    };
    st.pending.lock().unwrap().remove(&key);
    sign_in(&st, &user, method, &headers).await
}

#[derive(Deserialize)]
struct CeremonyBody {
    response: Value,
    name: Option<String>,
}

fn begin(st: &AppState, kind: CeremonyKind, started: webauthn::Started) -> Json<Value> {
    st.prune_memory();
    st.ceremonies.lock().unwrap().insert(started.challenge, Ceremony { kind, state: started.state, expires: now() + 300 });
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
    let started = webauthn::start_login(&st.rp).map_err(|e| ApiError::Internal(anyhow::anyhow!(e.0)))?;
    Ok(begin(&st, CeremonyKind::Login, started))
}

async fn passkey_login_finish(State(st): State<AppState>, headers: HeaderMap, Json(b): Json<CeremonyBody>) -> ApiResult<Response> {
    auth::check_origin(&axum::http::Method::POST, &headers, &st.cfg.public_url)?;
    let raw = serde_json::to_vec(&b.response).unwrap_or_default();
    let resp = webauthn::LoginResponse::parse(&raw).map_err(|e| ApiError::BadRequest(format!("passkey answer: {e}")))?;
    let state = take_ceremony(&st, &resp.challenge().map_err(|e| ApiError::BadRequest(e.0))?, &CeremonyKind::Login)?;
    let ip = auth::client_ip(&headers).unwrap_or_else(|| "-".into());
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
        return Err(failed(&st, Some(&user), &user.username, &ip, true, "passkey not usable", &headers).await);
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
            Err(failed(&st, Some(&user), &user.username, &ip, true, "passkey", &headers).await)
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

fn check_profile(display_name: &Option<String>, email: &Option<String>) -> ApiResult<()> {
    if display_name.as_ref().is_some_and(|d| d.chars().count() > 80) {
        return Err(ApiError::BadRequest("display name: up to 80 characters".into()));
    }
    if email.as_ref().is_some_and(|e| !e.is_empty() && (e.len() > 254 || !e.contains('@') || e.contains(char::is_whitespace))) {
        return Err(ApiError::BadRequest("email address looks wrong".into()));
    }
    Ok(())
}

async fn update_me(s: Signed, State(st): State<AppState>, Json(b): Json<MeBody>) -> ApiResult<StatusCode> {
    check_profile(&b.display_name, &b.email)?;
    let patch = db::UserPatch {
        display_name: b.display_name.map(|d| d.trim().to_string()),
        email: b.email.map(|e| Some(e.trim().to_string()).filter(|e| !e.is_empty())),
        is_admin: None,
        disabled: None,
        groups: None,
    };
    db::update_user(&st.pool, s.user.id, &patch, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswordBody {
    current: Option<String>,
    new: String,
}

async fn change_password(s: Signed, State(st): State<AppState>, headers: HeaderMap, Json(b): Json<PasswordBody>) -> ApiResult<StatusCode> {
    auth::check_new_password(&b.new)?;
    if let Some(hash) = s.user.password_hash.clone()
        && !auth::verify_password_async(&st, b.current.unwrap_or_default(), Some(hash)).await
    {
        return Err(ApiError::WrongPassword);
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

async fn passkey_add_start(s: Signed, State(st): State<AppState>) -> ApiResult<Json<Value>> {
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
    let name = b.name.map(|n| n.trim().chars().take(60).collect::<String>()).filter(|n| !n.is_empty()).unwrap_or_else(|| "Passkey".into());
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
    if name.is_empty() || name.chars().count() > 60 {
        return Err(ApiError::BadRequest("name: 1-60 characters".into()));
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
    if !auth::verify_password_async(&st, b.password, s.user.password_hash.clone()).await {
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
    if !auth::verify_password_async(&st, b.password, s.user.password_hash.clone()).await {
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
    check_profile(&Some(b.display_name.clone()), &email)?;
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
        password_hash: hash.as_deref(),
        is_admin: b.is_admin,
        groups: &groups,
    };
    let id = db::create_user(&st.pool, &nu, now()).await?.ok_or(ApiError::Conflict("username is taken"))?;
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
    check_profile(&b.display_name, &b.email)?;
    let demoting = (b.is_admin == Some(false) || b.disabled == Some(true)) && target.is_admin && !target.disabled;
    if demoting && db::admin_count(&st.pool).await? <= 1 {
        return Err(ApiError::BadRequest("keep at least one active admin".into()));
    }
    if id == a.0.user.id && b.disabled == Some(true) {
        return Err(ApiError::BadRequest("you cannot disable yourself".into()));
    }
    let patch = db::UserPatch {
        display_name: b.display_name.map(|d| d.trim().to_string()),
        email: b.email.map(|e| Some(e.trim().to_string()).filter(|e| !e.is_empty())),
        is_admin: b.is_admin,
        disabled: b.disabled,
        groups: b.groups.as_deref().map(check_groups).transpose()?,
    };
    db::update_user(&st.pool, id, &patch, now()).await?;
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
    if id != a.0.user.id {
        db::delete_other_sessions(&st.pool, id, None).await?;
    }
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
