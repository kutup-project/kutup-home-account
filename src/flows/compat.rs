//! Backward compatibility: what an earlier build wrote, this build must still read.
//!
//! The files in `tests/fixtures/previous-build/` were written by the revision named in
//! `expected.json` (sqlx 0.8, p256 0.13), with the generator kept next to them
//! (`fixture_gen.rs`): a database with all migrations applied and one account (passphrase, TOTP,
//! a recovery code, a session, a passkey that signed in once), and the three key files.
//! `expected.json` holds what that build read back and computed itself. All of it is throwaway
//! test data.

use std::path::{Path, PathBuf};

use super::*;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/previous-build");
const DATABASE: &[u8] = include_bytes!("../../tests/fixtures/previous-build/accounts.sqlite3");
const EXPECTED: &str = include_str!("../../tests/fixtures/previous-build/expected.json");
/// The names the old build ran under; its passkey and token were made for them.
const OLD_RP: &str = "accounts.example.com";
const OLD_ORIGIN: &str = "https://accounts.example.com";

fn expected() -> Value {
    serde_json::from_str(EXPECTED).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn old_keys() -> keys::Keys {
    keys::Keys::load(&Path::new(DIR).join("keys")).unwrap()
}

/// A private copy of the old database file, removed again on drop.
struct OldDb(PathBuf);

impl OldDb {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kha-compat-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("accounts.sqlite3"), DATABASE).unwrap();
        OldDb(dir)
    }
    fn path(&self) -> PathBuf {
        self.0.join("accounts.sqlite3")
    }
}

impl Drop for OldDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn old_key_files_give_the_same_signing_key() {
    let (e, k) = (expected(), old_keys());
    assert_eq!(k.kid, e["kid"].as_str().unwrap());
    assert_eq!(k.jwks(), e["jwks"]);
    // a token the old build signed still verifies …
    assert_eq!(k.verify_own_jwt(e["id_token"].as_str().unwrap()).unwrap(), e["id_token_claims"]);
    // … and signing is deterministic (RFC 6979), so the same claims give the very same token
    assert_eq!(k.sign_jwt(&e["id_token_claims"]), e["id_token"].as_str().unwrap());
    // the other two files: keyed hashes come out the same
    assert_eq!(auth::known_mark(&k, e["user"]["uuid"].as_str().unwrap()), e["known_mark"].as_str().unwrap());
    assert_eq!(k.mac_hex("recovery-code", b"fixture-recovery-code"), e["recovery_mac"].as_str().unwrap());
}

#[tokio::test]
async fn old_database_opens_migrates_and_reads_back() {
    let (e, k, file) = (expected(), old_keys(), OldDb::new("db"));
    // `open` runs the migrator: it fails if an applied migration's checksum no longer matches
    let pool = db::open(&file.path()).await.unwrap();
    let applied: Vec<(i64, Vec<u8>, bool)> = sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version").fetch_all(&pool).await.unwrap();
    let recorded: Vec<(i64, Vec<u8>)> = e["migrations"].as_array().unwrap().iter().map(|m| (m[0].as_i64().unwrap(), unhex(&m[1]))).collect();
    let embedded: Vec<(i64, Vec<u8>)> = sqlx::migrate!().iter().map(|m| (m.version, m.checksum.to_vec())).collect();
    assert!(applied.iter().all(|m| m.2));
    assert_eq!(embedded[..recorded.len()], recorded[..], "this build computes the checksums the old one recorded");
    assert_eq!(applied.into_iter().map(|m| (m.0, m.1)).collect::<Vec<_>>(), embedded, "the later migrations were added, nothing else changed");

    let (eu, es, ep) = (&e["user"], &e["session"], &e["passkey"]);
    let u = db::user_by_name(&pool, "ALICE").await.unwrap().unwrap();
    assert_eq!((u.id, u.uuid.as_str(), u.username.as_str(), u.display_name.as_str()), (eu["id"].as_i64().unwrap(), eu["uuid"].as_str().unwrap(), "alice", "Alice Example"));
    assert_eq!((u.verified_email(), u.is_admin, u.disabled, u.groups()), (Some("alice@example.com"), true, false, vec!["family".to_string()]));
    assert_eq!((u.created_at, u.last_login_at), (eu["created_at"].as_i64().unwrap(), eu["last_login_at"].as_i64()));
    assert_eq!(db::list_users(&pool).await.unwrap().len(), 1);
    assert!(auth::verify_password(&k, e["passphrase"].as_str().unwrap(), u.password_hash.as_deref().unwrap()));
    assert!(!auth::verify_password(&k, "another passphrase", u.password_hash.as_deref().unwrap()));

    let s = db::session_by_token(&pool, es["token_hash"].as_str().unwrap(), now()).await.unwrap().unwrap();
    assert_eq!((s.id, s.user_id, s.method.as_str(), s.ip.as_deref(), s.user_agent.as_deref()), (es["id"].as_i64().unwrap(), u.id, "password", Some("192.0.2.7"), Some("fixture/1.0")));
    assert_eq!((s.created_at, s.expires_at), (es["created_at"].as_i64().unwrap(), es["expires_at"].as_i64().unwrap()));

    let p = db::passkey_by_credential(&pool, &unhex(&ep["credential_id_hex"])).await.unwrap().unwrap();
    assert_eq!((p.id, p.user_id, p.name.as_str(), p.compromised, p.last_used_at), (ep["id"].as_i64().unwrap(), u.id, "Fixture key", false, Some(1_700_000_400)));
    assert_eq!((p.transports, p.static_state, p.dynamic_state), (unhex(&ep["transports_hex"]), unhex(&ep["static_state_hex"]), unhex(&ep["dynamic_state_hex"])));
    assert_eq!(db::list_passkeys(&pool, u.id).await.unwrap().len(), 1);

    let t = db::get_totp(&pool, u.id).await.unwrap().unwrap();
    assert!(t.confirmed);
    assert_eq!(k.open(&t.secret).unwrap(), unhex(&e["totp_seed_hex"]));
    assert_eq!(db::recovery_codes_left(&pool, u.id).await.unwrap(), 1);
    assert!(db::use_recovery_code(&pool, u.id, e["recovery_mac"].as_str().unwrap(), now()).await.unwrap());
    let ev = db::events(&pool, Some(u.id), None, 10).await.unwrap();
    assert_eq!((ev.len(), ev[0].kind.as_str(), ev[0].detail.as_deref()), (1, "user_created", Some("{\"via\":\"fixture\"}")));

    // and it can be written to, closed and opened again
    let sid = db::create_session(&pool, &db::NewSession { token_hash: "new", user_id: u.id, method: "passkey", ip: None, user_agent: None, expires_at: now() + 60 }, now()).await.unwrap();
    pool.close().await;
    let pool = db::open(&file.path()).await.unwrap();
    assert!(db::session_by_id(&pool, sid, now()).await.unwrap().is_some());
    pool.close().await;
}

/// The stored credential (`static_state`, `dynamic_state`, transports) as `webauthn_rp` encoded it
/// in the old build: it decodes, verifies the next assertion and keeps counting.
#[test]
fn old_stored_passkey_decodes_and_verifies() {
    let e = expected();
    let (ep, user) = (&e["passkey"], auth::uuid_bytes(e["user"]["uuid"].as_str().unwrap()).unwrap());
    let rp = webauthn::RelyingParty::new(OLD_RP, vec![OLD_ORIGIN.into()]).unwrap();
    let (id, statik, mut dynamic) = (unhex(&ep["credential_id_hex"]), unhex(&ep["static_state_hex"]), unhex(&ep["dynamic_state_hex"]));
    let mut a = Authenticator::new(unhex(&ep["authenticator_seed_hex"]).try_into().unwrap(), id.clone(), user.to_vec());
    a.counter = ep["counter"].as_u64().unwrap() as u32;

    // a stored key is listed in `excludeCredentials` when the account adds another one
    let again = webauthn::start_registration(&rp, user, "alice", "", &[webauthn::KeyRef { credential_id: &id, transports: &unhex(&ep["transports_hex"]) }]).unwrap();
    let options: Value = serde_json::from_str(&again.options_json).unwrap();
    let excluded = &options.get("publicKey").unwrap_or(&options)["excludeCredentials"][0];
    assert_eq!(excluded["id"], URL_SAFE_NO_PAD.encode(&id));
    assert_eq!(excluded["transports"], json!(["hybrid", "internal"]));

    for n in 1..=2 {
        let login = webauthn::start_login(&rp).unwrap();
        let resp = webauthn::LoginResponse::parse(&a.assert(&login.options_json, OLD_RP, OLD_ORIGIN, true)).unwrap();
        let key = webauthn::StoredKey { credential_id: &id, user, static_state: &statik, dynamic_state: &dynamic };
        let ok = webauthn::finish_login(&rp, &login.state, &resp, key).unwrap_or_else(|r| panic!("{r:?}"));
        assert_eq!(ok.sign_count, ep["sign_count"].as_u64().unwrap() as u32 + n);
        dynamic = ok.dynamic_state;
    }
    // the stored counter still catches a replay
    let login = webauthn::start_login(&rp).unwrap();
    let resp = webauthn::LoginResponse::parse(&a.assert(&login.options_json, OLD_RP, OLD_ORIGIN, false)).unwrap();
    let key = webauthn::StoredKey { credential_id: &id, user, static_state: &statik, dynamic_state: &dynamic };
    assert!(matches!(webauthn::finish_login(&rp, &login.state, &resp, key), Err(webauthn::Refusal::CounterWentBack)));
}

/// The whole server on the old database and keys: the old session, the old passphrase and the old
/// passkey all sign in, and the ID token is signed with the key apps already know.
#[tokio::test]
async fn old_installation_keeps_working() {
    let (e, file) = (expected(), OldDb::new("http"));
    let mut cfg = config::test_config();
    cfg.cookie_secure = true;
    let rp = Arc::new(webauthn::RelyingParty::new(&cfg.rp_id(), vec![cfg.public_url.clone()]).unwrap());
    let mut st = AppState::new(Arc::new(cfg), db::open(&file.path()).await.unwrap(), Arc::new(old_keys()), rp);
    st.fail_delay = std::time::Duration::from_millis(5);
    let app = api::router(st.clone());

    // a browser that was signed in before the upgrade still is
    let me = call(&app, "GET", "/api/me", Some("__Host-kutup_accounts=fixture-session-token"), None, &[]).await;
    assert_eq!((me.status, me.body["username"].as_str()), (StatusCode::OK, Some("alice")), "{:?}", me.body);
    assert_eq!(call(&app, "GET", "/oauth2/jwks", None, None, &[]).await.body, e["jwks"]);

    // passphrase: accepted, then the second step (TOTP was on) with a code from the old seed
    let r = call(&app, "POST", "/api/login", None, Some(json!({"username": "alice", "password": e["passphrase"]})), &[]).await;
    assert_eq!(r.body["second_factor"], "totp", "{:?}", r.body);
    let code = totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, unhex(&e["totp_seed_hex"])).generate(now() as u64);
    let r = call(&app, "POST", "/api/login/totp", None, Some(json!({"token": r.body["token"], "code": code})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let c = format!("__Host-kutup_accounts={}", r.cookie("__Host-kutup_accounts").unwrap());
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.body["session_method"], "password+totp");

    // passkey
    let ep = &e["passkey"];
    let mut a = Authenticator::new(unhex(&ep["authenticator_seed_hex"]).try_into().unwrap(), unhex(&ep["credential_id_hex"]), auth::uuid_bytes(e["user"]["uuid"].as_str().unwrap()).unwrap().to_vec());
    a.counter = ep["counter"].as_u64().unwrap() as u32;
    let opts = call(&app, "POST", "/api/login/passkey/start", None, Some(json!({})), &[]).await.body;
    let resp: Value = serde_json::from_slice(&a.assert(&opts.to_string(), "account.example.com", ORIGIN, true)).unwrap();
    let r = call(&app, "POST", "/api/login/passkey/finish", None, Some(json!({"response": resp})), &[]).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let c = format!("__Host-kutup_accounts={}", r.cookie("__Host-kutup_accounts").unwrap());
    assert_eq!(call(&app, "GET", "/api/me", Some(&c), None, &[]).await.body["session_method"], "passkey");
    let listed = call(&app, "GET", "/api/me/passkeys", Some(&c), None, &[]).await.body;
    assert_eq!(listed.to_string().matches("Fixture key").count(), 1, "{listed}");
    let count: i64 = sqlx::query_scalar("SELECT sign_count FROM passkeys WHERE credential_id = ?").bind(&a.credential_id[..]).fetch_one(&st.pool).await.unwrap();
    assert_eq!(count, ep["sign_count"].as_i64().unwrap() + 1, "the counter moved on in the old row");
    st.pool.close().await;
}
