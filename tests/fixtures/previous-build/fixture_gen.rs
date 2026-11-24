//! Fixture generator for the backward-compatibility tests in `src/compat.rs`. Not compiled here.
//!
//! It was run once inside a checkout of the revision named in `expected.json` (added there as
//! `#[cfg(test)] mod fixture_gen;` in `src/main.rs`, `KHA_FIXTURE_OUT=/out cargo test fixture_gen`)
//! so that the files next to it were written by that build: its sqlx, its P-256 stack, its
//! `webauthn_rp`. Everything in them is throwaway test data made up for this purpose.

use std::path::PathBuf;

use crate::webauthn::soft::Authenticator;
use crate::{auth, db, keys, webauthn};

const RP: &str = "accounts.example.com";
const ORIGIN: &str = "https://accounts.example.com";
const PASSPHRASE: &str = "correct horse battery";
const SEED: [u8; 32] = [4; 32];

#[tokio::test]
async fn generate() {
    let Some(out) = std::env::var_os("KHA_FIXTURE_OUT").map(PathBuf::from) else { return };
    // key files, as `init` makes them
    let keys_dir = out.join("keys");
    assert_eq!(keys::Keys::create_missing(&keys_dir).unwrap().len(), 3);
    let k = keys::Keys::load(&keys_dir).unwrap();

    // database, as the server opens it (WAL, migrations 1-4)
    let db_path = out.join("accounts.sqlite3");
    let pool = db::open(&db_path).await.unwrap();
    let uuid = auth::new_uuid();
    let hash = auth::hash_password(&k, PASSPHRASE).unwrap();
    let groups = ["family".to_string()];
    let nu = db::NewUser { uuid: &uuid, username: "alice", display_name: "Alice Example", email: Some("alice@example.com"), email_verified: true, password_hash: Some(&hash), is_admin: true, groups: &groups };
    let uid = db::create_user(&pool, &nu, 1_700_000_000).await.unwrap().unwrap();
    let token_hash = auth::hash_token("fixture-session-token");
    let ns = db::NewSession { token_hash: &token_hash, user_id: uid, method: "password", ip: Some("192.0.2.7"), user_agent: Some("fixture/1.0"), expires_at: 4_000_000_000 };
    let sid = db::create_session(&pool, &ns, 1_700_000_100).await.unwrap();
    let totp_seed = b"0123456789abcdefghij";
    assert!(db::start_totp(&pool, uid, &k.seal(totp_seed), 1_700_000_200).await.unwrap());
    assert!(db::use_totp_step(&pool, uid, 56_666_673, true).await.unwrap());
    let recovery_mac = k.mac_hex("recovery-code", b"fixture-recovery-code");
    db::set_recovery_codes(&pool, uid, &[recovery_mac.clone()]).await.unwrap();

    // a passkey registered and used once by this build
    let rp = webauthn::RelyingParty::new(RP, vec![ORIGIN.into()]).unwrap();
    let handle = auth::uuid_bytes(&uuid).unwrap();
    let credential_id = vec![5u8; 32];
    let mut a = Authenticator::new(SEED, credential_id.clone(), handle.to_vec());
    let started = webauthn::start_registration(&rp, handle, "alice", "Alice Example", &[]).unwrap();
    let reg = a.register(&started.options_json, RP, ORIGIN);
    let key = webauthn::finish_registration(&rp, &started.state, &reg).unwrap();
    let nk = db::NewPasskey { user_id: uid, name: "Fixture key", credential_id: &key.credential_id, transports: &key.transports, static_state: &key.static_state, dynamic_state: &key.dynamic_state, sign_count: key.sign_count, aaguid: &key.aaguid };
    let pid = db::add_passkey(&pool, &nk, 1_700_000_300).await.unwrap();
    let login = webauthn::start_login(&rp).unwrap();
    let resp = webauthn::LoginResponse::parse(&a.assert(&login.options_json, RP, ORIGIN, true)).unwrap();
    let stored = webauthn::StoredKey { credential_id: &key.credential_id, user: handle, static_state: &key.static_state, dynamic_state: &key.dynamic_state };
    let ok = webauthn::finish_login(&rp, &login.state, &resp, stored).ok().unwrap();
    db::passkey_used(&pool, pid, &ok.dynamic_state, ok.sign_count, 1_700_000_400).await.unwrap();
    db::log_event(&pool, db::NewEvent { user_id: Some(uid), username: Some("alice"), kind: "user_created", detail: Some("{\"via\":\"fixture\"}".into()), ip: None, user_agent: None }, 1_700_000_000).await.unwrap();

    let migrations: Vec<(i64, String)> = sqlx::query_as::<_, (i64, Vec<u8>)>("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|(v, c)| (v, keys::hex(&c)))
        .collect();
    // one file: fold the write-ahead log back into the database
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&pool).await.unwrap();
    pool.close().await;

    let claims = serde_json::json!({"iss": "https://accounts.example.com", "sub": uuid, "aud": "books", "iat": 1_700_000_000, "exp": 1_700_000_600});
    let expected = serde_json::json!({
        "revision": env!("KHA_FIXTURE_REV"),
        "kid": k.kid,
        "jwks": k.jwks(),
        "id_token": k.sign_jwt(&claims),
        "id_token_claims": claims,
        "passphrase": PASSPHRASE,
        "totp_seed_hex": keys::hex(totp_seed),
        "recovery_mac": recovery_mac,
        "known_mark": auth::known_mark(&k, &uuid),
        "migrations": migrations,
        "user": {"id": uid, "uuid": uuid, "username": "alice", "display_name": "Alice Example", "email": "alice@example.com", "groups": groups, "created_at": 1_700_000_000i64, "last_login_at": 1_700_000_100i64},
        "session": {"id": sid, "token_hash": token_hash, "method": "password", "ip": "192.0.2.7", "user_agent": "fixture/1.0", "created_at": 1_700_000_100i64, "expires_at": 4_000_000_000i64},
        "passkey": {
            "id": pid, "name": "Fixture key", "authenticator_seed_hex": keys::hex(&SEED), "counter": a.counter,
            "credential_id_hex": keys::hex(&key.credential_id), "transports_hex": keys::hex(&key.transports),
            "static_state_hex": keys::hex(&key.static_state), "dynamic_state_hex": keys::hex(&ok.dynamic_state),
            "aaguid_hex": keys::hex(&key.aaguid), "sign_count": ok.sign_count,
        },
    });
    std::fs::write(out.join("expected.json"), serde_json::to_string_pretty(&expected).unwrap() + "\n").unwrap();
}
