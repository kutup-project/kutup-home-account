//! Passkeys (WebAuthn L3): the one module that calls `webauthn_rp`. Adapted from Kutup's
//! `kutup-crypto/src/webauthn.rs`; unlike Kutup, keys here are **discoverable passkeys with user
//! verification required**, a complete sign-in on their own.
//!
//! - Registration: resident key required, UV required, attestation `none`, ES256/EdDSA/ES384/RS256.
//! - Sign-in: no username — the authenticator picks the credential and returns the user handle
//!   (the account's UUID bytes). A counter that does not move on marks the key compromised.
//! - Ceremony state is encoded bytes the caller keeps (in memory, keyed by challenge, 5 min).

use webauthn_rp::bin::{Decode, Encode};
use webauthn_rp::request::auth::{AuthenticationVerificationOptions, DiscoverableCredentialRequestOptions, SignatureCounterEnforcement};
use webauthn_rp::request::register::{CredProtect, PublicKeyCredentialCreationOptions, PublicKeyCredentialUserEntity, RegistrationVerificationOptions, UserHandle};
use webauthn_rp::request::{AsciiDomain, ExtensionReq, PublicKeyCredentialDescriptor, RpId};
use webauthn_rp::response::auth::error::AuthCeremonyErr;
use webauthn_rp::response::auth::ser_relaxed::DiscoverableAuthenticationRelaxed16;
use webauthn_rp::response::register::ser_relaxed::RegistrationRelaxed;
use webauthn_rp::response::register::{CompressedPubKey, DynamicState, StaticState};
use webauthn_rp::response::{AuthTransports, CredentialId};
use webauthn_rp::{AuthenticatedCredential, DiscoverableAuthentication16, DiscoverableAuthenticationServerState, Registration, RegistrationServerState};

/// User handle length: the account UUID's 16 bytes.
pub const USER_LEN: usize = 16;
const TIMEOUT_MS: u32 = 300_000;

type StoredStaticState = StaticState<CompressedPubKey<[u8; 32], [u8; 32], [u8; 48], Vec<u8>>>;

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(what: impl std::fmt::Display) -> Error {
    Error(what.to_string())
}

/// The RP id (a domain) and the origins that may use it.
pub struct RelyingParty {
    rp_id: RpId,
    origins: Vec<String>,
}

impl RelyingParty {
    pub fn new(rp_id: &str, origins: Vec<String>) -> Result<Self, Error> {
        let domain = AsciiDomain::try_from(rp_id.to_ascii_lowercase()).map_err(|_| err("WebAuthn RP id is not a domain"))?;
        for o in &origins {
            let host = url::Url::parse(o).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
            if !(host == rp_id || host.ends_with(&format!(".{rp_id}"))) {
                return Err(err(format!("WebAuthn origin {o} is not on {rp_id}")));
            }
        }
        Ok(Self { rp_id: RpId::Domain(domain), origins })
    }
}

/// A started ceremony: options for `navigator.credentials.*` and the state to keep.
pub struct Started {
    pub options_json: String,
    pub state: Vec<u8>,
    pub challenge: Vec<u8>,
}

/// A key just registered.
pub struct NewKey {
    pub credential_id: Vec<u8>,
    pub transports: Vec<u8>,
    pub static_state: Vec<u8>,
    pub dynamic_state: Vec<u8>,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
}

pub struct KeyRef<'a> {
    pub credential_id: &'a [u8],
    pub transports: &'a [u8],
}

fn user_handle(uuid: [u8; USER_LEN]) -> UserHandle<USER_LEN> {
    UserHandle::decode(uuid).expect("decoding a user handle can't fail")
}

fn challenge_of<C: webauthn_rp::request::TimedCeremony>(c: &C) -> Result<Vec<u8>, Error> {
    c.sent_challenge().encode().map(|x| x.to_le_bytes().to_vec()).map_err(|_| err("WebAuthn challenge"))
}

/// Starts adding a passkey for the account `uuid` (shown as `user_name` / `display_name`).
pub fn start_registration(rp: &RelyingParty, uuid: [u8; USER_LEN], user_name: &str, display_name: &str, exclude: &[KeyRef<'_>]) -> Result<Started, Error> {
    let handle = user_handle(uuid);
    let display = if display_name.is_empty() { None } else { Some(display_name.try_into().map_err(|_| err("display name"))?) };
    let user = PublicKeyCredentialUserEntity { name: user_name.try_into().map_err(|_| err("user name"))?, id: &handle, display_name: display };
    let mut excluded = Vec::with_capacity(exclude.len());
    for k in exclude {
        excluded.push(PublicKeyCredentialDescriptor {
            id: CredentialId::decode(k.credential_id.to_vec()).map_err(|_| err("stored credential id"))?,
            transports: AuthTransports::decode(*k.transports.first().unwrap_or(&0)).map_err(|_| err("stored transports"))?,
        });
    }
    let mut options = PublicKeyCredentialCreationOptions::passkey(&rp.rp_id, user, excluded);
    options.timeout = std::num::NonZeroU32::new(TIMEOUT_MS).expect("non-zero");
    // ask for credProps (and so accept it): browsers and password managers often send it
    options.extensions.cred_props = Some(ExtensionReq::Allow);
    // the passkey preset *enforces* credProtect; authenticators without that extension (platform
    // passkeys, Chromium's virtual one) then refuse to create a key. UV is required anyway.
    options.extensions.cred_protect = CredProtect::None;
    let (server, client) = options.start_ceremony().map_err(|e| err(format!("WebAuthn options: {e}")))?;
    Ok(Started {
        challenge: challenge_of(&server)?,
        options_json: serde_json::to_string(&client).map_err(err)?,
        state: server.encode().map_err(|e| err(format!("WebAuthn state: {e}")))?,
    })
}

pub fn registration_challenge(response_json: &[u8]) -> Result<Vec<u8>, Error> {
    let r: Registration = serde_json::from_slice::<RegistrationRelaxed>(response_json).map_err(err)?.0;
    r.challenge_relaxed().map_err(err)?.encode().map(|c| c.to_le_bytes().to_vec()).map_err(|_| err("WebAuthn challenge"))
}

pub fn finish_registration(rp: &RelyingParty, state: &[u8], response_json: &[u8]) -> Result<NewKey, Error> {
    let server = RegistrationServerState::<USER_LEN>::decode(state).map_err(|_| err("registration state"))?;
    let registration: Registration = serde_json::from_slice::<RegistrationRelaxed>(response_json).map_err(err)?.0;
    let options = RegistrationVerificationOptions::<String, String> { allowed_origins: &rp.origins, ..Default::default() };
    let cred = server.verify(&rp.rp_id, &registration, &options).map_err(|e| err(format!("WebAuthn registration: {e}")))?;
    let dynamic = cred.dynamic_state();
    Ok(NewKey {
        credential_id: cred.id().as_ref().to_vec(),
        transports: vec![cred.transports().encode().map_err(|_| err("transports"))?],
        static_state: cred.static_state().encode().map_err(|_| err("key"))?,
        dynamic_state: dynamic.encode().map_err(|_| err("state"))?.to_vec(),
        sign_count: dynamic.sign_count,
        aaguid: cred.metadata().aaguid.data().try_into().map_err(|_| err("AAGUID"))?,
    })
}

/// Starts a username-less passkey sign-in.
pub fn start_login(rp: &RelyingParty) -> Result<Started, Error> {
    let mut options = DiscoverableCredentialRequestOptions::passkey(&rp.rp_id);
    options.0.timeout = std::num::NonZeroU32::new(TIMEOUT_MS).expect("non-zero");
    let (server, client) = options.start_ceremony().map_err(|e| err(format!("WebAuthn options: {e}")))?;
    Ok(Started {
        challenge: challenge_of(&server)?,
        options_json: serde_json::to_string(&client).map_err(err)?,
        state: server.encode().map_err(|e| err(format!("WebAuthn state: {e}")))?,
    })
}

/// A browser's sign-in answer: which key, which account, which challenge.
pub struct LoginResponse(DiscoverableAuthentication16);

impl LoginResponse {
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        Ok(Self(serde_json::from_slice::<DiscoverableAuthenticationRelaxed16>(json).map_err(err)?.0))
    }
    pub fn credential_id(&self) -> Vec<u8> {
        self.0.raw_id().as_ref().to_vec()
    }
    pub fn user_handle(&self) -> [u8; USER_LEN] {
        let mut out = [0u8; USER_LEN];
        out.copy_from_slice(self.0.response().user_handle().as_ref());
        out
    }
    pub fn challenge(&self) -> Result<Vec<u8>, Error> {
        self.0.challenge_relaxed().map_err(err)?.encode().map(|c| c.to_le_bytes().to_vec()).map_err(|_| err("WebAuthn challenge"))
    }
}

pub struct StoredKey<'a> {
    pub credential_id: &'a [u8],
    pub user: [u8; USER_LEN],
    pub static_state: &'a [u8],
    pub dynamic_state: &'a [u8],
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// The counter did not move on: maybe a cloned key.
    CounterWentBack,
    Invalid(String),
}

pub struct Asserted {
    pub dynamic_state: Vec<u8>,
    pub sign_count: u32,
}

pub fn finish_login(rp: &RelyingParty, state: &[u8], response: &LoginResponse, key: StoredKey<'_>) -> Result<Asserted, Refusal> {
    let invalid = |w: &str| Refusal::Invalid(w.to_string());
    let server = DiscoverableAuthenticationServerState::decode(state).map_err(|_| invalid("authentication state"))?;
    let handle = user_handle(key.user);
    let static_state = StoredStaticState::decode(key.static_state).map_err(|_| invalid("stored key"))?;
    let dynamic = DynamicState::decode(key.dynamic_state.try_into().map_err(|_| invalid("stored key state"))?).map_err(|_| invalid("stored key state"))?;
    let id = CredentialId::decode(key.credential_id).map_err(|_| invalid("stored key id"))?;
    let mut cred = AuthenticatedCredential::new(id, &handle, static_state, dynamic).map_err(|_| invalid("stored key"))?;
    let options = AuthenticationVerificationOptions::<String, String> {
        allowed_origins: &rp.origins,
        update_uv: true,
        sig_counter_enforcement: SignatureCounterEnforcement::Fail,
        ..Default::default()
    };
    match server.verify(&rp.rp_id, &response.0, &mut cred, &options) {
        Ok(_) => {
            let d = cred.dynamic_state();
            Ok(Asserted { dynamic_state: d.encode().map_err(|_| invalid("key state"))?.to_vec(), sign_count: d.sign_count })
        }
        Err(AuthCeremonyErr::SignatureCounter) => Err(Refusal::CounterWentBack),
        Err(e) => Err(Refusal::Invalid(e.to_string())),
    }
}

/// A software passkey for tests (after Kutup's `webauthn::soft`): Ed25519, attestation none,
/// user verified, discoverable (answers with the user handle).
#[cfg(test)]
pub mod soft {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    const UP: u8 = 0x01;
    const UV: u8 = 0x04;
    const AT: u8 = 0x40;

    pub struct Authenticator {
        key: SigningKey,
        pub credential_id: Vec<u8>,
        pub counter: u32,
        pub user_handle: Vec<u8>,
    }

    fn head(major: u8, v: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        match v {
            0..=23 => out.push(m | v as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, v as u8]),
            _ => {
                out.push(m | 25);
                out.extend_from_slice(&(v as u16).to_be_bytes());
            }
        }
    }
    fn int(v: i64, out: &mut Vec<u8>) {
        if v >= 0 { head(0, v as u64, out) } else { head(1, (-1 - v) as u64, out) }
    }
    fn bytes(v: &[u8], out: &mut Vec<u8>) {
        head(2, v.len() as u64, out);
        out.extend_from_slice(v);
    }
    fn text(v: &str, out: &mut Vec<u8>) {
        head(3, v.len() as u64, out);
        out.extend_from_slice(v.as_bytes());
    }
    fn b64(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }
    pub fn challenge_of(options_json: &str) -> String {
        let v: Value = serde_json::from_str(options_json).unwrap();
        v.get("publicKey").unwrap_or(&v)["challenge"].as_str().unwrap().to_string()
    }
    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})).unwrap()
    }

    impl Authenticator {
        pub fn new(seed: [u8; 32], credential_id: Vec<u8>, user_handle: Vec<u8>) -> Self {
            Self { key: SigningKey::from_bytes(&seed), credential_id, counter: 0, user_handle }
        }

        pub fn register(&self, options_json: &str, rp_id: &str, origin: &str) -> Vec<u8> {
            let cd = client_data("webauthn.create", &challenge_of(options_json), origin);
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(UP | UV | AT);
            ad.extend_from_slice(&self.counter.to_be_bytes());
            ad.extend_from_slice(&[0; 16]);
            ad.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.credential_id);
            head(5, 4, &mut ad);
            int(1, &mut ad);
            int(1, &mut ad);
            int(3, &mut ad);
            int(-8, &mut ad);
            int(-1, &mut ad);
            int(6, &mut ad);
            int(-2, &mut ad);
            bytes(&self.key.verifying_key().to_bytes(), &mut ad);
            let mut att = Vec::new();
            head(5, 3, &mut att);
            text("fmt", &mut att);
            text("none", &mut att);
            text("attStmt", &mut att);
            head(5, 0, &mut att);
            text("authData", &mut att);
            bytes(&ad, &mut att);
            serde_json::to_vec(&json!({
                "id": b64(&self.credential_id), "rawId": b64(&self.credential_id), "type": "public-key",
                "response": {"clientDataJSON": b64(&cd), "attestationObject": b64(&att), "transports": ["internal", "hybrid"]},
                "clientExtensionResults": {"credProps": {"rk": true}}, "authenticatorAttachment": "platform",
            }))
            .unwrap()
        }

        /// Answers `get()`; `move_counter = false` replays the counter (a cloned key).
        pub fn assert(&mut self, options_json: &str, rp_id: &str, origin: &str, move_counter: bool) -> Vec<u8> {
            if move_counter {
                self.counter += 1;
            }
            let cd = client_data("webauthn.get", &challenge_of(options_json), origin);
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(UP | UV);
            ad.extend_from_slice(&self.counter.to_be_bytes());
            let mut signed = ad.clone();
            signed.extend_from_slice(&Sha256::digest(&cd));
            let sig = self.key.sign(&signed).to_bytes();
            serde_json::to_vec(&json!({
                "id": b64(&self.credential_id), "rawId": b64(&self.credential_id), "type": "public-key",
                "response": {"clientDataJSON": b64(&cd), "authenticatorData": b64(&ad), "signature": b64(&sig), "userHandle": b64(&self.user_handle)},
                "clientExtensionResults": {}, "authenticatorAttachment": "platform",
            }))
            .unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::Authenticator;
    use super::*;

    const RP: &str = "accounts.example.com";
    const ORIGIN: &str = "https://accounts.example.com";
    const USER: [u8; 16] = [7; 16];

    fn rp() -> RelyingParty {
        RelyingParty::new(RP, vec![ORIGIN.into()]).unwrap()
    }

    #[test]
    fn passkey_registers_and_signs_in_without_username() {
        let mut a = Authenticator::new([1; 32], vec![9; 32], USER.to_vec());
        let started = start_registration(&rp(), USER, "alice", "Alice", &[]).unwrap();
        assert!(started.options_json.contains("\"residentKey\":\"required\""), "{}", started.options_json);
        let reg = a.register(&started.options_json, RP, ORIGIN);
        assert_eq!(registration_challenge(&reg).unwrap(), started.challenge);
        let mut key = finish_registration(&rp(), &started.state, &reg).unwrap();

        for n in 1..=2 {
            let login = start_login(&rp()).unwrap();
            let resp = LoginResponse::parse(&a.assert(&login.options_json, RP, ORIGIN, true)).unwrap();
            assert_eq!(resp.challenge().unwrap(), login.challenge);
            assert_eq!(resp.user_handle(), USER);
            assert_eq!(resp.credential_id(), key.credential_id);
            let ok = finish_login(&rp(), &login.state, &resp, StoredKey { credential_id: &key.credential_id, user: USER, static_state: &key.static_state, dynamic_state: &key.dynamic_state }).unwrap();
            assert_eq!(ok.sign_count, n);
            key.dynamic_state = ok.dynamic_state;
        }
        // replayed counter → cloned key
        let login = start_login(&rp()).unwrap();
        let resp = LoginResponse::parse(&a.assert(&login.options_json, RP, ORIGIN, false)).unwrap();
        let r = finish_login(&rp(), &login.state, &resp, StoredKey { credential_id: &key.credential_id, user: USER, static_state: &key.static_state, dynamic_state: &key.dynamic_state });
        assert!(matches!(r, Err(Refusal::CounterWentBack)));
        // another origin
        let login = start_login(&rp()).unwrap();
        let resp = LoginResponse::parse(&a.assert(&login.options_json, RP, "https://evil.example.com", true)).unwrap();
        let r = finish_login(&rp(), &login.state, &resp, StoredKey { credential_id: &key.credential_id, user: USER, static_state: &key.static_state, dynamic_state: &key.dynamic_state });
        assert!(matches!(r, Err(Refusal::Invalid(_))));
    }

    #[test]
    fn origins_must_be_on_the_rp() {
        assert!(RelyingParty::new(RP, vec!["https://evil.com".into()]).is_err());
    }
}
