//! Server secrets kept in files outside the database (see docs/design.md, "Keys").

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub const KEY_FILES: [&str; 3] = ["pepper.key", "secret.key", "oidc-es256.key"];

/// The 32 bytes in `path`. A missing file is an error: keys are created once, by `init`, and a
/// server that quietly made a new pepper would turn every passphrase wrong.
fn read_key(path: &Path) -> anyhow::Result<[u8; 32]> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 32 => Ok(b.try_into().expect("32 bytes")),
        Ok(_) => bail!("{} must hold exactly 32 bytes", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{} is missing: create the key files once with `kutup-home-accounts init` (or restore them from your backup)", path.display())
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Writes 32 random bytes to `path` (mode 0600) unless the file exists. True when it was created.
fn create_key(path: &Path) -> anyhow::Result<bool> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut f) => f.write_all(&random_bytes::<32>()).with_context(|| format!("writing {}", path.display())).map(|()| true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
    }
}

pub struct Keys {
    /// Argon2 secret ("pepper").
    pub pepper: [u8; 32],
    secret: [u8; 32],
    oidc: SigningKey,
    pub kid: String,
}

impl Keys {
    /// Creates the key files that do not exist yet (`init`); returns the ones it made.
    pub fn create_missing(dir: &Path) -> anyhow::Result<Vec<std::path::PathBuf>> {
        let mut made = Vec::new();
        for name in KEY_FILES {
            let path = dir.join(name);
            if create_key(&path)? {
                made.push(path);
            }
        }
        Ok(made)
    }

    pub fn load(dir: &Path) -> anyhow::Result<Keys> {
        let pepper = read_key(&dir.join("pepper.key"))?;
        let secret = read_key(&dir.join("secret.key"))?;
        let oidc_bytes = read_key(&dir.join("oidc-es256.key"))?;
        let oidc = SigningKey::from_bytes(&oidc_bytes.into()).context("oidc-es256.key is not a P-256 scalar")?;
        Ok(Self::from_parts(pepper, secret, oidc))
    }

    fn from_parts(pepper: [u8; 32], secret: [u8; 32], oidc: SigningKey) -> Keys {
        let point = oidc.verifying_key().to_encoded_point(false);
        let kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(point.as_bytes())[..12]);
        Keys { pepper, secret, oidc, kid }
    }

    #[cfg(test)]
    pub fn for_tests() -> Keys {
        Self::from_parts([1; 32], [2; 32], SigningKey::from_bytes(&[3u8; 32].into()).unwrap())
    }

    fn subkey(&self, purpose: &str) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret).expect("any key length");
        m.update(purpose.as_bytes());
        m.finalize().into_bytes().into()
    }

    /// Encrypts small secrets (TOTP seeds) for storage: nonce ‖ ciphertext.
    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new(&self.subkey("seal-v1").into());
        let nonce = random_bytes::<24>();
        let mut out = nonce.to_vec();
        out.extend(cipher.encrypt(&XNonce::from(nonce), plain).expect("encryption cannot fail"));
        out
    }

    pub fn open(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        if sealed.len() < 24 + 16 {
            bail!("sealed value too short");
        }
        let cipher = XChaCha20Poly1305::new(&self.subkey("seal-v1").into());
        cipher
            .decrypt(&XNonce::from(<[u8; 24]>::try_from(&sealed[..24]).expect("24 bytes")), &sealed[24..])
            .map_err(|_| anyhow::anyhow!("cannot decrypt (secret.key changed?)"))
    }

    /// Keyed hash for values that must not be reversible from a database copy (recovery codes,
    /// known-client marks).
    pub fn mac_hex(&self, purpose: &str, data: &[u8]) -> String {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.subkey(purpose)).expect("any key length");
        m.update(data);
        hex(&m.finalize().into_bytes())
    }

    /// ES256 JWS (compact) over `claims`.
    pub fn sign_jwt(&self, claims: &serde_json::Value) -> String {
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("json")),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("json"))
        );
        let sig: Signature = self.oidc.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    pub fn jwks(&self) -> serde_json::Value {
        let point = self.oidc.verifying_key().to_encoded_point(false);
        serde_json::json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": self.kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed")),
            "y": URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed")),
        }]})
    }

    /// Verifies one of our own ID tokens (used for `id_token_hint`); expiry is not checked.
    pub fn verify_own_jwt(&self, jwt: &str) -> Option<serde_json::Value> {
        use p256::ecdsa::signature::Verifier;
        let mut parts = jwt.split('.');
        let (h, c, s) = (parts.next()?, parts.next()?, parts.next()?);
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(s).ok()?).ok()?;
        self.oidc.verifying_key().verify(format!("{h}.{c}").as_bytes(), &sig).ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(c).ok()?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_mac_jwt() {
        let k = Keys::for_tests();
        let sealed = k.seal(b"totp seed");
        assert_eq!(k.open(&sealed).unwrap(), b"totp seed");
        assert!(k.open(&sealed[..30]).is_err());
        assert_eq!(k.mac_hex("a", b"x"), k.mac_hex("a", b"x"));
        assert_ne!(k.mac_hex("a", b"x"), k.mac_hex("b", b"x"));
        let jwt = k.sign_jwt(&serde_json::json!({"sub": "u1"}));
        assert_eq!(k.verify_own_jwt(&jwt).unwrap()["sub"], "u1");
        let mut tampered = jwt.clone();
        tampered.insert(jwt.find('.').unwrap() + 3, 'x');
        assert!(k.verify_own_jwt(&tampered).is_none());
        assert_eq!(k.jwks()["keys"][0]["kid"], k.kid.as_str());
    }

    #[test]
    fn key_files() {
        let dir = std::env::temp_dir().join(format!("kha-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // the server never makes keys on its own: a lost pepper must not be replaced unnoticed
        let missing = Keys::load(&dir).err().unwrap().to_string();
        assert!(missing.contains("pepper.key") && missing.contains("init"), "{missing}");
        assert_eq!(Keys::create_missing(&dir).unwrap().len(), 3);
        let a = Keys::load(&dir).unwrap();
        assert!(Keys::create_missing(&dir).unwrap().is_empty(), "existing keys are left alone");
        let b = Keys::load(&dir).unwrap();
        assert_eq!(a.pepper, b.pepper);
        assert_eq!(a.kid, b.kid);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&dir), mode(&dir.join("pepper.key"))), (0o700, 0o600));
        }
        // one lost file is made again without touching the others
        std::fs::remove_file(dir.join("secret.key")).unwrap();
        assert!(Keys::load(&dir).is_err());
        assert_eq!(Keys::create_missing(&dir).unwrap(), [dir.join("secret.key")]);
        assert_eq!(Keys::load(&dir).unwrap().pepper, a.pepper);
        std::fs::remove_dir_all(&dir).ok();
    }
}
