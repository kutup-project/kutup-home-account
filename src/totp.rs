//! TOTP (RFC 6238: SHA-1, 6 digits, 30 s) and recovery codes.

use totp_rs::{Algorithm, TOTP};

use crate::keys::{self, Keys};

const STEP: u64 = 30;

fn rfc4648_base32(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn new_secret() -> Vec<u8> {
    keys::random_bytes::<20>().to_vec()
}

fn totp(secret: &[u8]) -> TOTP {
    TOTP::new_unchecked(Algorithm::SHA1, 6, 1, STEP, secret.to_vec())
}

pub fn secret_base32(secret: &[u8]) -> String {
    rfc4648_base32(secret)
}

/// `otpauth://` URL for authenticator apps (QR code content).
pub fn otpauth_url(secret: &[u8], issuer: &str, account: &str) -> String {
    let e = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period={STEP}",
        e(issuer),
        e(account),
        rfc4648_base32(secret),
        e(issuer)
    )
}

pub fn qr_svg(content: &str) -> String {
    qrcode::QrCode::new(content.as_bytes())
        .map(|q| q.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
        .unwrap_or_default()
}

/// The time step a 6-digit `code` matches (current step ±1), if any.
pub fn matching_step(secret: &[u8], code: &str, unix: u64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let t = totp(secret);
    let now_step = unix / STEP;
    for step in [now_step.saturating_sub(1), now_step, now_step + 1] {
        if t.generate(step * STEP) == code {
            return Some(step as i64);
        }
    }
    None
}

/// Ten recovery codes like "k7mq-2xpa".
pub fn new_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    (0..10)
        .map(|_| {
            let b = keys::random_bytes::<8>();
            let s: String = b.iter().map(|x| ALPHABET[*x as usize % ALPHABET.len()] as char).collect();
            format!("{}-{}", &s[..4], &s[4..])
        })
        .collect()
}

pub fn normalize_recovery(code: &str) -> String {
    let s: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    if s.len() == 8 { format!("{}-{}", &s[..4], &s[4..]) } else { s }
}

pub fn recovery_mac(keys: &Keys, code: &str) -> String {
    keys.mac_hex("recovery-code", normalize_recovery(code).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_and_window() {
        // RFC 6238 SHA-1 secret "12345678901234567890", T=59 → 94287082 (8 digits) → 287082 (6)
        let secret = b"12345678901234567890";
        assert_eq!(totp(secret).generate(59), "287082");
        assert_eq!(matching_step(secret, "287 082", 59), Some(1));
        assert_eq!(matching_step(secret, "287082", 59 + 30), Some(1), "previous step still accepted");
        assert_eq!(matching_step(secret, "287082", 59 + 90), None);
        assert_eq!(matching_step(secret, "abc", 59), None);
        assert_eq!(rfc4648_base32(b"foobar"), "MZXW6YTBOI");
        assert!(otpauth_url(secret, "Kutup Home", "alice").starts_with("otpauth://totp/Kutup%20Home:alice?secret="));
        assert!(qr_svg("otpauth://x").contains("<svg"));
    }

    #[test]
    fn recovery() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        let k = Keys::for_tests();
        assert_eq!(recovery_mac(&k, &codes[0].to_uppercase().replace('-', " ")), recovery_mac(&k, &codes[0]));
    }
}
