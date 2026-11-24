//! The few pages the server writes itself (everything else is the web interface, which has its
//! own locale files in `web/src/locales`).
//!
//! Adding a language: one more `Catalog` constant and its entry in `LANGUAGES`. A catalog is a
//! struct, so a language with a missing text does not compile.

use axum::http::HeaderMap;
use axum::http::header::{ACCEPT_LANGUAGE, COOKIE};

/// Same name as the web interface's choice (`web/src/i18n.ts`), which it also keeps as a cookie
/// so that these pages follow it.
pub const LANGUAGE_COOKIE: &str = "kutup-lang";

pub struct Catalog {
    /// BCP 47 primary tag, as in `<html lang>`.
    pub code: &'static str,
    pub signout_title: &'static str,
    /// `{app}` is the service's name.
    pub signout_heading: &'static str,
    pub signout_body: &'static str,
    pub signout_button: &'static str,
    pub signout_stay: &'static str,
    /// Before a technical reason (English) why an app's sign-in request was refused.
    pub request_refused: &'static str,
}

pub const EN: Catalog = Catalog {
    code: "en",
    signout_title: "Sign out",
    signout_heading: "Sign out of {app}?",
    signout_body: "This ends your sign-in on this device for every app that uses it.",
    signout_button: "Sign out",
    signout_stay: "Stay signed in",
    request_refused: "Sign-in request refused",
};

pub const TR: Catalog = Catalog {
    code: "tr",
    signout_title: "Oturumu kapat",
    signout_heading: "{app} oturumu kapatılsın mı?",
    signout_body: "Bu cihazda, bu oturumu kullanan bütün uygulamalardan çıkış yapılır.",
    signout_button: "Oturumu kapat",
    signout_stay: "Oturumu açık tut",
    request_refused: "Oturum açma isteği reddedildi",
};

/// The first is the fallback.
pub const LANGUAGES: &[&Catalog] = &[&EN, &TR];

fn by_code(tag: &str) -> Option<&'static Catalog> {
    let primary = tag.trim().split(['-', '_']).next()?.to_ascii_lowercase();
    LANGUAGES.iter().copied().find(|c| c.code == primary)
}

/// The language the person chose in the web interface, else the browser's preference, else the
/// first of `LANGUAGES`.
pub fn pick(headers: &HeaderMap) -> &'static Catalog {
    let chosen = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == LANGUAGE_COOKIE)
        .and_then(|(_, v)| by_code(v));
    if let Some(c) = chosen {
        return c;
    }
    let mut prefs: Vec<(f32, &str)> = headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .filter_map(|part| {
            let mut it = part.split(';');
            let tag = it.next()?.trim();
            let q = it.find_map(|p| p.trim().strip_prefix("q=")).and_then(|q| q.parse().ok()).unwrap_or(1.0);
            (!tag.is_empty() && q > 0.0).then_some((q, tag))
        })
        .collect();
    prefs.sort_by(|a, b| b.0.total_cmp(&a.0));
    prefs.into_iter().find_map(|(_, tag)| by_code(tag)).unwrap_or(LANGUAGES[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        m
    }

    #[test]
    fn cookie_then_browser_then_english() {
        assert_eq!(pick(&h(&[])).code, "en");
        assert_eq!(pick(&h(&[("accept-language", "tr-TR,tr;q=0.9,en;q=0.8")])).code, "tr");
        assert_eq!(pick(&h(&[("accept-language", "de-DE,de;q=0.9,tr;q=0.5")])).code, "tr");
        assert_eq!(pick(&h(&[("accept-language", "de,fr;q=0.5")])).code, "en");
        assert_eq!(pick(&h(&[("accept-language", "tr;q=0.2,en;q=0.9")])).code, "en");
        assert_eq!(pick(&h(&[("accept-language", "tr"), ("cookie", "a=1; kutup-lang=en")])).code, "en");
        assert_eq!(pick(&h(&[("accept-language", "en"), ("cookie", "kutup-lang=xx")])).code, "en");
    }

    /// Every code the server can send has an English text in the web interface (the type of
    /// the other locale files then requires it there too).
    #[test]
    fn every_error_code_has_a_text_in_the_web_interface() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut codes = std::collections::BTreeSet::new();
        let mut dirs = vec![root.join("src")];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    // the code may follow on the next line when a call is wrapped
                    for call in ["ApiError::bad(", "ApiError::forbidden(", "ApiError::conflict(", "fixed("] {
                        for (i, _) in text.match_indices(call) {
                            let Some(rest) = text[i + call.len()..].trim_start().strip_prefix('"') else { continue };
                            let code = &rest[..rest.find('"').unwrap()];
                            if !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                                codes.insert(code.to_string());
                            }
                        }
                    }
                }
            }
        }
        // the test in error.rs uses a sample code of its own
        assert!(codes.len() > 20, "found only {codes:?}");
        let en = std::fs::read_to_string(root.join("web/src/locales/en.ts")).unwrap();
        let start = en.find("  errors: {").expect("errors section in en.ts");
        let section = &en[start..start + en[start..].find("\n  },").unwrap()];
        let missing: Vec<_> = codes.iter().filter(|c| !section.contains(&format!("\n    {c}: "))).collect();
        assert!(missing.is_empty(), "no text in web/src/locales/en.ts for: {missing:?}");
    }

    #[test]
    fn every_language_names_the_app() {
        for c in LANGUAGES {
            assert!(c.signout_heading.contains("{app}"), "{}", c.code);
        }
    }
}
