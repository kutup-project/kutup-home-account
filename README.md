# kutup-home-accounts

Part of **Kutup Home**: self-hosted apps for the home that do not need Kutup's end-to-end encryption — one static binary + web UI each, one sign-in through kutup-home-accounts.

One sign-in for the **kutup-home** apps — the home edition of Kutup's account app: no end-to-end
encryption, one static binary + static web UI, SQLite.

- **Sign in** with a passphrase (Argon2id keyed with a server-side *pepper*), plus optional
  **TOTP** with recovery codes — or with a **passkey** (Face ID, Touch ID, fingerprint, security
  key): discoverable, user verification required, no username and no second step needed.
- **OpenID Connect provider** (authorization code + PKCE, ES256 ID tokens, userinfo, RP-initiated
  logout) for the kutup-home apps and any other OIDC client.
- **Forward-auth gate** for a reverse proxy (Caddy `forward_auth`): put "sign in first" in front of apps without their own login.
  Each gated host gets its own host-only cookie through a one-time code; signing out of the
  account ends them all.
- **Home dashboard**: service cards in groups with HTTP/TCP
  status checks, 24 h uptime and hourly bars, filtered by the viewer's groups.
- Security settings (passkeys, two-step, signed-in devices), security log, users and groups. EN/TR.

Design: [docs/design.md](docs/design.md).

## Keys

`keys_dir` holds `pepper.key`, `secret.key` and `oidc-es256.key` (32 random bytes each). Keep them
**out of the database backups** and back them up separately (e.g. in a password manager). Without
`pepper.key` no passphrase works (passkeys still do); without `secret.key` two-step sign-in must
be set up again.

## Build

```sh
pnpm -C web install && pnpm -C web build
cargo test
docker run --rm -u $(id -u):$(id -g) -e CARGO_HOME=/cargo -v $HOME/.cargo/registry:/cargo/registry \
  -v $PWD:/src -w /src rust:1-alpine sh -c "cargo build --release --target-dir target-musl"
```

## Caddy

```caddy
@accounts host accounts.example.com
handle @accounts {
	reverse_proxy 10.0.0.24:8098
}

# a gated app
@media host media.example.com
handle @media {
	handle /.kutup-gate/* {
		reverse_proxy 10.0.0.24:8098
	}
	forward_auth 10.0.0.24:8098 {
		uri /gate/check
		copy_headers Remote-User Remote-Name Remote-Email Remote-Groups
	}
	reverse_proxy 10.0.0.30:8080
}
```

## License

**AGPL-3.0-only** — Copyright (c) 2026 Alperen Albayrak. See [LICENSE](LICENSE).

The Kutup name and logo are not granted by the AGPL; see [TRADEMARK.md](https://github.com/kutupbt/kutup/blob/main/TRADEMARK.md) in the main repository.

The passkey module is adapted from Kutup's `kutup-crypto/src/webauthn.rs` (same author).
