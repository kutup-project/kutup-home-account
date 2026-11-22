# kutup-home-accounts — design (v1)

One sign-in for the kutup-home apps and any other app on the same network that speaks OIDC or
sits behind a reverse proxy. Home edition: no E2EE.

## Roles

1. **Account app** (for example `accounts.example.com`): sign in, security settings, app launcher, admin.
2. **OIDC provider** for the kutup-home apps and any other OIDC client (authorization code + PKCE).
3. **Forward-auth gate** for a reverse proxy (Caddy `forward_auth`): apps without (good) login get "sign in first".
4. **Home dashboard** (`dashboard.rs`): service cards in
   `[[group]]`s, health checks every `check_interval_secs` (HTTP status < 500 or an open TCP port
   counts as up, so a gate's 401 or a login redirect is "up"), 24 h uptime and hourly bars; shown
   on the account home page, filtered by the viewer's groups.

## Sign-in

- **Password**: Argon2id (m=64 MiB, t=3, p=1) keyed with a **pepper** (32 random bytes in
  `keys_dir/pepper.key`, never in the database). `users.password_scheme` (`argon2id-pepper-v1`)
  leaves room for OPAQUE later (re-register on next sign-in).
- **Passkeys** (WebAuthn, `webauthn_rp`, pure Rust): **discoverable, user verification required**
  → a full sign-in on their own (no username, no second factor). Attestation `none`; counter that
  goes back marks a key compromised. Up to 10 per user.
- **TOTP** (RFC 6238, SHA-1, 6 digits, 30 s) as the second factor after a password; secret encrypted
  at rest (XChaCha20-Poly1305 with `keys_dir/secret.key`), last used step stored (no replay).
  10 recovery codes, stored as HMAC-SHA256.
- **Lockout** (in memory): 5 failures per (username, IP) in 15 min; 20 per account from clients
  without the account's *known-client* cookie (set after a successful sign-in). Unknown usernames
  cost the same Argon2 time.

## Sessions

- `__Host-kutup_accounts` cookie: random 256-bit token, SHA-256 in the DB, 30 days sliding,
  SameSite=Lax (so OIDC redirects from other sites carry it), Origin check on every write.
- Session list (device, IP, method, last seen), revoke one / all others.
- **Session tree**: OIDC authorizations and gate sessions hang off the account session; signing
  out or revoking it ends the gate sessions at once (OIDC apps keep their own sessions until
  their tokens expire — 1 h access tokens, no refresh tokens in v1).

## OIDC

- Discovery `/.well-known/openid-configuration`, `/oauth2/jwks`, `/oauth2/authorize`,
  `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/logout` (RP-initiated).
- Clients in the config file (`[[client]]`): id, name, launcher URL, exact redirect URIs,
  `secret_sha256` (confidential) or `public = true` (PKCE S256 required), allowed groups.
- Codes: single use, 60 s, stored hashed, bound to client + redirect URI + PKCE + session.
- ID tokens ES256 (key in `keys_dir/oidc-es256.key`, `kid` = key thumbprint), 1 h.
  Claims: `sub` (user UUID), `preferred_username`, `name`, `email`, `groups`, `amr`, `auth_time`, `nonce`.
- No consent screen (home: the admin registered every client); `prompt=none` supported.
- Client side (recommended): each app keeps its client secret in a file readable only by its
  service user (for example `/etc/<app>/oidc-secret`, loaded with systemd `LoadCredential`) and
  may link existing local users by `preferred_username` on first sign-in. The `groups` claim
  can be mapped to roles in the app (for example group `admins` → administrator).

## Gate (Caddy forward_auth)

```
gated.example.com ── Caddy forward_auth → accounts /gate/check  (cookie __Host-kutup_gate)
   no/invalid → 302 accounts/gate/start?rd=<url> → (sign in) → one-time code (60 s)
   → https://gated.example.com/.kutup-gate/callback?code=…  (Caddy routes this path to accounts)
   → host-only cookie for that host → back to rd
```

- Gates in the config (`[[gate]]`): host, name, allowed groups. Success adds `Remote-User`,
  `Remote-Name`, `Remote-Email`, `Remote-Groups` headers.
- No parent-domain cookie: every gated host gets its own host-only cookie, minted through a
  one-time code — the account cookie never reaches other hosts.

## Security log

Sign-in (method), failed sign-in, sign-out, session revoked, password changed, passkey
added/removed, TOTP on/off, recovery codes regenerated/used, admin actions. Shown per user; admins
see everyone's.

## Keys (`keys_dir`, default `/etc/kutup-home-accounts/keys`, mode 0700)

| file | purpose | if lost |
|---|---|---|
| `pepper.key` | password hashing | passwords stop working (passkeys still do); reset passwords |
| `secret.key` | TOTP secrets, recovery-code HMAC, known-client cookie | TOTP must be set up again |
| `oidc-es256.key` | ID token signatures | new key; apps fetch the new JWKS |

Kept out of the database and its copies; back them up separately (password manager).

## Later

OPAQUE (password_scheme v2), refresh tokens, back-channel logout, registration invites,
admin-editable clients, LDAP bridge.
