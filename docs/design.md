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
- **Lockout** (in memory, bounded): 5 failures per (username, address) in 15 min; 30 per address
  whatever the usernames; 20 per account from clients without the account's *known-client* cookie
  (set after a successful sign-in). An attempt is counted before the passphrase is checked and
  taken back if it was right, so parallel requests cannot pass a limit. IPv6 addresses count by
  their /64. Unknown usernames cost the same Argon2 time; names no account can have cost nothing.
- **Second step**: one pending second step per user (a new passphrase sign-in replaces it), 5
  tries per token, and — per account, from any address — 5 wrong codes in 15 min and 20 per day.
  Browsers with the known-client cookie are counted apart from all others.
- **Hashing** is rationed: at most `max_parallel_hashes` Argon2 runs (64 MiB each) at a time.
- **Recent authentication**: adding a passkey or setting a first passphrase needs a sign-in in
  the last 10 minutes or the current passphrase.
- **Client address**: `X-Forwarded-*` headers count only from `trusted_proxies`; from other peers
  they are removed before any handler runs.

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
  Claims: `sub` (user UUID), `preferred_username`, `name`, `email`, `email_verified`, `groups`,
  `amr`, `auth_time`, `nonce`.
- `email_verified` is true only for an address an admin set (`users.email_verified`); a user may
  type any address into their own profile, and that is passed on as unverified. One address per
  account, compared without regard to case.
- No consent screen (home: the admin registered every client). `prompt=none`, `prompt=login` and
  `max_age` are honoured: a required new sign-in goes through `/login?reauth=1`, and the session
  must be newer than the request.
- A used code is remembered for an hour; a second use revokes the access token the first gave.
- Logout ends the session at once only with an `id_token_hint` issued to the signed-in user;
  otherwise a confirmation page posts back (Origin-checked), so a link cannot sign anyone out.
- Apps (`src/apps.rs`): one function decides what an account may open. `/api/me` gives it to the
  account page, `POST /oauth2/apps` to clients (client authentication; only for accounts in
  `app_accounts`, the record of who has signed in to which client).
- Client side (recommended): each app keeps its client secret in a file readable only by its
  service user (for example `/etc/<app>/oidc-secret`, loaded with systemd `LoadCredential`) and
  finds its local user by `sub` only. An existing local user is linked on purpose, never by
  `preferred_username`: names can be changed and chosen. The `groups` claim can be mapped to
  roles in the app (for example group `admins` → administrator).

## Gate (Caddy forward_auth)

```
gated.example.com ── Caddy forward_auth → accounts /gate/check  (cookie __Host-kutup_gate)
   no/invalid → state cookie on the gated host (__Host-kutup_gate_state)
              + 302 accounts/gate/start?rd=<url>&state=<SHA-256 of the cookie>
   → (sign in) → one-time code (60 s), stored with the state
   → https://gated.example.com/.kutup-gate/callback?code=…  (Caddy routes this path to accounts)
   → only if the browser holds the matching state cookie: host-only cookie for that host → back to rd
```

- Gates in the config (`[[gate]]`): host, name, allowed groups. Success always carries
  `Remote-User`, `Remote-Name`, `Remote-Name-Encoded` (percent-encoded UTF-8), `Remote-Email`
  (admin-confirmed addresses only) and `Remote-Groups` — empty when there is no value, printable
  ASCII throughout (README, "Identity headers").
- The code is tied to the browser that started the flow, so a callback link sent to someone else
  does not sign them in as the sender. `rd` must be a plain local path.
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

Created once by `kutup-home-accounts init` (mode 0600); the server never creates one, so a lost
pepper cannot be replaced unnoticed. Kept out of the database and its copies; back them up
separately (password manager).

## Later

OPAQUE (password_scheme v2), refresh tokens, back-channel logout, registration invites,
admin-editable clients, LDAP bridge.
