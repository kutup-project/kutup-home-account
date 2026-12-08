<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/account-dark.png" />
  <img src="docs/screenshots/account.png" alt="Kutup Home Account: home page with service status" width="900" />
</picture>

# kutup-home-account

**One sign-in for every app at home: passkeys or a passphrase with TOTP, an OpenID Connect provider, a forward-auth gate and a status dashboard.**

![Rust](https://img.shields.io/badge/Rust-1.94-000000?logo=rust) ![React](https://img.shields.io/badge/React-18-61DAFB?logo=react) ![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6?logo=typescript) ![SQLite](https://img.shields.io/badge/SQLite-embedded-003B57?logo=sqlite) ![License](https://img.shields.io/badge/License-AGPL--3.0--only-green)

</div>

---

A self-hosted single sign-on service for a home network: people sign in once — with a passkey, or
a passphrase and an optional authenticator code — and the apps behind it trust that sign-in, either
as OpenID Connect clients or through a reverse proxy's forward-auth check. It is one static binary
(Rust, SQLite) plus a static web UI. It is part of **Kutup Home**, a set of self-hosted apps by the
author of [Kutup](https://github.com/kutup-project/kutup); each app can be used on its own, and this one
is the optional single sign-on for the others.

> **Status:** early (version 0.1.0). It runs the author's home setup and has had one internal
> security review; it has not been audited by a third party. Configuration and HTTP interfaces may
> still change between versions.

## What it does

- **Sign in** with a passphrase (Argon2id keyed with a server-side *pepper*) plus optional **TOTP**
  with recovery codes — or with a **passkey** (Face ID, Touch ID, fingerprint, security key):
  discoverable, user verification required, no username and no second step.
- **OpenID Connect provider**: authorization code flow with PKCE, ES256 ID tokens, userinfo,
  RP-initiated logout. Clients are listed in the config file.
- **Forward-auth gate** for the reverse proxy ([koru](https://github.com/koru-project/koru) `[site.forward_auth]`): "sign in first" in front of
  apps that have no login of their own. Every gated host gets its own host-only cookie through a
  one-time code; signing out of the account ends them all.
- **Home dashboard**: service cards in groups with HTTP/TCP status checks, 24 h uptime and hourly
  bars, filtered by the viewer's groups.
- **Account pages**: passkeys, two-step sign-in, signed-in devices, a security log; for admins,
  users and groups. English and Turkish.

Design notes: [docs/design.md](docs/design.md). Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## Requirements

| | |
|---|---|
| To run | Linux (x86-64 or ARM64), the [koru](https://github.com/koru-project/koru) reverse proxy, which terminates HTTPS, a host name for the account pages |
| To build the binary | Rust **1.94** or newer (`rust-version` in `Cargo.toml`) and a C compiler (SQLite is compiled in) |
| To build the web UI | Node.js **22.12** or newer (or 20.19+) and pnpm **10** or newer |

No database server is needed: the data is one SQLite file.

## Build

`scripts/build-dist.sh . dist` builds both parts in Docker (static, musl) and collects
everything an installation needs in `dist/`; the release workflow and `install.sh` use it.
Without it:

```sh
# web UI → web/dist/
pnpm -C web install --frozen-lockfile
pnpm -C web build

# tests, then the binary → target/release/kutup-home-account
cargo test
cargo build --release
```

For a binary without shared-library dependencies (runs on any Linux of the same architecture),
build against musl, for example in the official Alpine image:

```sh
docker run --rm -u "$(id -u):$(id -g)" -e CARGO_HOME=/tmp/cargo -v "$PWD":/src -w /src rust:1-alpine \
  sh -c "cargo build --release --target-dir target-musl"
# → target-musl/release/kutup-home-account
```

## Install

On Linux with systemd (x86-64 or ARM64), as root. The latest release, a static binary and the
web UI, checked against its SHA-256:

```sh
curl -fsSL https://raw.githubusercontent.com/kutup-project/kutup-home-account/main/install.sh | sudo sh
```

Or from a clone, which builds the checked-out commit in Docker (nothing else is needed):

```sh
git clone https://github.com/kutup-project/kutup-home-account
cd kutup-home-account
sudo ./install.sh                 # sudo ./install.sh --release   installs the latest release instead
```

A first install creates the service user, puts the files in place as described below and enables
the service without starting it. Then:

```sh
"${EDITOR:-vi}" /etc/kutup-home-account/config.toml     # at least public_url
sudo -u kutup-home-account kutup-home-account init
sudo -u kutup-home-account kutup-home-account create-user alice --admin
systemctl start kutup-home-account
```

Running the installer again upgrades: it stops the service (requests in progress finish
first), backs up the database to `/var/backups/kutup-home-account/`, replaces the program and
the web UI, and starts the service again. It never overwrites `config.toml`, the unit file or
the key files, and does not back up the keys (see [Backup and restore](#backup-and-restore));
the shipped config example and unit are kept in `/usr/local/share/kutup-home-account/` for
comparison. A specific release: `... | sudo sh -s -- --release v0.1.0`.

By hand: the steps below install to `/usr/local`, keep the configuration and keys in
`/etc/kutup-home-account` and the database in `/var/lib/kutup-home-account`, and run the service
as its own user. Run them as root.

```sh
useradd --system --home-dir /var/lib/kutup-home-account --shell /usr/sbin/nologin kutup-home-account

install -m 0755 target/release/kutup-home-account /usr/local/bin/
install -d /usr/local/share/kutup-home-account
cp -r web/dist /usr/local/share/kutup-home-account/web

# configuration: readable by the service, writable by root only
install -d -m 0750 -o root -g kutup-home-account /etc/kutup-home-account
install -m 0640 -o root -g kutup-home-account config.example.toml /etc/kutup-home-account/config.toml
# keys and database: the service user only
install -d -m 0700 -o kutup-home-account -g kutup-home-account \
  /etc/kutup-home-account/keys /var/lib/kutup-home-account
```

Edit `/etc/kutup-home-account/config.toml` (at least `public_url`), then create the key files and
the database, and the first administrator:

```sh
sudo -u kutup-home-account kutup-home-account init
sudo -u kutup-home-account kutup-home-account create-user alice --admin
```

`init` writes the three key files (see [Keys](#keys)) into `keys_dir` with mode 0600 and creates
the database. It never replaces a key that exists, so it is safe to run again. The server itself
does not create keys: started without them it stops with a message that names the missing file.
(The systemd unit makes `/etc/kutup-home-account` read-only for the service, which is why the keys
are made in this separate step.)

Then the service:

```sh
install -m 0644 deploy/kutup-home-account.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kutup-home-account
```

Always run the command-line tool as the service user (`sudo -u kutup-home-account …`): run as
root it would leave database files the service cannot write.

### Docker

Images for linux/amd64 and linux/arm64 are published with each release:
`ghcr.io/kutup-project/kutup-home-account:<version>` (and `:latest`). They are distroless and
run unprivileged; the configuration is mounted at `/etc/kutup-home-account/config.toml`, the
database lives in the volume `/var/lib/kutup-home-account` and the key files in the volume
`/etc/kutup-home-account/keys`. The paths in `config.example.toml` already fit the image; in a
container `listen` must be `0.0.0.0:8098`, and `trusted_proxies` the address the reverse proxy
connects from. With [`deploy/compose/compose.yaml`](deploy/compose/compose.yaml):

```sh
mkdir kutup-home-account && cd kutup-home-account
curl -fsSLO https://raw.githubusercontent.com/kutup-project/kutup-home-account/main/deploy/compose/compose.yaml
curl -fsSL -o config.toml https://raw.githubusercontent.com/kutup-project/kutup-home-account/main/config.example.toml
"${EDITOR:-vi}" config.toml        # public_url, listen, trusted_proxies (see compose.yaml)
docker compose run --rm account init
docker compose run --rm account create-user alice --admin
docker compose up -d
```

The key files are made once by `init` and must stay: keep the `keys` volume (or mount a
directory of your own there) and back it up apart from the `data` volume, as described in
[Keys](#keys) and [Backup and restore](#backup-and-restore). `docker compose down -v` deletes
both. `docker build -t kutup-home-account .` builds the same image from source.

## Command line

```
kutup-home-account [CONFIG]                               run the server
kutup-home-account init [CONFIG]                          create missing key files and the database
kutup-home-account create-user USERNAME [--admin] [CONFIG]  create a user (asks for the passphrase)
kutup-home-account reset-password USERNAME [CONFIG]       new passphrase; signs the user out everywhere
kutup-home-account reset-2fa USERNAME [CONFIG]            remove the authenticator and recovery codes
kutup-home-account client-secret                          print a new client secret and its SHA-256
kutup-home-account licenses                               print the third-party licence notices
kutup-home-account --help | --version
```

`CONFIG` defaults to the environment variable `KUTUP_HOME_ACCOUNT_CONFIG`, then to
`/etc/kutup-home-account/config.toml`. Usernames are 1–32 characters: ASCII letters, digits, `.`,
`_`, `-`. Passphrases need at least 12 characters. Everything else (more users, groups, passkeys)
is done in the web UI.

## Reverse proxy

The service speaks plain HTTP and must be reachable **only by the reverse proxy**: it listens on
`127.0.0.1:8098` by default. If the proxy runs on another machine, set `listen` to an address on a
private network, restrict the port to the proxy with a firewall, and list the proxy in
`trusted_proxies`. Only peers in `trusted_proxies` are believed when they send `X-Forwarded-For`,
`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Uri` or `X-Forwarded-Method`; from any other
peer these headers are dropped. Whoever can reach the port *and* is trusted can name any client
address and any gated host, so keep that list as short as it can be.

Passkeys need **HTTPS** and a **stable `webauthn_rp_id`** (by default the host of `public_url`):
browsers only offer passkeys on secure origins, and a passkey is bound to the id it was created
for — change the host name and every passkey stops working.

The supported reverse proxy is [koru](https://github.com/koru-project/koru) (checked with 0.1),
the proxy and web application firewall the Kutup Home apps are developed and tested with. With
koru on the same machine:

```toml
[[site]]
hosts = ["account.example.com"]
upstreams = ["http://127.0.0.1:8098"]

# an app without its own login, behind "sign in first"
[[site]]
hosts = ["media.example.com"]
upstreams = ["http://192.0.2.30:8080"]

[site.forward_auth]
url = "http://127.0.0.1:8098/gate/check"
copy_headers = ["Remote-User", "Remote-Name", "Remote-Name-Encoded", "Remote-Email", "Remote-Groups"]

# the gate's callback is answered by kutup-home-account, without the check
[[site.route]]
path = "/.kutup-gate/*"
upstreams = ["http://127.0.0.1:8098"]
forward_auth = false
```

and in kutup-home-account's config file:

```toml
[[gate]]
host = "media.example.com"
name = "Media"
allowed_groups = ["media"]   # empty: every user; admins always pass
```

What the gate expects from the proxy, for anyone who wants to try another one (not supported):
every request of a gated host goes to `/gate/check` first, with `X-Forwarded-Host`, `-Proto`,
`-Uri` and `-Method` and the request's cookies; a 2xx answer lets it through with the identity
headers below copied onto it, replacing any the client sent; and `/.kutup-gate/*` goes to the
account service without the check.

### Identity headers

For a request it lets through, `/gate/check` always answers with all five headers below; one with
nothing to say is sent empty. All values are printable ASCII.

List **all five** in `copy_headers`, even if the app reads only one. koru (checked with 0.1)
replaces every listed header of the client's request with ours, so a client cannot pass its own
`Remote-User` through; a header that is **not** listed is not cleaned, and a client could set it.
Where the table says "empty", the app gets the header with an empty value.

| header | value |
|---|---|
| `Remote-User` | the username |
| `Remote-Name` | the display name if it is printable ASCII, otherwise the username |
| `Remote-Name-Encoded` | the display name as UTF-8, percent-encoded (RFC 3986: everything except `A–Z a–z 0–9 - . _ ~`), e.g. `%C3%87a%C4%9Fr%C4%B1` for "Çağrı" |
| `Remote-Email` | the email address, only if an administrator set it (see below); otherwise empty |
| `Remote-Groups` | the user's groups, comma-separated; administrators also get `admins` |

The app behind the gate must itself be reachable only through the proxy, or these headers mean
nothing.

## Connecting an app with OpenID Connect

1. Make a client secret:

   ```sh
   kutup-home-account client-secret
   ```

   It prints the secret (for the app) and its SHA-256 (for this service, which never stores the
   secret itself).

2. Register the app in `/etc/kutup-home-account/config.toml` and restart the service:

   ```toml
   [[client]]
   id = "books"
   name = "Books"
   url = "https://books.example.com/"                 # optional: shows the app in the launcher
   redirect_uris = ["https://books.example.com/auth/kutup/callback"]
   post_logout_redirect_uris = ["https://books.example.com/"]
   secret_sha256 = "<the secret_sha256 line from step 1>"
   allowed_groups = []                                # empty: every user; admins always pass
   ```

   Redirect URIs are compared exactly. The Kutup Home apps use
   `<the app's public URL>/auth/kutup/callback`.

3. Point the app at this service. A Kutup Home app takes an `[oidc]` section in its own config
   file, with the secret in a file only the app's user can read:

   ```toml
   [oidc]
   issuer = "https://account.example.com"            # this service's public_url
   client_id = "books"
   client_secret_file = "/etc/kutup-home-books/oidc-secret"
   ```

   See that app's README for its other `[oidc]` options. Any other OIDC client works the same way
   from the discovery document at `<public_url>/.well-known/openid-configuration`.

What clients get:

- Scopes: `openid`, `profile` (`name`, `preferred_username`, `groups`), `email`, `groups`.
- `sub` is a random, stable user id (a UUID), never the username.
- `email_verified` is `true` only when an administrator set the address. A user can type any
  address into their own profile; that one is passed on with `email_verified: false`, and never in
  `Remote-Email`. An administrator confirms an address by saving the user in the admin page. One
  address belongs to at most one account (compared without regard to case).
- Confidential clients authenticate with `client_secret_basic` or `client_secret_post`. A client
  with `public = true` has no secret and must use PKCE (S256).
- `prompt=none`, `prompt=login` and `max_age` are honoured; there is no consent screen.
- Access tokens last one hour; there are no refresh tokens. A second use of an authorization code
  revokes the access token the first use gave.
- Sign-out (`end_session_endpoint`): with an `id_token_hint` issued to the signed-in user the
  session ends at once; without one the user is asked to confirm. Send the hint if you want
  sign-out from your app to be silent.

### App switcher

The Kutup Home apps show a menu, next to the account menu, of every app the signed-in person may
open. This service is the one source of that list: the `[[client]]`s that have a `url`, the
`[[gate]]`s with `launcher = true` (both filtered by `allowed_groups`), and this service itself.
A change of the config (after a restart) or of a person's groups shows in the apps within a
minute, on the next page load.

An app's server asks for the list (the browser never does):

```
POST <kutup_apps_endpoint from the discovery document>
Authorization: Basic <client id and secret, as at the token endpoint>
Content-Type: application/x-www-form-urlencoded

sub=<subject>

200 {"apps": [{"id": "books", "name": "Books", "url": "https://books.example.com/", "kind": "oidc", "icon": "book",
              "glyph": {"stroke": ["M12 7v14", "M3 18a1 1 0 0 1-1-1V4…"], "fill": []}}]}
```

- Client authentication is required (`client_secret_basic` or `client_secret_post`); public
  clients cannot use the endpoint.
- A client is answered only for accounts that have signed in to it at least once and may still
  use it. For any other subject, existing or not, and for disabled accounts the list is empty.
  An account linked in an app by an administrator therefore gets the menu after its first
  sign-in to that app through this service.
- `id` is the client id, `gate:<host>`, or `kutup:account` for this service. `kind` is `oidc`,
  `gate` or `account`. The answer holds nothing about the person and is `no-store`.
- `glyph` is the drawing for `icon`, as SVG path data on a 24x24 grid (2px round stroke in the
  text colour; `fill` paths are filled too). Apps draw it and nothing else: only path data is ever
  sent (at most 32 paths of at most 4096 characters), so a new glyph, built-in or from
  `[[glyph]]`, reaches every app without an update. The built-in ones come from
  [Lucide](https://lucide.dev) (ISC), made by `scripts/glyphs.mjs`.

### People and groups for an app (directory)

An app that shares between people (a drive, for example) needs to know everyone who may use it,
including people who have not signed in to it yet, and to notice when someone is disabled. A client
with `directory = true` may ask, as for the app list:

```
POST <kutup_directory_endpoint from the discovery document>
Authorization: Basic <client id and secret>

200 {"users": [{"sub": "…", "username": "alice", "name": "Alice", "groups": ["family"]}],
     "groups": ["admins", "family"]}
```

- Only people who may use the client (its `allowed_groups`; admins always) and are not disabled.
  An app should treat a `sub` that is no longer listed as signed out for good, its app passwords
  included.
- Nothing else about a person: no addresses, no sign-in details. `groups` is as in the `groups`
  claim (`admins` for admins). The answer is `no-store`; apps refresh it every few minutes.
- Without `directory = true` the answer is 403; without valid client authentication, 401.

## Configuration

One TOML file. Unknown keys are an error. Only `public_url` is required.
[config.example.toml](config.example.toml) has every setting with a comment.

| key | default | meaning |
|---|---|---|
| `public_url` | — (required) | The origin of the account pages, e.g. `https://account.example.com` (no path, no trailing slash). Also the OIDC issuer. |
| `listen` | `127.0.0.1:8098` | Address and port to listen on. |
| `trusted_proxies` | `["127.0.0.1", "::1"]` | Addresses or CIDR networks of the reverse proxies whose `X-Forwarded-*` headers are believed. |
| `data_dir` | `/var/lib/kutup-home-account` | Holds the database, `kutup-home-account.db`. |
| `keys_dir` | `/etc/kutup-home-account/keys` | Holds the three key files. |
| `static_dir` | none | The built web UI (`web/dist`). Without it only the API, OIDC and gate endpoints are served. |
| `webauthn_rp_id` | host of `public_url` | Relying-party id for passkeys. Must not change once passkeys exist. |
| `cookie_secure` | `true` | Secure, `__Host-` prefixed cookies. `false` only for tests over plain HTTP. |
| `session_days` | `30` | A session ends this many days after it was last used. |
| `name` | `"Kutup Home"` | Shown on the sign-in page and in authenticator apps. |
| `max_parallel_hashes` | `4` | Passphrase hashes computed at the same time (64 MiB of memory each). Further requests wait up to 10 s, then get HTTP 503. |
| `check_interval_secs` | `60` | Dashboard: seconds between status checks (at least 10). |
| `check_timeout_secs` | `5` | Dashboard: timeout of one check (less than the interval). |
| `check_retention_days` | `30` | Dashboard: days of check history kept. |

`[[client]]` — an OIDC client:

| key | default | meaning |
|---|---|---|
| `id` | required | Client id: letters, digits, `-`, `_`, `.`. |
| `name` | required | Shown in the launcher and the admin pages. |
| `url` | none | The app's address (absolute http(s) URL); with it the app appears in the launcher and in the app switcher. |
| `icon` | first letter of the name | Glyph in the app switcher: `account`, `book`, `chat`, `code`, `cpu`, `download`, `drive`, `film`, `files`, `globe`, `home`, `music`, `photos`, `search`, `server`, `subtitles`, `tv`, or the name of a `[[glyph]]`. |
| `redirect_uris` | required | Exact redirect URIs (absolute http(s) URLs without a fragment). |
| `post_logout_redirect_uris` | `[]` | Where sign-out may return to. |
| `secret_sha256` | none | SHA-256 (hex) of the client secret. Either this … |
| `public` | `false` | … or `true` for a client without a secret (PKCE required). |
| `allowed_groups` | `[]` | Groups that may use the app. Empty: every user. Admins always pass. |
| `directory` | `false` | The app may list the people and groups who may use it (`kutup_directory_endpoint`). Needs a secret. |

`[[gate]]` — a host behind forward auth:

| key | default | meaning |
|---|---|---|
| `host` | required | The gated host name, without scheme, port or path. |
| `name` | required | Shown in the launcher and on the "no access" page. |
| `allowed_groups` | `[]` | As above. |
| `launcher` | `true` | Show the host in the launcher and in the app switcher. |
| `icon` | first letter of the name | As above. |

`[[glyph]]` — a glyph of your own for `icon`:

| key | default | meaning |
|---|---|---|
| `name` | required | Lowercase letters, digits, `-`; not a built-in name. |
| `stroke` | `[]` | SVG path data on a 24x24 grid, drawn with a 2px round stroke, no fill. |
| `fill` | `[]` | Paths drawn the same way and filled. At least one path in all, at most 32. |

`[[group]]` and `[[group.service]]` — the dashboard:

| key | default | meaning |
|---|---|---|
| `group.name` | required | Heading of the group. |
| `group.allowed_groups` | `[]` | Who sees the group. Empty: everyone. Admins see everything. |
| `service.name` | required | Card title; must be unique. |
| `service.url` | none | Link opened by the card; also what is checked unless `check` says otherwise. |
| `service.desc` | none | Second line of the card. |
| `service.check` | GET `url` | `"none"`, `"tcp:host:port"`, or another http(s) URL. An HTTP status below 500 or an open port counts as up. |
| `service.optional` | `false` | Shown as "off" instead of "down" when it does not answer. |
| `service.insecure` | `false` | Accept an invalid or self-signed certificate for the check. |
| `service.allowed_groups` | `[]` | Who sees the card. Empty: whoever sees the group. |

Logging goes to standard output; the level is set with the `RUST_LOG` environment variable
(default `kutup_home_account=info,tower_http=warn`).

### Sign-in limits

Fixed, kept in memory (a restart clears them):

- 5 wrong passphrases per username and address in 15 minutes; 30 failed sign-ins per address
  whatever the usernames; 20 per account from browsers that have never signed in to it.
- 5 wrong authenticator or recovery codes per account in 15 minutes and 20 per day, from any
  address. Browsers that have signed in to the account before are counted separately, so guesses
  from elsewhere do not lock out the owner's own devices.
- Adding a passkey or setting a first passphrase needs a sign-in within the last 10 minutes, or the
  current passphrase.

An IPv6 address is counted by its /64 network.

## Keys

`keys_dir` holds three files of 32 random bytes each, created by `kutup-home-account init`,
owned by the service user, mode 0600 in a 0700 directory:

| file | used for | if it is lost |
|---|---|---|
| `pepper.key` | hashing passphrases | no passphrase works any more (passkeys still do); reset the passphrases |
| `secret.key` | encrypting authenticator secrets, recovery codes, the known-browser cookie | two-step sign-in must be set up again |
| `oidc-es256.key` | signing ID tokens | apps fetch the new public key; signed-in sessions continue |

Running `init` again creates whichever file is missing and leaves the others alone.

## Health check

`GET /healthz` answers `200` with the body `ok` as soon as the server accepts requests. It needs
no sign-in and does not query the database.

## Backup and restore

Back up two things, and keep them **apart** — the keys are what makes a stolen database copy
useless:

1. The database, `data_dir/kutup-home-account.db`. It is in WAL mode, so copy it either with
   SQLite's online backup,

   ```sh
   sudo -u kutup-home-account sqlite3 /var/lib/kutup-home-account/kutup-home-account.db \
     ".backup '/var/lib/kutup-home-account/backup.db'"
   ```

   or with the service stopped (then take `kutup-home-account.db` together with any `-wal` and
   `-shm` file next to it).
2. The three files in `keys_dir`, and `config.toml`. They change only when you change them; a copy
   in a password manager is enough.

To restore: stop the service, put the database file and the key files back with their owner and
modes (see [Install](#install)), start the service. A database restored without its `pepper.key`
has no usable passphrases.

## Upgrading

Run `install.sh` again (see [Install](#install)); by hand, replace the binary and the web UI
(`static_dir`), then restart the service. With Docker, change the image tag in `compose.yaml`
and run `docker compose up -d`. Database migrations are applied automatically at start (and by
any command-line subcommand that opens the database). Back up the database first: an older
binary refuses a database that a newer one has migrated.

Changes an installation made before the first public release will notice:

- `listen` now defaults to `127.0.0.1:8098` (it was `0.0.0.0:8098`). If the reverse proxy is on
  another machine, set `listen` and `trusted_proxies`.
- Key files are no longer created by the server; existing ones are used as they are.
- Email addresses that existed before the upgrade are reported as unverified until an administrator
  saves the user once in the admin page; where several accounts had the same address, only the
  oldest account keeps it.
- The gate sends `Remote-Name-Encoded` as a new header, `Remote-Name` falls back to the username
  for names that are not printable ASCII, and `Remote-Email` is empty for unconfirmed addresses.
  Add the new header to `copy_headers`.
- Sign-out through `/oauth2/logout` without an `id_token_hint` shows a confirmation page.

## Languages

The web interface ships English and Turkish and follows the browser until someone picks a
language in the language menu (the choice is kept per browser, in local storage and in the
`kutup-lang` cookie). Adding a language:

1. `web/src/locales/<code>.ts`: a copy of `en.ts` translated, typed `Messages`; the compiler
   lists every text that is missing.
2. One line in `web/src/languages.ts` (code, name in the language itself, Intl locale).
3. `src/i18n.rs`: one more `Catalog` for the pages the server writes itself (sign-out
   confirmation, refused sign-in requests) and its entry in `LANGUAGES`.

Refusals from the API carry a stable `code` next to the English `error` text
(`{"error": "...", "code": "password_too_short", "params": {"min": 12}}`); the interface shows
`errors.<code>` from the locale files and falls back to the English text. `cargo test` fails when
the server can send a code that `en.ts` has no text for.

## Third-party software

The binary and the web UI contain open-source software by others, including the IBM Plex fonts
(SIL Open Font License 1.1). Their licences and copyright notices are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). The file is built into the binary
(`kutup-home-account licenses` prints it) and is part of the web UI build
(`web/dist/THIRD-PARTY-LICENSES.txt`, linked from the sidebar), so both carry it wherever they are
installed. After changing dependencies, regenerate it with:

```sh
cargo install --locked --features cli cargo-about   # once
pnpm -C web install --frozen-lockfile
scripts/third-party-licenses.sh
```

The script (`cargo about generate` for the crates, `pnpm licenses list --prod` for the web
packages) fails if a dependency has a licence that `about.toml` does not list, and a test fails if
the copy in `web/public/` differs from the one in the repository root.

## License

**AGPL-3.0-only** — Copyright (c) 2026 Alperen Albayrak. See [LICENSE](LICENSE).

The Kutup names and the three-diamond mark are not granted by the AGPL; see [TRADEMARK.md](TRADEMARK.md).

The passkey module is adapted from Kutup's `kutup-crypto/src/webauthn.rs` (same author).
