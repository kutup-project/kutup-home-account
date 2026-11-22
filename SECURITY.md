# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's private vulnerability reporting: open
this repository on GitHub, go to the **Security** tab and choose **Report a vulnerability**. Do not
open a public issue for something that could put installations at risk.

A useful report says which version or commit you looked at, what an attacker can do, and how to
reproduce it (a request sequence or a small script is ideal).

You can expect an acknowledgement, and after a fix a note in the release that credits you unless
you prefer otherwise. This is a project maintained in spare time: there is no bounty and no
guaranteed response time.

## Supported versions

Only the latest release (the `main` branch until there are tagged releases) receives fixes.

## Scope

In scope: this service — sign-in, sessions, the OpenID Connect provider, the forward-auth gate, the
web UI, and the shipped systemd unit and example configuration.

Good to know when assessing a finding:

- The service must be reachable only by its reverse proxy. Requests that reach the port directly
  from a peer listed in `trusted_proxies` are trusted by design.
- Sign-in limits are kept in memory and reset when the service restarts.
- Whoever can read both the database and the key files can sign ID tokens and verify passphrase
  guesses offline; keeping the key files apart from database copies is part of the design.
