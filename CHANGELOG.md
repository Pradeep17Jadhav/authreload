# Changelog

All notable changes to `authreload`. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

Nothing yet.

## [0.1.0] - 2026-12-30

The first version.

### Added

- `createAuthReload`, which connects the library to an app's database, password hashes and sessions.
- Signing in with a passkey alone, or with a password and a code or recovery code.
- Setting up the first passkey or authenticator app, with 8 recovery codes.
- Changing a password, and replacing a forgotten one without email.
- Adding and removing passkeys and the authenticator app, and renewing the recovery codes.
- Limits on wrong codes, single-use tickets, and one set of error codes in `AuthError`.
- `readLegacySecret`, so that authenticator apps from before the move keep working.
- `authreload/testing` with `checkStore` and `createMemoryStore`.
- `llms.txt`, a complete guide for developers and AI agents.
