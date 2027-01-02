# Changelog

All notable changes to `authreload`. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org).

## [1.0.1] - 2027-01-02

### Changed

- The README and the npm page link to the website, [authreload.pradeepjadhav.com](https://authreload.pradeepjadhav.com), with
  guides and a demo.
- `llms.txt` says exactly which tickets last 10 minutes: the one from `setup_required`, and those for an authenticator app. All
  others last 5, also when a passkey is added.
- The comments that editors show say that `clearMethods` ends sessions too, and when `authenticator_unreadable` is thrown.

## [1.0.0] - 2026-12-30

The first stable version. From now on, a change that breaks an app comes only with a new major version.

**Update from 0.1.0 soon: it has the security problems below.** No function was removed or renamed, there is no new error
code, and nothing in the database changes. Before you update:

- Run `checkStore` again. It finds more mistakes than before.
- Make sure that `encryptionKey` is a real random key, and that `readLegacySecret`, if you use it, returns bytes.
- If your website uses passkeys while it is shown inside another website, that stops working.

### Security

- A passkey of a public website now counts as a sign-in method even if `origins` has only `localhost`. Before, that wrong
  setting made the password alone enough to set up a new method.
- Changes to one account run one at a time. Before, two requests at the same moment could both add a "first" method, go over
  10 passkeys, or bring back an authenticator app that was just replaced.
- Removing a method, replacing the authenticator app and renewing the recovery codes end every step that the user has started.
  Before, a step approved with a passkey could still add another method for up to 10 minutes after that passkey was removed.
- A password that is replaced while it is being checked no longer opens a sign-in step.
- Passkey answers from a page inside another website are always refused, also in browsers that do not name that website.
- `resetPasswordWithCodes` takes the same time to refuse an unknown account as a known one: at least 250 ms after hashing.
- Only `true` from `passwords.verify` and from the store counts as a yes. An object, such as a database result, does not.
- `readLegacySecret` must return at least 10 bytes. Codes of an empty secret could be worked out by anybody.
- Sessions end after a password change or `clearMethods` even if a step before that failed. `clearMethods` ends them last, so
  that no sign-in slips in between.
- Only the known transports of a new passkey are saved, and text with a NUL character is refused with `invalid_input`.

### Added

- `previousEncryptionKeys`, for replacing an `encryptionKey` that may have leaked. Secrets move to the new key one by one, after
  the next right code of their user.

### Changed

- `createAuthReload` refuses an `encryptionKey` with fewer than 6 different characters, such as a placeholder.
- `createAuthReload` throws a `TypeError` when a function of `store`, `passwords` or `sessions` is missing.
- `codes_locked` can also mean that too many changes to one account ran at once.
- `checkStore` finds more mistakes: ids that ignore upper and lower case, and saving over a record that is gone.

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
