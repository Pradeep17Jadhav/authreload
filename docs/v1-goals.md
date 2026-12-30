# AuthReload v1: goals

**Status: approved on 2026-12-30. The library is complete, and 1.0.0 is on npm. Still open: updating both apps from 0.1.0.**

This file says what version 1 has to do. It is the source for the implementation: when the code and this file
disagree, one of them is wrong, and the owner decides which. Change a rule here first, then in the code.

## Why it exists

MoneyReload and TradingReload each have their own copy of the same sign-in logic, and the copies already behave
differently. AuthReload holds that logic once, with its tests, so that both apps follow the same rules.

It is one shared library, not one shared login. Each app keeps its own users, database, sessions and pages.

## What v1 is

A TypeScript library for Node.js backends. It decides whether somebody has proven who they are, and what that proof
allows. It covers passwords, passkeys, authenticator app codes (TOTP) and recovery codes.

### In scope

- Sign-in with a passkey, or with a password and a second step
- Changing a password, and replacing a forgotten one
- Adding, listing and removing passkeys and the authenticator app
- Creating, using and renewing recovery codes
- Limits on wrong codes, and single-use challenges
- One set of error codes
- Test helpers that an app can use to check its own storage layer

### Out of scope

- Sessions, access tokens, refresh tokens and cookies. The app creates its session after AuthReload says yes.
- Registration forms, user profiles, roles and permissions
- HTTP routes and per-IP rate limits. The app keeps its own endpoints and calls AuthReload from them.
- Browser code and UI components. Apps can use `@simplewebauthn/browser` for the passkey prompt.
- Ready-made database adapters
- Email, SMS, magic links, social sign-in, "trust this device"
- One login shared by several apps

## Words used here

| Word              | Meaning                                                                                     |
| ----------------- | ------------------------------------------------------------------------------------------- |
| **Method**        | A passkey or the authenticator app. A password and recovery codes are not methods.          |
| **Code**          | The six digits from the authenticator app.                                                  |
| **Recovery code** | One of the single-use codes that the user saved.                                            |
| **Full proof**    | A passkey, or the password together with a code. The table says where a recovery code fits. |
| **Challenge**     | A short-lived, single-use record of a step that waits for an answer.                        |

## The rules

These are fixed. An app cannot turn one off or change it with an option.

| Rule   | Action                          | What is accepted                                                                   |
| ------ | ------------------------------- | ---------------------------------------------------------------------------------- |
| **R1** | Sign in with a passkey          | The passkey alone. No username, password or code.                                  |
| **R2** | Sign in with a password         | The password and a code, or the password and a recovery code.                      |
| **R3** | Change the password (signed in) | A passkey alone, or the current password and a code. Not a recovery code.          |
| **R4** | Replace a forgotten password    | A passkey alone, or a code and a recovery code. **Never a code alone.**            |
| **R5** | Add a method                    | A passkey, or the password with a code or a recovery code.                         |
| **R6** | Add the very first method       | The password alone.                                                                |
| **R7** | Remove a method                 | The same as R5. The last method cannot be removed.                                 |
| **R8** | Renew the recovery codes        | The same as R5. All earlier codes stop working.                                    |
| **R9** | Password, but no method yet     | Allows only R6. The user reaches nothing else in the app until a method is set up. |

An account that has only a passkey signs in with it. If the passkey is lost, the password and a recovery code still
work (R2), and then a new method can be added (R5).

### What follows from an action

- After a password changes (R3), every other session of the user ends.
- After a forgotten password is replaced (R4), every session of the user ends.
- After either, every open challenge of the user stops working.
- The same happens after a method is removed, the authenticator app is replaced or the recovery codes are renewed.
  Otherwise somebody with a lost device could still finish adding a method of their own.
- Recovery codes are created together with the first method. There are 8, each works once, and they are shown once.

## Security requirements

### Passkeys

- User verification (fingerprint, face or PIN) is **required** when a passkey is created and when it is used. This is
  why a passkey needs no second step.
- Passkeys are discoverable, so that sign-in needs no username.
- The website address is taken from the request's origin and accepted only from the app's list.
- `@simplewebauthn/server` does the WebAuthn checks. AuthReload does not write its own.
- An answer that was given while the website was shown inside another website is refused.
- Only a passkey made on `localhost` is left out when methods are counted, and only on a public website (Q4). Any other
  counts, whatever is in `origins`, so that a wrong setting cannot make a password alone enough.

### Authenticator codes

- RFC 6238 with SHA-1, 6 digits and 30 seconds, which is what authenticator apps expect. One step of clock drift is
  accepted in each direction.
- A code works once, also when it is sent twice at the same moment.
- The secret is encrypted with AES-256-GCM and bound to the user, with a key that is used for nothing else.
- A new app replaces the old one only after it has shown a right code.
- The key can be replaced. Earlier keys only read, and each secret moves to the new key after the next right code.
- A key that is too short, or plainly not random, is refused when the server starts.

### Recovery codes

- At least 80 random bits each. Only a hash is stored.
- With R4, a recovery code is used up only if the authenticator code is right as well.

### Limits

- What is counted: codes and recovery codes, and the current password of a signed-in user. Passwords at sign-in are not,
  because a stranger could then lock the owner out. The app limits those per IP address.
- The count is per account and goes up **before** the code is checked, so that parallel requests get no extra guesses.
- 10 wrong codes in a row lock codes for 15 minutes. Each further lock is twice as long, up to 24 hours.
- A forgotten password has its own count, so that a stranger cannot lock the owner out of signing in.
- A lock never blocks a passkey.

### Challenges

- Each has one purpose. An answer for signing in can never approve a password change.
- It works once, for 5 minutes. Setting up a first method gets 10 minutes.
- Only a hash of the ticket is stored.

### Requests at the same moment

- Changes to the methods, recovery codes and password of one account run one at a time. Two requests can therefore not
  both add a "first" method, remove the last two methods, or go over the highest number of passkeys.
- A password that is replaced while it is being checked does not open a step.

### Mistakes in the app

- A missing function or a wrong setting is refused when the server starts.
- Only `true` from the app's functions counts as a yes. An object, such as a database result, does not.
- Sessions end after a password changed, even if a step before that failed.

### What a stranger can learn

- An unknown account and a wrong password get the same answer in about the same time.
- For a forgotten password, every refusal looks the same: unknown account, no method, wrong code, or locked. It
  also takes the same time.
- Which second step an account has is told only after the right password.

### Logging

- Passwords, codes, recovery codes, tickets and secrets never appear in a log or an error message.

## How an app connects it

The app gives AuthReload four things:

| Part          | What the app provides                                                                    |
| ------------- | ---------------------------------------------------------------------------------------- |
| **Settings**  | The app's name, its allowed website addresses and the encryption key                     |
| **Store**     | Functions that read and save users' methods, challenges and counts in the app's database |
| **Passwords** | `hash` and `verify`, so that existing password hashes keep working                       |
| **Sessions**  | A function that ends a user's sessions, so that no app can forget to do it               |

The comments in `src/auth.ts` and `src/store.ts`, and [`llms.txt`](../llms.txt), describe the real API. In short:

```ts
const auth = createAuthReload({
  appName: "MoneyReload",
  origins: ["https://example.com"],
  encryptionKey: process.env.AUTH_ENCRYPTION_KEY,
  store,
  passwords: { hash, verify },
  sessions: { endAll, endOthers },
});

const result = await auth.signInWithPassword({ identifier, password });
// "second_step": ask for a code. "setup_required": set up the first method.
```

The store must be able to do some steps in one atomic operation: count a try, use up a code, and take a challenge. The
test helpers check this, because a store that gets it wrong still looks fine in ordinary use.

## Existing users must not notice the move

- Both apps keep their records. No passkey or authenticator app has to be set up again.
- Each app encrypts its authenticator secrets in its own way today. The app can pass a function that reads the old
  format, and the secret is saved in the new format after the next right code.
- TradingReload has no recovery codes yet. Its users have to create them once after signing in. Until then, R4 with a
  code cannot work for them, so the app has to ask for this clearly.

## Quality

- Every rule, R1 to R9, has tests for what it accepts **and** for what it refuses. Test names start with the rule, such as
  `R4 refuses a code alone`.
- Tests run real passkey answers from a software authenticator, not mocked results.
- `@simplewebauthn/server` is the only runtime dependency.
- Strict types, no `any` in the public API.
- Node.js 22.12 or newer, ES modules.

## v1 is done when

1. All rules and security requirements above are implemented and tested.
2. MoneyReload runs on it, with "Sign in with a passkey" on its login page.
3. TradingReload runs on it, with recovery codes.
4. In both apps, an account from before the move still signs in with its old password, passkey and authenticator app.
5. The README describes the real API, and the package is on npm as 1.0.0.

## Decisions where the two apps differ

The owner left these to the implementation on 2026-12-30, so the library does what the last column says. Since 1.0.0, changing one
needs a new major version if it breaks an app.

| #   | Question                                                                                                  | Decision                                                                                                     |
| --- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Q1  | Today both servers have a setting that turns the second step off. Keep it?                                | No. Offer a function instead that the owner runs on the server to clear one user's methods.                  |
| Q2  | Is the user signed in right after replacing a forgotten password? TradingReload does it, MoneyReload not. | No. They sign in with the new password or a passkey.                                                         |
| Q3  | How long do codes lock for a forgotten password after 5 wrong tries?                                      | 1 hour, then twice as long each time, up to 24 hours, as in MoneyReload. TradingReload allows 5 tries a day. |
| Q4  | Does a passkey made on `localhost` count as a method on the live site?                                    | No, as in TradingReload. It cannot be used there, so counting it could lock the owner out.                   |
| Q5  | How many passkeys can an account have?                                                                    | 10, as in TradingReload. MoneyReload has no limit.                                                           |
