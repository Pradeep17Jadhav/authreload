# authreload

Sign-in rules for Node.js apps: passkeys, passwords with authenticator codes, and recovery codes, in one small library
that works with your own database.

- **Website:** [authreload.pradeepjadhav.com](https://authreload.pradeepjadhav.com), with
  [guides](https://authreload.pradeepjadhav.com/docs) and a [demo](https://authreload.pradeepjadhav.com/demo) to try the rules
- **Source:** [github.com/Pradeep17Jadhav/authreload](https://github.com/Pradeep17Jadhav/authreload)
- **Full guide:** [`llms.txt`](https://github.com/Pradeep17Jadhav/authreload/blob/main/llms.txt), also in the package. It
  covers every function and error, for you and for your AI agent.

## Features

- **Passkeys on their own:** one touch signs the user in, with no username or password.
- **Passwords with a second step:** a code from any authenticator app, or a recovery code.
- **Safe password changes and resets** that work without sending email.
- **Recovery codes** for a lost phone. Each works once.
- **Protection against guessing:** limits for each account, single-use codes and short-lived tickets.
- **Safe with a lost device:** removing a sign-in method also ends every step that was started with it.
- **Safe when requests overlap:** changes to one account run one at a time.
- **Replaceable encryption key:** a new key can take over while saved authenticator apps keep working.
- **Your database, your users:** you provide a few functions to read and save, and nothing has to move.
- **Fixed rules:** the security rules are not options, so every app that uses the library behaves the same.
- **One dependency:** [`@simplewebauthn/server`](https://simplewebauthn.dev), which checks the passkeys.

## The rules

| To do this                     | The user needs                                            |
| ------------------------------ | --------------------------------------------------------- |
| Sign in                        | A passkey, or the password with a code or a recovery code |
| Change the password            | A passkey, or the current password with a code            |
| Replace a forgotten password   | A passkey, or a code with a recovery code                 |
| Add or remove a sign-in method | A passkey, or the password with a code or a recovery code |
| Set up the first method        | The password                                              |

The last sign-in method cannot be removed, so an account is never left with only a password.

## Install

```bash
npm install authreload
```

It needs Node.js 22.12 or newer, and a database that can update a record in one atomic step. For the passkey prompt in the
browser, add `@simplewebauthn/browser` to your frontend.

## Quick start

**1. Connect it to your app.** Do this once, when the server starts.

```ts
import { createAuthReload } from "authreload";

export const auth = createAuthReload({
  appName: "Example",
  origins: ["https://app.example.com"],
  encryptionKey: process.env.AUTH_ENCRYPTION_KEY!, // openssl rand -base64 32
  store, // Reads and saves in your database, see below
  passwords: {
    hash: (password) => bcrypt.hash(password, 12),
    verify: (password, hash) => bcrypt.compare(password, hash),
  },
  sessions: { endAll, endOthers }, // Called after a password changed, and by `clearMethods`
});
```

**2. Sign in with a passkey.**

```ts
// Server
const { ticket, options } = await auth.startPasskeySignIn({ origin });

// Browser, with @simplewebauthn/browser
const response = await startAuthentication({ optionsJSON: options });

// Server
const { userId } = await auth.signInWithPasskey({ ticket, response, origin });
```

**3. Or with a password.** The right password alone does not sign anybody in.

```ts
const step = await auth.signInWithPassword({ identifier, password });

if (step.status === "second_step") {
  const { userId } = await auth.signInWithCode({ ticket: step.ticket, code });
}
if (step.status === "setup_required") {
  // The account has no passkey or authenticator app yet. Set one up first.
  const prompt = await auth.startFirstPasskey({ ticket: step.ticket, origin });
}
```

Create your own session when you get a `userId`.

The settings are checked when the server starts: a missing function, a wrong address or a key that is not random throws a
`TypeError`.

## Functions

| For                    | Functions                                                                                                                                                                                 |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Signing in             | `startPasskeySignIn`, `signInWithPasskey`, `signInWithPassword`, `signInWithCode`, `signInWithRecoveryCode`                                                                               |
| The first method       | `startFirstPasskey`, `finishFirstPasskey`, `startFirstAuthenticator`, `finishFirstAuthenticator`                                                                                          |
| Passwords              | `changePassword`, `startPasskeyReset`, `resetPasswordWithPasskey`, `resetPasswordWithCodes`                                                                                               |
| A user's settings page | `getMethods`, `startPasskeyProof`, `startAddPasskey`, `finishAddPasskey`, `startAddAuthenticator`, `finishAddAuthenticator`, `removePasskey`, `removeAuthenticator`, `renewRecoveryCodes` |
| The owner of the app   | `clearMethods`, for a user who has lost everything. Never call it from a public endpoint                                                                                                  |

Your editor shows what each one needs, returns and refuses.

## The store

The store is an object with functions that read and save in your database. The type `AuthStore` describes each one. A few of
them must be one atomic operation, because that is what makes a code work only once. Check yours in a test:

```ts
import { checkStore } from "authreload/testing";

it("has a correct auth store", async () => {
  await checkStore({ store, userId: ada.id, identifier: "ada", otherUserId: bob.id });
});
```

To try the library without a database, use `createMemoryStore()` from `authreload/testing`. It forgets everything when the
process ends, so do not use it in production.

## Errors

Every refusal is an `AuthError` with a `code`, such as `wrong_code` or `codes_locked`. Anything else that is thrown comes from
your own functions.

```ts
try {
  await auth.signInWithCode({ ticket, code });
} catch (error) {
  if (!isAuthError(error)) throw error;
  response.status(422).json({ code: error.code, retryAt: error.retryAt });
}
```

## What stays in your app

`authreload` decides whether somebody has proven who they are. Your app keeps its users, sessions, HTTP routes and pages. It
also needs a limit per IP address on its public endpoints, because wrong passwords are not counted per account. The
[full guide](https://github.com/Pradeep17Jadhav/authreload/blob/main/llms.txt) lists everything an app must do.

## Versions

The [changelog](https://github.com/Pradeep17Jadhav/authreload/blob/main/CHANGELOG.md) has every change. Version 0.1.0 has
security problems that 1.0.0 fixes, so please update.

## Contact

For a bug or an idea, [open an issue](https://github.com/Pradeep17Jadhav/authreload/issues). Report a security problem
privately, as the [security policy](https://github.com/Pradeep17Jadhav/authreload/blob/main/SECURITY.md) describes.

## License

MIT
