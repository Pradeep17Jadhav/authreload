# AGENTS.md

Instructions for AI agents working in this repository.

AuthReload is a TypeScript library for Node.js backends that holds the sign-in rules shared by MoneyReload and
TradingReload. It is published to npm as `authreload`.

## Before you write code

1. **Read [`docs/v1-goals.md`](./docs/v1-goals.md) completely.** It has the rules (R1 to R9), the security requirements
   and what is out of scope. Every implementation starts from that file.
2. **Check its status line** for what is done and what is still open.
3. If a task disagrees with that file, or the file does not answer a question, ask the owner. Do not choose a security
   rule yourself. When a rule changes, change that file first.

## Where things are

| Path                  | What it is                                                    |
| --------------------- | ------------------------------------------------------------- |
| `src/index.ts`        | The public API. It only re-exports.                           |
| `src/auth.ts`         | `AuthReload`: every public function with its documentation    |
| `src/store.ts`        | `AuthStore`: what an app provides to read and save            |
| `src/proof.ts`        | Which proof each action accepts (R3, R5 to R8)                |
| `src/sign-in.ts`      | R1, R2 and R9                                                 |
| `src/passwords.ts`    | R3 and R4                                                     |
| `src/manage.ts`       | Adding and removing methods, recovery codes (R5 to R8)        |
| `src/account-lock.ts` | Runs the changes to one account one at a time                 |
| `src/passkeys.ts`     | Asking for passkeys and checking the answers                  |
| `src/codes.ts`        | Checking codes and recovery codes, and using them up          |
| `src/challenges.ts`   | Tickets: what each is for, and how long it lasts              |
| `src/tries.ts`        | Counting wrong tries, and the locks                           |
| `src/crypto/`         | Codes, recovery codes and encryption, without storage         |
| `src/testing/`        | `authreload/testing`: helpers for an app's tests              |
| `tests/`              | Tests of the rules, the security requirements and the package |
| `docs/v1-goals.md`    | What version 1 has to do                                      |
| `README.md`           | The npm page. For people who use the library.                 |
| `llms.txt`            | The complete guide in the package, for people and AI agents   |
| `DEVELOPMENT.md`      | For people who work on the library: setup, scripts, releasing |
| `SECURITY.md`         | Supported versions, and how to report a problem               |
| `.github/workflows/`  | CI. It never publishes: the owner does that by hand           |
| `../authreload-ui/`   | The website, its own repository. Do not change it from here.  |

MoneyReload and TradingReload, in the folders next to `AuthReload`, both use the published package. They are **read only**
when working here. Never open or copy their `.env` files.

## Rules for the code

- **Security rules are not options.** An app sets its name, addresses, key and storage. It cannot weaken a rule.
- **No own cryptography.** Use `node:crypto`, and `@simplewebauthn/server` for WebAuthn.
- **No new runtime dependency.** `@simplewebauthn/server` is the only one, and `tests/package.test.ts` checks it.
- **Nothing of one app in here.** No Express, Mongoose or app names. The app connects its own through the interfaces.
- **Count a try before checking it**, and make every "works once" step one atomic store operation.
- **Change an account only inside `changeAccount`** (`src/account-lock.ts`): its methods, recovery codes and password. Look at the
  account again inside, and remove open challenges after saving.
- **Only `true` from an app's function is a yes.** Check it with `isYes`.
- **Compare secrets in constant time**, and let every refusal that a stranger can see look the same.
- **Never put a password, code, ticket or secret in a log or an error message.**
- No `any`, no `console`, no default exports. Imports end in `.js`.
- Prefer small, plain functions. Comment only what the code cannot say, such as why a check comes first.

## Tests

- Tests of one file sit beside it as `src/**/*.test.ts`. The rules are in `tests/rules.test.ts`, and the security
  requirements in `tests/security.test.ts`. Requests that overlap and mistakes in the app's setup are in
  `tests/hardening.test.ts`. They use only the public API, with real passkey answers from
  `tests/support/software-passkey.ts`.
- Every rule needs a test for what it accepts and one for each thing it refuses. Start the name with the rule:
  `R4 refuses a code alone`.
- Fix a bug by first writing the test that shows it.
- Never weaken or skip a test to make it pass.

## Before you finish

- `npm run verify` passes.
- `CHANGELOG.md` has an entry under `[Unreleased]` for everything that a user of the library notices.
- The comments of everything exported say what it does, returns and throws. Editors show them, and they are what apps and
  their AI agents read. `llms.txt` says the same, and a test checks that it names every function and error code.
- `README.md` is right, and has only what a user of the package needs. Scripts, repository layout and plans go into
  `DEVELOPMENT.md` or `docs/`. Do not describe a feature as working before it is.
- Since 1.0.0, a new error code, a new function in `AuthStore` or a removed one breaks apps and needs a major version. Ask first.
- Commit, push, tag or publish **only when the owner asks for it**.
