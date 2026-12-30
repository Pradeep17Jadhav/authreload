# Development guide

How to work on AuthReload itself. To use the package, see [`README.md`](./README.md). For what version 1 has to do, see
[`docs/v1-goals.md`](./docs/v1-goals.md). AI agents start with [`AGENTS.md`](./AGENTS.md).

## Setup

Node.js 22.18 or newer, and npm. The library itself runs on 22.12, but some tools here need a newer one.

```bash
npm install
npm run verify
```

`verify` must pass before a change is done. CI runs it on Node.js 22 and 24, on Linux and Windows. It also builds and tests on
22.12, the oldest version that the package promises, and runs `npm audit`.

## Scripts

| Script                                  | What it does                                                         |
| --------------------------------------- | -------------------------------------------------------------------- |
| `npm run verify`                        | Format check, lint, type check, build, tests and package check       |
| `npm run build`                         | Writes JavaScript and types to `dist/`                               |
| `npm test` / `npm run test:watch`       | Runs the tests once, or again on every change                        |
| `npm run test:coverage`                 | Runs the tests and reports which code they reach                     |
| `npm run lint` / `typecheck` / `format` | One check at a time. `format` changes files; `format:check` does not |
| `npm run check:package`                 | Checks that the built package can be installed and imported          |

## Layout

```
src/                 the library; index.ts is the public API, auth.ts documents every function
src/account-lock.ts  runs the changes to one account one at a time
src/crypto/          codes, recovery codes and encryption, without storage
src/testing/         the helpers in authreload/testing
tests/               tests of the rules, the security requirements and the package
llms.txt             the complete guide, published with the package
docs/v1-goals.md     the rules and goals of version 1
dist/                build output, never edited or committed
.github/workflows/   CI, for main, pull requests and version tags
```

## Try it in an app before a release

```bash
npm run build
npm pack
```

This writes `authreload-<version>.tgz`. In the app, run `npm install ../../AuthReload/authreload/authreload-<version>.tgz`.
Undo that before committing the app: its `package.json` must name a version from npm.

## Releasing

The owner publishes to npm by hand, because npm asks for their passkey. No workflow publishes, and no npm token is stored
anywhere. npm needs no git tag. Each version still gets one, pushed **after** publishing, so that it marks exactly the code that
is on npm.

### 1.0.0

`package.json` and `CHANGELOG.md` have this version already, so **do not run `npm version`**: it would go on to the next one.

1. If the release is not today, correct the date of 1.0.0 in `CHANGELOG.md`.
2. Commit everything on `main`, run `git push`, and wait until CI passes.
3. Publish from that commit, with nothing uncommitted:

   ```bash
   npm login
   npm publish
   ```

   Both ask for the passkey in the browser. `npm publish` runs `verify` first, which also makes a fresh build.

4. Check that `npm view authreload version` says `1.0.0`.
5. Tag the same commit and push the tag:

   ```bash
   git tag -a v1.0.0 -m "1.0.0"
   git push origin v1.0.0
   ```

6. Update both apps and the website to 1.0.0.

### Every later release

1. Move the `[Unreleased]` entries in `CHANGELOG.md` under the new version and date, and commit.
2. On `main`, with nothing uncommitted, run `npm version patch` (or `minor`, `major`). It runs `verify`, then commits and
   tags the version on your computer.
3. Run `git push`, which leaves the tag out, and wait until CI passes.
4. Run `npm login` and `npm publish`, and check `npm view authreload version`.
5. Run `git push origin v<version>`.

CI checks every pushed tag, and fails if it is not the version in `package.json`. A published version cannot be replaced. Fix a
mistake with a new version.
