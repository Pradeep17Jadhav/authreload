# Development guide

How to work on AuthReload itself. To use the package, see [`README.md`](./README.md). For what version 1 has to do, see
[`docs/v1-goals.md`](./docs/v1-goals.md). AI agents start with [`AGENTS.md`](./AGENTS.md).

## Setup

Node.js 22.12 or newer, and npm.

```bash
npm install
npm run verify
```

`verify` runs everything that CI runs. It must pass before a change is done.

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
src/testing/         the helpers in authreload/testing
tests/               tests of the rules, the security requirements and the package
llms.txt             the complete guide, published with the package
docs/v1-goals.md     the rules and goals of version 1
dist/                build output, never edited or committed
.github/workflows/   CI, and publishing to npm
```

## Try it in an app before a release

```bash
npm run build
npm pack
```

This writes `authreload-<version>.tgz`. In the app, run `npm install ../../AuthReload/authreload/authreload-<version>.tgz`.
Undo that before committing the app: its `package.json` must name a version from npm.

## Releasing

### Once, before the first release

1. Create the public repository `Pradeep17Jadhav/authreload` and push `main`.
2. Remove `"private": true` from `package.json`. It is there so that nothing is published by accident.
3. Publish the first version by hand with `npm login`, `npm run verify` and `npm publish`. npm needs the package to exist
   before it can trust a workflow.
4. On npm, open the package's Settings > Trusted publishing and choose GitHub Actions, with `Pradeep17Jadhav`,
   `authreload` and `release.yml`. Allow `npm publish`.

### Every release

1. Move the `[Unreleased]` entries in `CHANGELOG.md` under the new version and date, and commit.
2. On `main`, with nothing uncommitted, run `npm version patch` (or `minor`, `major`). It runs `verify`, then commits and
   tags the version.
3. Run `git push --follow-tags`. The tag starts the Release workflow, which checks everything again and publishes.

A published version cannot be replaced. Fix a mistake with a new version.
