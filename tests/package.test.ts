import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createApp } from "./support/app.js";

interface PackageJson {
  name: string;
  dependencies?: Record<string, string>;
  files: string[];
}

const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const packageJson = JSON.parse(read("package.json")) as PackageJson;

describe("the package", () => {
  it("has no runtime dependency besides the WebAuthn library", () => {
    expect(Object.keys(packageJson.dependencies ?? {})).toEqual(["@simplewebauthn/server"]);
  });

  it("publishes only the build, the guide and the changelog, next to what npm always adds", () => {
    expect(packageJson.files).toEqual(["dist", "llms.txt", "CHANGELOG.md"]);
  });

  // Resolved by Node through `exports`, like in an app. Needs `npm run build` first, as in `verify`.
  it("can be imported from its build by its own name", async () => {
    const library = (await import(packageJson.name)) as Record<string, unknown>;
    const testing = (await import(`${packageJson.name}/testing`)) as Record<string, unknown>;
    expect(Object.keys(library).sort()).toEqual(["AuthError", "createAuthReload", "isAuthError"]);
    expect(Object.keys(testing).sort()).toEqual(["checkStore", "createMemoryStore"]);
  });
});

describe("the guide in llms.txt", () => {
  const guide = read("llms.txt");

  it("describes every function of the library and of the store", () => {
    const { auth, store } = createApp();
    const names = [...Object.keys(auth), ...Object.keys(store)].filter(
      (name) => name !== "addAccount" // Only the store in memory has it.
    );
    expect(names.filter((name) => !guide.includes(name))).toEqual([]);
  });

  it("describes every error code", () => {
    const messages = /const MESSAGES = \{([^]*?)\n\} as const/.exec(read("src/errors.ts"))?.[1];
    const codes = Array.from(messages?.matchAll(/^ {2}(\w+):/gm) ?? [], (match) => match[1] ?? "");
    expect(codes.length).toBeGreaterThan(10);
    expect(codes.filter((code) => !guide.includes(`\`${code}\``))).toEqual([]);
  });
});
