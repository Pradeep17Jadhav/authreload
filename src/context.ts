import { randomBytes } from "node:crypto";
import { AuthError } from "./errors.js";
import { createSecretBox, type SecretBox } from "./crypto/secret-box.js";
import type { AuthReloadOptions } from "./options.js";
import type { AuthAccount, AuthStore } from "./store.js";

const MIN_KEY_LENGTH = 32;
/** Every random key has far more. Finds a placeholder, such as one letter typed many times. */
const MIN_KEY_CHARACTERS = 6;
/** Far above any real value. Keeps a huge request from reaching the password hash. */
const MAX_TEXT_LENGTH = 4096;

/** A website that may use passkeys. */
export interface Site {
  origin: string;
  rpId: string;
}

/** The checked settings, passed to every function of the library. */
export interface Context extends Omit<
  AuthReloadOptions,
  "origins" | "encryptionKey" | "previousEncryptionKeys"
> {
  sites: ReadonlyMap<string, Site>;
  /** Whether at least one site is not `localhost`. */
  isPublic: boolean;
  secretBox: SecretBox;
  /** A hash of nothing in particular, checked when there is no account. See `sign-in.ts`. */
  decoyHash: () => Promise<string>;
}

export function isLocalHost(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost");
}

/** Every function of the store. The type makes sure that none is missing here. */
const STORE_FUNCTIONS: Record<keyof AuthStore, true> = {
  findAccount: true,
  getAccount: true,
  savePasswordHash: true,
  listPasskeys: true,
  getPasskey: true,
  addPasskey: true,
  savePasskeyUse: true,
  removePasskey: true,
  getAuthenticator: true,
  saveAuthenticator: true,
  takeAuthenticatorStep: true,
  removeAuthenticator: true,
  listRecoveryCodes: true,
  saveRecoveryCodes: true,
  takeRecoveryCode: true,
  getTries: true,
  saveTries: true,
  clearTries: true,
  addChallenge: true,
  getChallenge: true,
  takeChallenge: true,
  removeChallenges: true,
};

/**
 * Refuses to start without a function that would be missed only later, such as the one that ends the
 * sessions after a password was changed.
 */
function requireFunctions(option: string, given: unknown, names: string[]): void {
  for (const name of names) {
    const value = (given as Record<string, unknown> | null | undefined)?.[name];
    if (typeof value !== "function") {
      throw new TypeError(`authreload: \`${option}.${name}\` is not a function.`);
    }
  }
}

function parseSite(origin: string): Site {
  const url = URL.canParse(origin) ? new URL(origin) : null;
  const isSecure = url?.protocol === "https:" || (url !== null && isLocalHost(url.hostname));
  if (url?.origin !== origin || !isSecure) {
    throw new TypeError(
      `authreload: "${origin}" is not a valid origin. Use a form like "https://app.example.com".`
    );
  }
  return { origin, rpId: url.hostname };
}

/** Never repeats the key in the error. */
function requireKey(option: string, key: unknown): void {
  // JavaScript callers often pass an environment variable that is not set.
  if (typeof key !== "string" || key.length < MIN_KEY_LENGTH) {
    throw new TypeError(
      `authreload: \`${option}\` needs at least ${String(MIN_KEY_LENGTH)} characters.`
    );
  }
  if (new Set(key).size < MIN_KEY_CHARACTERS) {
    throw new TypeError(
      `authreload: \`${option}\` is not random. Create one with "openssl rand -base64 32".`
    );
  }
}

export function createContext(options: AuthReloadOptions): Context {
  const { origins, encryptionKey, previousEncryptionKeys = [], ...rest } = options;
  if (!rest.appName) throw new TypeError("authreload: `appName` is missing.");
  if (!Array.isArray(origins) || origins.length === 0) {
    throw new TypeError("authreload: `origins` has to be a list with at least one website.");
  }
  requireKey("encryptionKey", encryptionKey);
  if (!Array.isArray(previousEncryptionKeys)) {
    throw new TypeError("authreload: `previousEncryptionKeys` has to be a list.");
  }
  for (const key of previousEncryptionKeys) requireKey("previousEncryptionKeys", key);

  requireFunctions("store", rest.store, Object.keys(STORE_FUNCTIONS));
  requireFunctions("passwords", rest.passwords, ["hash", "verify"]);
  requireFunctions("sessions", rest.sessions, ["endAll", "endOthers"]);

  const sites = (origins as readonly string[]).map(parseSite);
  let decoy: Promise<string> | undefined;
  const createDecoy = (): Promise<string> =>
    rest.passwords.hash(randomBytes(16).toString("hex")).catch((error: unknown) => {
      decoy = undefined; // One failure must not break every later sign-in.
      throw error;
    });
  return {
    ...rest,
    sites: new Map(sites.map((site) => [site.origin, site])),
    isPublic: sites.some(({ rpId }) => !isLocalHost(rpId)),
    secretBox: createSecretBox(encryptionKey, previousEncryptionKeys as readonly string[]),
    decoyHash: () => (decoy ??= createDecoy()),
  };
}

export function requireSite(ctx: Context, origin: string | undefined): Site {
  const site = origin === undefined ? undefined : ctx.sites.get(origin);
  if (!site) throw new AuthError("origin_not_allowed");
  return site;
}

/**
 * Values come straight from requests, where a string can also be an object. Some databases would run
 * that as a query, so nothing but text goes further. Some password hashes and databases stop reading at
 * a NUL character, so text with one is refused too.
 */
export function requireText(...values: unknown[]): void {
  for (const value of values) {
    const isText =
      typeof value === "string" &&
      value !== "" &&
      value.length <= MAX_TEXT_LENGTH &&
      !value.includes("\0");
    if (!isText) throw new AuthError("invalid_input");
  }
}

/**
 * Whether one of the app's functions said yes. A JavaScript app can return an object by mistake, such as
 * the result of a database update, and every object counts as true in an `if`.
 */
export function isYes(answer: unknown): boolean {
  return answer === true;
}

export async function requireAccount(ctx: Context, userId: string): Promise<AuthAccount> {
  requireText(userId);
  const account = await ctx.store.getAccount(userId);
  if (!account) throw new AuthError("account_not_found");
  return account;
}
