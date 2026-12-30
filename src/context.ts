import { randomBytes } from "node:crypto";
import { AuthError } from "./errors.js";
import { createSecretBox, type SecretBox } from "./crypto/secret-box.js";
import type { AuthReloadOptions } from "./options.js";
import type { AuthAccount } from "./store.js";

const MIN_KEY_LENGTH = 32;
/** Far above any real value. Keeps a huge request from reaching the password hash. */
const MAX_TEXT_LENGTH = 4096;

/** A website that may use passkeys. */
export interface Site {
  origin: string;
  rpId: string;
}

/** The checked settings, passed to every function of the library. */
export interface Context extends Omit<AuthReloadOptions, "origins" | "encryptionKey"> {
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

export function createContext(options: AuthReloadOptions): Context {
  const { origins, encryptionKey, ...rest } = options;
  if (!rest.appName) throw new TypeError("authreload: `appName` is missing.");
  if (origins.length === 0) throw new TypeError("authreload: `origins` is empty.");
  // JavaScript callers often pass an environment variable that is not set.
  if (typeof encryptionKey !== "string" || encryptionKey.length < MIN_KEY_LENGTH) {
    throw new TypeError(
      `authreload: \`encryptionKey\` needs at least ${String(MIN_KEY_LENGTH)} characters.`
    );
  }

  const sites = origins.map(parseSite);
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
    secretBox: createSecretBox(encryptionKey),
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
 * that as a query, so nothing but text goes further.
 */
export function requireText(...values: unknown[]): void {
  for (const value of values) {
    if (typeof value !== "string" || value === "" || value.length > MAX_TEXT_LENGTH) {
      throw new AuthError("invalid_input");
    }
  }
}

export async function requireAccount(ctx: Context, userId: string): Promise<AuthAccount> {
  requireText(userId);
  const account = await ctx.store.getAccount(userId);
  if (!account) throw new AuthError("account_not_found");
  return account;
}
