import { expect } from "vitest";
import { codeAt, stepAt } from "../../src/crypto/totp.js";
import {
  createAuthReload,
  type AuthErrorCode,
  type AuthReloadOptions,
  type PasskeyProof,
  type ProofAction,
} from "../../src/index.js";
import { createMemoryStore } from "../../src/testing/index.js";
import { SoftwarePasskey } from "./software-passkey.js";

export const ORIGIN = "https://app.example.com";
export const LOCAL_ORIGIN = "http://localhost:3000";
/** Not a real key. Only its form matters here. */
export const KEY = "test-key-0123456789-abcdefghijkl";
export const PASSWORD = "correct horse";
export const NEW_PASSWORD = "battery staple";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** What an authenticator app does with the secret it is given. */
function fromBase32(text: string): Uint8Array {
  const bits = Array.from(text, (letter) => ALPHABET.indexOf(letter).toString(2).padStart(5, "0"));
  const bytes = bits.join("").match(/.{8}/g) ?? [];
  return Uint8Array.from(bytes, (byte) => parseInt(byte, 2));
}

export function codeFrom(secret: string, stepsFromNow = 0): string {
  return codeAt(fromBase32(secret), stepAt(Date.now()) + stepsFromNow);
}

/** A code that is wrong now, whatever the right ones are. */
export function wrongCode(secret: string): string {
  const right = [-1, 0, 1].map((steps) => codeFrom(secret, steps));
  return ["000000", "111111", "222222", "333333"].find((code) => !right.includes(code)) ?? "";
}

/** Expects a refusal with this code. */
export async function expectRefusal(promise: Promise<unknown>, code: AuthErrorCode): Promise<void> {
  await expect(promise).rejects.toMatchObject({ name: "AuthError", code });
}

/** A small app with the user "ada", who has only a password at first. */
export function createApp(options: Partial<AuthReloadOptions> = {}) {
  const store = createMemoryStore();
  const ended: string[] = [];
  const auth = createAuthReload({
    appName: "Example App",
    origins: [ORIGIN, LOCAL_ORIGIN],
    encryptionKey: KEY,
    store,
    passwords: {
      hash: (password) => Promise.resolve(`hash:${password}`),
      verify: (password, hash) => Promise.resolve(hash === `hash:${password}`),
    },
    sessions: {
      endAll: (userId) => Promise.resolve(void ended.push(`all of ${userId}`)),
      endOthers: (userId, sessionId) =>
        Promise.resolve(void ended.push(`all of ${userId} except ${sessionId}`)),
    },
    ...options,
  });
  store.addAccount({ userId: "ada", label: "ada@example.com", passwordHash: `hash:${PASSWORD}` });
  store.addAccount({ userId: "bob", label: "bob@example.com", passwordHash: `hash:${PASSWORD}` });

  const enterPassword = async (user = "ada") =>
    auth.signInWithPassword({ identifier: `${user}@example.com`, password: PASSWORD });

  return {
    auth,
    store,
    /** What the app was told about sessions, in order. */
    ended,
    enterPassword,

    async setUpPasskey(user = "ada") {
      const { ticket } = await enterPassword(user);
      const prompt = await auth.startFirstPasskey({ ticket, origin: ORIGIN });
      const passkey = new SoftwarePasskey(ORIGIN);
      const response = passkey.create(prompt.options);
      const result = await auth.finishFirstPasskey({
        ticket: prompt.ticket,
        response,
        origin: ORIGIN,
        name: "Phone",
      });
      return { passkey, recoveryCodes: result.recoveryCodes };
    },

    async setUpAuthenticator(user = "ada") {
      const { ticket } = await enterPassword(user);
      const prompt = await auth.startFirstAuthenticator({ ticket });
      // The step before this one, so that the current code is still unused.
      const code = codeFrom(prompt.secret, -1);
      const result = await auth.finishFirstAuthenticator({ ticket: prompt.ticket, code });
      return { secret: prompt.secret, recoveryCodes: result.recoveryCodes };
    },

    async signInWith(passkey: SoftwarePasskey) {
      const { ticket, options } = await auth.startPasskeySignIn({ origin: ORIGIN });
      const response = passkey.answer(options);
      return auth.signInWithPasskey({ ticket, response, origin: ORIGIN });
    },

    async proveWith(
      passkey: SoftwarePasskey,
      action: ProofAction,
      userId = "ada"
    ): Promise<PasskeyProof> {
      const { ticket, options } = await auth.startPasskeyProof({ userId, action, origin: ORIGIN });
      return { type: "passkey", ticket, response: passkey.answer(options), origin: ORIGIN };
    },
  };
}

export type App = ReturnType<typeof createApp>;
