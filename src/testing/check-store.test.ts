import { setTimeout as wait } from "node:timers/promises";
import { expect, it } from "vitest";
import type { AuthStore } from "../store.js";
import { checkStore } from "./check-store.js";
import { createMemoryStore } from "./memory-store.js";

function check(change: (store: AuthStore) => Partial<AuthStore> = () => ({})): Promise<void> {
  const store = createMemoryStore();
  store.addAccount({ userId: "1", label: "ada", passwordHash: null });
  store.addAccount({ userId: "2", label: "bob", passwordHash: null });
  const input = { userId: "1", identifier: "ada", otherUserId: "2" };
  return checkStore({ store: { ...store, ...change(store) }, ...input });
}

it("accepts the store in memory", async () => {
  await check();
});

it("finds every step that reads first and writes later", async () => {
  const result = check((store) => ({
    async takeAuthenticatorStep(userId, step) {
      const authenticator = await store.getAuthenticator(userId);
      await wait(1);
      if (!authenticator || authenticator.lastStep >= step) return false;
      await store.saveAuthenticator(userId, { ...authenticator, lastStep: step });
      return true;
    },
    async takeRecoveryCode(userId, hash) {
      const hashes = await store.listRecoveryCodes(userId);
      await wait(1);
      await store.saveRecoveryCodes(
        userId,
        hashes.filter((other) => other !== hash)
      );
      return hashes.includes(hash);
    },
    async saveTries(key, expectedCount, tries) {
      const count = (await store.getTries(key))?.count ?? 0;
      await wait(1);
      if (count !== expectedCount) return false;
      await store.saveTries(key, (await store.getTries(key))?.count ?? 0, tries);
      return true;
    },
    async takeChallenge(id) {
      const challenge = await store.getChallenge(id);
      await wait(1);
      await store.takeChallenge(id);
      return challenge;
    },
  }));
  await expect(result).rejects.toThrow(
    /takeAuthenticatorStep: 10 of 10[^]*takeRecoveryCode: 10 of 10[^]*saveTries \(first\): 10 of 10[^]*takeChallenge: 10 of 10/
  );
});

it("finds a store that mixes up users or loses fields", async () => {
  const result = check((store) => ({
    getPasskey: async (id) => {
      const passkey = await store.getPasskey(id);
      return passkey && { ...passkey, transports: [] };
    },
    removeChallenges: () => Promise.resolve(),
  }));
  await expect(result).rejects.toThrow(/getPasskey: did not give back[^]*removeChallenges/);
});

it("finds a store that answers loosely", async () => {
  const result = check((store) => ({
    getPasskey: async (id) => (await store.getPasskey(id)) ?? store.getPasskey(id.toLowerCase()),
    takeAuthenticatorStep: async (userId, step) =>
      (await store.getAuthenticator(userId)) ? store.takeAuthenticatorStep(userId, step) : true,
    saveTries: async (key, expectedCount, tries) =>
      (await store.saveTries(key, expectedCount, tries)) ||
      ((await store.getTries(key)) === null && store.saveTries(key, 0, tries)),
  }));
  await expect(result).rejects.toThrow(
    /upper and lower case[^]*without an authenticator[^]*count that is not there/
  );
});
