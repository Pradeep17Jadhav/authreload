import type {
  AuthAccount,
  AuthStore,
  StoredAuthenticator,
  StoredChallenge,
  StoredPasskey,
  StoredTries,
} from "../store.js";

/** An {@link AuthStore} in memory, with a way to add accounts. */
export interface MemoryStore extends AuthStore {
  /** Adds an account, or replaces the one with the same `userId`. It is found by its `label`. */
  addAccount(account: AuthAccount): void;
}

/**
 * Creates a store that keeps everything in memory, for tests and demos. Everything is lost when the
 * process ends, and several servers do not share it, so **never use it in production**.
 *
 * It also serves as an example of a complete store. Its functions are atomic because nothing else can
 * run in the middle of one. A database needs one single operation for that.
 *
 * @example
 * ```ts
 * const store = createMemoryStore();
 * store.addAccount({ userId: "1", label: "ada", passwordHash: await hash("secret") });
 * ```
 */
export function createMemoryStore(): MemoryStore {
  const accounts = new Map<string, AuthAccount>();
  const passkeys = new Map<string, StoredPasskey>();
  const authenticators = new Map<string, StoredAuthenticator>();
  const recoveryCodes = new Map<string, Set<string>>();
  const tries = new Map<string, StoredTries>();
  const challenges = new Map<string, StoredChallenge>();

  /** Copies, so that nobody can change a saved record from outside. */
  const copy = <T>(record: T | undefined): T | null =>
    record === undefined ? null : structuredClone(record);
  /** Runs at once, and turns the result into a promise. */
  const reply = <T>(value: T): Promise<T> => Promise.resolve(value);
  const done = (): Promise<void> => Promise.resolve();

  return {
    addAccount(account) {
      accounts.set(account.userId, structuredClone(account));
    },

    findAccount: (identifier) =>
      reply(copy([...accounts.values()].find(({ label }) => label === identifier))),
    getAccount: (userId) => reply(copy(accounts.get(userId))),
    savePasswordHash(userId, passwordHash) {
      const account = accounts.get(userId);
      if (account) account.passwordHash = passwordHash;
      return done();
    },

    listPasskeys: (userId) =>
      reply(structuredClone([...passkeys.values()].filter((own) => own.userId === userId))),
    getPasskey: (passkeyId) => reply(copy(passkeys.get(passkeyId))),
    addPasskey(passkey) {
      if (passkeys.has(passkey.id)) return reply(false);
      passkeys.set(passkey.id, structuredClone(passkey));
      return reply(true);
    },
    savePasskeyUse(passkeyId, use) {
      const passkey = passkeys.get(passkeyId);
      if (passkey) Object.assign(passkey, structuredClone(use));
      return done();
    },
    removePasskey(userId, passkeyId) {
      if (passkeys.get(passkeyId)?.userId === userId) passkeys.delete(passkeyId);
      return done();
    },

    getAuthenticator: (userId) => reply(copy(authenticators.get(userId))),
    saveAuthenticator(userId, authenticator) {
      authenticators.set(userId, structuredClone(authenticator));
      return done();
    },
    takeAuthenticatorStep(userId, step) {
      const authenticator = authenticators.get(userId);
      if (!authenticator || authenticator.lastStep >= step) return reply(false);
      authenticator.lastStep = step;
      return reply(true);
    },
    removeAuthenticator(userId) {
      authenticators.delete(userId);
      return done();
    },

    listRecoveryCodes: (userId) => reply([...(recoveryCodes.get(userId) ?? [])]),
    saveRecoveryCodes(userId, hashes) {
      recoveryCodes.set(userId, new Set(hashes));
      return done();
    },
    takeRecoveryCode: (userId, hash) => reply(recoveryCodes.get(userId)?.delete(hash) ?? false),

    getTries: (key) => reply(copy(tries.get(key))),
    saveTries(key, expectedCount, next) {
      if ((tries.get(key)?.count ?? 0) !== expectedCount) return reply(false);
      tries.set(key, structuredClone(next));
      return reply(true);
    },
    clearTries(key) {
      tries.delete(key);
      return done();
    },

    addChallenge(challenge) {
      // A database can do this with an expiry index.
      for (const [id, { expiresAt }] of challenges) {
        if (expiresAt.getTime() <= Date.now()) challenges.delete(id);
      }
      challenges.set(challenge.id, structuredClone(challenge));
      return done();
    },
    getChallenge: (id) => reply(copy(challenges.get(id))),
    takeChallenge(id) {
      const challenge = copy(challenges.get(id));
      challenges.delete(id);
      return reply(challenge);
    },
    removeChallenges(userId) {
      for (const [id, challenge] of challenges) {
        if (challenge.userId === userId) challenges.delete(id);
      }
      return done();
    },
  };
}
