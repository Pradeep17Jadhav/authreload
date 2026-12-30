/** A user of the app, as far as AuthReload needs to know. */
export interface AuthAccount {
  /** The app's own id for the user. It must never change. */
  userId: string;
  /** Shown in the passkey prompt and the authenticator app, such as a username or email address. */
  label: string;
  /** The hash that `passwords.hash` made, or `null` when the account has no password. */
  passwordHash: string | null;
}

/** One saved passkey. It holds only the public half, which cannot be used to sign in. */
export interface StoredPasskey {
  /** The credential id, base64url. Unique across all users. */
  id: string;
  userId: string;
  /** The COSE public key, base64url. */
  publicKey: string;
  /** Signature counter. Synced passkeys always report 0. */
  counter: number;
  transports: string[];
  /** The host the passkey belongs to, such as `app.example.com`. */
  rpId: string;
  /** What the user calls it. */
  name: string;
  /** Whether it is synced, so that losing one device does not lose it. */
  backedUp: boolean;
  createdAt: Date;
  lastUsedAt: Date | null;
}

/** The authenticator app of one user. There is at most one. */
export interface StoredAuthenticator {
  /** Encrypted. Save it as it is. */
  secret: string;
  /** The 30-second step of the last accepted code. `0` when none is known. */
  lastStep: number;
  createdAt: Date;
}

/** Wrong tries in a row for one key. */
export interface StoredTries {
  count: number;
  lockedUntil: Date | null;
}

/** A started step that waits for its answer. */
export interface StoredChallenge {
  /** A hash of the ticket. The ticket itself is never saved. */
  id: string;
  /** `null` while nobody is known yet, such as for signing in with a passkey. */
  userId: string | null;
  /** What it was started for. Save it as it is. */
  purpose: string;
  /** Private to AuthReload. Save it as it is. */
  data: string | null;
  /** AuthReload checks this itself. The database may delete the record any time after it. */
  expiresAt: Date;
}

/**
 * How AuthReload reads and saves its records in **your** database. You write these functions once.
 *
 * Four things matter:
 *
 * 1. Functions that start with `take`, and `saveTries`, must be **one atomic database operation**,
 *    never a read followed by a write. That is what makes a code work only once.
 * 2. Return `null` for something that does not exist, and exactly the fields that were saved.
 * 3. Answer with `true` or `false` where it says so. Anything else, such as the result object of the
 *    database, counts as a no.
 * 4. Do not catch database errors. AuthReload then refuses, instead of letting somebody in.
 *
 * Check yours with `checkStore` from `authreload/testing`: a store that gets the first point wrong
 * looks fine in ordinary use.
 */
export interface AuthStore {
  /**
   * Finds the account for what the user typed, such as a username or email address. Apply your own
   * rules for upper and lower case here. Return `null` for an account that may not sign in.
   */
  findAccount(identifier: string): Promise<AuthAccount | null>;
  /** The account with this id. Return `null` for an account that may not sign in. */
  getAccount(userId: string): Promise<AuthAccount | null>;
  /** Saves the hash of a new password. */
  savePasswordHash(userId: string, passwordHash: string): Promise<void>;

  /** Every passkey of the user, in the order your settings page should show. */
  listPasskeys(userId: string): Promise<StoredPasskey[]>;
  /** Finds a passkey by its credential id, whoever it belongs to. */
  getPasskey(passkeyId: string): Promise<StoredPasskey | null>;
  /**
   * Saves a new passkey. Resolves with `false`, and changes nothing, when the id exists already for
   * any user. Use a unique index.
   */
  addPasskey(passkey: StoredPasskey): Promise<boolean>;
  /** Updates these fields after the passkey was used. */
  savePasskeyUse(
    passkeyId: string,
    use: Pick<StoredPasskey, "counter" | "backedUp" | "lastUsedAt">
  ): Promise<void>;
  /** Deletes the passkey only if it belongs to this user. */
  removePasskey(userId: string, passkeyId: string): Promise<void>;

  /** The authenticator app of the user, or `null`. */
  getAuthenticator(userId: string): Promise<StoredAuthenticator | null>;
  /** Saves the authenticator, in place of an earlier one. */
  saveAuthenticator(userId: string, authenticator: StoredAuthenticator): Promise<void>;
  /**
   * **Atomic.** Sets `lastStep` to `step` only if the saved one is lower. Resolves with whether it
   * did.
   *
   * @example
   * ```ts
   * const result = await Authenticators.updateOne(
   *   { userId, lastStep: { $lt: step } },
   *   { $set: { lastStep: step } }
   * );
   * return result.modifiedCount === 1;
   * ```
   */
  takeAuthenticatorStep(userId: string, step: number): Promise<boolean>;
  /** Deletes the authenticator app, if there is one. */
  removeAuthenticator(userId: string): Promise<void>;

  /** The hashes of the recovery codes that are left. */
  listRecoveryCodes(userId: string): Promise<string[]>;
  /** Saves these hashes in place of all earlier ones. An empty list removes them. */
  saveRecoveryCodes(userId: string, hashes: string[]): Promise<void>;
  /**
   * **Atomic.** Removes one hash. Resolves with whether it was there.
   *
   * @example
   * ```ts
   * const result = await Users.updateOne(
   *   { _id: userId, recoveryCodes: hash },
   *   { $pull: { recoveryCodes: hash } }
   * );
   * return result.modifiedCount === 1;
   * ```
   */
  takeRecoveryCode(userId: string, hash: string): Promise<boolean>;

  /**
   * The tries for this key, or `null` when there are none. AuthReload chooses the keys: besides counting
   * wrong tries, it uses them to run one change to an account at a time.
   */
  getTries(key: string): Promise<StoredTries | null>;
  /**
   * **Atomic.** Saves `tries` only if the saved `count` is still `expectedCount`. An
   * `expectedCount` of 0 means that there is no record yet, and one has to be created. Resolves with
   * whether it saved.
   *
   * @example
   * ```ts
   * if (expectedCount === 0) {
   *   try {
   *     // `key` has a unique index, so only one of several inserts succeeds.
   *     await Tries.create({ key, ...tries });
   *     return true;
   *   } catch (error) {
   *     if (error.code === 11000) return false; // MongoDB: duplicate key
   *     throw error;
   *   }
   * }
   * const result = await Tries.updateOne({ key, count: expectedCount }, { $set: tries });
   * return result.matchedCount === 1;
   * ```
   */
  saveTries(key: string, expectedCount: number, tries: StoredTries): Promise<boolean>;
  /** Deletes the record. */
  clearTries(key: string): Promise<void>;

  /** Saves a new challenge. */
  addChallenge(challenge: StoredChallenge): Promise<void>;
  /** Reads a challenge and leaves it in place. */
  getChallenge(id: string): Promise<StoredChallenge | null>;
  /**
   * **Atomic.** Deletes the challenge and resolves with it, or with `null` when it was not there.
   * Of several calls at the same moment, only one may get it.
   *
   * @example
   * ```ts
   * return Challenges.findOneAndDelete({ _id: id });
   * ```
   */
  takeChallenge(id: string): Promise<StoredChallenge | null>;
  /** Deletes every challenge of this user. */
  removeChallenges(userId: string): Promise<void>;
}
