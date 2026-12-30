import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { AuthStore, StoredChallenge, StoredPasskey } from "../store.js";

/** For {@link checkStore}. */
export interface CheckStoreInput {
  store: AuthStore;
  /** An account in a **test** database. Its password hash and methods are overwritten. */
  userId: string;
  /** What `findAccount` finds that account by. */
  identifier: string;
  /** The id of a second account, to check that one user's records do not reach another. */
  otherUserId: string;
}

/** How many requests try the same thing at once. */
const AT_ONCE = 10;

function expect(isRight: boolean, message: string): void {
  if (!isRight) throw new Error(message);
}

/** Functions that say whether they did something must say it with `true` or `false`, and nothing else. */
function expectNo(name: string, answer: unknown, message: string): void {
  expect(answer === false, `${name}: ${message} It must resolve with false.`);
}

/** Runs the same call many times at once, and expects that exactly one succeeds. */
async function expectOne(name: string, call: () => Promise<unknown>): Promise<void> {
  const results = await Promise.all(Array.from({ length: AT_ONCE }, call));
  const succeeded = results.filter((result) => result !== null && result !== false).length;
  expect(
    succeeded === 1,
    `${name}: ${String(succeeded)} of ${String(AT_ONCE)} calls at once succeeded, expected 1. ` +
      "It must be one atomic operation."
  );
}

function expectSame(name: string, actual: unknown, expected: unknown): void {
  expect(
    isDeepStrictEqual(actual, expected),
    `${name}: did not give back what was saved, with exactly the same fields and types.`
  );
}

const newPasskey = (userId: string): StoredPasskey => ({
  id: randomUUID(),
  userId,
  publicKey: "cHVibGljLWtleQ",
  counter: 0,
  transports: ["internal"],
  rpId: "app.example.com",
  name: "Check",
  backedUp: false,
  createdAt: new Date(),
  lastUsedAt: null,
});

const newChallenge = (userId: string | null): StoredChallenge => ({
  id: randomUUID(),
  userId,
  purpose: "check",
  data: null,
  expiresAt: new Date(Date.now() + 60_000),
});

async function checkAccounts({ store, userId, identifier }: CheckStoreInput): Promise<void> {
  const found = await store.findAccount(identifier);
  expect(found?.userId === userId, "findAccount: did not find the account by its identifier.");
  const hash = `check-${randomUUID()}`;
  await store.savePasswordHash(userId, hash);
  const account = await store.getAccount(userId);
  expect(account?.passwordHash === hash, "savePasswordHash: the new hash was not saved.");
  const unknown = await store.findAccount(`unknown-${randomUUID()}`);
  expect(unknown === null, "findAccount: must resolve with null for an unknown account.");
}

async function checkPasskeys({ store, userId, otherUserId }: CheckStoreInput): Promise<void> {
  const passkey = newPasskey(userId);
  expect((await store.getPasskey(passkey.id)) === null, "getPasskey: must resolve with null.");
  await expectOne("addPasskey", () => store.addPasskey(passkey));
  expectSame("getPasskey", await store.getPasskey(passkey.id), passkey);

  const isTaken = !(await store.addPasskey({ ...passkey, userId: otherUserId }));
  expect(isTaken, "addPasskey: must resolve with false when another user has this id.");

  const use = { counter: 7, backedUp: true, lastUsedAt: new Date() };
  await store.savePasskeyUse(passkey.id, use);
  const listed = (await store.listPasskeys(userId)).find(({ id }) => id === passkey.id);
  expectSame("savePasskeyUse", listed, { ...passkey, ...use });
  const others = await store.listPasskeys(otherUserId);
  expect(!others.some(({ id }) => id === passkey.id), "listPasskeys: lists another user's.");

  await store.removePasskey(otherUserId, passkey.id);
  const kept = await store.getPasskey(passkey.id);
  expect(kept !== null, "removePasskey: must not remove another user's passkey.");
  await store.removePasskey(userId, passkey.id);
  expect((await store.getPasskey(passkey.id)) === null, "removePasskey: did not remove it.");

  // Credential ids are base64url, where upper and lower case are different letters.
  const lower = { ...newPasskey(userId), id: `check-${randomUUID()}` };
  await store.addPasskey(lower);
  const upper = await store.getPasskey(lower.id.toUpperCase());
  await store.removePasskey(userId, lower.id);
  expect(upper === null, "getPasskey: must tell upper and lower case apart.");
}

async function checkAuthenticator({ store, userId }: CheckStoreInput): Promise<void> {
  await store.saveAuthenticator(userId, { secret: "old", lastStep: 1, createdAt: new Date() });
  const authenticator = { secret: "new", lastStep: 5, createdAt: new Date() };
  await store.saveAuthenticator(userId, authenticator);
  expectSame("getAuthenticator", await store.getAuthenticator(userId), authenticator);

  await expectOne("takeAuthenticatorStep", () => store.takeAuthenticatorStep(userId, 6));
  const isOldRefused = !(await store.takeAuthenticatorStep(userId, 5));
  expect(isOldRefused, "takeAuthenticatorStep: must refuse a step that is not higher.");
  const saved = await store.getAuthenticator(userId);
  expect(saved?.lastStep === 6, "takeAuthenticatorStep: did not save the new step.");

  await store.removeAuthenticator(userId);
  const removed = await store.getAuthenticator(userId);
  expect(removed === null, "removeAuthenticator: did not remove it.");
  const step = await store.takeAuthenticatorStep(userId, 7);
  expectNo("takeAuthenticatorStep", step, "accepted a step without an authenticator.");
}

async function checkRecoveryCodes(input: CheckStoreInput): Promise<void> {
  const { store, userId, otherUserId } = input;
  await store.saveRecoveryCodes(userId, ["old"]);
  await store.saveRecoveryCodes(userId, ["one", "two"]);
  const saved = [...(await store.listRecoveryCodes(userId))].sort();
  expectSame("saveRecoveryCodes", saved, ["one", "two"]);
  const isOtherRefused = !(await store.takeRecoveryCode(otherUserId, "one"));
  expect(isOtherRefused, "takeRecoveryCode: accepted another user's code.");
  await expectOne("takeRecoveryCode", () => store.takeRecoveryCode(userId, "one"));
  expectSame("listRecoveryCodes", await store.listRecoveryCodes(userId), ["two"]);
  await store.saveRecoveryCodes(userId, []);
  expectSame("saveRecoveryCodes", await store.listRecoveryCodes(userId), []);
}

async function checkTries({ store }: CheckStoreInput): Promise<void> {
  const key = `check:${randomUUID()}`;
  expect((await store.getTries(key)) === null, "getTries: must resolve with null at first.");
  const first = { count: 1, lockedUntil: null };
  await expectOne("saveTries (first)", () => store.saveTries(key, 0, first));
  expectSame("getTries", await store.getTries(key), first);
  const second = { count: 2, lockedUntil: new Date() };
  await expectOne("saveTries (next)", () => store.saveTries(key, 1, second));
  expectSame("getTries", await store.getTries(key), second);
  await store.clearTries(key);
  expect((await store.getTries(key)) === null, "clearTries: did not delete the record.");
  const late = await store.saveTries(key, 2, second);
  await store.clearTries(key);
  expectNo("saveTries", late, "saved over a count that is not there anymore.");
}

async function checkChallenges({ store, userId, otherUserId }: CheckStoreInput): Promise<void> {
  const own = newChallenge(userId);
  const others = newChallenge(otherUserId);
  const nobodys = { ...newChallenge(null), data: "data" };
  for (const challenge of [own, others, nobodys]) await store.addChallenge(challenge);

  expectSame("getChallenge", await store.getChallenge(own.id), own);
  await store.removeChallenges(userId);
  expect((await store.getChallenge(own.id)) === null, "removeChallenges: did not remove it.");
  const kept = await store.takeChallenge(others.id);
  expect(kept !== null, "removeChallenges: removed another user's challenge.");

  expectSame("getChallenge", await store.getChallenge(nobodys.id), nobodys);
  await expectOne("takeChallenge", () => store.takeChallenge(nobodys.id));
}

/**
 * Checks that your {@link AuthStore} does what AuthReload relies on, also when many requests arrive at
 * the same moment. Works with any test runner.
 *
 * Run it against a **test database** of the same kind as the real one. It overwrites the password hash,
 * authenticator and recovery codes of `userId`.
 *
 * @throws `Error` that lists everything that is wrong
 * @example
 * ```ts
 * it("has a correct auth store", async () => {
 *   const [ada, bob] = await Promise.all([createUser("ada"), createUser("bob")]);
 *   await checkStore({ store, userId: ada.id, identifier: "ada", otherUserId: bob.id });
 * });
 * ```
 */
export async function checkStore(input: CheckStoreInput): Promise<void> {
  const problems: string[] = [];
  const checks = [
    checkAccounts,
    checkPasskeys,
    checkAuthenticator,
    checkRecoveryCodes,
    checkTries,
    checkChallenges,
  ];
  for (const check of checks) {
    try {
      await check(input);
    } catch (error) {
      problems.push(error instanceof Error ? error.message : String(error));
    }
  }
  if (problems.length > 0) {
    throw new Error(`The store has problems:\n- ${problems.join("\n- ")}`);
  }
}
