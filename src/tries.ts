import { isYes, type Context } from "./context.js";
import { AuthError, isAuthError } from "./errors.js";

const MINUTE_MS = 60_000;
const LONGEST_LOCK_MS = 24 * 60 * MINUTE_MS;
/** How often a try is counted again after another request was faster. */
const MAX_CONFLICTS = 20;

interface Limit {
  key: string;
  triesPerLock: number;
  firstLockMs: number;
}

/** Codes, recovery codes and the password of somebody who has the password or a session. */
export const CODE_LIMIT: Limit = {
  key: "codes",
  triesPerLock: 10,
  firstLockMs: 15 * MINUTE_MS,
};

/** A forgotten password. Counted apart, so that a stranger cannot lock the owner's sign-in. */
export const RESET_LIMIT: Limit = {
  key: "reset",
  triesPerLock: 5,
  firstLockMs: 60 * MINUTE_MS,
};

const keyOf = (limit: Limit, userId: string): string => `${limit.key}:${userId}`;

/** When codes lock because of the wrong try number `count`, or `null` if it causes no lock. */
function lockAfter({ triesPerLock, firstLockMs }: Limit, count: number): Date | null {
  if (count % triesPerLock !== 0) return null;
  const earlierLocks = count / triesPerLock - 1;
  return new Date(Date.now() + Math.min(LONGEST_LOCK_MS, firstLockMs * 2 ** earlierLocks));
}

/** Counts a try as wrong, and resolves with the lock that follows if it is. */
async function countTry(ctx: Context, limit: Limit, userId: string): Promise<Date | null> {
  const key = keyOf(limit, userId);
  for (let conflict = 0; conflict < MAX_CONFLICTS; conflict++) {
    const tries = await ctx.store.getTries(key);
    if (tries?.lockedUntil && tries.lockedUntil.getTime() > Date.now()) {
      throw new AuthError("codes_locked", { retryAt: tries.lockedUntil });
    }
    const count = tries?.count ?? 0;
    const lockedUntil = lockAfter(limit, count + 1);
    if (isYes(await ctx.store.saveTries(key, count, { count: count + 1, lockedUntil }))) {
      return lockedUntil;
    }
  }
  // Nobody types this fast: many requests are guessing at once.
  throw new AuthError("codes_locked", { retryAt: new Date(Date.now() + MINUTE_MS) });
}

/**
 * Runs a check that somebody could try to guess their way through.
 *
 * The try is counted, and the lock set, **before** the check. Many requests at the same moment
 * therefore get no more guesses than requests one after another. Success clears the count.
 */
export async function limitTries<T>(
  ctx: Context,
  limit: Limit,
  userId: string,
  check: () => Promise<T>
): Promise<T> {
  const lockedUntil = await countTry(ctx, limit, userId);
  try {
    const result = await check();
    await clearTries(ctx, userId, limit);
    return result;
  } catch (error) {
    const isGuess =
      isAuthError(error) && (error.code === "wrong_code" || error.code === "wrong_password");
    if (isGuess && lockedUntil) throw new AuthError("codes_locked", { retryAt: lockedUntil });
    throw error;
  }
}

export async function clearTries(ctx: Context, userId: string, ...limits: Limit[]): Promise<void> {
  await Promise.all(limits.map((limit) => ctx.store.clearTries(keyOf(limit, userId))));
}
