import type { Context } from "./context.js";
import { AuthError } from "./errors.js";

/** Far longer than a change takes. Matters only when a server stops in the middle of one. */
const LEASE_MS = 10_000;
const WAIT_MS = 50;
/** Together a little longer than the lease, so that a change left behind never blocks for good. */
const MAX_WAITS = 240;

const wait = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function acquire(ctx: Context, key: string): Promise<Date> {
  for (let waits = 0; waits < MAX_WAITS; waits++) {
    const current = await ctx.store.getTries(key);
    const isFree = !current?.lockedUntil || current.lockedUntil.getTime() <= Date.now();
    if (isFree) {
      const count = current?.count ?? 0;
      const lockedUntil = new Date(Date.now() + LEASE_MS);
      // The same atomic step that counts tries: of several requests, one succeeds.
      const isSaved: unknown = await ctx.store.saveTries(key, count, {
        count: count + 1,
        lockedUntil,
      });
      if (isSaved === true) return lockedUntil;
    }
    await wait(WAIT_MS);
  }
  throw new AuthError("codes_locked", { retryAt: new Date(Date.now() + LEASE_MS) });
}

/**
 * Runs a change to the sign-in methods or the password of one account, one at a time.
 *
 * Such a change looks at the account first and saves afterwards. Without this, two at the same moment
 * could each see an account that the other is about to change. Call it only after the proof was
 * accepted, so that nobody else can keep an account busy. Never call it inside itself.
 */
export async function changeAccount<T>(
  ctx: Context,
  userId: string,
  change: () => Promise<T>
): Promise<T> {
  const key = `change:${userId}`;
  const lockedUntil = await acquire(ctx, key);
  try {
    return await change();
  } finally {
    // After the lease, the record can belong to another request already.
    if (lockedUntil.getTime() > Date.now()) {
      // The change is done, and the lease ends by itself: not a reason to report a failure.
      await ctx.store.clearTries(key).catch(() => undefined);
    }
  }
}
