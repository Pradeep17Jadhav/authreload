import { isLocalHost, requireAccount, type Context } from "./context.js";
import type { StoredAuthenticator, StoredPasskey } from "./store.js";
import type { MethodOverview, UserInput } from "./types.js";

/** The sign-in methods of one user. */
export interface Methods {
  passkeys: StoredPasskey[];
  authenticator: StoredAuthenticator | null;
}

/**
 * Whether a passkey counts as a method here.
 *
 * One made on `localhost` cannot be used on the public website, so counting it there could lock its
 * owner out. Any other passkey counts, even if its host is missing from `origins` or only `localhost`
 * is in there: otherwise a wrong setting would make a password alone enough again.
 */
export function counts(ctx: Context, { rpId }: StoredPasskey): boolean {
  return !isLocalHost(rpId) || !ctx.isPublic;
}

export async function loadMethods(ctx: Context, userId: string): Promise<Methods> {
  const [passkeys, authenticator] = await Promise.all([
    ctx.store.listPasskeys(userId),
    ctx.store.getAuthenticator(userId),
  ]);
  return { passkeys, authenticator };
}

export function countMethods(ctx: Context, { passkeys, authenticator }: Methods): number {
  return passkeys.filter((passkey) => counts(ctx, passkey)).length + (authenticator ? 1 : 0);
}

export async function getMethods(ctx: Context, { userId }: UserInput): Promise<MethodOverview> {
  await requireAccount(ctx, userId);
  const [{ passkeys, authenticator }, recoveryCodes] = await Promise.all([
    loadMethods(ctx, userId),
    ctx.store.listRecoveryCodes(userId),
  ]);
  return {
    passkeys: passkeys.map((passkey) => {
      const { id, name, rpId, backedUp, createdAt, lastUsedAt } = passkey;
      return { id, name, rpId, backedUp, createdAt, lastUsedAt, counts: counts(ctx, passkey) };
    }),
    authenticator: authenticator && { createdAt: authenticator.createdAt },
    recoveryCodesLeft: recoveryCodes.length,
  };
}
