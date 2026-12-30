import { changeAccount } from "./account-lock.js";
import { useCodeAndRecoveryCode } from "./codes.js";
import { requireAccount, requireText, type Context } from "./context.js";
import { AuthError, isAuthError } from "./errors.js";
import { acceptPasskey, askForPasskey } from "./passkeys.js";
import { requireProof } from "./proof.js";
import { clearTries, CODE_LIMIT, limitTries, RESET_LIMIT } from "./tries.js";
import type {
  ChangePasswordInput,
  CodeResetInput,
  OriginInput,
  PasskeyPrompt,
  PasskeyResetInput,
} from "./types.js";

/**
 * How long after hashing a refused reset is answered. Longer than the database needs, so that the time
 * does not tell whether the account exists.
 */
const REFUSAL_MS = 250;

/** Saves the new hash first, so that no step started with the old password survives it. */
async function savePassword(
  ctx: Context,
  userId: string,
  passwordHash: string,
  endSessions: () => Promise<void>
): Promise<void> {
  await changeAccount(ctx, userId, async () => {
    await ctx.store.savePasswordHash(userId, passwordHash);
    try {
      await ctx.store.removeChallenges(userId);
    } finally {
      // The password is another one by now, so the sessions must end even if that failed.
      await endSessions();
    }
  });
}

/** R3. */
export async function changePassword(
  ctx: Context,
  { userId, sessionId, newPassword, proof }: ChangePasswordInput
): Promise<void> {
  requireText(sessionId, newPassword);
  await requireProof(ctx, await requireAccount(ctx, userId), "change_password", proof);
  const passwordHash = await ctx.passwords.hash(newPassword);
  await savePassword(ctx, userId, passwordHash, () => ctx.sessions.endOthers(userId, sessionId));
}

async function replaceForgotten(ctx: Context, userId: string, passwordHash: string): Promise<void> {
  await savePassword(ctx, userId, passwordHash, () => ctx.sessions.endAll(userId));
  await clearTries(ctx, userId, CODE_LIMIT, RESET_LIMIT);
}

export function startPasskeyReset(ctx: Context, { origin }: OriginInput): Promise<PasskeyPrompt> {
  return askForPasskey(ctx, "passkey_reset", origin);
}

/** R4, with a passkey. */
export async function resetPasswordWithPasskey(
  ctx: Context,
  { newPassword, ...answer }: PasskeyResetInput
): Promise<void> {
  requireText(newPassword);
  const userId = await acceptPasskey(ctx, "passkey_reset", answer);
  await replaceForgotten(ctx, userId, await ctx.passwords.hash(newPassword));
}

/** Refuses a reset, always equally late. Without `cause`, which would tell the reasons apart. */
async function refuseReset(hashedAt: number): Promise<never> {
  const left = REFUSAL_MS - (performance.now() - hashedAt);
  await new Promise((resolve) => {
    setTimeout(resolve, left);
  });
  throw new AuthError("reset_refused");
}

/** R4, with a code and a recovery code. A stranger can call this, so every refusal is the same. */
export async function resetPasswordWithCodes(
  ctx: Context,
  { identifier, code, recoveryCode, newPassword }: CodeResetInput
): Promise<void> {
  requireText(identifier, code, recoveryCode, newPassword);
  // Hashed before anything is checked: the slow part then takes as long for every request.
  const [account, passwordHash] = await Promise.all([
    ctx.store.findAccount(identifier),
    ctx.passwords.hash(newPassword),
  ]);
  const hashedAt = performance.now();
  if (!account) return refuseReset(hashedAt);

  const { userId } = account;
  try {
    await limitTries(ctx, RESET_LIMIT, userId, () =>
      useCodeAndRecoveryCode(ctx, userId, code, recoveryCode)
    );
    await replaceForgotten(ctx, userId, passwordHash);
  } catch (error) {
    if (isAuthError(error)) return refuseReset(hashedAt);
    throw error;
  }
}
