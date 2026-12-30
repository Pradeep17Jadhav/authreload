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

/** Saves the new hash first, so that no step started with the old password survives it. */
async function savePassword(ctx: Context, userId: string, passwordHash: string): Promise<void> {
  await ctx.store.savePasswordHash(userId, passwordHash);
  await ctx.store.removeChallenges(userId);
}

/** R3. */
export async function changePassword(
  ctx: Context,
  { userId, sessionId, newPassword, proof }: ChangePasswordInput
): Promise<void> {
  requireText(sessionId, newPassword);
  await requireProof(ctx, await requireAccount(ctx, userId), "change_password", proof);
  await savePassword(ctx, userId, await ctx.passwords.hash(newPassword));
  await ctx.sessions.endOthers(userId, sessionId);
}

async function replaceForgotten(ctx: Context, userId: string, passwordHash: string): Promise<void> {
  await savePassword(ctx, userId, passwordHash);
  await ctx.sessions.endAll(userId);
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
  if (!account) throw new AuthError("reset_refused");

  const { userId } = account;
  try {
    await limitTries(ctx, RESET_LIMIT, userId, () =>
      useCodeAndRecoveryCode(ctx, userId, code, recoveryCode)
    );
  } catch (error) {
    // Without `cause`, which would tell the reasons apart if the app logged or sent it.
    throw isAuthError(error) ? new AuthError("reset_refused") : error;
  }
  await replaceForgotten(ctx, userId, passwordHash);
}
