import { useCode, useRecoveryCode } from "./codes.js";
import { isYes, requireAccount, requireText, type Context } from "./context.js";
import { AuthError } from "./errors.js";
import { countMethods, loadMethods } from "./methods.js";
import { acceptPasskey, askForPasskey } from "./passkeys.js";
import type { AuthAccount } from "./store.js";
import { CODE_LIMIT, limitTries } from "./tries.js";
import type { AddMethodProof, PasskeyPrompt, PasskeyProofInput, ProofAction } from "./types.js";

type ProofType = AddMethodProof["type"];

/** Which proof each action accepts: rules R3 and R5 to R8. `password` also needs {@link checkFirst}. */
const ACCEPTED: Record<ProofAction, readonly ProofType[]> = {
  change_password: ["passkey", "code"],
  add_method: ["passkey", "code", "recovery_code", "password"],
  remove_method: ["passkey", "code", "recovery_code"],
  renew_recovery_codes: ["passkey", "code", "recovery_code"],
};

export async function startPasskeyProof(
  ctx: Context,
  { userId, action, origin }: PasskeyProofInput
): Promise<PasskeyPrompt> {
  if (!Object.hasOwn(ACCEPTED, action)) throw new AuthError("invalid_input");
  await requireAccount(ctx, userId);
  const passkeys = await ctx.store.listPasskeys(userId);
  return askForPasskey(ctx, `prove_${action}`, origin, { userId, passkeys });
}

/** The password alone is enough only while the account has no method (R6). */
export async function checkFirst(ctx: Context, userId: string): Promise<void> {
  if (countMethods(ctx, await loadMethods(ctx, userId)) > 0) {
    throw new AuthError("proof_not_accepted");
  }
}

async function checkPassword(ctx: Context, account: AuthAccount, password: string): Promise<void> {
  const { passwordHash } = account;
  const isRight =
    passwordHash !== null && isYes(await ctx.passwords.verify(password, passwordHash));
  if (!isRight) throw new AuthError("wrong_password");
}

/** Throws unless a signed-in user has proven who they are, as the rule for this action asks. */
export async function requireProof(
  ctx: Context,
  account: AuthAccount,
  action: ProofAction,
  proof: AddMethodProof
): Promise<void> {
  const { userId } = account;
  // Checked while running as well: the proof often comes straight from a request.
  const type = (proof as AddMethodProof | undefined)?.type;
  if (!type || !ACCEPTED[action].includes(type)) throw new AuthError("proof_not_accepted");

  if (proof.type === "passkey") {
    await acceptPasskey(ctx, `prove_${action}`, proof, userId);
    return;
  }

  requireText(proof.password);
  if (proof.type === "code") requireText(proof.code);
  if (proof.type === "recovery_code") requireText(proof.recoveryCode);
  if (proof.type === "password") await checkFirst(ctx, userId);

  await limitTries(ctx, CODE_LIMIT, userId, async () => {
    await checkPassword(ctx, account, proof.password);
    if (proof.type === "code") await useCode(ctx, userId, proof.code);
    if (proof.type === "recovery_code") await useRecoveryCode(ctx, userId, proof.recoveryCode);
  });
}
