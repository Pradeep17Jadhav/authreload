import {
  ownerOf,
  openProvenChallenge,
  readChallenge,
  SETUP_MS,
  takeChallenge,
} from "./challenges.js";
import { useCode, useRecoveryCode } from "./codes.js";
import { isYes, requireAccount, requireText, type Context } from "./context.js";
import { AuthError } from "./errors.js";
import { countMethods, counts, loadMethods } from "./methods.js";
import { acceptPasskey, askForPasskey } from "./passkeys.js";
import { CODE_LIMIT, limitTries } from "./tries.js";
import type {
  CodeAnswer,
  OriginInput,
  PasskeyAnswer,
  PasskeyPrompt,
  PasswordAccepted,
  PasswordSignInInput,
  RecoveryCodeSignInInput,
  SecondStepRequired,
  SignedIn,
} from "./types.js";

async function signedIn(
  ctx: Context,
  userId: string,
  method: SignedIn["method"]
): Promise<SignedIn> {
  const recoveryCodes = await ctx.store.listRecoveryCodes(userId);
  return { userId, method, recoveryCodesLeft: recoveryCodes.length };
}

export function startPasskeySignIn(ctx: Context, { origin }: OriginInput): Promise<PasskeyPrompt> {
  return askForPasskey(ctx, "passkey_sign_in", origin);
}

/** R1. */
export async function signInWithPasskey(ctx: Context, answer: PasskeyAnswer): Promise<SignedIn> {
  return signedIn(ctx, await acceptPasskey(ctx, "passkey_sign_in", answer), "passkey");
}

/** The first half of R2, or R9. */
export async function signInWithPassword(
  ctx: Context,
  { identifier, password }: PasswordSignInInput
): Promise<PasswordAccepted> {
  requireText(identifier, password);
  // A password is checked even if there is no account. Otherwise the faster answer would tell.
  const [account, decoyHash] = await Promise.all([
    ctx.store.findAccount(identifier),
    ctx.decoyHash(),
  ]);
  const isRight = isYes(await ctx.passwords.verify(password, account?.passwordHash ?? decoyHash));
  if (!account?.passwordHash || !isRight) throw new AuthError("wrong_credentials");

  const { userId } = account;
  const methods = await loadMethods(ctx, userId);
  if (countMethods(ctx, methods) === 0) {
    const setup = { purpose: "setup", lifetimeMs: SETUP_MS } as const;
    const ticket = await openProvenChallenge(ctx, account, setup, "wrong_credentials");
    return { status: "setup_required", ...ticket };
  }

  const accepted: SecondStepRequired["methods"] = [];
  if (methods.authenticator) accepted.push("code");
  if ((await ctx.store.listRecoveryCodes(userId)).length > 0) accepted.push("recovery_code");
  if (methods.passkeys.some((passkey) => counts(ctx, passkey))) accepted.push("passkey");
  const secondStep = { purpose: "second_step" } as const;
  const ticket = await openProvenChallenge(ctx, account, secondStep, "wrong_credentials");
  return { status: "second_step", methods: accepted, ...ticket };
}

/** The second half of R2. A wrong code leaves the ticket in place, so a typo costs one try only. */
async function finishSecondStep(
  ctx: Context,
  ticket: string,
  method: SignedIn["method"],
  check: (userId: string) => Promise<void>
): Promise<SignedIn> {
  const userId = ownerOf(await readChallenge(ctx, ticket, "second_step"));
  await requireAccount(ctx, userId);
  await limitTries(ctx, CODE_LIMIT, userId, () => check(userId));
  await takeChallenge(ctx, ticket, "second_step");
  return signedIn(ctx, userId, method);
}

export async function signInWithCode(
  ctx: Context,
  { ticket, code }: CodeAnswer
): Promise<SignedIn> {
  requireText(code);
  return finishSecondStep(ctx, ticket, "code", (userId) => useCode(ctx, userId, code));
}

export async function signInWithRecoveryCode(
  ctx: Context,
  { ticket, recoveryCode }: RecoveryCodeSignInInput
): Promise<SignedIn> {
  requireText(recoveryCode);
  return finishSecondStep(ctx, ticket, "recovery_code", (userId) =>
    useRecoveryCode(ctx, userId, recoveryCode)
  );
}
