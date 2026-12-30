import { openChallenge, ownerOf, readChallenge, SETUP_MS, takeChallenge } from "./challenges.js";
import { newSecret, replaceRecoveryCodes } from "./codes.js";
import { requireAccount, requireSite, requireText, type Context } from "./context.js";
import { toBase32 } from "./crypto/base32.js";
import { findStep, otpauthUri } from "./crypto/totp.js";
import { AuthError } from "./errors.js";
import { countMethods, counts, loadMethods, type Methods } from "./methods.js";
import { acceptNewPasskey, askForNewPasskey, passkeyName } from "./passkeys.js";
import { checkFirst, requireProof } from "./proof.js";
import type { AuthAccount, StoredChallenge, StoredPasskey } from "./store.js";
import { clearTries, CODE_LIMIT, RESET_LIMIT } from "./tries.js";
import type {
  AddMethodInput,
  AuthenticatorPrompt,
  CodeAnswer,
  FirstMethodAdded,
  MethodAdded,
  NewPasskeyAnswer,
  OriginInput,
  PasskeyCreationPrompt,
  RemoveMethodInput,
  RemovePasskeyInput,
  TicketInput,
  UserInput,
} from "./types.js";

const MAX_PASSKEYS = 10;

// Adding a method ---------------------------------------------------------------------------------

type PasskeyPurpose = "add_passkey" | "first_passkey";
type AuthenticatorPurpose = "add_authenticator" | "first_authenticator";

/** The passkeys that the account has, if it may get one more. */
async function requireRoom(ctx: Context, userId: string): Promise<StoredPasskey[]> {
  const passkeys = await ctx.store.listPasskeys(userId);
  if (passkeys.length >= MAX_PASSKEYS) throw new AuthError("too_many_passkeys");
  return passkeys;
}

async function beginPasskey(
  ctx: Context,
  account: AuthAccount,
  purpose: PasskeyPurpose,
  origin: string | undefined
): Promise<PasskeyCreationPrompt> {
  const passkeys = await requireRoom(ctx, account.userId);
  return askForNewPasskey(ctx, purpose, origin, account, passkeys);
}

async function beginAuthenticator(
  ctx: Context,
  { userId, label }: AuthAccount,
  purpose: AuthenticatorPurpose
): Promise<AuthenticatorPrompt> {
  const { secret, sealed } = newSecret(ctx, userId);
  // Kept in the challenge: an earlier app stays in use until the new one has shown a right code.
  const ticket = await openChallenge(ctx, { purpose, userId, data: sealed, lifetimeMs: SETUP_MS });
  return { ...ticket, uri: otpauthUri(secret, ctx.appName, label), secret: toBase32(secret) };
}

/** Saves a confirmed method. The first one of an account comes with recovery codes. */
async function addMethod(
  ctx: Context,
  { purpose }: StoredChallenge,
  userId: string,
  save: () => Promise<void>
): Promise<MethodAdded> {
  if (purpose.startsWith("first_")) await checkFirst(ctx, userId);
  const isFirst = countMethods(ctx, await loadMethods(ctx, userId)) === 0;
  await save();
  if (!isFirst) return { userId, recoveryCodes: null };

  // Other steps may have been started with the password alone, which is not enough from now on.
  await ctx.store.removeChallenges(userId);
  return { userId, recoveryCodes: await replaceRecoveryCodes(ctx, userId) };
}

async function completePasskey(
  ctx: Context,
  answer: NewPasskeyAnswer,
  purposes: PasskeyPurpose[],
  expectedUserId?: string
): Promise<MethodAdded> {
  const name = passkeyName(answer.name);
  const challenge = await takeChallenge(ctx, answer.ticket, ...purposes);
  const userId = ownerOf(challenge, expectedUserId);
  await requireAccount(ctx, userId);
  const passkey = await acceptNewPasskey(ctx, userId, challenge.data ?? "", answer, name);

  return addMethod(ctx, challenge, userId, async () => {
    await requireRoom(ctx, userId);
    if (!(await ctx.store.addPasskey(passkey))) throw new AuthError("passkey_exists");
  });
}

/**
 * Wrong codes are not limited here: whoever sees this step was just shown the secret, so there is
 * nothing to guess. The ticket stays in place, so a typo does not mean scanning again.
 */
async function completeAuthenticator(
  ctx: Context,
  { ticket, code }: CodeAnswer,
  purposes: AuthenticatorPurpose[],
  expectedUserId?: string
): Promise<MethodAdded> {
  requireText(code);
  const challenge = await readChallenge(ctx, ticket, ...purposes);
  const userId = ownerOf(challenge, expectedUserId);
  await requireAccount(ctx, userId);
  const secret = challenge.data ?? "";
  const step = findStep(ctx.secretBox.open(secret, userId), code);
  if (step === null) throw new AuthError("wrong_code");
  await takeChallenge(ctx, ticket, ...purposes);

  return addMethod(ctx, challenge, userId, () =>
    // `lastStep`: the code that confirmed the app is used up too.
    ctx.store.saveAuthenticator(userId, { secret, lastStep: step, createdAt: new Date() })
  );
}

/** The account a setup ticket belongs to (R6 and R9). The ticket stays valid for another try. */
async function requireSetup(ctx: Context, ticket: string): Promise<AuthAccount> {
  const userId = ownerOf(await readChallenge(ctx, ticket, "setup"));
  await checkFirst(ctx, userId);
  return requireAccount(ctx, userId);
}

export async function startFirstPasskey(
  ctx: Context,
  { ticket, origin }: TicketInput & OriginInput
): Promise<PasskeyCreationPrompt> {
  return beginPasskey(ctx, await requireSetup(ctx, ticket), "first_passkey", origin);
}

export async function startFirstAuthenticator(
  ctx: Context,
  { ticket }: TicketInput
): Promise<AuthenticatorPrompt> {
  return beginAuthenticator(ctx, await requireSetup(ctx, ticket), "first_authenticator");
}

const asFirst = ({ userId, recoveryCodes }: MethodAdded): FirstMethodAdded => {
  // Cannot happen: `checkFirst` has refused every account that has a method.
  if (!recoveryCodes) throw new AuthError("proof_not_accepted");
  return { userId, recoveryCodes };
};

export async function finishFirstPasskey(
  ctx: Context,
  answer: NewPasskeyAnswer
): Promise<FirstMethodAdded> {
  return asFirst(await completePasskey(ctx, answer, ["first_passkey"]));
}

export async function finishFirstAuthenticator(
  ctx: Context,
  answer: CodeAnswer
): Promise<FirstMethodAdded> {
  return asFirst(await completeAuthenticator(ctx, answer, ["first_authenticator"]));
}

/** R5, or R6 with the password alone. */
export async function startAddPasskey(
  ctx: Context,
  { userId, proof, origin }: AddMethodInput & OriginInput
): Promise<PasskeyCreationPrompt> {
  const account = await requireAccount(ctx, userId);
  // Checked before the proof, which can use up a recovery code.
  requireSite(ctx, origin);
  await requireRoom(ctx, userId);
  await requireProof(ctx, account, "add_method", proof);
  const purpose = proof.type === "password" ? "first_passkey" : "add_passkey";
  return beginPasskey(ctx, account, purpose, origin);
}

/** R5, or R6 with the password alone. */
export async function startAddAuthenticator(
  ctx: Context,
  { userId, proof }: AddMethodInput
): Promise<AuthenticatorPrompt> {
  const account = await requireAccount(ctx, userId);
  await requireProof(ctx, account, "add_method", proof);
  const purpose = proof.type === "password" ? "first_authenticator" : "add_authenticator";
  return beginAuthenticator(ctx, account, purpose);
}

export async function finishAddPasskey(
  ctx: Context,
  { userId, ...answer }: NewPasskeyAnswer & UserInput
): Promise<MethodAdded> {
  requireText(userId);
  return completePasskey(ctx, answer, ["add_passkey", "first_passkey"], userId);
}

export async function finishAddAuthenticator(
  ctx: Context,
  { userId, ...answer }: CodeAnswer & UserInput
): Promise<MethodAdded> {
  requireText(userId);
  return completeAuthenticator(ctx, answer, ["add_authenticator", "first_authenticator"], userId);
}

// Removing a method -------------------------------------------------------------------------------

/** R7. `target` picks what to remove, before the proof is used up on something impossible. */
async function removeMethod(
  ctx: Context,
  { userId, proof }: RemoveMethodInput,
  target: (methods: Methods) => {
    isCounted: boolean;
    remove: () => Promise<unknown>;
    restore: () => Promise<unknown>;
  }
): Promise<void> {
  const account = await requireAccount(ctx, userId);
  const methods = await loadMethods(ctx, userId);
  const { isCounted, remove, restore } = target(methods);
  if (isCounted && countMethods(ctx, methods) === 1) throw new AuthError("last_method");

  await requireProof(ctx, account, "remove_method", proof);
  await remove();
  // Two requests can each remove a different one of the last two. Then both put theirs back.
  if (isCounted && countMethods(ctx, await loadMethods(ctx, userId)) === 0) {
    await restore();
    throw new AuthError("last_method");
  }
}

export async function removePasskey(
  ctx: Context,
  { passkeyId, ...input }: RemovePasskeyInput
): Promise<void> {
  const { userId } = input;
  requireText(passkeyId);
  await removeMethod(ctx, input, ({ passkeys }) => {
    const passkey = passkeys.find(({ id }) => id === passkeyId);
    if (!passkey) throw new AuthError("method_not_found");
    return {
      isCounted: counts(ctx, passkey),
      remove: () => ctx.store.removePasskey(userId, passkeyId),
      restore: () => ctx.store.addPasskey(passkey),
    };
  });
}

export async function removeAuthenticator(ctx: Context, input: RemoveMethodInput): Promise<void> {
  const { userId } = input;
  await removeMethod(ctx, input, ({ authenticator }) => {
    if (!authenticator) throw new AuthError("method_not_found");
    return {
      isCounted: true,
      remove: () => ctx.store.removeAuthenticator(userId),
      restore: () => ctx.store.saveAuthenticator(userId, authenticator),
    };
  });
}

// Recovery ----------------------------------------------------------------------------------------

/** R8. */
export async function renewRecoveryCodes(
  ctx: Context,
  { userId, proof }: RemoveMethodInput
): Promise<string[]> {
  const account = await requireAccount(ctx, userId);
  await requireProof(ctx, account, "renew_recovery_codes", proof);
  return replaceRecoveryCodes(ctx, userId);
}

/** For the owner of the app only. Asks for no proof. */
export async function clearMethods(ctx: Context, { userId }: UserInput): Promise<void> {
  await requireAccount(ctx, userId);
  const { store } = ctx;
  // Sessions first: if a later step fails, nobody is left signed in to a half-cleared account.
  await ctx.sessions.endAll(userId);
  const passkeys = await store.listPasskeys(userId);
  await Promise.all([
    ...passkeys.map(({ id }) => store.removePasskey(userId, id)),
    store.removeAuthenticator(userId),
    store.saveRecoveryCodes(userId, []),
    store.removeChallenges(userId),
    clearTries(ctx, userId, CODE_LIMIT, RESET_LIMIT),
  ]);
}
