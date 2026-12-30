import { changeAccount } from "./account-lock.js";
import {
  dropChallenge,
  openProvenChallenge,
  ownerOf,
  readChallenge,
  SETUP_MS,
  takeChallenge,
} from "./challenges.js";
import { newSecret, openSecret, replaceRecoveryCodes } from "./codes.js";
import { isYes, requireAccount, requireSite, requireText, type Context } from "./context.js";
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
  AddMethodProof,
  AuthenticatorPrompt,
  CodeAnswer,
  FirstMethodAdded,
  MethodAdded,
  NewPasskeyAnswer,
  OriginInput,
  PasskeyCreationPrompt,
  RemoveMethodInput,
  RemovePasskeyInput,
  Ticket,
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
  account: AuthAccount,
  purpose: AuthenticatorPurpose
): Promise<AuthenticatorPrompt> {
  const { secret, sealed } = newSecret(ctx, account.userId);
  // Kept in the challenge: an earlier app stays in use until the new one has shown a right code.
  const challenge = { purpose, data: sealed, lifetimeMs: SETUP_MS };
  const ticket = await openProvenChallenge(ctx, account, challenge);
  const uri = otpauthUri(secret, ctx.appName, account.label);
  return { ...ticket, uri, secret: toBase32(secret) };
}

/**
 * Saves a confirmed method. The first one of an account comes with recovery codes. Call it inside
 * `changeAccount`.
 */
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
  const userId = ownerOf(await readChallenge(ctx, answer.ticket, ...purposes), expectedUserId);

  return changeAccount(ctx, userId, async () => {
    // Taken only now: another change can have ended this step while it waited.
    const challenge = await takeChallenge(ctx, answer.ticket, ...purposes);
    await requireAccount(ctx, userId);
    const passkey = await acceptNewPasskey(ctx, userId, challenge.data ?? "", answer, name);
    return addMethod(ctx, challenge, userId, async () => {
      await requireRoom(ctx, userId);
      if (!isYes(await ctx.store.addPasskey(passkey))) throw new AuthError("passkey_exists");
    });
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
  const opened = await readChallenge(ctx, ticket, ...purposes);
  const userId = ownerOf(opened, expectedUserId);
  const secret = opened.data ?? "";
  const step = findStep(await openSecret(ctx, userId, secret), code);
  if (step === null) throw new AuthError("wrong_code");

  return changeAccount(ctx, userId, async () => {
    const challenge = await takeChallenge(ctx, ticket, ...purposes);
    await requireAccount(ctx, userId);
    return addMethod(ctx, challenge, userId, async () => {
      const earlier = await ctx.store.getAuthenticator(userId);
      // `lastStep`: the code that confirmed the app is used up too.
      const authenticator = { secret, lastStep: step, createdAt: new Date() };
      await ctx.store.saveAuthenticator(userId, authenticator);
      // The earlier app can have approved steps that are still open.
      if (earlier) await ctx.store.removeChallenges(userId);
    });
  });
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

/**
 * Starts adding a method once the proof was accepted, and ends the step again if what may have approved
 * it was removed, replaced or renewed meanwhile.
 *
 * Those changes save first and remove the challenges second. So either the change is seen here, or the
 * challenge is removed there.
 */
async function startProven<Prompt extends Ticket>(
  ctx: Context,
  account: AuthAccount,
  proof: AddMethodProof,
  start: () => Promise<Prompt>
): Promise<Prompt> {
  const { userId } = account;
  const load = () => Promise.all([loadMethods(ctx, userId), ctx.store.listRecoveryCodes(userId)]);
  const [before, codesBefore] = await load();
  await requireProof(ctx, account, "add_method", proof);
  const prompt = await start();

  const [after, codesAfter] = await load();
  const passkeysLeft = new Set(after.passkeys.map(({ id }) => id));
  const { authenticator } = before;
  const isUnchanged =
    before.passkeys.every(({ id }) => passkeysLeft.has(id)) &&
    (!authenticator ||
      after.authenticator?.createdAt.getTime() === authenticator.createdAt.getTime()) &&
    // Fewer is right: the proof can have used one up. New ones mean that they were renewed.
    codesAfter.every((hash) => codesBefore.includes(hash));
  if (!isUnchanged) {
    await dropChallenge(ctx, prompt.ticket);
    throw new AuthError("invalid_ticket");
  }
  return prompt;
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
  return startProven(ctx, account, proof, () => {
    const purpose = proof.type === "password" ? "first_passkey" : "add_passkey";
    return beginPasskey(ctx, account, purpose, origin);
  });
}

/** R5, or R6 with the password alone. */
export async function startAddAuthenticator(
  ctx: Context,
  { userId, proof }: AddMethodInput
): Promise<AuthenticatorPrompt> {
  const account = await requireAccount(ctx, userId);
  return startProven(ctx, account, proof, () => {
    const purpose = proof.type === "password" ? "first_authenticator" : "add_authenticator";
    return beginAuthenticator(ctx, account, purpose);
  });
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
    remove: () => Promise<void>;
  }
): Promise<void> {
  const account = await requireAccount(ctx, userId);
  const findRemoval = async (): Promise<() => Promise<void>> => {
    const methods = await loadMethods(ctx, userId);
    const { isCounted, remove } = target(methods);
    if (isCounted && countMethods(ctx, methods) === 1) throw new AuthError("last_method");
    return remove;
  };

  await findRemoval();
  await requireProof(ctx, account, "remove_method", proof);
  await changeAccount(ctx, userId, async () => {
    // Looked at again: another request can have removed the other one of the last two.
    const remove = await findRemoval();
    await remove();
    // It can have approved steps that are still open. A lost device must not add another one.
    await ctx.store.removeChallenges(userId);
  });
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
  return changeAccount(ctx, userId, async () => {
    const codes = await replaceRecoveryCodes(ctx, userId);
    // One of the earlier codes can have approved steps that are still open.
    await ctx.store.removeChallenges(userId);
    return codes;
  });
}

/** For the owner of the app only. Asks for no proof. */
export async function clearMethods(ctx: Context, { userId }: UserInput): Promise<void> {
  await requireAccount(ctx, userId);
  const { store } = ctx;
  await changeAccount(ctx, userId, async () => {
    try {
      await store.removeChallenges(userId);
      const passkeys = await store.listPasskeys(userId);
      await Promise.all([
        ...passkeys.map(({ id }) => store.removePasskey(userId, id)),
        store.removeAuthenticator(userId),
        store.saveRecoveryCodes(userId, []),
        clearTries(ctx, userId, CODE_LIMIT, RESET_LIMIT),
      ]);
    } finally {
      // Last, so that nobody signs in with an old method in between. Also if a step before failed:
      // nobody may stay signed in to a half-cleared account.
      await ctx.sessions.endAll(userId);
    }
  });
}
