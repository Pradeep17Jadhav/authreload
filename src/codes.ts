import { randomBytes } from "node:crypto";
import { changeAccount } from "./account-lock.js";
import { isYes, type Context } from "./context.js";
import { hashRecoveryCode, newRecoveryCodes } from "./crypto/recovery-codes.js";
import { findStep, SECRET_BYTES } from "./crypto/totp.js";
import { AuthError } from "./errors.js";
import type { StoredAuthenticator } from "./store.js";

/** 80 bits, the shortest that authenticator apps were ever given. */
const MIN_LEGACY_BYTES = 10;

/** Authenticator codes and recovery codes. Callers run these inside `limitTries`. */

export function newSecret(ctx: Context, userId: string): { secret: Uint8Array; sealed: string } {
  const secret = randomBytes(SECRET_BYTES);
  return { secret, sealed: ctx.secretBox.seal(secret, userId) };
}

/** Checked because everybody could work out the codes of an empty secret. */
async function readLegacySecret(
  read: NonNullable<Context["readLegacySecret"]>,
  sealed: string,
  userId: string
): Promise<Uint8Array> {
  const secret: unknown = await read(sealed, userId);
  if (!(secret instanceof Uint8Array) || secret.length < MIN_LEGACY_BYTES) {
    throw new TypeError("`readLegacySecret` did not return the bytes of a secret.");
  }
  return secret;
}

export async function openSecret(
  ctx: Context,
  userId: string,
  sealed: string
): Promise<Uint8Array> {
  try {
    if (ctx.secretBox.isSealed(sealed)) return ctx.secretBox.open(sealed, userId);
    if (ctx.readLegacySecret) {
      return await readLegacySecret(ctx.readLegacySecret, sealed, userId);
    }
  } catch (cause) {
    throw new AuthError("authenticator_unreadable", { cause });
  }
  throw new AuthError("authenticator_unreadable");
}

/** A code that is right but not used up yet. */
interface MatchedCode {
  /** Uses the code up. Throws if another request was faster, or if it was used before. */
  use(): Promise<void>;
}

async function matchCode(
  ctx: Context,
  userId: string,
  authenticator: StoredAuthenticator,
  code: string
): Promise<MatchedCode> {
  const secret = await openSecret(ctx, userId, authenticator.secret);
  const step = findStep(secret, code);
  if (step === null) throw new AuthError("wrong_code");

  return {
    async use() {
      const take = async (): Promise<void> => {
        const isTaken = isYes(await ctx.store.takeAuthenticatorStep(userId, step));
        if (!isTaken) throw new AuthError("wrong_code");
      };
      if (ctx.secretBox.isCurrent(authenticator.secret, userId)) return take();

      // Saving it with the new key or format replaces the whole record, so the app must not be another one by now.
      await changeAccount(ctx, userId, async () => {
        const current = await ctx.store.getAuthenticator(userId);
        if (current?.secret !== authenticator.secret) throw new AuthError("wrong_code");
        await take();
        const sealed = ctx.secretBox.seal(secret, userId);
        const { createdAt } = authenticator;
        await ctx.store.saveAuthenticator(userId, { secret: sealed, lastStep: step, createdAt });
      });
    },
  };
}

export async function useCode(ctx: Context, userId: string, code: string): Promise<void> {
  const authenticator = await ctx.store.getAuthenticator(userId);
  if (!authenticator) throw new AuthError("method_not_found");
  await (await matchCode(ctx, userId, authenticator, code)).use();
}

export async function useRecoveryCode(ctx: Context, userId: string, code: string): Promise<void> {
  const wasThere = isYes(await ctx.store.takeRecoveryCode(userId, hashRecoveryCode(code)));
  if (!wasThere) throw new AuthError("wrong_code");
}

/** Both together (R4). Neither is used up unless both are right. */
export async function useCodeAndRecoveryCode(
  ctx: Context,
  userId: string,
  code: string,
  recoveryCode: string
): Promise<void> {
  const [authenticator, hashes] = await Promise.all([
    ctx.store.getAuthenticator(userId),
    ctx.store.listRecoveryCodes(userId),
  ]);
  if (!authenticator) throw new AuthError("wrong_code");
  const matched = await matchCode(ctx, userId, authenticator, code);
  if (!hashes.includes(hashRecoveryCode(recoveryCode))) throw new AuthError("wrong_code");
  await matched.use();
  await useRecoveryCode(ctx, userId, recoveryCode);
}

/** Replaces all recovery codes. This is the only moment the new ones exist in readable form. */
export async function replaceRecoveryCodes(ctx: Context, userId: string): Promise<string[]> {
  const codes = newRecoveryCodes();
  await ctx.store.saveRecoveryCodes(userId, codes.map(hashRecoveryCode));
  return codes;
}
