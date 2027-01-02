import { createHash } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { decodeClientDataJSON } from "@simplewebauthn/server/helpers";
import {
  CHALLENGE_MS,
  openChallenge,
  openProvenChallenge,
  takeChallenge,
  type Purpose,
} from "./challenges.js";
import { requireSite, type Context } from "./context.js";
import { AuthError } from "./errors.js";
import type { AuthAccount, StoredPasskey } from "./store.js";
import type {
  NewPasskeyAnswer,
  PasskeyAnswer,
  PasskeyCreationPrompt,
  PasskeyPrompt,
} from "./types.js";

/**
 * Ed25519, ES256 and RS256. Named here because the default of the WebAuthn library depends on the
 * Node.js version, and a passkey made on one server must work on every other.
 */
const ALGORITHMS = [-8, -7, -257];
/** How a passkey can be reached, as the WebAuthn standard names it. */
const TRANSPORTS = ["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"] as const;
const DEFAULT_NAME = "Passkey";
const MAX_NAME_LENGTH = 100;

const toDescriptor = ({ id, transports }: StoredPasskey) => ({ id, transports });

/** The known ones only: the browser's list is not signed, so it can be anything. */
function knownTransports(given: unknown): string[] {
  return Array.isArray(given) ? TRANSPORTS.filter((transport) => given.includes(transport)) : [];
}

/** The WebAuthn library throws on every mismatch. `cause` tells the developer which one it was. */
const refuse = (cause: unknown): never => {
  throw new AuthError("passkey_refused", { cause });
};

/**
 * Refuses an answer that was given while the website was shown inside another one, where somebody can
 * be tricked into confirming. The WebAuthn library refuses it only if the browser names the other
 * website, which not every browser does.
 */
function refuseFramed({ response }: { response: { clientDataJSON: string } }): void {
  const { crossOrigin } = decodeClientDataJSON(response.clientDataJSON);
  if (crossOrigin) refuse(new Error("The answer was given inside another website."));
}

/**
 * Asks for a passkey. Without `owner` it names no passkeys, so it needs no username and says nothing
 * about who has an account.
 */
export async function askForPasskey(
  ctx: Context,
  purpose: Purpose,
  origin: string | undefined,
  owner?: { userId: string; passkeys: StoredPasskey[] }
): Promise<PasskeyPrompt> {
  const { rpId } = requireSite(ctx, origin);
  const usable = owner?.passkeys.filter((passkey) => passkey.rpId === rpId);
  if (usable?.length === 0) throw new AuthError("method_not_found");

  const options = await generateAuthenticationOptions({
    rpID: rpId,
    timeout: CHALLENGE_MS,
    userVerification: "required",
    ...(usable && { allowCredentials: usable.map(toDescriptor) }),
  });
  const userId = owner?.userId ?? null;
  const ticket = await openChallenge(ctx, { purpose, userId, data: options.challenge });
  return { ...ticket, options };
}

/** Checks a passkey's answer and resolves with the user it belongs to. */
export async function acceptPasskey(
  ctx: Context,
  purpose: Purpose,
  { ticket, response, origin }: PasskeyAnswer,
  expectedUserId: string | null = null
): Promise<string> {
  const site = requireSite(ctx, origin);
  const challenge = await takeChallenge(ctx, ticket, purpose);
  if (challenge.userId !== expectedUserId) throw new AuthError("invalid_ticket");

  // The answer comes from outside, so its type is only a promise.
  const passkeyId: unknown = (response as Partial<typeof response> | undefined)?.id;
  if (typeof passkeyId !== "string") throw new AuthError("passkey_refused");
  const passkey = await ctx.store.getPasskey(passkeyId);
  const isExpected =
    passkey?.id === passkeyId &&
    passkey.rpId === site.rpId &&
    (expectedUserId === null || passkey.userId === expectedUserId);
  if (!isExpected) throw new AuthError("passkey_refused");

  const { verified, authenticationInfo } = await verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge.data ?? "",
    expectedOrigin: site.origin,
    expectedRPID: site.rpId,
    requireUserVerification: true,
    credential: {
      id: passkey.id,
      publicKey: new Uint8Array(Buffer.from(passkey.publicKey, "base64url")),
      counter: passkey.counter,
    },
  }).catch(refuse);
  if (!verified) throw new AuthError("passkey_refused");
  refuseFramed(response);

  // The store returns no account for somebody who may not sign in anymore.
  if (!(await ctx.store.getAccount(passkey.userId))) throw new AuthError("passkey_refused");

  await ctx.store.savePasskeyUse(passkey.id, {
    counter: authenticationInfo.newCounter,
    backedUp: authenticationInfo.credentialBackedUp,
    lastUsedAt: new Date(),
  });
  return passkey.userId;
}

/** Asks the browser to create a passkey that the account does not have yet. */
export async function askForNewPasskey(
  ctx: Context,
  purpose: Purpose,
  origin: string | undefined,
  account: AuthAccount,
  existing: StoredPasskey[]
): Promise<PasskeyCreationPrompt> {
  const { rpId } = requireSite(ctx, origin);
  const options = await generateRegistrationOptions({
    rpName: ctx.appName,
    rpID: rpId,
    // Saved inside the passkey, where it must not be personal data. The app's id could be.
    userID: new Uint8Array(createHash("sha256").update(account.userId).digest()),
    userName: account.label,
    userDisplayName: account.label,
    timeout: CHALLENGE_MS,
    attestationType: "none",
    excludeCredentials: existing.filter((passkey) => passkey.rpId === rpId).map(toDescriptor),
    // Discoverable, so that signing in needs no username.
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: ALGORITHMS,
  });
  const ticket = await openProvenChallenge(ctx, account, { purpose, data: options.challenge });
  return { ...ticket, options };
}

/** The name to save, checked before the ticket is used up. */
export function passkeyName(name: string | undefined): string {
  // JavaScript callers may pass anything that came with the request.
  if (name !== undefined && typeof name !== "string") throw new AuthError("invalid_input");
  const trimmed = name?.trim() ?? "";
  if (trimmed.length > MAX_NAME_LENGTH) throw new AuthError("invalid_input");
  return trimmed || DEFAULT_NAME;
}

/** Checks a newly created passkey and resolves with the record to save. */
export async function acceptNewPasskey(
  ctx: Context,
  userId: string,
  challenge: string,
  { response, origin }: NewPasskeyAnswer,
  name: string
): Promise<StoredPasskey> {
  const site = requireSite(ctx, origin);
  const { verified, registrationInfo } = await verifyRegistrationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: site.origin,
    expectedRPID: site.rpId,
    requireUserVerification: true,
    supportedAlgorithmIDs: ALGORITHMS,
  }).catch(refuse);
  if (!verified) throw new AuthError("passkey_refused");
  refuseFramed(response);

  const { credential, credentialBackedUp } = registrationInfo;
  return {
    id: credential.id,
    userId,
    publicKey: Buffer.from(credential.publicKey).toString("base64url"),
    counter: credential.counter,
    transports: knownTransports(response.response.transports),
    rpId: site.rpId,
    name,
    backedUp: credentialBackedUp,
    createdAt: new Date(),
    lastUsedAt: null,
  };
}
