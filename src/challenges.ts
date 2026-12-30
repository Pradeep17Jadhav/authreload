import { createHash, randomBytes } from "node:crypto";
import { requireText, type Context } from "./context.js";
import { AuthError, type AuthErrorCode } from "./errors.js";
import type { ProofAction, Ticket } from "./types.js";
import type { AuthAccount, StoredChallenge } from "./store.js";

const MINUTE_MS = 60_000;
export const CHALLENGE_MS = 5 * MINUTE_MS;
/** Setting up means finding or installing an app first. */
export const SETUP_MS = 10 * MINUTE_MS;

/** What a ticket is good for. It is never accepted for anything else. */
export type Purpose =
  | "passkey_sign_in"
  | "passkey_reset"
  | "second_step"
  | "setup"
  | "add_passkey"
  | "add_authenticator"
  /** `first_…`: approved with the password alone (R6), so refused once there is a method. */
  | "first_passkey"
  | "first_authenticator"
  | `prove_${ProofAction}`;

interface NewChallenge {
  purpose: Purpose;
  userId: string | null;
  data?: string;
  lifetimeMs?: number;
}

const hashTicket = (ticket: string): string => createHash("sha256").update(ticket).digest("hex");

export async function openChallenge(
  ctx: Context,
  { purpose, userId, data, lifetimeMs = CHALLENGE_MS }: NewChallenge
): Promise<Ticket> {
  const ticket = randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + lifetimeMs);
  const id = hashTicket(ticket);
  await ctx.store.addChallenge({ id, userId, purpose, data: data ?? null, expiresAt });
  return { ticket, expiresAt };
}

/** Ends a challenge that must not be answered. */
export async function dropChallenge(ctx: Context, ticket: string): Promise<void> {
  await ctx.store.takeChallenge(hashTicket(ticket));
}

/**
 * Opens a challenge for somebody who has just proven something. `account` is what the proof was checked
 * against.
 *
 * Checking a password takes a moment, and it can be replaced in that moment. Changing it saves the new
 * hash first and removes the challenges second. So either the new hash is seen here, or the challenge
 * is removed there.
 */
export async function openProvenChallenge(
  ctx: Context,
  account: AuthAccount,
  challenge: Omit<NewChallenge, "userId">,
  refusal: AuthErrorCode = "invalid_ticket"
): Promise<Ticket> {
  const { userId, passwordHash } = account;
  const opened = await openChallenge(ctx, { ...challenge, userId });
  const current = await ctx.store.getAccount(userId);
  if (current?.passwordHash !== passwordHash) {
    await dropChallenge(ctx, opened.ticket);
    throw new AuthError(refusal);
  }
  return opened;
}

function check(challenge: StoredChallenge | null, purposes: readonly Purpose[]): StoredChallenge {
  const isValid =
    challenge !== null &&
    challenge.expiresAt.getTime() > Date.now() &&
    (purposes as readonly string[]).includes(challenge.purpose);
  if (!isValid) throw new AuthError("invalid_ticket");
  return challenge;
}

/** Looks at a challenge that is used up only later, so that a typing mistake does not cost it. */
export async function readChallenge(
  ctx: Context,
  ticket: string,
  ...purposes: Purpose[]
): Promise<StoredChallenge> {
  requireText(ticket);
  return check(await ctx.store.getChallenge(hashTicket(ticket)), purposes);
}

/** Uses up a challenge. Of several requests at the same moment, one succeeds. */
export async function takeChallenge(
  ctx: Context,
  ticket: string,
  ...purposes: Purpose[]
): Promise<StoredChallenge> {
  requireText(ticket);
  return check(await ctx.store.takeChallenge(hashTicket(ticket)), purposes);
}

/** The user a challenge belongs to, for the purposes that always have one. */
export function ownerOf(challenge: StoredChallenge, expected?: string): string {
  const { userId } = challenge;
  if (userId === null || (expected !== undefined && userId !== expected)) {
    throw new AuthError("invalid_ticket");
  }
  return userId;
}
