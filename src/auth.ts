import { createContext, type Context } from "./context.js";
import * as manage from "./manage.js";
import { getMethods } from "./methods.js";
import type { AuthReloadOptions } from "./options.js";
import * as passwords from "./passwords.js";
import { startPasskeyProof } from "./proof.js";
import * as signIn from "./sign-in.js";
import type {
  AddMethodInput,
  AuthenticatorPrompt,
  ChangePasswordInput,
  CodeAnswer,
  CodeResetInput,
  FirstMethodAdded,
  MethodAdded,
  MethodOverview,
  NewPasskeyAnswer,
  OriginInput,
  PasskeyAnswer,
  PasskeyCreationPrompt,
  PasskeyPrompt,
  PasskeyProofInput,
  PasskeyResetInput,
  PasswordAccepted,
  PasswordSignInInput,
  RecoveryCodeSignInInput,
  RemoveMethodInput,
  RemovePasskeyInput,
  SignedIn,
  TicketInput,
  UserInput,
} from "./types.js";

/**
 * Decides whether somebody has proven who they are, and what that proof allows. Made by
 * {@link createAuthReload}.
 *
 * Every function throws an `AuthError` when it refuses. None of them creates a session: your app does
 * that when it gets a {@link SignedIn} or {@link FirstMethodAdded}, and at no other moment.
 */
export interface AuthReload {
  // Signing in ------------------------------------------------------------------------------------

  /**
   * Starts signing in with a passkey. Needs no username.
   *
   * @throws `origin_not_allowed`
   * @example
   * ```ts
   * const { ticket, options } = await auth.startPasskeySignIn({ origin: request.headers.origin });
   * // In the browser:
   * const response = await startAuthentication({ optionsJSON: options });
   * ```
   */
  startPasskeySignIn(input: OriginInput): Promise<PasskeyPrompt>;

  /**
   * Signs in with a passkey alone. No password or code is needed.
   *
   * @returns The user. Create the session now.
   * @throws `passkey_refused`, `invalid_ticket`, `origin_not_allowed`
   */
  signInWithPasskey(input: PasskeyAnswer): Promise<SignedIn>;

  /**
   * Checks a username and password. The user is **not signed in** by this: look at `status`.
   *
   * - `second_step`: go on with {@link signInWithCode} or {@link signInWithRecoveryCode}.
   * - `setup_required`: the account has no sign-in method yet. Go on with {@link startFirstPasskey} or
   *   {@link startFirstAuthenticator}.
   *
   * Limit the requests per IP address in your app: wrong passwords are not counted per account, because
   * a stranger could then lock somebody out.
   *
   * @throws `wrong_credentials` for an unknown account and for a wrong password alike
   */
  signInWithPassword(input: PasswordSignInInput): Promise<PasswordAccepted>;

  /**
   * Finishes signing in with a code from the authenticator app. After `wrong_code`, the same ticket can
   * be used again.
   *
   * @returns The user. Create the session now.
   * @throws `wrong_code`, `codes_locked`, `invalid_ticket`, `method_not_found`
   */
  signInWithCode(input: CodeAnswer): Promise<SignedIn>;

  /**
   * Finishes signing in with a recovery code, which is used up.
   *
   * @returns The user. Create the session now.
   * @throws `wrong_code`, `codes_locked`, `invalid_ticket`
   */
  signInWithRecoveryCode(input: RecoveryCodeSignInInput): Promise<SignedIn>;

  // Setting up the first method, after `setup_required` --------------------------------------------

  /**
   * Starts creating the account's first passkey, with the ticket from `setup_required`.
   *
   * @throws `invalid_ticket`, `origin_not_allowed`, `proof_not_accepted` if there is a method by now
   */
  startFirstPasskey(input: TicketInput & OriginInput): Promise<PasskeyCreationPrompt>;

  /**
   * Saves the first passkey. This also signs the user in.
   *
   * @param input - The ticket is the one from {@link startFirstPasskey}, not from `setup_required`.
   * @returns The user and their recovery codes. Create the session, and show the codes once.
   * @throws `passkey_refused`, `invalid_ticket`, `proof_not_accepted`, `passkey_exists`
   */
  finishFirstPasskey(input: NewPasskeyAnswer): Promise<FirstMethodAdded>;

  /**
   * Starts setting up an authenticator app as the first method, with the ticket from `setup_required`.
   *
   * @throws `invalid_ticket`, `proof_not_accepted` if there is a method by now
   */
  startFirstAuthenticator(input: TicketInput): Promise<AuthenticatorPrompt>;

  /**
   * Saves the authenticator app once it has shown a right code. This also signs the user in.
   *
   * @param input - The ticket is the one from {@link startFirstAuthenticator}.
   * @returns The user and their recovery codes. Create the session, and show the codes once.
   * @throws `wrong_code`, `invalid_ticket`, `proof_not_accepted`
   */
  finishFirstAuthenticator(input: CodeAnswer): Promise<FirstMethodAdded>;

  // Passwords -------------------------------------------------------------------------------------

  /**
   * Changes the password of a signed-in user and ends their other sessions.
   *
   * Accepts a passkey alone, or the current password with a code. A recovery code is not accepted.
   *
   * @throws `wrong_password`, `wrong_code`, `codes_locked`, `passkey_refused`, `invalid_ticket`,
   * `proof_not_accepted`, `method_not_found`
   * @example
   * ```ts
   * await auth.changePassword({
   *   userId: session.userId,
   *   sessionId: session.id,
   *   newPassword,
   *   proof: { type: "code", password: currentPassword, code },
   * });
   * ```
   */
  changePassword(input: ChangePasswordInput): Promise<void>;

  /**
   * Starts replacing a forgotten password with a passkey. Needs no username.
   *
   * @throws `origin_not_allowed`
   */
  startPasskeyReset(input: OriginInput): Promise<PasskeyPrompt>;

  /**
   * Replaces a forgotten password with a passkey alone, and ends every session of the user. The user is
   * not signed in by this.
   *
   * @throws `passkey_refused`, `invalid_ticket`, `origin_not_allowed`
   */
  resetPasswordWithPasskey(input: PasskeyResetInput): Promise<void>;

  /**
   * Replaces a forgotten password with a code **and** a recovery code, and ends every session of the
   * user. The user is not signed in by this.
   *
   * After 5 wrong tries it is locked for an hour, then longer. The answer does not say so, because it
   * would tell a stranger that the account exists. Tell every user that it could be the reason.
   *
   * @throws `reset_refused` for every reason: unknown account, no authenticator, wrong code or locked
   */
  resetPasswordWithCodes(input: CodeResetInput): Promise<void>;

  // Signed-in users: proof and methods -------------------------------------------------------------

  /**
   * Lists how a user can sign in, for a settings page.
   *
   * @throws `account_not_found`
   */
  getMethods(input: UserInput): Promise<MethodOverview>;

  /**
   * Starts a proof by passkey, for an action that asks for one.
   *
   * @throws `method_not_found` if the user has no passkey for this website, `origin_not_allowed`
   * @example
   * ```ts
   * const { ticket, options } = await auth.startPasskeyProof({
   *   userId: session.userId,
   *   action: "remove_method",
   *   origin,
   * });
   * // In the browser:
   * const response = await startAuthentication({ optionsJSON: options });
   * // On the server again:
   * const proof = { type: "passkey", ticket, response, origin } as const;
   * await auth.removePasskey({ userId: session.userId, passkeyId, proof });
   * ```
   */
  startPasskeyProof(input: PasskeyProofInput): Promise<PasskeyPrompt>;

  /**
   * Starts adding a passkey to a signed-in user. An account can have 10.
   *
   * Accepts a passkey, or the password with a code or recovery code. The password alone is enough only
   * while the account has no method at all.
   *
   * @throws `too_many_passkeys`, `origin_not_allowed`, and the refusals of the proof
   */
  startAddPasskey(input: AddMethodInput & OriginInput): Promise<PasskeyCreationPrompt>;

  /**
   * Saves the new passkey.
   *
   * @param input - The ticket is the one from {@link startAddPasskey}.
   * @throws `passkey_refused`, `invalid_ticket`, `passkey_exists`, `too_many_passkeys`
   */
  finishAddPasskey(input: NewPasskeyAnswer & UserInput): Promise<MethodAdded>;

  /**
   * Starts adding an authenticator app to a signed-in user, or replacing the one they have. The old one
   * works until {@link finishAddAuthenticator} succeeds. Then every other step that the user has started
   * and not finished ends.
   *
   * Accepts the same proof as {@link startAddPasskey}.
   *
   * @throws The refusals of the proof
   */
  startAddAuthenticator(input: AddMethodInput): Promise<AuthenticatorPrompt>;

  /**
   * Saves the new authenticator app once it has shown a right code.
   *
   * @param input - The ticket is the one from {@link startAddAuthenticator}.
   * @throws `wrong_code`, `invalid_ticket`
   */
  finishAddAuthenticator(input: CodeAnswer & UserInput): Promise<MethodAdded>;

  /**
   * Removes a passkey. Accepts a passkey, or the password with a code or recovery code. Every step that
   * the user has started and not finished ends, so that a lost device cannot add another method.
   *
   * @throws `last_method`, `method_not_found`, and the refusals of the proof
   */
  removePasskey(input: RemovePasskeyInput): Promise<void>;

  /**
   * Removes the authenticator app. Accepts a passkey, or the password with a code or recovery code.
   * Every step that the user has started and not finished ends.
   *
   * @throws `last_method`, `method_not_found`, and the refusals of the proof
   */
  removeAuthenticator(input: RemoveMethodInput): Promise<void>;

  /**
   * Creates 8 new recovery codes. All earlier ones stop working. Accepts a passkey, or the password with
   * a code or recovery code. Every step that the user has started and not finished ends.
   *
   * @returns The codes. Show them once: they are not saved in a readable form.
   * @throws The refusals of the proof
   */
  renewRecoveryCodes(input: RemoveMethodInput): Promise<string[]>;

  // For the owner of the app ----------------------------------------------------------------------

  /**
   * Removes every passkey, the authenticator app and all recovery codes of a user, and ends their
   * sessions. For somebody who has lost everything: afterwards their password alone lets them set up a
   * first method again.
   *
   * **Asks for no proof. Never call it from a public endpoint**, only from a script or an admin tool, and
   * only after you have made sure who is asking.
   *
   * @throws `account_not_found`
   */
  clearMethods(input: UserInput): Promise<void>;
}

/** Gives a function its settings, and leaves the rest of its signature as it is. */
const bind =
  <Input, Output>(ctx: Context, action: (ctx: Context, input: Input) => Promise<Output>) =>
  // `async`, so that a refusal is always a rejected promise and never thrown at once.
  async (input: Input): Promise<Output> =>
    action(ctx, input);

/**
 * Connects AuthReload to your app. Call it once, when the server starts, and share the result.
 *
 * @throws `TypeError` when a setting or one of your functions is missing or wrong
 * @example
 * ```ts
 * import { createAuthReload } from "authreload";
 *
 * export const auth = createAuthReload({
 *   appName: "Example",
 *   origins: ["https://app.example.com"],
 *   encryptionKey: process.env.AUTH_ENCRYPTION_KEY!,
 *   store,
 *   passwords: {
 *     hash: (password) => bcrypt.hash(password, 12),
 *     verify: (password, hash) => bcrypt.compare(password, hash),
 *   },
 *   sessions: { endAll, endOthers },
 * });
 * ```
 */
export function createAuthReload(options: AuthReloadOptions): AuthReload {
  const ctx = createContext(options);
  return {
    startPasskeySignIn: bind(ctx, signIn.startPasskeySignIn),
    signInWithPasskey: bind(ctx, signIn.signInWithPasskey),
    signInWithPassword: bind(ctx, signIn.signInWithPassword),
    signInWithCode: bind(ctx, signIn.signInWithCode),
    signInWithRecoveryCode: bind(ctx, signIn.signInWithRecoveryCode),

    startFirstPasskey: bind(ctx, manage.startFirstPasskey),
    finishFirstPasskey: bind(ctx, manage.finishFirstPasskey),
    startFirstAuthenticator: bind(ctx, manage.startFirstAuthenticator),
    finishFirstAuthenticator: bind(ctx, manage.finishFirstAuthenticator),

    changePassword: bind(ctx, passwords.changePassword),
    startPasskeyReset: bind(ctx, passwords.startPasskeyReset),
    resetPasswordWithPasskey: bind(ctx, passwords.resetPasswordWithPasskey),
    resetPasswordWithCodes: bind(ctx, passwords.resetPasswordWithCodes),

    getMethods: bind(ctx, getMethods),
    startPasskeyProof: bind(ctx, startPasskeyProof),
    startAddPasskey: bind(ctx, manage.startAddPasskey),
    finishAddPasskey: bind(ctx, manage.finishAddPasskey),
    startAddAuthenticator: bind(ctx, manage.startAddAuthenticator),
    finishAddAuthenticator: bind(ctx, manage.finishAddAuthenticator),
    removePasskey: bind(ctx, manage.removePasskey),
    removeAuthenticator: bind(ctx, manage.removeAuthenticator),
    renewRecoveryCodes: bind(ctx, manage.renewRecoveryCodes),

    clearMethods: bind(ctx, manage.clearMethods),
  };
}
