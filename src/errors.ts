/** What each code means. Also the error's message, so it must stay free of user data and secrets. */
const MESSAGES = {
  invalid_input: "A required value is missing or has the wrong type.",
  origin_not_allowed: "The request comes from a website that is not in `origins`.",
  wrong_credentials: "The account does not exist or the password is wrong.",
  wrong_password: "The current password is wrong.",
  wrong_code: "The code is wrong or was already used.",
  codes_locked: "Too many wrong tries, or too many changes at once. Try again at `retryAt`.",
  passkey_refused: "The passkey was not accepted.",
  invalid_ticket: "The ticket is unknown, expired, already used or meant for something else.",
  proof_not_accepted: "This kind of proof is not enough for this action.",
  reset_refused: "The password cannot be replaced with these details.",
  account_not_found: "There is no account with this user id.",
  method_not_found: "The account does not have this sign-in method.",
  last_method: "The last sign-in method cannot be removed.",
  too_many_passkeys: "The account already has the highest number of passkeys.",
  passkey_exists: "This passkey is already saved.",
  authenticator_unreadable:
    "The saved authenticator secret cannot be decrypted. Is a key missing in `previousEncryptionKeys`?",
} as const;

/**
 * Why AuthReload refused something. Safe to send to the browser.
 *
 * | Code | Meaning | Suggested HTTP status |
 * | --- | --- | --- |
 * | `invalid_input` | A value is missing or has the wrong type | 400 |
 * | `origin_not_allowed` | The website is not in `origins` | 403 |
 * | `wrong_credentials` | Unknown account or wrong password, never which one | 401 |
 * | `wrong_password` | Wrong current password of a signed-in user | 422 |
 * | `wrong_code` | Wrong or used code, or recovery code | 422 |
 * | `codes_locked` | Too many wrong tries or changes at once, see {@link AuthError.retryAt} | 429 |
 * | `passkey_refused` | The passkey was not accepted | 422 |
 * | `invalid_ticket` | Expired, used or unknown ticket: start the step again | 410 |
 * | `proof_not_accepted` | The rules do not allow this proof for this action | 403 |
 * | `reset_refused` | Any reason why codes did not reset a password | 422 |
 * | `account_not_found` | No account with this user id | 404 |
 * | `method_not_found` | The account has no such passkey or authenticator | 404 |
 * | `last_method` | The last sign-in method cannot be removed | 409 |
 * | `too_many_passkeys` | The account already has 10 passkeys | 409 |
 * | `passkey_exists` | The passkey is already saved | 409 |
 * | `authenticator_unreadable` | No key fits the saved secret: a setup mistake, not the user's | 500 |
 */
export type AuthErrorCode = keyof typeof MESSAGES;

interface AuthErrorOptions {
  retryAt?: Date;
  cause?: unknown;
}

/**
 * Every refusal is thrown as an `AuthError`. Any other error comes from your own store, password or
 * session functions, or from wrong settings.
 *
 * @example
 * ```ts
 * try {
 *   await auth.signInWithCode({ ticket, code });
 * } catch (error) {
 *   if (!isAuthError(error)) throw error;
 *   response.status(422).json({ code: error.code, retryAt: error.retryAt });
 * }
 * ```
 */
export class AuthError extends Error {
  override readonly name = "AuthError";
  /** The reason, for your code to act on. The `message` is for developers and may change. */
  readonly code: AuthErrorCode;
  /** When codes work again. Set only for `codes_locked`. */
  readonly retryAt: Date | null;

  constructor(code: AuthErrorCode, options: AuthErrorOptions = {}) {
    super(MESSAGES[code], options.cause === undefined ? undefined : { cause: options.cause });
    this.code = code;
    this.retryAt = options.retryAt ?? null;
  }
}

/** Whether AuthReload refused something, as opposed to a failure in the app or its database. */
export function isAuthError(error: unknown): error is AuthError {
  return error instanceof AuthError;
}
