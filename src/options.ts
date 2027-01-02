import type { AuthStore } from "./store.js";

/** How the app hashes passwords. AuthReload never sees or chooses the algorithm. */
export interface PasswordFunctions {
  /** Hashes a new password with a slow algorithm, such as bcrypt, scrypt or Argon2. */
  hash(password: string): Promise<string>;
  /**
   * Whether the password belongs to the hash. Note the order: the password comes first. Only `true`
   * counts as a yes.
   */
  verify(password: string, passwordHash: string): Promise<boolean>;
}

/** How the app ends sessions. AuthReload calls these after a password changed and in `clearMethods`. */
export interface SessionFunctions {
  /** Ends every session of the user. */
  endAll(userId: string): Promise<void>;
  /** Ends every session of the user except this one. */
  endOthers(userId: string, sessionId: string): Promise<void>;
}

/** What `createAuthReload` needs. None of it can weaken a security rule. */
export interface AuthReloadOptions {
  /** Shown in the passkey prompt and in the authenticator app. */
  appName: string;
  /**
   * The websites that may use passkeys, such as `["https://app.example.com"]`. Each must be exactly
   * what the browser sends as `Origin`: no path and no slash at the end. Only `localhost` may use
   * `http`.
   *
   * A passkey belongs to one host for good, so changing the host makes its passkeys unusable.
   */
  origins: readonly string[];
  /**
   * A random secret of at least 32 characters that encrypts the authenticator secrets. Use it for
   * nothing else and keep it out of the database. Create one with `openssl rand -base64 32`.
   *
   * To replace it, move the old one to {@link previousEncryptionKeys}. Without that, saved
   * authenticator apps stop working.
   */
  encryptionKey: string;
  /**
   * Keys that were `encryptionKey` before, for replacing one that may have leaked. They only read.
   * Each secret is saved with the new key after the next right code of its user.
   *
   * Take an old key out once it is no longer needed. Who has not used a code until then needs another
   * way in, and has to set up the authenticator app again.
   */
  previousEncryptionKeys?: readonly string[];
  /** Reads and saves AuthReload's records in your database. */
  store: AuthStore;
  /** Hashes and checks passwords, so that existing hashes keep working. */
  passwords: PasswordFunctions;
  /** Ends sessions after a password changed or the sign-in methods were cleared. */
  sessions: SessionFunctions;
  /**
   * Only for an app that had authenticator codes before it used AuthReload. Gets a secret that
   * AuthReload did not write, and returns the decrypted bytes (not base32 text), at least 10. Throw when
   * it cannot be read. The secret is saved in AuthReload's own format after the next right code.
   */
  readLegacySecret?: (secret: string, userId: string) => Uint8Array | Promise<Uint8Array>;
}
