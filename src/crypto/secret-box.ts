import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

const VERSION = "ar1";
const ALGORITHM = "aes-256-gcm";
const TAG_BYTES = 16;

/** Encrypts authenticator secrets. Each is bound to its user, so it is useless in another account. */
export interface SecretBox {
  seal(secret: Uint8Array, userId: string): string;
  /** Throws when no key fits or the text was changed. */
  open(sealed: string, userId: string): Uint8Array;
  /** Whether this box wrote the text, as opposed to the app before it used AuthReload. */
  isSealed(text: string): boolean;
  /** Whether the text is sealed with the newest key, so that it can stay as it is. */
  isCurrent(text: string, userId: string): boolean;
}

const deriveKey = (encryptionKey: string): Buffer =>
  Buffer.from(hkdfSync("sha256", encryptionKey, "", "authreload:authenticator-secret", 32));

function openWith(key: Buffer, sealed: string, userId: string): Uint8Array {
  const [iv, tag, data] = sealed
    .split(".")
    .slice(1)
    .map((part) => Buffer.from(part, "base64url"));
  if (!iv || !tag || !data) throw new Error("Not a sealed secret");
  const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(Buffer.from(userId)).setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

/** Seals with `encryptionKey`, and also opens what one of the `earlierKeys` sealed. */
export function createSecretBox(
  encryptionKey: string,
  earlierKeys: readonly string[] = []
): SecretBox {
  const key = deriveKey(encryptionKey);
  const earlier = earlierKeys.map(deriveKey);

  const canOpen = (candidate: Buffer, sealed: string, userId: string): boolean => {
    try {
      openWith(candidate, sealed, userId);
      return true;
    } catch {
      return false;
    }
  };

  return {
    seal(secret, userId) {
      const iv = randomBytes(12);
      const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
      cipher.setAAD(Buffer.from(userId));
      const data = Buffer.concat([cipher.update(secret), cipher.final()]);
      const parts = [iv, cipher.getAuthTag(), data].map((part) => part.toString("base64url"));
      return [VERSION, ...parts].join(".");
    },

    open(sealed, userId) {
      const fitting = earlier.find((candidate) => canOpen(candidate, sealed, userId));
      return openWith(fitting ?? key, sealed, userId);
    },

    isSealed: (text) => text.startsWith(`${VERSION}.`),
    isCurrent: (text, userId) => canOpen(key, text, userId),
  };
}
