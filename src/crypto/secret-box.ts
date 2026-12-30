import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

const VERSION = "ar1";
const ALGORITHM = "aes-256-gcm";
const TAG_BYTES = 16;

/** Encrypts authenticator secrets. Each is bound to its user, so it is useless in another account. */
export interface SecretBox {
  seal(secret: Uint8Array, userId: string): string;
  /** Throws when the key is another one or the text was changed. */
  open(sealed: string, userId: string): Uint8Array;
  /** Whether this box wrote the text, as opposed to the app before it used AuthReload. */
  isSealed(text: string): boolean;
}

export function createSecretBox(encryptionKey: string): SecretBox {
  const key = Buffer.from(
    hkdfSync("sha256", encryptionKey, "", "authreload:authenticator-secret", 32)
  );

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
      const [iv, tag, data] = sealed
        .split(".")
        .slice(1)
        .map((part) => Buffer.from(part, "base64url"));
      if (!iv || !tag || !data) throw new Error("Not a sealed secret");
      const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
      decipher.setAAD(Buffer.from(userId)).setAuthTag(tag);
      return Buffer.concat([decipher.update(data), decipher.final()]);
    },

    isSealed: (text) => text.startsWith(`${VERSION}.`),
  };
}
