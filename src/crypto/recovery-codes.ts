import { createHash, randomBytes } from "node:crypto";

const CODE_COUNT = 8;
const CODE_LENGTH = 16;

/** Crockford base32: no I, L, O or U, which are easily misread. 5 bits each, so 80 in a code. */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Undoes what people do when they copy a code by hand: case, spaces, dashes and look-alikes. */
function normalize(code: string): string {
  return code
    .toUpperCase()
    .replace(/[^0-9A-Z]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

/** A plain hash is enough: unlike a password, 80 random bits cannot be guessed. */
export function hashRecoveryCode(code: string): string {
  return createHash("sha256").update(normalize(code)).digest("hex");
}

function newCode(): string {
  // 256 is a multiple of 32, so every letter is equally likely.
  const letters = Array.from(randomBytes(CODE_LENGTH), (byte) => ALPHABET.charAt(byte % 32));
  return letters.join("").replace(/(.{4})(?=.)/g, "$1-");
}

export function newRecoveryCodes(): string[] {
  return Array.from({ length: CODE_COUNT }, newCode);
}
