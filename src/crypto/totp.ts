import { createHmac, timingSafeEqual } from "node:crypto";
import { toBase32 } from "./base32.js";

/** RFC 6238 with the only settings that all authenticator apps support: SHA-1, 6 digits, 30 s. */
const DIGITS = 6;
const PERIOD_SECONDS = 30;
/** How many steps a phone's clock may be ahead or behind. */
const DRIFT = 1;

/** The length that RFC 4226 recommends. */
export const SECRET_BYTES = 20;

export function codeAt(secret: Uint8Array, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 15;
  const number = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** DIGITS).padStart(DIGITS, "0");
}

export function stepAt(time: number): number {
  return Math.floor(time / 1000 / PERIOD_SECONDS);
}

/** The time step that `code` is right for, or `null`. */
export function findStep(secret: Uint8Array, code: string, now = Date.now()): number | null {
  const typed = Buffer.from(code.replace(/\s/g, ""));
  if (typed.length !== DIGITS) return null;

  const current = stepAt(now);
  let match: number | null = null;
  for (let step = current - DRIFT; step <= current + DRIFT; step++) {
    if (timingSafeEqual(typed, Buffer.from(codeAt(secret, step)))) match = step;
  }
  return match;
}

/** What the QR code contains. */
export function otpauthUri(secret: Uint8Array, issuer: string, label: string): string {
  const path = `${encodeURIComponent(issuer)}:${encodeURIComponent(label)}`;
  const query = [
    `secret=${toBase32(secret)}`,
    // Not URLSearchParams: it writes a space as "+", which authenticator apps show as it is.
    `issuer=${encodeURIComponent(issuer)}`,
    "algorithm=SHA1",
    `digits=${String(DIGITS)}`,
    `period=${String(PERIOD_SECONDS)}`,
  ].join("&");
  return `otpauth://totp/${path}?${query}`;
}
