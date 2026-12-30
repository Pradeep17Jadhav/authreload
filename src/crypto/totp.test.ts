import { describe, expect, it } from "vitest";
import { toBase32 } from "./base32.js";
import { codeAt, findStep, otpauthUri, stepAt } from "./totp.js";

/** The secret of the test vectors in RFC 6238, appendix B. */
const SECRET = Buffer.from("12345678901234567890");

describe("authenticator codes", () => {
  // The RFC lists 8 digits. Six-digit codes are the last six of them.
  it.each([
    [59, "287082"],
    [1111111109, "081804"],
    [1111111111, "050471"],
    [1234567890, "005924"],
    [2000000000, "279037"],
    [20000000000, "353130"],
  ])("match RFC 6238 at %i seconds", (seconds, code) => {
    expect(codeAt(SECRET, stepAt(seconds * 1000))).toBe(code);
  });

  it("are found with spaces, and only with six digits", () => {
    const now = 59_000;
    expect(findStep(SECRET, " 287 082 ", now)).toBe(1);
    expect(findStep(SECRET, "87082", now)).toBeNull();
    expect(findStep(SECRET, "0287082", now)).toBeNull();
    expect(findStep(SECRET, "abcdef", now)).toBeNull();
  });
});

describe("the setup text", () => {
  // RFC 4648, section 10, without padding.
  it.each([
    ["", ""],
    ["f", "MY"],
    ["fo", "MZXQ"],
    ["foo", "MZXW6"],
    ["foob", "MZXW6YQ"],
    ["fooba", "MZXW6YTB"],
    ["foobar", "MZXW6YTBOI"],
  ])("writes %j as base32", (text, base32) => {
    expect(toBase32(Buffer.from(text))).toBe(base32);
  });

  it("escapes names", () => {
    const text = otpauthUri(SECRET, "My App", "ada@example.com");
    expect(text).toMatch(/^otpauth:\/\/totp\/My%20App:ada%40example\.com\?secret=/);
    expect(text).not.toContain("+");
    const uri = new URL(text);
    expect(uri.searchParams.get("issuer")).toBe("My App");
    expect(uri.searchParams.get("secret")).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  });
});
