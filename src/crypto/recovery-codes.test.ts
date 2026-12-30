import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { hashRecoveryCode, newRecoveryCodes } from "./recovery-codes.js";

it("ignores case, spaces, dashes and look-alikes", () => {
  const hash = hashRecoveryCode("0011-ABCD-EFGH-JKMN");
  expect(hashRecoveryCode("ooIl abcd efgh jkmn")).toBe(hash);
  expect(hashRecoveryCode("0011-ABCD-EFGH-JKMP")).not.toBe(hash);
});

it("hashes to SHA-256 in hex, so that hashes saved before stay valid", () => {
  const expected = createHash("sha256").update("0011ABCDEFGHJKMN").digest("hex");
  expect(hashRecoveryCode("0011-ABCD-EFGH-JKMN")).toBe(expected);
});

it("creates 8 different codes", () => {
  expect(new Set(newRecoveryCodes()).size).toBe(8);
});
