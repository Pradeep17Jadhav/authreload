import { expect, it } from "vitest";
import { createSecretBox } from "./secret-box.js";

const secret = Buffer.from("12345678901234567890");
const box = createSecretBox("a".repeat(32));

it("gives back what it sealed", () => {
  const sealed = box.seal(secret, "ada");
  expect(box.isSealed(sealed)).toBe(true);
  expect(Buffer.from(box.open(sealed, "ada"))).toEqual(secret);
  expect(box.seal(secret, "ada")).not.toBe(sealed);
});

it("does not open for another user, with another key, or after a change", () => {
  const sealed = box.seal(secret, "ada");
  const parts = sealed.split(".");
  const changed = [...parts.slice(0, 3), "AAAA"].join(".");
  const shortTag = [parts[0], parts[1], (parts[2] ?? "").slice(0, 6), parts[3]].join(".");
  expect(() => box.open(sealed, "bob")).toThrow();
  expect(() => createSecretBox("b".repeat(32)).open(sealed, "ada")).toThrow();
  expect(() => box.open(changed, "ada")).toThrow();
  expect(() => box.open(shortTag, "ada")).toThrow();
  expect(() => box.open("ar1.", "ada")).toThrow();
});
