import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AddMethodProof, ChangePasswordProof, MethodProof } from "../src/index.js";
import {
  codeFrom,
  createApp,
  expectRefusal,
  NEW_PASSWORD,
  ORIGIN,
  PASSWORD,
  wrongCode,
  type App,
} from "./support/app.js";
import { SoftwarePasskey } from "./support/software-passkey.js";

/** The rules of docs/v1-goals.md: what each accepts, and what it refuses. */

let app: App;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-01-01T12:00:00Z") });
  app = createApp();
  return () => vi.useRealTimers();
});

const nextCode = (secret: string): string => {
  vi.advanceTimersByTime(30_000);
  return codeFrom(secret);
};

describe("R1 signing in with a passkey", () => {
  it("R1 accepts a passkey alone", async () => {
    const { passkey } = await app.setUpPasskey();
    expect(await app.signInWith(passkey)).toEqual({
      userId: "ada",
      method: "passkey",
      recoveryCodesLeft: 8,
    });
  });

  it("R1 refuses an unknown passkey", async () => {
    await app.setUpPasskey();
    await expectRefusal(app.signInWith(new SoftwarePasskey(ORIGIN)), "passkey_refused");
  });

  it("R1 refuses a passkey without fingerprint, face or PIN", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    const response = passkey.answer(options, { isUserVerified: false });
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );
  });
});

describe("R2 signing in with a password", () => {
  it("R2 accepts the password with a code", async () => {
    const { secret } = await app.setUpAuthenticator();
    const step = await app.enterPassword();
    expect(step).toMatchObject({ status: "second_step", methods: ["code", "recovery_code"] });
    const { ticket } = step;
    const result = await app.auth.signInWithCode({ ticket, code: codeFrom(secret) });
    expect(result).toEqual({ userId: "ada", method: "code", recoveryCodesLeft: 8 });
  });

  it("R2 accepts the password with a recovery code, once", async () => {
    const { recoveryCodes } = await app.setUpAuthenticator();
    const recoveryCode = recoveryCodes[0] ?? "";
    const { ticket } = await app.enterPassword();
    const typed = recoveryCode.toLowerCase().replaceAll("-", " ");
    const result = await app.auth.signInWithRecoveryCode({ ticket, recoveryCode: typed });
    expect(result).toEqual({ userId: "ada", method: "recovery_code", recoveryCodesLeft: 7 });

    const again = await app.enterPassword();
    await expectRefusal(
      app.auth.signInWithRecoveryCode({ ticket: again.ticket, recoveryCode }),
      "wrong_code"
    );
  });

  it("R2 accepts a recovery code after the only passkey is lost", async () => {
    const { recoveryCodes } = await app.setUpPasskey();
    const step = await app.enterPassword();
    expect(step).toMatchObject({ methods: ["recovery_code", "passkey"] });
    const { ticket } = step;
    const recoveryCode = recoveryCodes[0] ?? "";
    const result = await app.auth.signInWithRecoveryCode({ ticket, recoveryCode });
    expect(result.userId).toBe("ada");
  });

  it("R2 refuses the password alone", async () => {
    await app.setUpAuthenticator();
    const step = await app.enterPassword();
    expect(step).not.toHaveProperty("userId");
    expect(step.status).toBe("second_step");
  });

  it("R2 refuses a wrong password", async () => {
    await expectRefusal(
      app.auth.signInWithPassword({ identifier: "ada@example.com", password: "wrong" }),
      "wrong_credentials"
    );
  });

  it("R2 refuses a wrong code, and accepts the right one with the same ticket", async () => {
    const { secret } = await app.setUpAuthenticator();
    const { ticket } = await app.enterPassword();
    await expectRefusal(app.auth.signInWithCode({ ticket, code: wrongCode(secret) }), "wrong_code");
    const result = await app.auth.signInWithCode({ ticket, code: codeFrom(secret) });
    expect(result.userId).toBe("ada");
  });
});

describe("R3 changing the password", () => {
  const change = (proof: ChangePasswordProof) =>
    app.auth.changePassword({ userId: "ada", sessionId: "s1", newPassword: NEW_PASSWORD, proof });
  const savedHash = async () => (await app.store.getAccount("ada"))?.passwordHash;

  it("R3 accepts a passkey alone, and ends the other sessions", async () => {
    const { passkey } = await app.setUpPasskey();
    await change(await app.proveWith(passkey, "change_password"));
    expect(await savedHash()).toBe(`hash:${NEW_PASSWORD}`);
    expect(app.ended).toEqual(["all of ada except s1"]);
  });

  it("R3 accepts the current password with a code", async () => {
    const { secret } = await app.setUpAuthenticator();
    await change({ type: "code", password: PASSWORD, code: codeFrom(secret) });
    expect(await savedHash()).toBe(`hash:${NEW_PASSWORD}`);
  });

  it("R3 refuses a recovery code and the password alone", async () => {
    const { recoveryCodes } = await app.setUpAuthenticator();
    const recoveryCode = recoveryCodes[0] ?? "";
    const proofs: AddMethodProof[] = [
      { type: "recovery_code", password: PASSWORD, recoveryCode },
      { type: "password", password: PASSWORD },
    ];
    for (const proof of proofs) {
      await expectRefusal(change(proof as ChangePasswordProof), "proof_not_accepted");
    }
    expect(await savedHash()).toBe(`hash:${PASSWORD}`);
    expect(await app.store.listRecoveryCodes("ada")).toHaveLength(8);
    expect(app.ended).toEqual([]);
  });

  it("R3 refuses a wrong password and a wrong code", async () => {
    const { secret } = await app.setUpAuthenticator();
    const code = codeFrom(secret);
    await expectRefusal(change({ type: "code", password: "wrong", code }), "wrong_password");
    const wrong = wrongCode(secret);
    await expectRefusal(change({ type: "code", password: PASSWORD, code: wrong }), "wrong_code");
    expect(await savedHash()).toBe(`hash:${PASSWORD}`);
  });

  it("R3 refuses a passkey of another user", async () => {
    await app.setUpPasskey();
    const bob = await app.setUpPasskey("bob");
    await expectRefusal(
      app.proveWith(bob.passkey, "change_password").then(change),
      "passkey_refused"
    );
  });

  it("R3 ends every step that was started before", async () => {
    const { secret } = await app.setUpAuthenticator();
    const { ticket } = await app.enterPassword();
    await change({ type: "code", password: PASSWORD, code: codeFrom(secret) });
    await expectRefusal(
      app.auth.signInWithCode({ ticket, code: nextCode(secret) }),
      "invalid_ticket"
    );
  });
});

describe("R4 replacing a forgotten password", () => {
  const reset = (code: string, recoveryCode: string, identifier = "ada@example.com") =>
    app.auth.resetPasswordWithCodes({ identifier, code, recoveryCode, newPassword: NEW_PASSWORD });
  const savedHash = async () => (await app.store.getAccount("ada"))?.passwordHash;

  it("R4 accepts a passkey alone, and ends every session", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeyReset({ origin: ORIGIN });
    const response = passkey.answer(options);
    await app.auth.resetPasswordWithPasskey({
      ticket,
      response,
      origin: ORIGIN,
      newPassword: NEW_PASSWORD,
    });
    expect(await savedHash()).toBe(`hash:${NEW_PASSWORD}`);
    expect(app.ended).toEqual(["all of ada"]);
  });

  it("R4 accepts a code with a recovery code, and ends every session", async () => {
    const { secret, recoveryCodes } = await app.setUpAuthenticator();
    await reset(codeFrom(secret), recoveryCodes[0] ?? "");
    expect(await savedHash()).toBe(`hash:${NEW_PASSWORD}`);
    expect(app.ended).toEqual(["all of ada"]);
    expect(await app.store.listRecoveryCodes("ada")).toHaveLength(7);
  });

  it("R4 refuses a code alone", async () => {
    const { secret } = await app.setUpAuthenticator();
    await expectRefusal(reset(codeFrom(secret), ""), "invalid_input");
    await expectRefusal(reset(codeFrom(secret), "WRONG"), "reset_refused");
    // The right code was not used up by the refusal.
    const { ticket } = await app.enterPassword();
    await app.auth.signInWithCode({ ticket, code: codeFrom(secret) });
    expect(await savedHash()).toBe(`hash:${PASSWORD}`);
  });

  it("R4 refuses a recovery code alone, and does not use it up", async () => {
    const { secret, recoveryCodes } = await app.setUpAuthenticator();
    await expectRefusal(reset(wrongCode(secret), recoveryCodes[0] ?? ""), "reset_refused");
    expect(await app.store.listRecoveryCodes("ada")).toHaveLength(8);
  });

  it("R4 gives the same refusal for every reason", async () => {
    const { recoveryCodes } = await app.setUpPasskey();
    const recoveryCode = recoveryCodes[0] ?? "";
    await expectRefusal(reset("123456", recoveryCode, "nobody@example.com"), "reset_refused");
    await expectRefusal(reset("123456", recoveryCode), "reset_refused"); // No authenticator.
    await expectRefusal(reset("123456", recoveryCode, "bob@example.com"), "reset_refused");
  });
});

/** R5, R7 and R8 accept the same proof. */
describe.each([
  {
    rule: "R5",
    name: "adding a method",
    action: "add_method" as const,
    run: async (proof: MethodProof) => {
      const { ticket, secret } = await app.auth.startAddAuthenticator({ userId: "ada", proof });
      const code = nextCode(secret);
      return app.auth.finishAddAuthenticator({ userId: "ada", ticket, code });
    },
  },
  {
    rule: "R7",
    name: "removing a method",
    action: "remove_method" as const,
    run: (proof: MethodProof) => app.auth.removeAuthenticator({ userId: "ada", proof }),
  },
  {
    rule: "R8",
    name: "renewing the recovery codes",
    action: "renew_recovery_codes" as const,
    run: (proof: MethodProof) => app.auth.renewRecoveryCodes({ userId: "ada", proof }),
  },
])("$rule $name", ({ rule, action, run }) => {
  /** An account with an authenticator app and a passkey. */
  async function setUpBoth() {
    const { secret, recoveryCodes } = await app.setUpAuthenticator();
    const passkey = new SoftwarePasskey(ORIGIN);
    const { ticket, options } = await app.auth.startAddPasskey({
      userId: "ada",
      origin: ORIGIN,
      proof: { type: "code", password: PASSWORD, code: codeFrom(secret) },
    });
    const response = passkey.create(options);
    const added = await app.auth.finishAddPasskey({
      userId: "ada",
      ticket,
      response,
      origin: ORIGIN,
    });
    expect(added.recoveryCodes).toBeNull();
    return { secret, passkey, recoveryCode: recoveryCodes[0] ?? "" };
  }

  it(`${rule} accepts a passkey`, async () => {
    const { passkey } = await setUpBoth();
    await run(await app.proveWith(passkey, action));
  });

  it(`${rule} accepts the password with a code`, async () => {
    const { secret } = await setUpBoth();
    await run({ type: "code", password: PASSWORD, code: nextCode(secret) });
  });

  it(`${rule} accepts the password with a recovery code`, async () => {
    const { recoveryCode } = await setUpBoth();
    await run({ type: "recovery_code", password: PASSWORD, recoveryCode });
  });

  it(`${rule} refuses the password alone`, async () => {
    await setUpBoth();
    const proof = { type: "password", password: PASSWORD } as unknown as MethodProof;
    await expectRefusal(run(proof), "proof_not_accepted");
  });

  it(`${rule} refuses a code or recovery code with a wrong password`, async () => {
    const { secret, recoveryCode } = await setUpBoth();
    const code = nextCode(secret);
    await expectRefusal(run({ type: "code", password: "wrong", code }), "wrong_password");
    await expectRefusal(
      run({ type: "recovery_code", password: "wrong", recoveryCode }),
      "wrong_password"
    );
    expect(await app.store.listRecoveryCodes("ada")).toHaveLength(8);
  });

  it(`${rule} refuses a passkey proof that was made for something else`, async () => {
    const { passkey } = await setUpBoth();
    await expectRefusal(run(await app.proveWith(passkey, "change_password")), "invalid_ticket");
  });

  it(`${rule} refuses a missing proof`, async () => {
    await setUpBoth();
    await expectRefusal(run(undefined as unknown as MethodProof), "proof_not_accepted");
  });
});

describe("R6 adding the very first method", () => {
  const proof = { type: "password", password: PASSWORD } as const;

  it("R6 accepts the password alone, and creates 8 recovery codes", async () => {
    const { ticket, secret } = await app.auth.startAddAuthenticator({ userId: "ada", proof });
    const added = await app.auth.finishAddAuthenticator({
      userId: "ada",
      ticket,
      code: codeFrom(secret),
    });
    expect(new Set(added.recoveryCodes).size).toBe(8);
    expect(added.recoveryCodes?.[0]).toMatch(/^([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}$/);
  });

  it("R6 refuses a wrong password", async () => {
    await expectRefusal(
      app.auth.startAddAuthenticator({ userId: "ada", proof: { ...proof, password: "wrong" } }),
      "wrong_password"
    );
  });

  it("R6 refuses to finish once another method was added", async () => {
    const setup = await app.enterPassword();
    const early = await app.auth.startFirstAuthenticator({ ticket: setup.ticket });
    await app.setUpPasskey();
    const code = codeFrom(early.secret);
    await expectRefusal(
      app.auth.finishFirstAuthenticator({ ticket: early.ticket, code }),
      "invalid_ticket"
    );
    await expectRefusal(
      app.auth.startFirstAuthenticator({ ticket: setup.ticket }),
      "invalid_ticket"
    );
  });
});

describe("R5 the password alone", () => {
  it("R5 refuses it at once when there is a method", async () => {
    await app.setUpPasskey();
    const proof = { type: "password", password: PASSWORD } as const;
    await expectRefusal(
      app.auth.startAddAuthenticator({ userId: "ada", proof }),
      "proof_not_accepted"
    );
    await expectRefusal(
      app.auth.startAddPasskey({ userId: "ada", proof, origin: ORIGIN }),
      "proof_not_accepted"
    );
  });

  it("R5 refuses it at the end when a method was added in between", async () => {
    const proof = { type: "password", password: PASSWORD } as const;
    const { ticket, secret } = await app.auth.startAddAuthenticator({ userId: "ada", proof });
    const { passkey } = await app.setUpPasskey("bob");
    const saved = await app.store.getPasskey(passkey.id);
    if (!saved) throw new Error("The passkey was not saved");
    await app.store.addPasskey({ ...saved, id: "adas", userId: "ada" });
    await expectRefusal(
      app.auth.finishAddAuthenticator({ userId: "ada", ticket, code: codeFrom(secret) }),
      "proof_not_accepted"
    );
    expect(await app.store.getAuthenticator("ada")).toBeNull();
  });
});

describe("R7 the last method", () => {
  it("R7 refuses to remove it", async () => {
    const { passkey } = await app.setUpPasskey();
    const proof = await app.proveWith(passkey, "remove_method");
    await expectRefusal(
      app.auth.removePasskey({ userId: "ada", passkeyId: passkey.id, proof }),
      "last_method"
    );
    expect((await app.auth.getMethods({ userId: "ada" })).passkeys).toHaveLength(1);
  });

  it("R7 keeps a method when both are removed at the same moment", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, secret } = await app.auth.startAddAuthenticator({
      userId: "ada",
      proof: await app.proveWith(passkey, "add_method"),
    });
    await app.auth.finishAddAuthenticator({ userId: "ada", ticket, code: codeFrom(secret) });
    const [one, two] = await Promise.all([
      app.proveWith(passkey, "remove_method"),
      app.proveWith(passkey, "remove_method"),
    ]);
    await Promise.allSettled([
      app.auth.removePasskey({ userId: "ada", passkeyId: passkey.id, proof: one }),
      app.auth.removeAuthenticator({ userId: "ada", proof: two }),
    ]);
    const { passkeys, authenticator } = await app.auth.getMethods({ userId: "ada" });
    expect(passkeys.length + (authenticator ? 1 : 0)).toBeGreaterThan(0);
  });

  it("R7 refuses to remove another user's passkey", async () => {
    const { passkey } = await app.setUpPasskey();
    const bob = await app.setUpPasskey("bob");
    const proof = await app.proveWith(passkey, "remove_method");
    await expectRefusal(
      app.auth.removePasskey({ userId: "ada", passkeyId: bob.passkey.id, proof }),
      "method_not_found"
    );
  });
});

describe("R8 renewed recovery codes", () => {
  it("R8 stops all earlier codes", async () => {
    const { passkey, recoveryCodes } = await app.setUpPasskey();
    const proof = await app.proveWith(passkey, "renew_recovery_codes");
    const renewed = await app.auth.renewRecoveryCodes({ userId: "ada", proof });
    const signIn = async (recoveryCode = "") => {
      const { ticket } = await app.enterPassword();
      return app.auth.signInWithRecoveryCode({ ticket, recoveryCode });
    };
    await expectRefusal(signIn(recoveryCodes[1]), "wrong_code");
    expect((await signIn(renewed[1])).recoveryCodesLeft).toBe(7);
  });
});

describe("R9 a password without a method", () => {
  it("R9 allows only setting up a method", async () => {
    const step = await app.enterPassword();
    expect(step.status).toBe("setup_required");
    expect(step).not.toHaveProperty("userId");
    const { ticket } = step;
    await expectRefusal(app.auth.signInWithCode({ ticket, code: "123456" }), "invalid_ticket");
    await expectRefusal(
      app.auth.signInWithRecoveryCode({ ticket, recoveryCode: "ABCD" }),
      "invalid_ticket"
    );
  });

  it("R9 signs the user in once a method is set up", async () => {
    const { passkey, recoveryCodes } = await app.setUpPasskey();
    expect(recoveryCodes).toHaveLength(8);
    expect((await app.signInWith(passkey)).userId).toBe("ada");
  });

  it("R9 lets the user choose another method after cancelling", async () => {
    const { ticket } = await app.enterPassword();
    await app.auth.startFirstPasskey({ ticket, origin: ORIGIN });
    const prompt = await app.auth.startFirstAuthenticator({ ticket });
    const result = await app.auth.finishFirstAuthenticator({
      ticket: prompt.ticket,
      code: codeFrom(prompt.secret),
    });
    expect(result.userId).toBe("ada");
  });
});
