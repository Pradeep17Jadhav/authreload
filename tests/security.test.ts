import { createCipheriv, randomBytes } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { codeAt, stepAt } from "../src/crypto/totp.js";
import { AuthError, createAuthReload, type AuthReloadOptions } from "../src/index.js";
import {
  codeFrom,
  createApp,
  expectRefusal,
  KEY,
  LOCAL_ORIGIN,
  NEW_PASSWORD,
  ORIGIN,
  PASSWORD,
  wrongCode,
  type App,
} from "./support/app.js";
import { SoftwarePasskey } from "./support/software-passkey.js";

/** The security requirements of docs/v1-goals.md. */

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

let app: App;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-01-01T12:00:00Z") });
  app = createApp();
  return () => vi.useRealTimers();
});

async function tryCode(code: string) {
  const { ticket } = await app.enterPassword();
  return app.auth.signInWithCode({ ticket, code });
}

async function tryWrongCodes(secret: string, times: number) {
  for (let i = 0; i < times; i++) {
    await expect(tryCode(wrongCode(secret))).rejects.toThrow(AuthError);
  }
}

describe("passkeys", () => {
  it("asks for a discoverable passkey with user verification, and names no passkeys", async () => {
    const { ticket } = await app.enterPassword();
    const { options } = await app.auth.startFirstPasskey({ ticket, origin: ORIGIN });
    expect(options.authenticatorSelection).toMatchObject({
      residentKey: "required",
      userVerification: "required",
    });
    expect(options.user.id).not.toContain(Buffer.from("ada").toString("base64url"));
    const signIn = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    expect(signIn.options).toMatchObject({ rpId: "app.example.com", userVerification: "required" });
    expect(signIn.options.allowCredentials).toBeUndefined();
  });

  it("refuses to save a passkey without user verification", async () => {
    const setup = await app.enterPassword();
    const { ticket, options } = await app.auth.startFirstPasskey({
      ticket: setup.ticket,
      origin: ORIGIN,
    });
    const response = new SoftwarePasskey(ORIGIN).create(options, { isUserVerified: false });
    await expectRefusal(
      app.auth.finishFirstPasskey({ ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );
  });

  it.each(["https://evil.example", "https://app.example.com/", undefined])(
    "refuses the origin %s",
    async (origin) => {
      await expectRefusal(app.auth.startPasskeySignIn({ origin }), "origin_not_allowed");
    }
  );

  it("refuses an answer that was made on another website", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    const response = passkey.answer(options, { origin: "https://evil.example" });
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );
  });

  it("refuses an answer to another challenge, and one that is sent twice", async () => {
    const { passkey } = await app.setUpPasskey();
    const [one, two] = await Promise.all([
      app.auth.startPasskeySignIn({ origin: ORIGIN }),
      app.auth.startPasskeySignIn({ origin: ORIGIN }),
    ]);
    const response = passkey.answer(one.options);
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket: two.ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );
    await app.auth.signInWithPasskey({ ticket: one.ticket, response, origin: ORIGIN });
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket: one.ticket, response, origin: ORIGIN }),
      "invalid_ticket"
    );
  });

  it("refuses a signature by another key", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    const forged = new SoftwarePasskey(ORIGIN).answer(options);
    const response = { ...forged, id: passkey.id, rawId: passkey.id };
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );
  });

  it("refuses a copied passkey whose counter goes back", async () => {
    const { passkey } = await app.setUpPasskey();
    passkey.counter = 5;
    await app.signInWith(passkey);
    passkey.counter = 4;
    await expectRefusal(app.signInWith(passkey), "passkey_refused");
  });

  it.each([undefined, null, {}, { id: { $ne: null } }, { id: "x" }])(
    "refuses the malformed answer %j",
    async (response) => {
      const { ticket } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
      await expectRefusal(
        app.auth.signInWithPasskey({ ticket, response: response as never, origin: ORIGIN }),
        "passkey_refused"
      );
    }
  );

  it("allows 10 passkeys, and keeps the proof when there is no room", async () => {
    const { passkey, recoveryCodes } = await app.setUpPasskey();
    const saved = await app.store.getPasskey(passkey.id);
    if (!saved) throw new Error("The passkey was not saved");
    for (let i = 1; i < 10; i++) await app.store.addPasskey({ ...saved, id: `extra-${String(i)}` });
    const recoveryCode = recoveryCodes[0] ?? "";
    await expectRefusal(
      app.auth.startAddPasskey({
        userId: "ada",
        origin: ORIGIN,
        proof: { type: "recovery_code", password: PASSWORD, recoveryCode },
      }),
      "too_many_passkeys"
    );
    expect(await app.store.listRecoveryCodes("ada")).toHaveLength(8);
  });

  it("does not count a localhost passkey on a public website, but does in development", async () => {
    const local = createApp({ origins: [LOCAL_ORIGIN] });
    for (const { auth, store, enterPassword } of [app, local]) {
      const { ticket } = await enterPassword();
      const prompt = await auth.startFirstPasskey({ ticket, origin: LOCAL_ORIGIN });
      const response = new SoftwarePasskey(LOCAL_ORIGIN).create(prompt.options);
      await auth.finishFirstPasskey({ ticket: prompt.ticket, response, origin: LOCAL_ORIGIN });
      expect(await store.listPasskeys("ada")).toHaveLength(1);
    }
    expect((await app.enterPassword()).status).toBe("setup_required");
    expect((await local.enterPassword()).status).toBe("second_step");
  });
});

describe("authenticator codes", () => {
  it("accepts one step of drift in each direction, and not two", async () => {
    const { secret } = await app.setUpAuthenticator();
    await expectRefusal(tryCode(codeFrom(secret, 2)), "wrong_code");
    vi.advanceTimersByTime(5 * MINUTE);
    await expectRefusal(tryCode(codeFrom(secret, -2)), "wrong_code");
    await tryCode(codeFrom(secret, -1));
    await tryCode(codeFrom(secret, 1));
  });

  it("accepts a code once, also when it is sent many times at the same moment", async () => {
    const { secret } = await app.setUpAuthenticator();
    const code = codeFrom(secret);
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => tryCode(code)));
    expect(results.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
    await expectRefusal(tryCode(code), "wrong_code");
  });

  it("does not accept the code that confirmed the app again", async () => {
    const { ticket } = await app.enterPassword();
    const prompt = await app.auth.startFirstAuthenticator({ ticket });
    const code = codeFrom(prompt.secret);
    await app.auth.finishFirstAuthenticator({ ticket: prompt.ticket, code });
    await expectRefusal(tryCode(code), "wrong_code");
  });

  it("replaces the old app only after the new one has shown a right code", async () => {
    const { secret, recoveryCodes } = await app.setUpAuthenticator();
    const recoveryCode = recoveryCodes[0] ?? "";
    const next = await app.auth.startAddAuthenticator({
      userId: "ada",
      proof: { type: "recovery_code", password: PASSWORD, recoveryCode },
    });
    const finish = (code: string) =>
      app.auth.finishAddAuthenticator({ userId: "ada", ticket: next.ticket, code });
    await expectRefusal(finish(wrongCode(next.secret)), "wrong_code");
    await tryCode(codeFrom(secret));
    await finish(codeFrom(next.secret, -1));
    vi.advanceTimersByTime(MINUTE);
    await expectRefusal(tryCode(codeFrom(secret)), "wrong_code");
    await tryCode(codeFrom(next.secret));
  });

  it("saves the secret encrypted and bound to the user", async () => {
    const { secret } = await app.setUpAuthenticator();
    const saved = await app.store.getAuthenticator("ada");
    if (!saved) throw new Error("The authenticator was not saved");
    expect(saved.secret).toMatch(/^ar1\./);
    expect(saved.secret).not.toContain(secret);

    await app.setUpAuthenticator("bob");
    await app.store.saveAuthenticator("bob", saved);
    const { ticket } = await app.enterPassword("bob");
    await expectRefusal(
      app.auth.signInWithCode({ ticket, code: codeFrom(secret) }),
      "authenticator_unreadable"
    );
  });

  it("reads a secret from before the move, and saves it in the new format", async () => {
    const key = randomBytes(32);
    const secret = randomBytes(20);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const old = Buffer.concat([cipher.update(secret), cipher.final()]).toString("base64");
    const seen: string[] = [];
    app = createApp({
      readLegacySecret: (sealed, userId) => {
        seen.push(`${userId}:${sealed}`);
        return secret;
      },
    });
    await app.store.saveAuthenticator("ada", { secret: old, lastStep: 0, createdAt: new Date() });

    await expectRefusal(tryCode("000000"), "wrong_code");
    expect((await app.store.getAuthenticator("ada"))?.secret).toBe(old);
    await tryCode(codeAt(secret, stepAt(Date.now())));
    expect((await app.store.getAuthenticator("ada"))?.secret).toMatch(/^ar1\./);
    await tryCode(codeAt(secret, stepAt(Date.now()) + 1));
    expect(seen).toEqual([`ada:${old}`, `ada:${old}`]);
  });
});

describe("limits", () => {
  it("locks codes for 15 minutes after 10 wrong ones, then for twice as long", async () => {
    const { secret } = await app.setUpAuthenticator();
    await tryWrongCodes(secret, 9);
    await expect(tryCode(wrongCode(secret))).rejects.toMatchObject({
      code: "codes_locked",
      retryAt: new Date(Date.now() + 15 * MINUTE),
    });
    await expectRefusal(tryCode(codeFrom(secret)), "codes_locked");

    vi.advanceTimersByTime(15 * MINUTE);
    await tryWrongCodes(secret, 9);
    await expect(tryCode(wrongCode(secret))).rejects.toMatchObject({
      retryAt: new Date(Date.now() + 30 * MINUTE),
    });
    vi.advanceTimersByTime(30 * MINUTE);
    await tryCode(codeFrom(secret));
    await tryWrongCodes(secret, 9);
    vi.advanceTimersByTime(MINUTE);
    await tryCode(codeFrom(secret));
  });

  it("never locks for more than a day", async () => {
    const { secret } = await app.setUpAuthenticator();
    await app.store.saveTries("codes:ada", 0, { count: 100_009, lockedUntil: null });
    await expect(tryCode(wrongCode(secret))).rejects.toMatchObject({
      retryAt: new Date(Date.now() + 24 * HOUR),
    });
  });

  it("gives no more guesses to requests at the same moment", async () => {
    const { secret } = await app.setUpAuthenticator();
    const { ticket } = await app.enterPassword();
    const code = wrongCode(secret);
    const results = await Promise.allSettled(
      Array.from({ length: 40 }, () => app.auth.signInWithCode({ ticket, code }))
    );
    const looked = results.filter(
      (result) => result.status === "rejected" && (result.reason as AuthError).code === "wrong_code"
    );
    expect(looked.length).toBeLessThan(10);
    expect((await app.store.getTries("codes:ada"))?.count).toBeLessThanOrEqual(10);
  });

  it("counts wrong passwords of a signed-in user as well", async () => {
    const proof = { type: "password", password: "wrong" } as const;
    const attempt = () => app.auth.startAddAuthenticator({ userId: "ada", proof });
    for (let i = 0; i < 9; i++) await expectRefusal(attempt(), "wrong_password");
    await expectRefusal(attempt(), "codes_locked");
  });

  it("never locks a passkey", async () => {
    const { passkey } = await app.setUpPasskey();
    await app.store.saveTries("codes:ada", 0, {
      count: 10,
      lockedUntil: new Date(Date.now() + HOUR),
    });
    expect((await app.signInWith(passkey)).userId).toBe("ada");
  });

  it("counts a forgotten password apart, and locks it for an hour after 5 tries", async () => {
    const { secret, recoveryCodes } = await app.setUpAuthenticator();
    const reset = (code: string, recoveryCode = recoveryCodes[0] ?? "") =>
      app.auth.resetPasswordWithCodes({
        identifier: "ada@example.com",
        code,
        recoveryCode,
        newPassword: NEW_PASSWORD,
      });
    for (let i = 0; i < 5; i++) await expectRefusal(reset(wrongCode(secret)), "reset_refused");
    await expectRefusal(reset(codeFrom(secret)), "reset_refused");
    await tryCode(codeFrom(secret));
    vi.advanceTimersByTime(HOUR);
    await reset(codeFrom(secret));
  });
});

describe("tickets", () => {
  it("expire after 5 minutes, and after 10 for setting up", async () => {
    const setup = await app.enterPassword();
    vi.advanceTimersByTime(9 * MINUTE);
    await app.auth.startFirstPasskey({ ticket: setup.ticket, origin: ORIGIN });
    vi.advanceTimersByTime(MINUTE);
    await expectRefusal(
      app.auth.startFirstPasskey({ ticket: setup.ticket, origin: ORIGIN }),
      "invalid_ticket"
    );

    const { secret } = await app.setUpAuthenticator();
    const { ticket } = await app.enterPassword();
    vi.advanceTimersByTime(5 * MINUTE);
    await expectRefusal(
      app.auth.signInWithCode({ ticket, code: codeFrom(secret) }),
      "invalid_ticket"
    );
  });

  it("are saved only as a hash", async () => {
    const addChallenge = vi.spyOn(app.store, "addChallenge");
    const { ticket } = await app.enterPassword();
    expect(JSON.stringify(addChallenge.mock.calls)).not.toContain(ticket);
  });

  it("work for one purpose only", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    const response = passkey.answer(options);
    await expectRefusal(
      app.auth.resetPasswordWithPasskey({
        ticket,
        response,
        origin: ORIGIN,
        newPassword: NEW_PASSWORD,
      }),
      "invalid_ticket"
    );
  });

  it("sign in once, also with two different right codes", async () => {
    const { secret } = await app.setUpAuthenticator();
    const { ticket } = await app.enterPassword();
    await app.auth.signInWithCode({ ticket, code: codeFrom(secret) });
    await expectRefusal(
      app.auth.signInWithCode({ ticket, code: codeFrom(secret, 1) }),
      "invalid_ticket"
    );
  });

  it("prove nothing for another user, even with that user's own passkey", async () => {
    const ada = await app.setUpPasskey();
    const bob = await app.setUpPasskey("bob");
    const action = "renew_recovery_codes";
    const { ticket, options } = await app.auth.startPasskeyProof({
      userId: "ada",
      action,
      origin: ORIGIN,
    });
    const response = bob.passkey.answer(options);
    const proof = { type: "passkey", ticket, response, origin: ORIGIN } as const;
    await expectRefusal(app.auth.renewRecoveryCodes({ userId: "bob", proof }), "invalid_ticket");
    const adas = await app.proveWith(ada.passkey, action);
    await expectRefusal(
      app.auth.renewRecoveryCodes({ userId: "bob", proof: adas }),
      "invalid_ticket"
    );
  });

  it("belong to one user", async () => {
    const proof = { type: "password", password: PASSWORD } as const;
    const { ticket, secret } = await app.auth.startAddAuthenticator({ userId: "ada", proof });
    await expectRefusal(
      app.auth.finishAddAuthenticator({ userId: "bob", ticket, code: codeFrom(secret) }),
      "invalid_ticket"
    );
  });
});

describe("what a stranger can learn", () => {
  it("checks a password also for an unknown account", async () => {
    const verify = vi.fn(() => Promise.resolve(false));
    app = createApp({ passwords: { hash: (text) => Promise.resolve(`hash:${text}`), verify } });
    const refusals = await Promise.all(
      ["ada@example.com", "nobody@example.com"].map((identifier) =>
        app.auth
          .signInWithPassword({ identifier, password: "wrong" })
          .catch((error: unknown) => error)
      )
    );
    expect(refusals[0]).toEqual(refusals[1]);
    expect(verify).toHaveBeenCalledTimes(2);
  });

  it("refuses an account without a password, even if the check says yes", async () => {
    app = createApp({
      passwords: { hash: () => Promise.resolve("hash"), verify: () => Promise.resolve(true) },
    });
    app.store.addAccount({ userId: "eve", label: "eve@example.com", passwordHash: null });
    for (const identifier of ["eve@example.com", "nobody@example.com"]) {
      await expectRefusal(
        app.auth.signInWithPassword({ identifier, password: "any" }),
        "wrong_credentials"
      );
    }
  });

  it("does not say why a password was not replaced, not even in `cause`", async () => {
    await app.setUpAuthenticator();
    const error: unknown = await app.auth
      .resetPasswordWithCodes({
        identifier: "ada@example.com",
        code: "abcdef",
        recoveryCode: "x",
        newPassword: NEW_PASSWORD,
      })
      .catch((reason: unknown) => reason);
    expect(error).toMatchObject({ code: "reset_refused", retryAt: null });
    expect(error).not.toHaveProperty("cause");
  });
});

describe("accounts and input", () => {
  it("refuses an object where text is expected", async () => {
    const password = { $ne: null } as unknown as string;
    await expectRefusal(
      app.auth.signInWithPassword({ identifier: "ada@example.com", password }),
      "invalid_input"
    );
    const userId = { $ne: null } as unknown as string;
    await expectRefusal(app.auth.getMethods({ userId }), "invalid_input");
  });

  it("refuses the passkey of an account that may not sign in anymore", async () => {
    const { passkey } = await app.setUpPasskey();
    vi.spyOn(app.store, "getAccount").mockResolvedValue(null);
    await expectRefusal(app.signInWith(passkey), "passkey_refused");
  });

  it("passes on an error of the database, instead of signing in or hiding it", async () => {
    const { secret } = await app.setUpAuthenticator();
    vi.spyOn(app.store, "takeAuthenticatorStep").mockRejectedValue(new Error("database is down"));
    await expect(tryCode(codeFrom(secret))).rejects.toThrow("database is down");
  });

  it("says when a signed-in user does not have the method they try to use", async () => {
    const { passkey } = await app.setUpPasskey();
    await expectRefusal(tryCode("123456"), "method_not_found");
    await app.auth.clearMethods({ userId: "ada" });
    await expectRefusal(app.proveWith(passkey, "add_method"), "method_not_found");
    const userId = "nobody";
    await expectRefusal(app.auth.getMethods({ userId }), "account_not_found");
    await expectRefusal(app.proveWith(passkey, "other" as "add_method"), "invalid_input");
  });

  it("recovers when hashing failed once", async () => {
    const hash = vi.fn(() => Promise.resolve("hash"));
    hash.mockRejectedValueOnce(new Error("out of memory"));
    app = createApp({ passwords: { hash, verify: () => Promise.resolve(false) } });
    await expect(app.enterPassword()).rejects.toThrow("out of memory");
    await expectRefusal(app.enterPassword(), "wrong_credentials");
  });

  it("refuses a passkey that is saved already, and a name that is too long", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket } = await app.enterPassword("bob");
    const finish = async (name: string) => {
      const prompt = await app.auth.startFirstPasskey({ ticket, origin: ORIGIN });
      const response = passkey.create(prompt.options);
      return app.auth.finishFirstPasskey({ ...prompt, response, origin: ORIGIN, name });
    };
    await expectRefusal(finish("x".repeat(101)), "invalid_input");
    await expectRefusal(finish("Phone"), "passkey_exists");
  });

  it("lists the methods without anything secret", async () => {
    await app.setUpPasskey();
    const methods = await app.auth.getMethods({ userId: "ada" });
    expect(methods).toMatchObject({
      passkeys: [{ name: "Phone", counts: true, rpId: "app.example.com" }],
      authenticator: null,
      recoveryCodesLeft: 8,
    });
    expect(methods.passkeys[0]).not.toHaveProperty("publicKey");
  });

  it("clears all methods for an owner, after which the password sets up a new one", async () => {
    const { passkey } = await app.setUpPasskey();
    await app.auth.clearMethods({ userId: "ada" });
    expect(app.ended).toEqual(["all of ada"]);
    await expectRefusal(app.signInWith(passkey), "passkey_refused");
    expect((await app.enterPassword()).status).toBe("setup_required");
    expect(await app.store.listRecoveryCodes("ada")).toEqual([]);
  });
});

describe("settings", () => {
  const create = (options: Partial<AuthReloadOptions>) => () =>
    createAuthReload({
      appName: "Example",
      origins: [ORIGIN],
      encryptionKey: KEY,
      store: app.store,
      passwords: { hash: vi.fn(), verify: vi.fn() },
      sessions: { endAll: vi.fn(), endOthers: vi.fn() },
      ...options,
    });

  it.each([
    { origins: [] },
    { origins: ["app.example.com"] },
    { origins: ["https://app.example.com/"] },
    { origins: ["http://app.example.com"] },
    { origins: ["*"] },
    { encryptionKey: "short" },
    { encryptionKey: "k".repeat(64) },
    { encryptionKey: "changeme".slice(0, 5).repeat(8) },
    { previousEncryptionKeys: ["short"] },
    { previousEncryptionKeys: "x".repeat(32) as unknown as string[] },
    { encryptionKey: undefined as unknown as string },
    { appName: "" },
  ])("refuses %j", (options) => {
    expect(create(options)).toThrow(TypeError);
  });

  it("does not repeat a short key in the error", () => {
    expect(create({ encryptionKey: "hunter2" })).toThrow(/^(?!.*hunter2)/);
  });
});
