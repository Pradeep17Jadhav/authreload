import { randomBytes } from "node:crypto";
import { setTimeout as wait } from "node:timers/promises";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { codeAt, stepAt } from "../src/crypto/totp.js";
import { createAuthReload, type AuthStore } from "../src/index.js";
import {
  codeFrom,
  createApp,
  expectRefusal,
  KEY,
  LOCAL_ORIGIN,
  NEW_PASSWORD,
  ORIGIN,
  PASSWORD,
  type App,
} from "./support/app.js";
import { SoftwarePasskey } from "./support/software-passkey.js";

/** The security requirements of docs/v1-goals.md for requests that overlap, and for wrong setups. */

const HOUR = 3_600_000;

let app: App;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-01-01T12:00:00Z") });
  app = createApp();
  return () => vi.useRealTimers();
});

const succeeded = (results: PromiseSettledResult<unknown>[]): number =>
  results.filter(({ status }) => status === "fulfilled").length;

/** Reads take a moment, as in a real database, so that requests really overlap. */
function slowDown(store: AuthStore) {
  const original = { ...store };
  vi.spyOn(store, "listPasskeys").mockImplementation(async (userId) => {
    const passkeys = await original.listPasskeys(userId);
    await wait(20);
    return passkeys;
  });
  vi.spyOn(store, "getAuthenticator").mockImplementation(async (userId) => {
    const authenticator = await original.getAuthenticator(userId);
    await wait(20);
    return authenticator;
  });
}

/** Starts adding a passkey to ada, and resolves with the function that finishes it. */
async function startPasskey(proof: Parameters<App["auth"]["startAddPasskey"]>[0]["proof"]) {
  const prompt = await app.auth.startAddPasskey({ userId: "ada", origin: ORIGIN, proof });
  const response = new SoftwarePasskey(ORIGIN).create(prompt.options);
  return () =>
    app.auth.finishAddPasskey({ userId: "ada", ticket: prompt.ticket, response, origin: ORIGIN });
}

describe("requests that overlap", () => {
  it("R6 saves only one of two first methods", async () => {
    const { ticket } = await app.enterPassword();
    const answers = await Promise.all(
      [1, 2].map(async () => {
        const prompt = await app.auth.startFirstPasskey({ ticket, origin: ORIGIN });
        const response = new SoftwarePasskey(ORIGIN).create(prompt.options);
        return { ticket: prompt.ticket, response, origin: ORIGIN };
      })
    );
    slowDown(app.store);
    const results = await Promise.allSettled(
      answers.map((answer) => app.auth.finishFirstPasskey(answer))
    );
    expect(succeeded(results)).toBe(1);
    expect(await app.store.listPasskeys("ada")).toHaveLength(1);
  });

  it("R7 removes exactly one of the last two methods", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, secret } = await app.auth.startAddAuthenticator({
      userId: "ada",
      proof: await app.proveWith(passkey, "add_method"),
    });
    await app.auth.finishAddAuthenticator({ userId: "ada", ticket, code: codeFrom(secret) });
    const one = await app.proveWith(passkey, "remove_method");
    const two = await app.proveWith(passkey, "remove_method");
    slowDown(app.store);
    const results = await Promise.allSettled([
      app.auth.removePasskey({ userId: "ada", passkeyId: passkey.id, proof: one }),
      app.auth.removeAuthenticator({ userId: "ada", proof: two }),
    ]);
    expect(succeeded(results)).toBe(1);
    const { passkeys, authenticator } = await app.auth.getMethods({ userId: "ada" });
    expect(passkeys.length + (authenticator ? 1 : 0)).toBe(1);
  });

  it("never saves more than 10 passkeys", async () => {
    const { passkey } = await app.setUpPasskey();
    const saved = await app.store.getPasskey(passkey.id);
    if (!saved) throw new Error("The passkey was not saved");
    for (let i = 1; i < 9; i++) await app.store.addPasskey({ ...saved, id: `extra-${String(i)}` });
    const one = await startPasskey(await app.proveWith(passkey, "add_method"));
    const two = await startPasskey(await app.proveWith(passkey, "add_method"));
    slowDown(app.store);
    expect(succeeded(await Promise.allSettled([one(), two()]))).toBe(1);
    expect(await app.store.listPasskeys("ada")).toHaveLength(10);
  });

  it("refuses a password that was replaced while it was checked", async () => {
    await app.setUpAuthenticator();
    const original = { ...app.store };
    vi.spyOn(app.store, "addChallenge").mockImplementationOnce(async (challenge) => {
      await app.store.savePasswordHash("ada", `hash:${NEW_PASSWORD}`);
      await app.store.removeChallenges("ada");
      await original.addChallenge(challenge);
    });
    const takeChallenge = vi.spyOn(app.store, "takeChallenge");
    await expectRefusal(app.enterPassword(), "wrong_credentials");
    expect(takeChallenge).toHaveBeenCalledOnce();
  });

  it("does not bring back an old authenticator app while it changes the format", async () => {
    const secret = randomBytes(20);
    app = createApp({ readLegacySecret: () => secret });
    await app.store.saveAuthenticator("ada", { secret: "old", lastStep: 0, createdAt: new Date() });
    const code = (steps: number) => codeAt(secret, stepAt(Date.now()) + steps);
    // Proven with a recovery code, so that the old format is still there.
    const takeRecoveryCode = vi.spyOn(app.store, "takeRecoveryCode").mockResolvedValueOnce(true);
    const next = await app.auth.startAddAuthenticator({
      userId: "ada",
      proof: { type: "recovery_code", password: PASSWORD, recoveryCode: "A" },
    });
    takeRecoveryCode.mockRestore();

    const original = { ...app.store };
    let finished: Promise<unknown> = Promise.resolve();
    vi.spyOn(app.store, "takeAuthenticatorStep").mockImplementationOnce(async (userId, step) => {
      const isTaken = await original.takeAuthenticatorStep(userId, step);
      finished = app.auth.finishAddAuthenticator({
        userId: "ada",
        ticket: next.ticket,
        code: codeFrom(next.secret, -1),
      });
      await wait(10);
      return isTaken;
    });
    const { ticket } = await app.enterPassword();
    await app.auth.signInWithCode({ ticket, code: code(0) });
    await finished;

    const again = await app.enterPassword();
    await app.auth.signInWithCode({ ticket: again.ticket, code: codeFrom(next.secret, 0) });
  });

  it("waits for another change, and takes over when that one never ended", async () => {
    const { passkey } = await app.setUpPasskey();
    const lockedUntil = new Date(Date.now() + 10_000);
    await app.store.saveTries("change:ada", 0, { count: 1, lockedUntil });
    const proof = await app.proveWith(passkey, "renew_recovery_codes");
    let isDone = false;
    const renewed = app.auth.renewRecoveryCodes({ userId: "ada", proof }).then((codes) => {
      isDone = true;
      return codes;
    });
    await wait(120);
    expect(isDone).toBe(false);
    vi.advanceTimersByTime(10_001);
    expect(await renewed).toHaveLength(8);
    expect(await app.store.getTries("change:ada")).toBeNull();
  });

  it("gives up in the end when other changes never stop", async () => {
    await app.setUpPasskey();
    const lockedUntil = new Date(Date.now() + HOUR);
    await app.store.saveTries("change:ada", 0, { count: 1, lockedUntil });
    vi.useRealTimers();
    vi.useFakeTimers({ toFake: ["Date", "setTimeout"], now: new Date("2026-01-01T12:00:00Z") });
    const refusal = expectRefusal(app.auth.clearMethods({ userId: "ada" }), "codes_locked");
    await vi.advanceTimersByTimeAsync(60_000);
    await refusal;
    expect(await app.store.listPasskeys("ada")).toHaveLength(1);
  });
});

describe("steps that were started with something that is gone", () => {
  it("end when the passkey that approved them is removed", async () => {
    const { passkey } = await app.setUpPasskey();
    const addKept = await startPasskey(await app.proveWith(passkey, "add_method"));
    await addKept();
    const finish = await startPasskey(await app.proveWith(passkey, "add_method"));
    const proof = await app.proveWith(passkey, "remove_method");
    await app.auth.removePasskey({ userId: "ada", passkeyId: passkey.id, proof });
    await expectRefusal(finish(), "invalid_ticket");
    expect(await app.store.listPasskeys("ada")).toHaveLength(1);
  });

  it("end when the authenticator app that approved them is replaced", async () => {
    const { secret } = await app.setUpAuthenticator();
    const code = codeFrom(secret);
    const finish = await startPasskey({ type: "code", password: PASSWORD, code });
    const next = await app.auth.startAddAuthenticator({
      userId: "ada",
      proof: { type: "code", password: PASSWORD, code: codeFrom(secret, 1) },
    });
    await app.auth.finishAddAuthenticator({
      userId: "ada",
      ticket: next.ticket,
      code: codeFrom(next.secret),
    });
    await expectRefusal(finish(), "invalid_ticket");
  });

  it.each(["removed", "renewed"])(
    "do not start when what approved them is %s at that moment",
    async (change) => {
      const { passkey, recoveryCodes } = await app.setUpPasskey();
      await (
        await startPasskey(await app.proveWith(passkey, "add_method"))
      )();
      const recoveryCode = recoveryCodes[0] ?? "";
      const [adding, changing] =
        change === "removed"
          ? [await app.proveWith(passkey, "add_method"), "remove_method" as const]
          : [
              { type: "recovery_code", password: PASSWORD, recoveryCode } as const,
              "renew_recovery_codes" as const,
            ];
      const proof = await app.proveWith(passkey, changing);
      const original = { ...app.store };
      let ticketId = "";
      vi.spyOn(app.store, "addChallenge").mockImplementationOnce(async (challenge) => {
        await (change === "removed"
          ? app.auth.removePasskey({ userId: "ada", passkeyId: passkey.id, proof })
          : app.auth.renewRecoveryCodes({ userId: "ada", proof }));
        ticketId = challenge.id;
        await original.addChallenge(challenge);
      });
      await expectRefusal(startPasskey(adding), "invalid_ticket");
      expect(await app.store.getChallenge(ticketId)).toBeNull();
    }
  );

  it("end when the recovery codes are renewed", async () => {
    const { passkey, recoveryCodes } = await app.setUpPasskey();
    const recoveryCode = recoveryCodes[0] ?? "";
    const finish = await startPasskey({ type: "recovery_code", password: PASSWORD, recoveryCode });
    const proof = await app.proveWith(passkey, "renew_recovery_codes");
    await app.auth.renewRecoveryCodes({ userId: "ada", proof });
    await expectRefusal(finish(), "invalid_ticket");
  });
});

describe("sessions", () => {
  const broken = () => Promise.reject(new Error("database is down"));

  it("end also when the step before that fails", async () => {
    const { passkey } = await app.setUpPasskey();
    const proof = await app.proveWith(passkey, "change_password");
    vi.spyOn(app.store, "removeChallenges").mockImplementationOnce(broken);
    const change = { userId: "ada", sessionId: "s1", newPassword: NEW_PASSWORD, proof };
    await expect(app.auth.changePassword(change)).rejects.toThrow("database is down");
    expect(app.ended).toEqual(["all of ada except s1"]);
  });

  it("end after the methods are cleared, so that no sign-in slips in between", async () => {
    const left: number[] = [];
    const endAll = async () => {
      left.push((await app.store.listPasskeys("ada")).length);
    };
    app = createApp({ sessions: { endAll, endOthers: vi.fn() } });
    await app.setUpPasskey();
    await app.auth.clearMethods({ userId: "ada" });
    vi.spyOn(app.store, "removeChallenges").mockImplementationOnce(broken);
    await expect(app.auth.clearMethods({ userId: "ada" })).rejects.toThrow("database is down");
    expect(left).toEqual([0, 0]);
  });
});

describe("passkey answers", () => {
  it("are refused from a page inside another website", async () => {
    const { passkey } = await app.setUpPasskey();
    const { ticket, options } = await app.auth.startPasskeySignIn({ origin: ORIGIN });
    const response = passkey.answer(options, { isFramed: true });
    await expectRefusal(
      app.auth.signInWithPasskey({ ticket, response, origin: ORIGIN }),
      "passkey_refused"
    );

    const setup = await app.enterPassword("bob");
    const prompt = await app.auth.startFirstPasskey({ ticket: setup.ticket, origin: ORIGIN });
    const created = new SoftwarePasskey(ORIGIN).create(prompt.options, { isFramed: true });
    await expectRefusal(
      app.auth.finishFirstPasskey({ ticket: prompt.ticket, response: created, origin: ORIGIN }),
      "passkey_refused"
    );
  });

  it.each([
    [
      ["internal", { $gt: "" }, "x".repeat(10_000), "hybrid"],
      ["hybrid", "internal"],
    ],
    [{ $gt: "" }, []],
  ])("save only the known transports of %j", async (transports, expected) => {
    const setup = await app.enterPassword();
    const prompt = await app.auth.startFirstPasskey({ ticket: setup.ticket, origin: ORIGIN });
    const response = new SoftwarePasskey(ORIGIN).create(prompt.options);
    response.response.transports = transports as never;
    await app.auth.finishFirstPasskey({ ticket: prompt.ticket, response, origin: ORIGIN });
    expect((await app.store.listPasskeys("ada"))[0]?.transports).toEqual(expected);
  });
});

describe("a wrong setup", () => {
  it("still counts the passkeys of a public website when only localhost is set", async () => {
    await app.setUpPasskey();
    const wrong = createApp({ origins: [LOCAL_ORIGIN], store: app.store });
    expect((await wrong.enterPassword()).status).toBe("second_step");
  });

  it("refuses a password check that answers with anything but true", async () => {
    const verify = () => Promise.resolve({ isRight: false } as unknown as boolean);
    app = createApp({ passwords: { hash: () => Promise.resolve("hash"), verify } });
    await expectRefusal(app.enterPassword(), "wrong_credentials");
    const proof = { type: "password", password: PASSWORD } as const;
    await expectRefusal(app.auth.startAddAuthenticator({ userId: "ada", proof }), "wrong_password");
  });

  it("refuses a store that answers with a database result instead of true", async () => {
    const { secret } = await app.setUpAuthenticator();
    const result = { modifiedCount: 0 } as unknown as boolean;
    vi.spyOn(app.store, "takeRecoveryCode").mockResolvedValue(result);
    vi.spyOn(app.store, "takeAuthenticatorStep").mockResolvedValue(result);
    const { ticket } = await app.enterPassword();
    await expectRefusal(
      app.auth.signInWithRecoveryCode({ ticket, recoveryCode: "ABCD" }),
      "wrong_code"
    );
    await expectRefusal(app.auth.signInWithCode({ ticket, code: codeFrom(secret) }), "wrong_code");
  });

  it.each([new Uint8Array(), new Uint8Array(9), "GEZDGNBVGY3TQOJQ", undefined])(
    "refuses the old authenticator secret %j, whose codes anybody could work out",
    async (secret) => {
      app = createApp({ readLegacySecret: () => secret as Uint8Array });
      const old = { secret: "old", lastStep: 0, createdAt: new Date() };
      await app.store.saveAuthenticator("ada", old);
      const { ticket } = await app.enterPassword();
      const bytes = secret instanceof Uint8Array ? secret : new Uint8Array();
      const code = codeAt(bytes, stepAt(Date.now()));
      await expectRefusal(app.auth.signInWithCode({ ticket, code }), "authenticator_unreadable");
    }
  );

  const create = (options: Record<string, unknown>) => () =>
    createAuthReload({
      appName: "Example",
      origins: [ORIGIN],
      encryptionKey: KEY,
      store: app.store,
      passwords: { hash: vi.fn(), verify: vi.fn() },
      sessions: { endAll: vi.fn(), endOthers: vi.fn() },
      ...options,
    });

  it("is refused at the start when a function is missing", () => {
    const store: Partial<AuthStore> = { ...app.store };
    delete store.takeChallenge;
    expect(create({})).not.toThrow();
    expect(create({ store })).toThrow("`store.takeChallenge`");
    expect(create({ store: undefined })).toThrow(TypeError);
    expect(create({ passwords: { hash: vi.fn() } })).toThrow("`passwords.verify`");
    expect(create({ sessions: { endAll: vi.fn() } })).toThrow("`sessions.endOthers`");
    expect(create({ origins: ORIGIN })).toThrow("`origins`");
  });
});

describe("input", () => {
  it("refuses text with a NUL character, where some password hashes stop reading", async () => {
    await expectRefusal(
      app.auth.signInWithPassword({ identifier: "ada@example.com", password: "a\0b" }),
      "invalid_input"
    );
  });

  it("takes as long to refuse a reset for an unknown account as for a known one", async () => {
    await app.setUpAuthenticator();
    for (const identifier of ["nobody@example.com", "ada@example.com"]) {
      const start = performance.now();
      await expectRefusal(
        app.auth.resetPasswordWithCodes({
          identifier,
          code: "abcdef",
          recoveryCode: "x",
          newPassword: NEW_PASSWORD,
        }),
        "reset_refused"
      );
      expect(performance.now() - start).toBeGreaterThan(200);
    }
  });
});

describe("replacing the encryption key", () => {
  const NEW_KEY = "another-key-9876543210-zyxwvutsrq";

  it("reads secrets of an earlier key, and saves them with the new one", async () => {
    const { secret } = await app.setUpAuthenticator();
    const before = await app.store.getAuthenticator("ada");
    const signIn = async (options: {
      encryptionKey: string;
      previousEncryptionKeys?: string[];
    }) => {
      vi.advanceTimersByTime(30_000);
      const { auth } = createApp({ ...options, store: app.store });
      const step = await auth.signInWithPassword({
        identifier: "ada@example.com",
        password: PASSWORD,
      });
      return auth.signInWithCode({ ticket: step.ticket, code: codeFrom(secret) });
    };
    await expectRefusal(signIn({ encryptionKey: NEW_KEY }), "authenticator_unreadable");
    await signIn({ encryptionKey: NEW_KEY, previousEncryptionKeys: [KEY] });
    const after = await app.store.getAuthenticator("ada");
    expect(after?.secret).not.toBe(before?.secret);
    expect(after?.createdAt).toEqual(before?.createdAt);
    await signIn({ encryptionKey: NEW_KEY });
    await expectRefusal(signIn({ encryptionKey: KEY }), "authenticator_unreadable");
  });
});
