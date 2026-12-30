import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoCBOR } from "@simplewebauthn/server/helpers";

const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;
const HAS_CREDENTIAL = 0x40;

const sha256 = (data: string | Uint8Array): Buffer => createHash("sha256").update(data).digest();
const base64url = (data: Uint8Array): string => Buffer.from(data).toString("base64url");

interface Behavior {
  /** What the browser reports as the website. */
  origin?: string;
  /** Whether the person showed a fingerprint, face or PIN. */
  isUserVerified?: boolean;
  /** Whether the website was shown inside a page of another website. */
  isFramed?: boolean;
}

/** An authenticator that makes real, signed WebAuthn answers, as a phone or a password manager does. */
export class SoftwarePasskey {
  readonly id = base64url(randomBytes(16));
  counter = 0;
  readonly #keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  readonly #origin: string;

  constructor(origin: string) {
    this.#origin = origin;
  }

  create(
    options: PublicKeyCredentialCreationOptionsJSON,
    behavior: Behavior = {}
  ): RegistrationResponseJSON {
    const jwk = this.#keys.publicKey.export({ format: "jwk" });
    const publicKey = isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, new Uint8Array(Buffer.from(jwk.x ?? "", "base64url"))],
        [-3, new Uint8Array(Buffer.from(jwk.y ?? "", "base64url"))],
      ])
    );
    const id = Buffer.from(this.id, "base64url");
    const length = Buffer.alloc(2);
    length.writeUInt16BE(id.length);
    const authData = Buffer.concat([
      this.#authData(options.rp.id ?? "", HAS_CREDENTIAL, behavior),
      Buffer.alloc(16),
      length,
      id,
      publicKey,
    ]);
    const attestation = isoCBOR.encode(
      new Map<string, unknown>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", new Uint8Array(authData)],
      ]) as Parameters<typeof isoCBOR.encode>[0]
    );
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: this.#clientData("webauthn.create", options.challenge, behavior),
        attestationObject: base64url(attestation),
        transports: ["internal"],
      },
    };
  }

  answer(
    options: PublicKeyCredentialRequestOptionsJSON,
    behavior: Behavior = {}
  ): AuthenticationResponseJSON {
    const clientDataJSON = this.#clientData("webauthn.get", options.challenge, behavior);
    const authData = this.#authData(options.rpId ?? "", 0, behavior);
    const signed = Buffer.concat([authData, sha256(Buffer.from(clientDataJSON, "base64url"))]);
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON,
        authenticatorData: base64url(authData),
        signature: base64url(sign("sha256", signed, this.#keys.privateKey)),
      },
    };
  }

  #authData(rpId: string, flags: number, { isUserVerified = true }: Behavior): Buffer {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const allFlags = flags | USER_PRESENT | (isUserVerified ? USER_VERIFIED : 0);
    return Buffer.concat([sha256(rpId), Buffer.from([allFlags]), counter]);
  }

  #clientData(type: string, challenge: string, behavior: Behavior): string {
    const { origin = this.#origin, isFramed = false } = behavior;
    const data = JSON.stringify({ type, challenge, origin, crossOrigin: isFramed });
    return base64url(Buffer.from(data));
  }
}
