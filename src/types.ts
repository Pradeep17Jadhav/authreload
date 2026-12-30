import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { StoredPasskey } from "./store.js";

/** A started step. Send the ticket to the browser, and pass it back with the user's answer. */
export interface Ticket {
  /** Secret and short-lived. Keep it out of URLs and logs. */
  ticket: string;
  expiresAt: Date;
}

/** Names the website that is asking. */
export interface OriginInput {
  /** The request's `Origin` header. It must be one of `origins`. */
  origin: string | undefined;
}

/** Asks the browser to use a passkey. */
export interface PasskeyPrompt extends Ticket {
  /** For `startAuthentication({ optionsJSON: options })` of `@simplewebauthn/browser`. */
  options: PublicKeyCredentialRequestOptionsJSON;
}

/** Asks the browser to create a passkey. */
export interface PasskeyCreationPrompt extends Ticket {
  /** For `startRegistration({ optionsJSON: options })` of `@simplewebauthn/browser`. */
  options: PublicKeyCredentialCreationOptionsJSON;
}

/** The browser's answer to a {@link PasskeyPrompt}. */
export interface PasskeyAnswer extends OriginInput {
  ticket: string;
  /** What `startAuthentication` of `@simplewebauthn/browser` resolved with. */
  response: AuthenticationResponseJSON;
}

/** The browser's answer to a {@link PasskeyCreationPrompt}. */
export interface NewPasskeyAnswer extends OriginInput {
  ticket: string;
  /** What `startRegistration` of `@simplewebauthn/browser` resolved with. */
  response: RegistrationResponseJSON;
  /** What the user calls the passkey, up to 100 characters. Defaults to "Passkey". */
  name?: string | undefined;
}

/** What the user needs to add the account to an authenticator app. */
export interface AuthenticatorPrompt extends Ticket {
  /** Show this as a QR code. Create the image yourself: another service must never see it. */
  uri: string;
  /** The same secret as text, for typing it in. */
  secret: string;
}

/** A code that belongs to a ticket. */
export interface CodeAnswer {
  ticket: string;
  /** The six digits from the authenticator app. Spaces are ignored. */
  code: string;
}

/** The user has proven who they are. Create the session for `userId` now. */
export interface SignedIn {
  userId: string;
  method: "passkey" | "code" | "recovery_code";
  /** At 0, ask the user to create new ones. Without them, a lost phone can lock them out. */
  recoveryCodesLeft: number;
}

/** The password was right, but the user is **not signed in yet**. */
export interface SecondStepRequired extends Ticket {
  status: "second_step";
  /**
   * What the account can go on with: `code` with `signInWithCode`, `recovery_code` with
   * `signInWithRecoveryCode`. With `passkey`, offer to sign in with a passkey instead.
   */
  methods: ("code" | "recovery_code" | "passkey")[];
}

/**
 * The password was right, but the account has no sign-in method yet and the user is **not signed in**.
 * They have to set one up first, with `startFirstPasskey` or `startFirstAuthenticator`.
 */
export interface SetupRequired extends Ticket {
  status: "setup_required";
}

/** What comes after the right password. */
export type PasswordAccepted = SecondStepRequired | SetupRequired;

/** A sign-in method was added. */
export interface MethodAdded {
  userId: string;
  /**
   * New recovery codes when this was the first method, otherwise `null`. Show them now: they are not
   * saved in a readable form and cannot be shown again.
   */
  recoveryCodes: string[] | null;
}

/** The first method was set up, which also signs the user in. Create the session for `userId` now. */
export interface FirstMethodAdded extends MethodAdded {
  /** Show these now: they are not saved in a readable form and cannot be shown again. */
  recoveryCodes: string[];
}

/** What a passkey proof can be used for. */
export type ProofAction =
  "change_password" | "add_method" | "remove_method" | "renew_recovery_codes";

/** Proof by passkey. Get the prompt from `startPasskeyProof` with the matching `action`. */
export interface PasskeyProof extends PasskeyAnswer {
  type: "passkey";
}

/** Proof by the current password and a code from the authenticator app. */
export interface CodeProof {
  type: "code";
  password: string;
  code: string;
}

/** Proof by the current password and a recovery code, which is used up. */
export interface RecoveryCodeProof {
  type: "recovery_code";
  password: string;
  recoveryCode: string;
}

/** The current password alone. Accepted only to add the very first method. */
export interface PasswordProof {
  type: "password";
  password: string;
}

/** Accepted for changing the password. A recovery code is not. */
export type ChangePasswordProof = PasskeyProof | CodeProof;
/** Accepted for removing a method and for renewing the recovery codes. */
export type MethodProof = PasskeyProof | CodeProof | RecoveryCodeProof;
/** Accepted for adding a method. The password alone works only while the account has none. */
export type AddMethodProof = MethodProof | PasswordProof;

/** A saved passkey, for showing it in the user's settings. */
export interface PasskeyInfo extends Pick<
  StoredPasskey,
  "id" | "name" | "rpId" | "backedUp" | "createdAt" | "lastUsedAt"
> {
  /** `false` for one made on `localhost`, which cannot be used on the public website. */
  counts: boolean;
}

/** How a user can sign in. */
export interface MethodOverview {
  passkeys: PasskeyInfo[];
  authenticator: { createdAt: Date } | null;
  recoveryCodesLeft: number;
}

/** For `signInWithPassword`. */
export interface PasswordSignInInput {
  /** What the user typed to name the account. Passed to `store.findAccount` as it is. */
  identifier: string;
  password: string;
}

/** For `signInWithRecoveryCode`. */
export interface RecoveryCodeSignInInput {
  /** From {@link SecondStepRequired}. */
  ticket: string;
  /** Case, spaces and dashes do not matter. */
  recoveryCode: string;
}

/** For `startFirstPasskey` and `startFirstAuthenticator`. */
export interface TicketInput {
  /** From {@link SetupRequired}. It stays valid if the user cancels and tries again. */
  ticket: string;
}

/** Names the user that an action is about. */
export interface UserInput {
  /** The signed-in user, taken from the session and **never from the request body**. */
  userId: string;
}

/** For `startPasskeyProof`. */
export interface PasskeyProofInput extends UserInput, OriginInput {
  /** What the proof is for. It is refused for any other action. */
  action: ProofAction;
}

/** For `changePassword`. */
export interface ChangePasswordInput extends UserInput {
  /** The session that stays signed in. All others end. */
  sessionId: string;
  /** Check your own rules, such as the length, before calling. */
  newPassword: string;
  proof: ChangePasswordProof;
}

/** For `resetPasswordWithPasskey`. */
export interface PasskeyResetInput extends PasskeyAnswer {
  /** Check your own rules, such as the length, before calling. */
  newPassword: string;
}

/** For `resetPasswordWithCodes`. */
export interface CodeResetInput {
  /** What the user typed to name the account. */
  identifier: string;
  code: string;
  recoveryCode: string;
  /** Check your own rules, such as the length, before calling. */
  newPassword: string;
}

/** For `startAddPasskey` and `startAddAuthenticator`. */
export interface AddMethodInput extends UserInput {
  proof: AddMethodProof;
}

/** For `removeAuthenticator` and `renewRecoveryCodes`. */
export interface RemoveMethodInput extends UserInput {
  proof: MethodProof;
}

/** For `removePasskey`. */
export interface RemovePasskeyInput extends RemoveMethodInput {
  /** The `id` from `getMethods`. */
  passkeyId: string;
}
