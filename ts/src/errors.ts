/** Why something was refused: one of the codes of section 10, and a sentence in our own words. */

/** Every code of section 10, and no other. */
export const CODES = Object.freeze([
  /** Not written the one way there is, or not of the shape the spec gives. */
  "malformed",
  "wrong_version",
  "wrong_org",
  "wrong_app",
  /** The action's `at` is not a name this verifier answers to. */
  "wrong_place",
  /** A key of a kind this package lacks, or this app does not take. */
  "unknown_alg",
  /** A signature that is not good, not by a key of the signer, or for something else than what it came with. */
  "bad_signature",
  /** Every signature is good, and more are needed. */
  "not_enough",
  "not_yet",
  "expired",
  "lasts_too_long",
  "not_allowed_to_pass",
  "wrong_proof",
  "revoked",
  "list_too_old",
  "unknown_term",
  "unknown_type",
  "already_used",
] as const);

export type Code = (typeof CODES)[number];

/**
 * Thrown for whatever the spec refuses. The message is for a log: it names
 * fields, never a secret, and at most a short, escaped piece of an unknown name.
 */
export class Refusal extends Error {
  override readonly name = "Refusal";
  readonly code: Code;

  constructor(code: Code, detail: string) {
    super(`${code}: ${detail}`);
    this.code = code;
  }
}

/**
 * Thrown for what is signed as it must be and the app does not allow. Baklava
 * has no code for that. An app throws it itself from `ask`.
 */
export class AppSaysNo extends Error {
  override readonly name = "AppSaysNo";
}

/** A name from outside, made short and safe to print. */
export function printable(name: string): string {
  const escaped = (c: string) => `\\u{${c.codePointAt(0)!.toString(16)}}`;
  return `"${Array.from(name.slice(0, 80))
    .slice(0, 40)
    .join("")
    .replace(/[^ -~]|["\\]/gu, escaped)}"`;
}
