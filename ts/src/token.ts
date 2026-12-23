/** Section 8: a grant with its last key's private half. */

import { Refusal } from "./errors.ts";
import { Grant } from "./grant.ts";
import type { Layer } from "./grant.ts";
import { Fields, MAX_BYTES, parse, writeMessage } from "./json.ts";
import { ALGS, SecretKey } from "./keys.ts";
import type { Alg } from "./keys.ts";

export const PREFIX = "bklv1_";

/**
 * Whoever has it can use it until it ends, so it is a secret as a whole.
 * Nothing that prints or serializes objects shows it: only `toText` does.
 */
export class Token {
  readonly grant: Grant;
  readonly #secret: SecretKey;

  private constructor(grant: Grant, secret: SecretKey) {
    if (grant.last.proof !== "carry") {
      throw new Refusal("wrong_proof", "this grant's holder signs each action");
    }
    if (!grant.last.holder.key?.equals(secret.publicKey)) {
      throw new Refusal("bad_signature", "the secret is not the last holder's key");
    }
    this.grant = grant;
    this.#secret = secret;
    Object.freeze(this);
  }

  /** `secret` must be the last holder's key, and that layer a carried one. */
  static make(grant: Grant, secret: SecretKey): Token {
    grant.checkSignsNothing(secret.publicKey);
    return new Token(grant, secret);
  }

  /** Reads one, and refuses every spelling but one. Its signatures and times are checked by `Verifier.token`. */
  static parse(text: string, algs: readonly Alg[] = ALGS): Token {
    // It may be a header that is not there, or there twice, whatever the type says.
    if (typeof text !== "string" || !text.startsWith(PREFIX)) {
      throw new Refusal("malformed", "a token starts with bklv1_");
    }
    const coded = text.slice(PREFIX.length);
    if (coded.length > Math.ceil(MAX_BYTES / 3) * 4) throw new Refusal("malformed", "over 64 KiB in all");
    const f = new Fields(parse(fromBase64url(coded)), "token", ["grant", "secret"]);
    const secret = f.text("secret");
    const grant = Grant.read(f.get("grant"), algs);
    const { key } = grant.last.holder;
    if (!key) throw new Refusal("wrong_proof", "a group cannot carry a key");
    return new Token(grant, SecretKey.fromHex(key.alg, secret));
  }

  /** What travels, encrypted only. */
  toText(): string {
    const bytes = writeMessage({ grant: this.grant.toValue(), secret: this.#secret.exposeHex() });
    return PREFIX + toBase64url(bytes);
  }

  /**
   * A smaller one to hand on, for a fresh key. What it holds is the new secret,
   * so the layer added here cannot be taken off again.
   */
  passOn(layer: Layer, secret: SecretKey): Token {
    const grant = this.grant.passOn(layer);
    return Token.make(grant.add(this.#secret.sign(grant.message)), secret);
  }

  toString(): string {
    return `[token under ${this.grant.id}]`;
  }
}

function toBase64url(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function fromBase64url(coded: string): Uint8Array {
  let bytes: Uint8Array | undefined;
  try {
    const text = atob(coded.replaceAll("-", "+").replaceAll("_", "/"));
    bytes = Uint8Array.from(text, (c) => c.charCodeAt(0));
  } catch {
    // Not base64 at all.
  }
  // `atob` skips spaces and line ends, and bits that say nothing, and takes `=`.
  if (!bytes || toBase64url(bytes) !== coded) {
    throw new Refusal("malformed", "not in the one spelling a token has: base64url without padding");
  }
  return bytes;
}
