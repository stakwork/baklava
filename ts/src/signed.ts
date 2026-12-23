/** Section 5: the exact bytes a signature covers, and what carries them. */

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";

import { checkNoMore, Fields, member, normal, parse, utf8, write, writeMessage } from "./json.ts";
import type { Json, JsonObject } from "./json.ts";
import { ALGS } from "./keys.ts";
import type { Alg } from "./keys.ts";
import { readSigs, sigsValue, withSig } from "./signer.ts";
import type { Sig } from "./signer.ts";

/** What a signature is for. It is part of what is signed, so one kind is never good for another. */
export type Kind = "layer" | "action" | "root" | "revoke" | "revoked";

/**
 * The exact bytes to sign.
 *
 * Ed25519 signs `bytes`. P-256 and secp256k1 sign their SHA-256: give a chip
 * the bytes if it hashes by itself, else `digest`.
 */
export class Message {
  readonly #bytes: Uint8Array;
  /** The id of the thing signed. Who signed it is not part of it. */
  readonly id: string;

  constructor(kind: Kind, content: unknown) {
    this.#bytes = concatBytes(utf8(`baklava/v1/${kind}\n`), write(content));
    this.id = bytesToHex(this.digest);
    Object.freeze(this);
  }

  get bytes(): Uint8Array {
    return Uint8Array.from(this.#bytes);
  }

  get digest(): Uint8Array {
    return sha256(this.#bytes);
  }
}

/**
 * How one kind of thing is read and written: `Action`, `Trust`, `Revoke` or
 * `RevokedList`, each of which is the name of a type too. A layer needs its
 * grant. They are frozen: what is signed starts with `kind`.
 */
export interface Content<T> {
  readonly kind: Kind;
  /** Its fields, without `v`, which all have, and `sigs`, which are not signed. */
  readonly names: readonly string[];
  readContent(f: Fields, algs: readonly Alg[]): T;
  /** Every one of `names`. */
  values(content: T): Record<string, unknown>;
}

/** `content` with `"v": 1`. */
export function contentValue<T>(what: Content<T>, content: T): Record<string, unknown> {
  return { ...what.values(content), v: 1 };
}

export function readContent<T>(
  what: Content<T>,
  value: Json,
  algs: readonly Alg[],
  also: readonly string[] = [],
): T {
  return what.readContent(Fields.versioned(value, what.kind, [...also, ...what.names]), algs);
}

/**
 * Something to sign, with the signatures it has so far.
 *
 * The signed bytes are written from the very content the caller gets, not from
 * the text it came in. So whatever this package might misread or leave out
 * makes the signature fail, instead of passing unseen.
 */
export class Signed<T> {
  readonly #what: Content<T>;
  readonly content: T;
  readonly message: Message;
  #sigs: readonly Sig[];

  private constructor(what: Content<T>, content: T, sigs: readonly Sig[]) {
    this.#what = what;
    this.content = content;
    this.message = new Message(what.kind, contentValue(what, content));
    this.#sigs = sigs;
    Object.freeze(this);
  }

  /** Not signed yet. Refuses what a verifier would refuse to read. */
  static make<T>(what: Content<T>, content: T): Signed<T> {
    // A trust record has its id, too.
    if (what.kind !== "root") checkNoMore(what.kind, content as object, what.names);
    const value = normal(contentValue(what, content));
    // Else people would sign what cannot be sent, which nests it one deeper.
    if (what.kind === "action") writeMessage({ action: value });
    return new Signed(what, readContent(what, value, ALGS), []);
  }

  /**
   * Reads one out of a message that was parsed. Its signatures are checked by a
   * `Verifier`, or by `Signer.check`.
   */
  static read<T>(what: Content<T>, value: unknown, algs: readonly Alg[] = ALGS): Signed<T> {
    const v = normal(value);
    const content = readContent(what, v, algs, ["sigs"]);
    return new Signed(what, content, readSigs(member(v, "sigs")!));
  }

  /** As `read`, for one that comes by itself. */
  static parse<T>(what: Content<T>, bytes: Uint8Array, algs: readonly Alg[] = ALGS): Signed<T> {
    return Signed.read(what, parse(bytes), algs);
  }

  get id(): string {
    return this.message.id;
  }

  get sigs(): readonly Sig[] {
    return this.#sigs;
  }

  /** Puts one more signature in its place in the list. One by the same key makes way for it. */
  add(sig: Sig): this {
    this.#sigs = withSig(this.#sigs, sig);
    return this;
  }

  toValue(): JsonObject {
    return normal({ ...contentValue(this.#what, this.content), sigs: sigsValue(this.#sigs) }) as JsonObject;
  }

  toBytes(): Uint8Array {
    return write(this.toValue());
  }
}
