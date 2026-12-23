/** Section 4: who must sign, and the list of signatures. */

import { bytesToHex } from "@noble/hashes/utils.js";

import { Refusal } from "./errors.ts";
import { checkBytes, Fields, isHex, member, unhex } from "./json.ts";
import type { Json, JsonObject } from "./json.ts";
import { lowerS, PublicKey } from "./keys.ts";
import type { Alg } from "./keys.ts";
import type { Message } from "./signed.ts";

export const MAX_MEMBERS = 16;
export const MAX_KEYS = 32;

/** Only this module has it: `private` says nothing to JavaScript, and a group that needs nobody is always satisfied. */
const HERE = Symbol("baklava");

/** A key, or a group of which some number must sign. It always keeps the limits of section 4. */
export class Signer {
  /** The key, if this is a single one and not a group. */
  readonly key: PublicKey | undefined;
  /** How many of `of` must sign. */
  readonly need: number;
  /** A group's members; none for a key by itself. */
  readonly of: readonly Signer[];

  private constructor(from: typeof HERE, key: PublicKey | undefined, need: number, of: readonly Signer[]) {
    if (from !== HERE) throw new TypeError("make one with Signer.single or Signer.group");
    this.key = key;
    this.need = need;
    this.of = Object.freeze([...of]);
    Object.freeze(this);
  }

  /** One key by itself. */
  static single(key: PublicKey): Signer {
    return new Signer(HERE, key, 1, []);
  }

  /** `need` of these must sign. A member may be a group of keys itself. */
  static group(need: number, of: readonly Signer[]): Signer {
    return new Signer(HERE, undefined, need, of).#checked();
  }

  static read(value: Json, algs: readonly Alg[]): Signer {
    return Signer.#node(value, algs, { keys: 0 }).#checked();
  }

  /** `met` counts the keys so far. Reading one is what costs, so whatever is over a limit is refused unread. */
  static #node(value: Json, algs: readonly Alg[], met: { keys: number }): Signer {
    if (member(value, "need") === undefined) {
      if (++met.keys > MAX_KEYS) throw new Refusal("malformed", "a signer has at most 32 keys");
      return Signer.single(PublicKey.read(value, algs));
    }
    const f = new Fields(value, "group", ["need", "of"]);
    const [need, of] = [f.whole("need"), f.list("of")];
    if (of.length > MAX_MEMBERS) throw new Refusal("malformed", "a group has 1 to 16 members");
    // JSON nests at most 16 deep, so this ends. Two is checked after.
    const members = of.map((one) => Signer.#node(one, algs, met));
    return new Signer(HERE, undefined, need, members);
  }

  #checked(): Signer {
    this.#checkGroups(0);
    const keys = this.keys();
    if (keys.length > MAX_KEYS) throw new Refusal("malformed", "a signer has at most 32 keys");
    // By their text alone: two kinds of key may share one.
    if (new Set(keys.map((key) => key.hex)).size !== keys.length) {
      throw new Refusal("malformed", "a signer names a key twice");
    }
    return this;
  }

  #checkGroups(above: number): void {
    if (this.key) return;
    if (above >= 2) throw new Refusal("malformed", "groups go two deep");
    if (this.of.length < 1 || this.of.length > MAX_MEMBERS) {
      throw new Refusal("malformed", "a group has 1 to 16 members");
    }
    if (!Number.isInteger(this.need) || this.need < 1 || this.need > this.of.length) {
      throw new Refusal("malformed", "need is from 1 to the number of members");
    }
    for (const one of this.of) one.#checkGroups(above + 1);
  }

  toValue(): JsonObject {
    return this.key ? this.key.toValue() : { need: this.need, of: this.of.map((one) => one.toValue()) };
  }

  /** Every key in it, groups inside too. */
  keys(): PublicKey[] {
    return this.key ? [this.key] : this.of.flatMap((one) => one.keys());
  }

  /** By its text, whatever its `alg`. */
  names(key: PublicKey): boolean {
    return this.keys().some((one) => one.hex === key.hex);
  }

  /** Whether `sigs` are all good, all by keys in here, and enough. Gives the keys that signed. */
  check(message: Message, sigs: readonly Sig[]): PublicKey[] {
    const by = checkEach([this], message, sigs);
    checkEnough(this, sigs);
    return by;
  }
}

/**
 * Only whether they are enough, not whether they are good: {@link checkEach}
 * comes first. So it is no method, and the package does not export it.
 */
export function checkEnough(signer: Signer, sigs: readonly Sig[]): void {
  const by = new Set(sigs.map((sig) => sig.by));
  const satisfied = ({ key, need, of }: Signer): boolean =>
    key ? by.has(key.hex) : of.filter(satisfied).length >= need;
  if (!satisfied(signer)) throw new Refusal("not_enough", "more signatures are needed");
}

/**
 * Whether every signature is good, by a key in at least one of `signers`. Where
 * several name that key, it must be good for each.
 */
export function checkEach(signers: readonly Signer[], message: Message, sigs: readonly Sig[]): PublicKey[] {
  const keys = signers.flatMap((signer) => signer.keys());
  return sigs.map(({ by, sig }) => {
    const named = keys.filter((key) => key.hex === by);
    const [first] = named;
    if (!first) throw new Refusal("bad_signature", "signed by a key that has no say here");
    const bytes = unhex(sig);
    if (!bytes || !named.every((key) => key.verifies(message.bytes, bytes))) {
      throw new Refusal("bad_signature", "a signature is not good");
    }
    return first;
  });
}

/** One signature, and the public key it is by, both in hex. */
export interface Sig {
  readonly by: string;
  readonly sig: string;
}

/**
 * Takes in a signature made where this package cannot see the key: a phone's
 * chip, a security key, WebCrypto, another program.
 *
 * `raw` is the 64 bytes of section 3, not DER. If `s` is in the upper half it
 * is replaced by the lower one. One that is not good for `message` is refused.
 */
export function sigFromOutside(by: PublicKey, message: Message, raw: Uint8Array): Sig {
  checkBytes("a signature", raw);
  const sig = lowerS(by.alg, raw);
  if (!by.verifies(message.bytes, sig)) throw new Refusal("bad_signature", "the signature is not good");
  return { by: by.hex, sig: bytesToHex(sig) };
}

/** The list of section 4: sorted by key, no key twice. */
export function readSigs(value: Json): readonly Sig[] {
  if (!Array.isArray(value)) throw new Refusal("malformed", "sigs must be a list");
  let last = "";
  return (value as readonly Json[]).map((item) => {
    const f = new Fields(item, "signature", ["by", "sig"]);
    const [by, sig] = [f.text("by"), f.text("sig")];
    if (!isHex(by) || !isHex(sig)) throw new Refusal("malformed", "by and sig are lowercase hex");
    // Hex is ASCII, and `by` is not empty.
    if (last >= by) throw new Refusal("malformed", "sigs are sorted by key, each once");
    last = by;
    return { by, sig };
  });
}

/** With one more in its place in the list. One by the same key makes way for it. */
export function withSig(sigs: readonly Sig[], { by, sig }: Sig): readonly Sig[] {
  const others = sigs.filter((one) => one.by !== by);
  return [...others, { by, sig }].sort((a, b) => (a.by < b.by ? -1 : 1));
}

export const sigsValue = (sigs: readonly Sig[]): Json => sigs.map(({ by, sig }) => ({ by, sig }));
