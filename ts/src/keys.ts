/**
 * Section 3: Ed25519, P-256 and secp256k1 keys, one form for each.
 *
 * The calls into the libraries grew out of gatekey (`auth/ts` in
 * stakwork/mothership). What they let through is stricter here.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";

import { printable, Refusal } from "./errors.ts";
import { checkBytes, Fields, isHex, unhex } from "./json.ts";
import type { Json, JsonObject } from "./json.ts";
import type { Message } from "./signed.ts";
import type { Sig } from "./signer.ts";

/** Every row of the table of section 3 this package has. */
export const ALGS = Object.freeze(["ed25519", "p256", "secp256k1"] as const);
/** A kind of key. */
export type Alg = (typeof ALGS)[number];

/** `r` then `s`, the lower one, over the SHA-256, which the library makes. */
const ECDSA = { prehash: true, lowS: true, format: "compact" } as const;
const CURVES = { p256, secp256k1 };
const { Point } = ed25519;
type EdPoint = InstanceType<typeof Point>;

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

/** A public key that is on its curve, in its one form. */
export class PublicKey {
  readonly alg: Alg;
  /** The `key` text, which is also what a signature's `by` holds. */
  readonly hex: string;
  readonly #bytes: Uint8Array;
  readonly #point: EdPoint | undefined;

  /** 32 bytes for Ed25519, a compressed point of 33 for the other two, in lowercase hex. */
  constructor(alg: Alg, hex: string) {
    const bytes = unhex(hex);
    let point: { toBytes(): Uint8Array } | undefined;
    try {
      if (bytes && alg === "ed25519") {
        const read = Point.fromBytes(bytes);
        if (!read.isSmallOrder()) point = this.#point = read;
      } else if (bytes && (alg === "p256" || alg === "secp256k1")) {
        point = CURVES[alg].Point.fromBytes(bytes);
      }
    } catch {
      // Not on the curve.
    }
    // The other curves have an uncompressed form too.
    if (!bytes || !point || !same(point.toBytes(), bytes)) {
      throw new Refusal("malformed", `not a key of kind ${printable(alg)}`);
    }
    this.alg = alg;
    this.hex = hex;
    this.#bytes = bytes;
    Object.freeze(this);
  }

  /** Reads `{ "alg", "key" }`. An `alg` that is not in `algs` is `unknown_alg`, whatever its key looks like. */
  static read(value: Json, algs: readonly Alg[]): PublicKey {
    const f = new Fields(value, "key", ["alg", "key"]);
    const name = f.name("alg");
    const alg = ALGS.find((a) => a === name && algs.includes(a));
    if (!alg) throw new Refusal("unknown_alg", `keys of kind ${printable(name)} are not taken here`);
    return new PublicKey(alg, f.text("key"));
  }

  toValue(): JsonObject {
    return { alg: this.alg, key: this.hex };
  }

  equals(other: PublicKey): boolean {
    return this.alg === other.alg && this.hex === other.hex;
  }

  /** Whether this key made the 64 bytes of `sig` over `message`, in the one form a signature may have. */
  verifies(message: Uint8Array, sig: Uint8Array): boolean {
    if (sig.length !== 64) return false;
    try {
      if (this.alg !== "ed25519") return CURVES[this.alg].verify(sig, message, this.#bytes, ECDSA);
      return this.#verifiesEd25519(message, sig);
    } catch {
      return false;
    }
  }

  /**
   * The equation of RFC 8032 as it stands: `R = sB - kA`. The library's own
   * check multiplies it by 8, which takes signatures that Rust and Go refuse.
   */
  #verifiesEd25519(message: Uint8Array, sig: Uint8Array): boolean {
    const [r, s] = [sig.subarray(0, 32), littleEndian(sig.subarray(32))];
    if (s >= Point.Fn.ORDER) return false;
    const R = Point.fromBytes(r);
    if (R.isSmallOrder()) return false;
    const k = Point.Fn.create(littleEndian(sha512(concatBytes(r, this.#bytes, message))));
    return Point.BASE.multiplyUnsafe(s).subtract(this.#point!.multiplyUnsafe(k)).equals(R);
  }

  toString(): string {
    return `${this.alg}:${this.hex}`;
  }
}

function checkAlg(alg: Alg): void {
  if (!ALGS.includes(alg)) throw new Refusal("unknown_alg", `no keys of kind ${printable(String(alg))}`);
}

function littleEndian(bytes: Uint8Array): bigint {
  return BigInt(`0x${bytesToHex(Uint8Array.from(bytes).reverse())}`);
}

/**
 * The lower of the two `s` an ECDSA signature can have. It needs no key: a
 * signer whose hardware gives the upper one is put right here.
 */
export function lowerS(alg: Alg, sig: Uint8Array): Uint8Array {
  if (alg === "ed25519") return sig;
  try {
    const { Signature, Point } = CURVES[alg];
    const { r, s } = Signature.fromBytes(sig, "compact");
    const read = new Signature(r, s);
    return (read.hasHighS() ? new Signature(r, Point.Fn.neg(s)) : read).toBytes("compact");
  } catch {
    // Whoever verifies it will refuse it.
    return sig;
  }
}

/**
 * A private key held in memory. Nothing that prints or serializes objects shows
 * it, but for a debugger, and so a browser's console. JavaScript cannot promise to wipe memory, so it stays there until that is
 * reused. Where a chip holds the key, use `sigFromOutside` instead.
 */
export class SecretKey {
  readonly #raw: Uint8Array;
  readonly publicKey: PublicKey;

  /**
   * The 32 bytes of section 3: a seed for Ed25519, a scalar below the group
   * order for the others. They must come from good randomness.
   */
  constructor(alg: Alg, raw: Uint8Array) {
    checkAlg(alg);
    // Of a text it would make zeros, which are a key.
    checkBytes("a private key", raw);
    this.#raw = Uint8Array.from(raw);
    const good =
      this.#raw.length === 32 && (alg === "ed25519" || CURVES[alg].utils.isValidSecretKey(this.#raw));
    if (!good) throw new Refusal("malformed", "not a private key");
    const bytes =
      alg === "ed25519" ? ed25519.getPublicKey(this.#raw) : CURVES[alg].getPublicKey(this.#raw, true);
    this.publicKey = new PublicKey(alg, bytesToHex(bytes));
    Object.freeze(this);
  }

  /** A fresh key, from the system's randomness. */
  static generate(alg: Alg): SecretKey {
    checkAlg(alg);
    const curve = alg === "ed25519" ? ed25519 : CURVES[alg];
    return new SecretKey(alg, curve.utils.randomSecretKey());
  }

  static fromHex(alg: Alg, text: string): SecretKey {
    const raw = isHex(text, 32) && unhex(text);
    if (!raw) throw new Refusal("malformed", "a private key is 64 lowercase hex characters");
    return new SecretKey(alg, raw);
  }

  /** The private half itself, for whoever has to keep it. */
  exposeHex(): string {
    return bytesToHex(this.#raw);
  }

  /** The same message always gives the same signature. */
  sign(message: Message): Sig {
    const { alg, hex } = this.publicKey;
    const bytes =
      alg === "ed25519"
        ? ed25519.sign(message.bytes, this.#raw)
        : CURVES[alg].sign(message.bytes, this.#raw, ECDSA);
    return { by: hex, sig: bytesToHex(bytes) };
  }

  toString(): string {
    return "[key]";
  }
}
