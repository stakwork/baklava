/**
 * Section 2: JSON with one way to write it.
 *
 * `JSON.parse` takes a key twice, rounds numbers and lets a lone surrogate
 * through. So it only splits the text here: what it found is checked, written
 * again, and must come out as the very text that went in.
 */

import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils.js";

import { printable, Refusal } from "./errors.ts";

/** What {@link parse} gives: no null, and only whole numbers up to 2^53 - 1. */
export type Json = boolean | number | string | readonly Json[] | JsonObject;
export type JsonObject = { readonly [key: string]: Json };

/** The most a message may hold. Only a revoked list may be larger. */
export const MAX_BYTES = 64 * 1024;
/** How many objects and lists may be open at once, the outermost counted. */
export const MAX_DEPTH = 16;

/** Reads one JSON value of at most 64 KiB, written exactly as {@link write} would. What it gives is frozen. */
export function parse(bytes: Uint8Array): Json {
  return parseUpTo(bytes, MAX_BYTES);
}

export function parseUpTo(bytes: Uint8Array, most: number): Json {
  // It may not have arrived, whatever the type says.
  if (typeof bytes?.byteLength !== "number") throw new Refusal("malformed", "not bytes");
  if (bytes.byteLength > most) throw new Refusal("malformed", `over ${most} bytes`);
  let text: string;
  try {
    // Else it drops a byte order mark, and puts U+FFFD where a byte is wrong.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Refusal("malformed", "not UTF-8");
  }
  return parseText(text);
}

/** UTF-8 has one way to write a text, so comparing the text is comparing the bytes. */
function parseText(text: string): Json {
  let loose: unknown;
  try {
    loose = JSON.parse(text);
  } catch {
    // Its own message can quote the input, which may hold a secret.
    throw new Refusal("malformed", "not JSON");
  }
  const value = checked(loose, 0);
  if (writeText(value) !== text) {
    throw new Refusal("malformed", "not in the one form there is (RFC 8785)");
  }
  return value;
}

const isList = (value: unknown): value is readonly unknown[] => Array.isArray(value);

/** A copy of a value that keeps section 2, whoever made it. Its objects have no prototype. */
function checked(value: unknown, open: number): Json {
  switch (typeof value) {
    case "boolean":
      return value;
    case "string":
      // Half a pair by itself.
      if (/\p{Surrogate}/u.test(value)) throw new Refusal("malformed", "text that is not Unicode");
      return value;
    case "number":
      if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
        throw new Refusal("malformed", "a number that is not whole, or beyond 2^53 - 1");
      }
      return value;
    case "object":
      break;
    default:
      throw new Refusal("malformed", `a value of type ${typeof value}`);
  }
  if (value === null) throw new Refusal("malformed", "a null");
  if (open >= MAX_DEPTH) throw new Refusal("malformed", "nested too deep");
  if (isList(value)) return Object.freeze(Array.from(value, (item) => checked(item, open + 1)));
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== null && Object.getPrototypeOf(prototype) !== null) {
    // A Map or a Date would be written as {}.
    throw new Refusal("malformed", "an object that is not a plain one");
  }
  // Without a prototype `__proto__` is a key like any other, and nothing is
  // found that is not there.
  const out = Object.create(null) as Record<string, Json>;
  for (const [key, item] of Object.entries(value)) {
    if (!isKey(key)) throw new Refusal("malformed", `an object key ${printable(key)}`);
    out[key] = checked(item, open + 1);
  }
  return Object.freeze(out);
}

/** `JSON.stringify` escapes text exactly as RFC 8785 asks. Its keys come out as they went in, so those are sorted here. */
function writeText(value: Json): string {
  if (isList(value)) return `[${value.map(writeText).join(",")}]`;
  if (typeof value === "object") {
    const object = value as JsonObject;
    // They are ASCII, so every order there is for text is the same.
    const one = (key: string) => `"${key}":${writeText(object[key]!)}`;
    return `{${Object.keys(object).sort().map(one).join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * `utf8(JCS(value))`. Refuses whatever {@link parse} would, but for its size,
 * so nothing is signed that a verifier must then refuse.
 */
export function write(value: unknown): Uint8Array {
  return utf8(writeText(checked(value, 0)));
}

/** As {@link write}, for something to send: at most 64 KiB. */
export function writeMessage(value: unknown): Uint8Array {
  const out = write(value);
  if (out.length > MAX_BYTES) throw new Refusal("malformed", "over 64 KiB in all");
  return out;
}

/** What {@link parse} would give for it: a copy that nobody else holds. */
export function normal(value: unknown): Json {
  return checked(value, 0);
}

export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

const isKey = (s: string) => /^[A-Za-z0-9_.:/-]{1,128}$/.test(s);

/** A **name**: `[a-z0-9][a-z0-9._-]{0,63}`. */
export function isName(s: unknown): s is string {
  return typeof s === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(s);
}

/** Lowercase, two characters a byte, and not empty. */
export function isHex(s: string, bytes?: number): boolean {
  return /^(?:[0-9a-f]{2})+$/.test(s) && (bytes === undefined || s.length === 2 * bytes);
}

export function unhex(s: string): Uint8Array | undefined {
  return isHex(s) ? hexToBytes(s) : undefined;
}

/**
 * A time from the caller, in whole seconds. No comparison with NaN holds, so
 * nothing would ever have ended; and by milliseconds everything has, what is
 * revoked too.
 */
export function checkClock(now: number): void {
  if (!Number.isSafeInteger(now) || now < 0 || now > 1e11) {
    throw new TypeError("the time is in whole seconds since 1970: Math.floor(Date.now() / 1000)");
  }
}

/** For what a caller gives, who may not have the types. */
export function checkBytes(what: string, value: unknown): void {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${what} is given as a Uint8Array`);
}

/** Else what a person is shown may hold more than what they sign. */
export function checkNoMore(at: string, value: object, names: readonly string[]): void {
  const unknown = Object.keys(value).find((key) => !names.includes(key));
  if (unknown !== undefined) {
    throw new Refusal("malformed", `${at} has an unknown field ${printable(unknown)}`);
  }
}

/** 16 random bytes in hex: a layer's `nonce`, or an action's `id`. */
export function newNonce(): string {
  return bytesToHex(randomBytes(16));
}

/** An object with exactly the fields the spec names, read by name. */
export class Fields {
  readonly #object: JsonObject;
  readonly #at: string;

  constructor(value: Json | undefined, at: string, names: readonly string[]) {
    if (typeof value !== "object" || isList(value)) {
      throw new Refusal("malformed", `${at} must be an object`);
    }
    this.#object = value as JsonObject;
    this.#at = at;
    checkNoMore(at, value, names);
    const missing = names.find((name) => !Object.hasOwn(value, name));
    if (missing !== undefined) throw new Refusal("malformed", `${at} lacks ${missing}`);
  }

  /**
   * For what starts with `"v": 1`. The version is looked at first: another one
   * may well have other fields.
   */
  static versioned(value: Json | undefined, at: string, names: readonly string[]): Fields {
    const v = member(value, "v");
    if (typeof v === "number" && v !== 1) {
      throw new Refusal("wrong_version", `${at} is of another version`);
    }
    const fields = new Fields(value, at, ["v", ...names]);
    return v === 1 ? fields : fields.bad("v", "1");
  }

  bad(name: string, must: string): never {
    throw new Refusal("malformed", `${this.#at}.${name} must be ${must}`);
  }

  get(name: string): Json {
    return this.#object[name] ?? this.bad(name, "there");
  }

  text(name: string): string {
    const value = this.get(name);
    return typeof value === "string" ? value : this.bad(name, "text");
  }

  name(name: string): string {
    const value = this.text(name);
    return isName(value) ? value : this.bad(name, "a name: a-z, 0-9, and . _ - after the first");
  }

  whole(name: string): number {
    const value = this.get(name);
    return typeof value === "number" && value >= 0 ? value : this.bad(name, "a whole number, 0 or more");
  }

  times(): { from: number; until: number } {
    const [from, until] = [this.whole("from"), this.whole("until")];
    return until > from ? { from, until } : this.bad("until", "after from");
  }

  hex(name: string, bytes: number): string {
    const value = this.text(name);
    return isHex(value, bytes) ? value : this.bad(name, `${2 * bytes} lowercase hex characters`);
  }

  object(name: string): JsonObject {
    const value = this.get(name);
    return typeof value === "object" && !isList(value) ? (value as JsonObject) : this.bad(name, "an object");
  }

  list(name: string): readonly Json[] {
    const value = this.get(name);
    return isList(value) ? value : this.bad(name, "a list");
  }
}

/** One field of an object, if this is one that has it. */
export function member(value: Json | undefined, name: string): Json | undefined {
  if (typeof value !== "object" || isList(value) || !Object.hasOwn(value, name)) return undefined;
  return (value as JsonObject)[name];
}
