/** Section 11: the organization's keys, and taking a permission back. */

import { Refusal } from "./errors.ts";
import { checkClock, Fields, isHex, normal } from "./json.ts";
import type { JsonObject } from "./json.ts";
import { ALGS } from "./keys.ts";
import type { Alg } from "./keys.ts";
import { contentValue, Message, readContent, Signed } from "./signed.ts";
import type { Content } from "./signed.ts";
import { checkEach, checkEnough, Signer } from "./signer.ts";

interface Parts {
  readonly org: string;
  readonly seq: number;
  readonly prev: string;
  readonly grants: Signer;
  readonly changes: Signer;
}

/**
 * The trust record: whose word a verifier takes for one organization.
 *
 * The first is put there by hand. A verifier MUST keep the last one it took
 * where it survives a restart: `JSON.stringify(trust)`, and `Trust.from`.
 */
export class Trust {
  readonly org: string;
  readonly seq: number;
  /** The id of the record before; "" in the first. */
  readonly prev: string;
  /** Signs first layers and revocations. */
  readonly grants: Signer;
  /** Signs only the next record. */
  readonly changes: Signer;
  /** What the next record names as its `prev`. */
  readonly id: string;

  private constructor({ org, seq, prev, grants, changes }: Parts) {
    this.org = org;
    this.seq = seq;
    this.prev = prev;
    this.grants = grants;
    this.changes = changes;
    this.id = new Message("root", contentValue<Trust>(Trust, this)).id;
    Object.freeze(this);
  }

  static readonly kind = "root";
  static readonly names = Object.freeze(["org", "seq", "prev", "grants", "changes"] as const);

  static readContent(f: Fields, algs: readonly Alg[]): Trust {
    const seq = readSeq(f);
    const prev = f.text("prev") && f.hex("prev", 32);
    if ((seq === 1) !== (prev === "")) f.bad("prev", '"" in the first record, and in no other');
    const grants = Signer.read(f.get("grants"), algs);
    const changes = Signer.read(f.get("changes"), algs);
    return new Trust({ org: f.name("org"), seq, prev, grants, changes });
  }

  static values({ org, seq, prev, grants, changes }: Parts): Record<string, unknown> {
    return { org, seq, prev, grants: grants.toValue(), changes: changes.toValue() };
  }

  /**
   * An organization's first record. `grants` signs first layers and
   * revocations, `changes` only the next record: they should differ.
   */
  static first(org: string, grants: Signer, changes: Signer): Trust {
    return Trust.from(contentValue<Trust>(Trust, { org, seq: 1, prev: "", grants, changes } as Trust));
  }

  /**
   * Reads a record this verifier already trusts: from its own config or disk,
   * never from outside. It has no `sigs`.
   */
  static from(value: unknown): Trust {
    return readContent<Trust>(Trust, normal(value), ALGS);
  }

  /** The record, to keep. */
  toJSON(): JsonObject {
    return normal(contentValue<Trust>(Trust, this)) as JsonObject;
  }

  /** The next record, not signed yet. This one's `changes` and both of the new signers must sign it. */
  next(grants: Signer, changes: Signer): Signed<Trust> {
    const { org, seq, id: prev } = this;
    return Signed.make<Trust>(Trust, new Trust({ org, seq: seq + 1, prev, grants, changes }));
  }

  /** The next record, if it is signed as it must be and follows this one. */
  takeNext({ content: next, message, sigs }: Signed<Trust>): Trust {
    if (next.org !== this.org) throw new Refusal("wrong_org", "the record is another organization's");
    if (next.seq !== this.seq + 1 || next.prev !== this.id) {
      throw new Refusal("bad_signature", "it was signed to follow another record");
    }
    const three = [this.changes, next.grants, next.changes];
    checkEach(three, message, sigs);
    for (const signer of three) checkEnough(signer, sigs);
    return next;
  }

  static {
    Object.freeze(this);
  }
}

/** Counted from 1. */
function readSeq(f: Fields): number {
  return f.whole("seq") || f.bad("seq", "1 or more");
}

/** Takes back one layer, and everything above it. Send it with the grant: `Grant.withRevoke`. */
export interface Revoke {
  readonly org: string;
  /** The layer's. */
  readonly id: string;
}

export const Revoke = Object.freeze<Content<Revoke>>({
  kind: "revoke",
  names: Object.freeze(["org", "id"]),
  readContent: (f) => Object.freeze({ org: f.name("org"), id: f.hex("id", 32) }),
  values: ({ org, id }) => ({ org, id }),
});

/** One revoked layer: its id, and its `until`. */
export interface RevokedLayer {
  readonly id: string;
  readonly until: number;
}

/** The organization's own list of every layer that is revoked and could still be in force. */
export interface RevokedList {
  readonly org: string;
  /** Only goes up. */
  readonly seq: number;
  readonly from: number;
  /** Sorted by `id`, each once. */
  readonly ids: readonly RevokedLayer[];
}

export const RevokedList = Object.freeze<Content<RevokedList>>({
  kind: "revoked",
  names: Object.freeze(["org", "seq", "from", "ids"]),
  readContent: (f) =>
    Object.freeze({
      org: f.name("org"),
      seq: readSeq(f),
      from: f.whole("from"),
      ids: readIds(f),
    }),
  values: ({ org, seq, from, ids }) => ({ org, seq, from, ids: ids.map(({ id, until }) => ({ id, until })) }),
});

function readIds(f: Fields): readonly RevokedLayer[] {
  let last = "";
  const one = f.list("ids").map((entry) => {
    const e = new Fields(entry, "entry", ["id", "until"]);
    const id = e.hex("id", 32);
    if (last >= id) f.bad("ids", "sorted by id, each once");
    last = id;
    return Object.freeze({ id, until: e.whole("until") });
  });
  return Object.freeze(one);
}

/** Only for a list that was checked, so it is no method, and the package does not export it. */
export let takeList: (revoked: Revoked, list: RevokedList) => void;

/**
 * What a verifier has heard about revoked layers of one organization, single
 * ones and lists together. Keep it where it survives a restart:
 * `JSON.stringify(revoked)`, and `Revoked.from`.
 *
 * It only ever grows, but for `forget`: a later list that leaves a layer out
 * does not bring it back.
 */
export class Revoked {
  /** Whose layers these are. A verifier of another organization refuses it. */
  readonly org: string;
  readonly #ids = new Map<string, number>();
  #seq = 0;
  #from = 0;

  /** For a verifier that has heard nothing yet. */
  constructor(org: string) {
    this.org = org;
  }

  /** Reads back what `toJSON` gave. */
  static from(value: unknown): Revoked {
    const f = new Fields(normal(value), "revoked", ["org", "seq", "from", "ids"]);
    const out = new Revoked(f.name("org"));
    out.#seq = f.whole("seq");
    out.#from = f.whole("from");
    for (const { id, until } of readIds(f)) out.add(id, until);
    return out;
  }

  toJSON(): { org: string; seq: number; from: number; ids: RevokedLayer[] } {
    const ids = Array.from(this.#ids, ([id, until]) => ({ id, until }));
    return {
      org: this.org,
      seq: this.#seq,
      from: this.#from,
      ids: ids.sort((a, b) => (a.id < b.id ? -1 : 1)),
    };
  }

  /** The highest `seq` of the lists taken so far; 0 for none. */
  get seq(): number {
    return this.#seq;
  }

  /** The latest `from` of those lists: how fresh the organization's word is. */
  get from(): number {
    return this.#from;
  }

  has(id: string): boolean {
    return this.#ids.has(id);
  }

  add(id: string, until: number): void {
    if (!isHex(id, 32) || !Number.isSafeInteger(until)) throw new TypeError("a layer's id, and its until");
    this.#ids.set(id, Math.max(until, this.#ids.get(id) ?? 0));
  }

  static {
    takeList = (revoked, list) => {
      if (list.seq < revoked.#seq) throw new Refusal("list_too_old", "a newer list has been seen");
      revoked.#seq = list.seq;
      revoked.#from = Math.max(revoked.#from, list.from);
      for (const { id, until } of list.ids) revoked.add(id, until);
    };
  }

  /** Drops what has ended by itself, so that this does not grow for ever. `now` is in seconds. */
  forget(now: number): void {
    checkClock(now);
    for (const [id, until] of this.#ids) if (until <= now) this.#ids.delete(id);
  }
}
