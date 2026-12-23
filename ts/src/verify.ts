/** Sections 9 and 10: the app's part, and checking everything in one place. */

import { Action } from "./action.ts";
import { AppSaysNo, printable, Refusal } from "./errors.ts";
import { carried, Grant, MADE_FOR_ONE } from "./grant.ts";
import { checkClock, Fields, isName, parse, parseUpTo } from "./json.ts";
import type { Json, JsonObject } from "./json.ts";
import type { Alg, PublicKey } from "./keys.ts";
import { Revoke, RevokedList, takeList, Trust } from "./org.ts";
import type { Revoked } from "./org.ts";
import { Signed } from "./signed.ts";
import type { Signer } from "./signer.ts";
import { Token } from "./token.ts";

/** How many seconds `from` may be ahead of the verifier's clock. `until` gets nothing. */
export const AHEAD = 60;

/** Whether an action type is used once or stands, and the most seconds between its `from` and `until`. */
export type Lasts = { readonly once: number } | { readonly standing: number };

/** What an app is specified by, but for its terms and bodies (section 9). A `Verifier` takes them once, when it is made. */
export interface Rules {
  readonly name: string;
  /** The kinds of key it takes. Any other refuses whatever names it. */
  readonly algs: readonly Alg[];
  /** Each action type by name. Any other is refused. */
  readonly types: Readonly<Record<string, Lasts>>;
  /** The most bytes a revoked list may have. */
  readonly listBytes: number;
  /**
   * The greatest age, in seconds, of the newest revoked list. Past it, or with
   * no list yet, everything is refused. Leave it out to ask for no list.
   */
  readonly listAge?: number | undefined;
}

/**
 * The app's part. `T` is one layer's terms, read; `A` is what is asked for: an
 * action's body, read, or what an endpoint that takes tokens was called for.
 *
 * It reads the terms of one layer and judges one layer at a time. That every
 * layer must allow is not up to it. None of it is async.
 */
export interface App<T, A> {
  readonly rules: Rules;

  /**
   * Reads the terms of one layer. Whatever is not taken with `take` is a term
   * this app does not know, and refuses the grant: so a term cannot be
   * overlooked.
   */
  terms(terms: Terms): T;

  /**
   * Reads the body of an action, whose type is one of the rules'. Its
   * signatures and times are good by now; no layer has been judged. To say no,
   * throw an {@link AppSaysNo}.
   *
   * Nobody can tell what the app leaves unread in it, so say no to a field that
   * is not known.
   */
  ask(action: Action): A;

  /**
   * `true` if this one layer allows it, else why not. Nothing but `true` is a
   * yes. Terms only limit: nothing in one layer can make up for another. What a
   * missing term means is the app's, and the same in every layer.
   *
   * What was spent so far is not for here: a limit that counts is reserved
   * under every layer's id, before acting.
   */
  judge(layer: OneLayer<T>, ask: A): true | string;
}

/** The terms of one layer, which keep track of what the app has read. */
export class Terms {
  readonly #all: JsonObject;
  readonly #known = new Set<string>();
  #wrong: Refusal | undefined;

  constructor(all: JsonObject) {
    this.#all = all;
  }

  /**
   * Reads the term `name`, which the app knows. `undefined` if this layer lacks
   * it. If `read` gives `undefined` it is not written as the app says, and what
   * the app cannot read it must refuse. That goes for what is inside it too:
   * only the names of the terms themselves are kept track of.
   *
   * {@link asText}, {@link asWhole} and {@link asTexts} read the usual ones.
   */
  take<V>(name: string, read: (value: Json) => V | undefined): V | undefined {
    this.#known.add(name);
    const value = this.#all[name];
    if (value === undefined) return undefined;
    // Set first: `read` may throw, and the app may catch that.
    const before = this.#wrong;
    this.#wrong ??= new Refusal("unknown_term", `${name} is not written as it must be`);
    const term = notAsync("what reads a term", read(value));
    if (term === undefined) throw this.#wrong;
    this.#wrong = before;
    return term;
  }

  /** Refuses what the app did not take, and what it took and could not read, even if it caught that. */
  checkAllTaken(): void {
    if (this.#wrong) throw this.#wrong;
    const unknown = Object.keys(this.#all).find((name) => !this.#known.has(name));
    if (unknown !== undefined) throw new Refusal("unknown_term", `no such term: ${printable(unknown)}`);
  }
}

/** A promise has no limits in it to compare with, so all would be allowed. */
function notAsync<V>(what: string, value: V): V {
  if (typeof (value as { then?: unknown } | null | undefined)?.then === "function") {
    throw new TypeError(`${what} must not be async`);
  }
  return value;
}

/** Nor has what is left out. */
function asked<A>(ask: A): A {
  if (ask === undefined) throw new TypeError("it must be said what is asked for");
  return notAsync("what is asked for", ask);
}

/** Reads text. */
export const asText = (value: Json): string | undefined => (typeof value === "string" ? value : undefined);

/** Reads a whole number, 0 or more. */
export const asWhole = (value: Json): number | undefined =>
  typeof value === "number" && value >= 0 ? value : undefined;

/** Reads a list of text. */
export const asTexts = (value: Json): readonly string[] | undefined =>
  Array.isArray(value) && value.every((one) => typeof one === "string") ? value : undefined;

/** One layer of a grant that was checked. */
export interface OneLayer<T> {
  /** What an app counts under: no holder can choose it. */
  readonly id: string;
  readonly holder: Signer;
  readonly from: number;
  readonly until: number;
  readonly terms: T;
}

/** Only this module has it, so only this module makes what it guards. */
const HERE = Symbol("baklava");

function onlyHere(from: typeof HERE): void {
  if (from !== HERE) throw new TypeError("only a Verifier makes this");
}

/**
 * Every layer of a grant whose signatures, times and terms are good.
 *
 * By itself this is NOT permission: a grant is no secret, and nobody has shown
 * yet that they hold it.
 */
export class Stack<T> {
  readonly org: string;
  readonly app: string;
  /** The organization's layer first. An app that counts, counts under each. */
  readonly layers: readonly OneLayer<T>[];

  constructor(from: typeof HERE, grant: Grant, layers: readonly OneLayer<T>[]) {
    onlyHere(from);
    this.org = grant.org;
    this.app = grant.app;
    this.layers = Object.freeze(layers);
    Object.freeze(this);
  }

  /**
   * The one layer the organization signed itself. A name an app must be able to
   * rely on is read from here.
   */
  get first(): OneLayer<T> {
    return this.layers[0]!;
  }

  /** The layer whose holder acts. */
  get last(): OneLayer<T> {
    return this.layers[this.layers.length - 1]!;
  }
}

/**
 * A token that was checked against `ask`: whoever sent it may do that, and
 * nothing else. Only a `Verifier` makes one.
 *
 * If the app counts (section 9), it has yet to reserve under each layer.
 */
export class Carried<T, A> {
  readonly stack: Stack<T>;
  /** What the endpoint was called for. */
  readonly ask: A;

  constructor(from: typeof HERE, stack: Stack<T>, ask: A) {
    onlyHere(from);
    this.stack = stack;
    this.ask = ask;
    Object.freeze(this);
  }
}

interface Passed<T, A> {
  readonly stack: Stack<T>;
  readonly action: Action;
  /** The body, as the app read it. The app's own object: do not change it while it is recorded. */
  readonly ask: A;
  /**
   * The id of what was signed: the same content always has the same one. Not
   * the action's own `id` field, which its signer chose.
   */
  readonly signedId: string;
  /** The keys that signed the action. */
  readonly signedBy: readonly PublicKey[];
}

/**
 * An action that may be done: its signatures, times and place are good, every
 * layer allows it, and if it is used once, that is recorded. Only a `Verifier`
 * makes one.
 *
 * If the app counts (section 9), it has yet to reserve under each layer.
 */
export class Allowed<T, A> implements Passed<T, A> {
  readonly #passed: Passed<T, A>;

  constructor(from: typeof HERE, passed: Passed<T, A>) {
    onlyHere(from);
    this.#passed = passed;
    Object.freeze(this);
  }

  get stack(): Stack<T> {
    return this.#passed.stack;
  }
  get action(): Action {
    return this.#passed.action;
  }
  get ask(): A {
    return this.#passed.ask;
  }
  get signedId(): string {
    return this.#passed.signedId;
  }
  get signedBy(): readonly PublicKey[] {
    return this.#passed.signedBy;
  }
}

/** An action that was checked in full. */
export type Checked<T, A> =
  /**
   * It may be done, now, and again as long as it still passes this check. Check
   * it anew each time: its grant may have been revoked, or the organization's
   * keys changed.
   */
  | { readonly used: "standing"; readonly allowed: Allowed<T, A> }
  /** It may be done once it is recorded. */
  | { readonly used: "once"; readonly unrecorded: Unrecorded<T, A> };

/**
 * An action used once that passed every check but the last: whether it was used
 * before. It can be looked at, and it is not permission.
 */
export class Unrecorded<T, A> {
  readonly #passed: Passed<T, A>;
  #recorded = false;

  constructor(from: typeof HERE, passed: Passed<T, A>) {
    onlyHere(from);
    this.#passed = passed;
    Object.freeze(this);
  }

  get stack(): Stack<T> {
    return this.#passed.stack;
  }
  get action(): Action {
    return this.#passed.action;
  }
  get ask(): A {
    return this.#passed.ask;
  }

  /**
   * Records it, and only then hands out the permission. Do this soon after the
   * check, which was for the time given then; `now` is the time now.
   *
   * It can be called once. After that, whatever came of it, check the action
   * again.
   *
   * A {@link Refusal} is `already_used`, or that it has ended since it was
   * checked. Any other error is the store's: it is not known then whether it was
   * recorded, and it is not permission either.
   */
  async record(now: number, used: Used): Promise<Allowed<T, A>> {
    // Set before anything is waited for, so that of two calls at once one goes on.
    if (this.#recorded) throw new TypeError("record was called before: check the action again");
    this.#recorded = true;
    const { stack, action } = this.#passed;
    // Past it, a record of an earlier use may be gone already.
    checkClock(now);
    checkTimes("the action", action, now);
    for (const layer of stack.layers) checkTimes("a layer", layer, now);
    const recorded = await used.record({
      org: stack.org,
      app: stack.app,
      id: action.id,
      // Past the largest whole number there is, a sum is not exact.
      keepUntil: Math.min(action.until + AHEAD, Number.MAX_SAFE_INTEGER),
    });
    if (recorded === "new") return new Allowed(HERE, this.#passed);
    if (recorded === "known") throw new Refusal("already_used", "this action was used before");
    throw new TypeError('a record is "new" or "known"');
  }
}

/** What is recorded of an action used once. */
export interface Use {
  readonly org: string;
  readonly app: string;
  /** The action's `id` field. */
  readonly id: string;
  /** When it may be forgotten. */
  readonly keepUntil: number;
}

/** Where a verifier records the actions it has used. */
export interface Used {
  /**
   * Records it, unless it is there already, in ONE step: of two calls at once
   * for the same `org`, `app` and `id`, one gets `"new"`. Return only when it
   * would survive a crash.
   */
  record(use: Use): Promise<"new" | "known"> | "new" | "known";
}

type Limits = Omit<Rules, "types"> & { readonly types: ReadonlyMap<string, { once: boolean; most: number }> };

/**
 * Checks what comes in, for one organization and one app, under the names this
 * verifier answers to.
 *
 * It keeps nothing: the caller gives the time, in whole seconds, and what it
 * knows to be revoked, and makes a new one when the organization's keys change.
 */
export class Verifier<T, A> {
  readonly app: App<T, A>;
  /** The record it goes by. */
  readonly trust: Trust;
  readonly #rules: Limits;
  readonly #names: readonly string[];

  /** `names` is the verifier's own, and those of groups it is in. */
  constructor(app: App<T, A>, trust: Trust, names: readonly string[]) {
    this.app = app;
    this.trust = trust;
    this.#rules = readRules(app.rules);
    // A text is a list of its letters, too.
    this.#names = Array.isArray(names) ? Array.from(names) : [];
    if (this.#names.length === 0 || !this.#names.every(isName)) {
      throw new Refusal("malformed", "a verifier has a name");
    }
    if (
      ![trust.grants, trust.changes].every((s) => s.keys().every((k) => this.#rules.algs.includes(k.alg)))
    ) {
      throw new Refusal("unknown_alg", "the trust record has a kind of key this app does not take");
    }
    Object.freeze(this);
  }

  /** Checks `{ "action", "grant" }`, for an endpoint that takes actions. */
  action(bytes: Uint8Array, now: number, revoked: Revoked): Checked<T, A> {
    const { algs, types } = this.#rules;
    const f = new Fields(parse(bytes), "message", ["action", "grant"]);
    const grant = Grant.read(f.get("grant"), algs);
    const signed = Signed.read(Action, f.get("action"), algs);
    const stack = this.#stack(grant, now, revoked);

    const [action, last] = [signed.content, grant.last];
    if (last.proof !== "sign") {
      throw new Refusal("wrong_proof", "this grant is for a token, not for actions");
    }
    if (action.grant !== grant.id) {
      throw new Refusal("bad_signature", "the action was signed under another grant");
    }
    if (!this.#names.includes(action.at)) {
      throw new Refusal("wrong_place", "the action is for another place");
    }
    const lasts = types.get(action.type);
    if (!lasts) throw new Refusal("unknown_type", `no such type: ${printable(action.type)}`);
    checkTimes("the action", action, now);
    if (action.until - action.from > lasts.most) {
      throw new Refusal("lasts_too_long", `it may last ${lasts.most} seconds at most`);
    }
    const signedBy = Object.freeze(last.holder.check(signed.message, signed.sigs));

    const ask = asked(this.app.ask(action));
    this.#judge(stack, ask);
    const passed = Object.freeze({ stack, action, ask, signedId: signed.id, signedBy });
    return lasts.once
      ? { used: "once", unrecorded: new Unrecorded(HERE, passed) }
      : { used: "standing", allowed: new Allowed(HERE, passed) };
  }

  /**
   * Checks a token against what the endpoint was called for. Only for an
   * endpoint that takes tokens: whoever sees one can use it.
   *
   * What it gives allows `ask`, and nothing else.
   */
  token(text: string, ask: A, now: number, revoked: Revoked): Carried<T, A> {
    asked(ask);
    // This also checks that its secret is the last holder's.
    const { grant } = Token.parse(text, this.#rules.algs);
    const stack = this.#stack(grant, now, revoked);
    this.#judge(stack, ask);
    return new Carried(HERE, stack, ask);
  }

  /**
   * Checks a grant by itself, to show what it says or whether it is still good.
   * It proves nothing about whoever sent it.
   */
  grant(bytes: Uint8Array, now: number, revoked: Revoked): Stack<T> {
    return this.#stack(Grant.parse(bytes, this.#rules.algs), now, revoked);
  }

  /**
   * Takes `{ "grant", "revoke" }`: one layer, taken back by someone who may. It
   * changes `revoked` only if it does not throw.
   */
  revoke(bytes: Uint8Array, revoked: Revoked): void {
    this.#checkOrg(revoked.org);
    const { algs } = this.#rules;
    const f = new Fields(parse(bytes), "message", ["grant", "revoke"]);
    const grant = Grant.read(f.get("grant"), algs);
    const { content, message, sigs } = Signed.read(Revoke, f.get("revoke"), algs);
    this.#checkForUs(grant);
    this.#checkOrg(content.org);
    grant.checkSignatures(this.trust.grants);

    const upTo = grant.upTo(content.id);
    if (!upTo) throw new Refusal("malformed", "the layer it takes back is not in the grant beside it");
    // The organization, whoever stands under the layer, or its holder.
    const under = upTo.layers;
    let why = new Refusal("bad_signature", "signed by someone who may not");
    for (const signer of [this.trust.grants, ...under.map((layer) => layer.holder)]) {
      try {
        signer.check(message, sigs);
      } catch (e) {
        if (!(e instanceof Refusal)) throw e;
        if (e.code === "not_enough") why = e;
        continue;
      }
      revoked.add(content.id, Math.min(...under.map((layer) => layer.until)));
      return;
    }
    throw why;
  }

  /** Takes the organization's own revoked list. It changes `revoked` only if it does not throw. */
  revokedList(bytes: Uint8Array, now: number, revoked: Revoked): void {
    checkClock(now);
    this.#checkOrg(revoked.org);
    const { algs, listBytes } = this.#rules;
    const list = Signed.read(RevokedList, parseUpTo(bytes, listBytes), algs);
    this.#checkOrg(list.content.org);
    if (list.content.from > now + AHEAD) throw new Refusal("not_yet", "the list is dated in the future");
    this.trust.grants.check(list.message, list.sigs);
    takeList(revoked, list.content);
  }

  /**
   * Checks the next trust record. Keep what this gives where it survives a
   * restart, then make a new verifier with it: grants that do not satisfy the
   * new keys stop at once.
   */
  change(bytes: Uint8Array): Trust {
    return this.trust.takeNext(Signed.parse<Trust>(Trust, bytes, this.#rules.algs));
  }

  #checkOrg(org: string): void {
    if (org !== this.trust.org) throw new Refusal("wrong_org", "it is another organization's");
  }

  #checkForUs(grant: Grant): void {
    this.#checkOrg(grant.org);
    if (grant.app !== this.#rules.name) throw new Refusal("wrong_app", "the grant is for another app");
  }

  /** Steps 2 and 3 of section 10. */
  #stack(grant: Grant, now: number, revoked: Revoked): Stack<T> {
    checkClock(now);
    const { listAge } = this.#rules;
    if (listAge !== undefined && (revoked.seq === 0 || now - revoked.from > listAge)) {
      throw new Refusal("list_too_old", "no word on what is revoked for too long");
    }
    this.#checkOrg(revoked.org);
    this.#checkForUs(grant);
    grant.checkSignatures(this.trust.grants);
    const { ids } = grant;
    const layers = grant.layers.map((layer, i) => {
      const id = ids[i]!;
      const key = carried(layer);
      if (key && (this.trust.grants.names(key) || this.trust.changes.names(key))) {
        throw new Refusal("wrong_proof", MADE_FOR_ONE);
      }
      checkTimes("a layer", layer, now);
      if (revoked.has(id)) throw new Refusal("revoked", `layer ${id} was taken back`);
      const taken = new Terms(layer.terms);
      const terms = notAsync("`terms`", this.app.terms(taken));
      taken.checkAllTaken();
      const { holder, from, until } = layer;
      return Object.freeze({ id, holder, from, until, terms });
    });
    return new Stack(HERE, grant, layers);
  }

  /** Step 5: every layer must allow it. */
  #judge(stack: Stack<T>, ask: A): void {
    for (const layer of stack.layers) {
      const said: unknown = this.app.judge(layer, ask);
      if (said !== true) throw new AppSaysNo(typeof said === "string" ? said : "no yes from the app");
    }
  }
}

/** A copy, checked: `rules` may be anything a caller wrote. */
function readRules({ name, algs, types, listBytes, listAge }: Rules): Limits {
  const bad = (what: string): never => {
    throw new Refusal("malformed", what);
  };
  const whole = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;
  if (!isName(name)) bad("an app has a name");
  if (!whole(listBytes)) bad("the size of a list is a whole number of bytes");
  if (listAge !== undefined && !whole(listAge)) bad("the age of a list is a whole number of seconds");
  const read = Object.entries(types).map(([type, lasts]) => {
    const once = "once" in lasts;
    const most = "once" in lasts ? lasts.once : lasts.standing;
    if (!isName(type) || !whole(most) || (once && "standing" in lasts)) {
      bad("an action type has a name, and lasts a whole number of seconds");
    }
    return [type, { once, most }] as const;
  });
  // A Map: an object would find `constructor`, which is a name, in its prototype.
  return Object.freeze({ name, algs: [...algs], types: new Map(read), listBytes, listAge });
}

function checkTimes(what: string, { from, until }: { from: number; until: number }, now: number): void {
  if (from > now + AHEAD) throw new Refusal("not_yet", `${what} has not started`);
  if (now >= until) throw new Refusal("expired", `${what} has ended`);
}
