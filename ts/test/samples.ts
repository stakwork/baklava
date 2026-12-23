/** How to read `samples/`, and to run one of them. */

import { strict as assert } from "node:assert";
import { readdirSync, readFileSync } from "node:fs";

import { AppSaysNo, parse, Refusal, Revoked, Trust, Verifier } from "../src/index.ts";
import type { Alg, Lasts, RevokedLayer, Stack } from "../src/index.ts";
import { Book, bytes, Demo, readJson, repo, text } from "./demo.ts";
import type { DemoTerms } from "./demo.ts";

export interface Given {
  readonly now: number;
  readonly trust: { readonly org: string };
  readonly names: readonly string[];
  readonly algs: readonly Alg[];
  readonly revoked: { readonly seq: number; readonly from: number; readonly ids: readonly RevokedLayer[] };
  readonly used: readonly { readonly org: string; readonly app: string; readonly id: string }[];
  readonly asks: number;
  readonly list_age?: number;
}

export interface Sample {
  readonly name: string;
  readonly rule: string;
  readonly check: string;
  readonly sent?: string;
  readonly sent_hex?: string;
  readonly given?: Partial<Given>;
  readonly expect: string;
  readonly gives?: unknown;
  readonly signed?: unknown;
}

export interface Rule {
  readonly id: string;
  readonly says: string;
  readonly refused: readonly string[];
  readonly good: readonly string[];
  readonly none_refused?: string;
}

export interface Setup {
  readonly given: Given;
  readonly app: {
    readonly name: string;
    readonly list_bytes: number;
    readonly types: Readonly<Record<string, { readonly used: string; readonly lasts: number }>>;
  };
  readonly keys: readonly { label: string; alg: Alg; key: string; secret: string }[];
}

/** A field this test does not know could be one that changes what a sample means. */
function only(what: string, object: object, names: string): void {
  for (const name of Object.keys(object)) {
    assert.ok(names.split(" ").includes(name), `${what} has a field nobody here knows: ${name}`);
  }
}

const GIVEN = "now trust names algs revoked used asks list_age";

/** Every file there is, so that a new one cannot be missed. */
export function readSamples(): { setup: Setup; rules: readonly Rule[]; samples: readonly Sample[] } {
  const samples: Sample[] = [];
  for (const file of readdirSync(repo("samples/"))) {
    if (["README.md", "setup.json", "rules.json"].includes(file)) continue;
    assert.match(file, /\.json$/, `nobody here knows what samples/${file} is`);
    const read = readJson(`samples/${file}`);
    only(file, read, "samples");
    assert.ok(read.samples.length > 0, `${file} has no samples`);
    samples.push(...read.samples);
  }
  for (const s of samples) {
    only(s.name, s, "name rule check sent sent_hex given expect gives signed");
    only(s.name, s.given ?? {}, GIVEN);
    assert.ok((s.sent === undefined) !== (s.sent_hex === undefined), `${s.name}: one of sent and sent_hex`);
  }
  const setup: Setup = readJson("samples/setup.json");
  only("setup.json", setup, "about given app keys");
  only("setup.json", setup.given, GIVEN);
  only("setup.json", setup.app, "name list_bytes types");
  const { rules } = readJson("samples/rules.json");
  for (const rule of rules) only(rule.id, rule, "id says refused good none_refused");
  assert.ok(samples.length > 0 && rules.length > 0 && setup.keys.length > 0);
  return { setup, rules, samples };
}

export const spec = (): string => readFileSync(repo("SPEC.md"), "utf8");

export const sent = (s: Sample): Uint8Array =>
  s.sent === undefined ? Uint8Array.from(Buffer.from(s.sent_hex!, "hex")) : bytes(s.sent);

/**
 * The samples whose trust record is what breaks the rule. In any other, what is
 * given is good, so that it is `sent` that is refused.
 */
const WRONG_SETUP = [
  "a trust record put there by hand with sigs",
  "a trust record with a kind of key this app does not take",
  "a first record that names one before it",
  "a second record that names none before it",
];

function stackValue({ org, app, layers }: Stack<DemoTerms>) {
  return { org, app, layers: layers.map((l) => ({ ...l, holder: l.holder.toValue() })) };
}

const byId = (a: RevokedLayer, b: RevokedLayer) => (a.id < b.id ? -1 : 1);

/** Does what the sample asks, with what it gives. */
async function gives(setup: Setup, s: Sample, sent: Uint8Array): Promise<unknown> {
  const given: Given = { ...setup.given, ...s.given };
  const { now } = given;
  const lasts = ({ used, lasts }: { used: string; lasts: number }): Lasts => {
    assert.ok(used === "once" || used === "standing");
    return used === "once" ? { once: lasts } : { standing: lasts };
  };
  const types = Object.fromEntries(Object.entries(setup.app.types).map(([name, one]) => [name, lasts(one)]));
  const { name, list_bytes: listBytes } = setup.app;
  const app = new Demo(
    { name, algs: given.algs, types, listBytes, listAge: given.list_age },
    given.names[0]!,
  );
  let v: Verifier<DemoTerms, number>;
  try {
    v = new Verifier(app, Trust.from(given.trust), given.names);
  } catch (e) {
    assert.ok(WRONG_SETUP.includes(s.name), `${s.name}: its own setup is ${e}`);
    throw e;
  }
  const { seq, from, ids } = given.revoked;
  const revoked = Revoked.from({ org: given.trust.org, seq, from, ids: [...ids].sort(byId) });
  const change = (how: () => void) => {
    const before = JSON.stringify(revoked);
    try {
      how();
    } catch (e) {
      assert.equal(JSON.stringify(revoked), before, `${s.name}: a refused one changes nothing`);
      throw e;
    }
    const { org: _, ...after } = revoked.toJSON();
    return { revoked: after };
  };

  switch (s.check) {
    case "json":
      parse(sent);
      return {};
    case "grant":
      return stackValue(v.grant(sent, now, revoked));
    case "token":
      return stackValue(v.token(text(sent), given.asks, now, revoked).stack);
    case "action": {
      const book = new Book(given.used);
      const checked = v.action(sent, now, revoked);
      const allowed =
        checked.used === "standing" ? checked.allowed : await checked.unrecorded.record(now, book);
      const { last } = book;
      return {
        ...stackValue(allowed.stack),
        type: allowed.action.type,
        body: allowed.action.body,
        signed_by: allowed.signedBy.map((key) => key.toValue()),
        records: last ? { org: last.org, app: last.app, id: last.id, keep_until: last.keepUntil } : "nothing",
      };
    }
    case "revoke":
      return change(() => v.revoke(sent, revoked));
    case "revoked":
      return change(() => v.revokedList(sent, now, revoked));
    case "root": {
      const trust = v.change(sent);
      return { trust: trust.toJSON(), id: trust.id };
    }
    default:
      assert.fail(`${s.name}: no such check: ${s.check}`);
  }
}

/** How it ended: `ok` and what it gave, a code, or the app's own no. Anything else is a fault, and thrown. */
export async function run(
  setup: Setup,
  s: Sample,
  bytes = sent(s),
): Promise<{ end: string; gave?: unknown }> {
  try {
    return { end: "ok", gave: await gives(setup, s, bytes) };
  } catch (e) {
    if (e instanceof Refusal) return { end: e.code };
    if (e instanceof AppSaysNo) return { end: "app_says_no" };
    throw e;
  }
}
