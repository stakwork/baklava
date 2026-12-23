/**
 * Making things, signing outside the package, recording, and an app that is
 * careless: rust/tests/making.rs and properties.rs, in TypeScript.
 */

import { strict as assert } from "node:assert";
import { createSign, generateKeyPairSync, randomBytes, webcrypto } from "node:crypto";
import { test } from "node:test";
import { inspect } from "node:util";

import {
  Action,
  ALGS,
  Allowed,
  AppSaysNo,
  asText,
  asTexts,
  asWhole,
  Carried,
  CODES,
  Grant,
  isName,
  MAX_BYTES,
  newNonce,
  parse,
  PublicKey,
  Refusal,
  Revoke,
  Revoked,
  RevokedList,
  SecretKey,
  Signed,
  Signer,
  sigFromOutside,
  Stack,
  Token,
  Trust,
  Unrecorded,
  Verifier,
  write,
} from "../src/index.ts";
import type { App, Code, Content, Layer, OneLayer, Sig, Terms, Use, Used } from "../src/index.ts";
import { Book, bytes, Demo, NOW, readJson, refuses, testKey, text } from "./demo.ts";
import type { DemoTerms } from "./demo.ts";

const key = (label: string) => testKey("ed25519", label);
const holder = (k: SecretKey) => Signer.single(k.publicKey);
const hex = (byte: number, length: number) => byte.toString(16).padStart(2, "0").repeat(length);
const none = () => new Revoked("acme");

const layer = (nonce: number, who: Signer, pass: number, more: Partial<Layer> = {}): Layer => ({
  nonce: hex(nonce, 16),
  from: 1_798_000_000,
  until: 1_798_600_000,
  holder: who,
  proof: "sign",
  pass,
  terms: {},
  ...more,
});

const carried = (nonce: number, k: SecretKey, pass: number, more: Partial<Layer> = {}) =>
  layer(nonce, holder(k), pass, { proof: "carry", ...more });

const trust = Trust.first("acme", holder(key("org")), holder(key("offline")));
const verifier = () => new Verifier(new Demo(), trust, ["node-1"]);

/** Signed by the organization's one key. */
function first(l: Layer): Grant {
  const g = Grant.first("acme", "demo", l);
  return g.add(key("org").sign(g.message));
}

const newAction = (g: Grant, type: string): Action => ({
  grant: g.id,
  at: "node-1",
  type,
  id: hex(7, 16),
  from: NOW - 10,
  until: NOW + 600,
  body: { sats: 5 },
});

function signed<T>(what: Content<T>, content: T, ...by: SecretKey[]): Signed<T> {
  const s = Signed.make(what, content);
  for (const k of by) s.add(k.sign(s.message));
  return s;
}

function unrecorded(sent: Uint8Array, v = verifier()) {
  const checked = v.action(sent, NOW, none());
  assert.ok(checked.used === "once");
  return checked.unrecorded;
}

const refusesAsync = (code: Code, what: Promise<unknown>) =>
  assert.rejects(what, (e) => e instanceof Refusal && e.code === code, code);

/** The app of the example, which reads the terms and body of section 9. */
const shop: App<{ servers: readonly string[]; sats: number }, number> = {
  rules: { name: "strut-run", algs: ALGS, listBytes: MAX_BYTES, types: { run: { once: 3_600 } } },
  terms(t) {
    t.take("levels", asTexts);
    return { servers: t.take("servers", asTexts) ?? [], sats: t.take("sats", asWhole) ?? 0 };
  },
  ask({ body }) {
    const sats = (body["input"] as { sats?: number }).sats;
    if (sats === undefined || body["workflow"] !== "pay-invoice") throw new AppSaysNo("not a run");
    return sats;
  },
  judge: ({ terms }, sats) => (sats <= terms.sats && terms.servers.includes("node-1")) || "no",
};

test("the payment example, which Node made and signed, is accepted", async () => {
  const example = readJson("examples/payment.json");
  const v = new Verifier(shop, Trust.from(example.trust), ["node-1"]);
  const check = () => v.action(write(example.sent), NOW, none());
  const checked = check();
  assert.ok(checked.used === "once");
  const allowed = await checked.unrecorded.record(NOW, new Book());
  assert.equal(allowed.ask, 120_000);
  assert.equal(allowed.signedId, example.ids.action);
  assert.equal(allowed.stack.last.id, example.ids.layer);
  assert.equal(allowed.signedBy.length, 2);
  example.sent.action.sigs = example.one_person;
  refuses("not_enough", check);
});

// A chip gives r and s, and now and then the upper s.
test("a signature made outside", async () => {
  const { message } = signed(Action, newAction(first(layer(1, holder(key("a")), 0)), "pay"));
  const orders = {
    p256: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
    secp256k1: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  };
  const raw = (sig: Sig) => Uint8Array.from(Buffer.from(sig.sig, "hex"));
  for (const alg of ["p256", "secp256k1"] as const) {
    const chip = testKey(alg, "chip");
    const { publicKey } = chip;
    const low = raw(chip.sign(message));
    const s = BigInt(`0x${Buffer.from(low.subarray(32)).toString("hex")}`);
    const upper = (orders[alg] - s).toString(16).padStart(64, "0");
    const high = Uint8Array.from([...low.subarray(0, 32), ...Buffer.from(upper, "hex")]);
    assert.ok(publicKey.verifies(message.bytes, low) && !publicKey.verifies(message.bytes, high), alg);
    for (const one of [low, high]) {
      assert.deepEqual(sigFromOutside(publicKey, message, one), chip.sign(message));
    }
    for (const bad of [new Uint8Array(64), new Uint8Array(0), low.subarray(1), Uint8Array.of(...low, 0)]) {
      refuses("bad_signature", () => sigFromOutside(publicKey, message, bad));
    }
    refuses("bad_signature", () => sigFromOutside(testKey(alg, "stranger").publicKey, message, low));

    // OpenSSL makes either s, and DER unless it is asked for the 64 bytes.
    const pair = generateKeyPairSync("ec", { namedCurve: alg === "p256" ? "P-256" : "secp256k1" });
    const point = pair.publicKey.export({ format: "der", type: "spki" }).subarray(-65);
    const by = new PublicKey(alg, hex(2 + (point[64]! & 1), 1) + point.subarray(1, 33).toString("hex"));
    for (let i = 0; i < 20; i++) {
      const made = (dsaEncoding: "der" | "ieee-p1363") =>
        createSign("sha256").update(message.bytes).sign({ key: pair.privateKey, dsaEncoding });
      const taken = sigFromOutside(by, message, made("ieee-p1363"));
      assert.ok(by.verifies(message.bytes, raw(taken)), alg);
      refuses("bad_signature", () => sigFromOutside(by, message, made("der")));
    }
  }
  const card = key("card");
  sigFromOutside(card.publicKey, message, raw(card.sign(message)));

  // What a browser makes with a key it does not show.
  const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const point = Buffer.from(await webcrypto.subtle.exportKey("raw", pair.publicKey));
  const by = new PublicKey("p256", hex(2 + (point[64]! & 1), 1) + point.subarray(1, 33).toString("hex"));
  const how = { name: "ECDSA", hash: "SHA-256" };
  const sig = await webcrypto.subtle.sign(how, pair.privateKey, Uint8Array.from(message.bytes));
  sigFromOutside(by, message, new Uint8Array(sig));
});

test("nothing is made that a verifier would refuse to read", () => {
  const a = holder(key("a"));
  const build = (more: Partial<Layer>) => Grant.first("acme", "demo", layer(1, a, 3, more));
  const wrong = (terms: object) => ({ terms: terms as Layer["terms"] });
  build({});
  const bad: Record<string, Partial<Layer>> = {
    "ends as it starts": { until: 1_798_000_000 },
    "ends too late": { until: 2 ** 53 },
    "starts before 1970": { from: -1 },
    "starts at no time": { from: NaN },
    "passes on too often": { pass: 16 },
    "passes on less": { pass: -1 },
    "an upper nonce": { nonce: hex(0xab, 16).toUpperCase() },
    "a short nonce": { nonce: hex(1, 15) },
    "a nonce and a line end": { nonce: `${hex(1, 16)}\n` },
    "a term with a space": wrong({ "a b": 1 }),
    "a null": wrong({ a: null }),
    nothing: wrong({ a: undefined }),
    "a fraction": wrong({ a: 1.5 }),
    "too large": wrong({ a: 2 ** 53 }),
    "minus nothing": wrong({ a: -0 }),
    "a bigint": wrong({ a: 1n }),
    "half a character": wrong({ a: "\ud800" }),
    "a date": wrong({ a: new Date(0) }),
    "a map": wrong({ a: new Map([["b", 1]]) }),
    "a hole": wrong({ a: new Array(1) }),
    "a list for terms": wrong([]),
  };
  for (const [name, more] of Object.entries(bad)) refuses("malformed", () => build(more), name);
  refuses("wrong_proof", () => build({ holder: Signer.group(1, [a]), proof: "carry" }));
  refuses("wrong_proof", () => build({ proof: "show" as "sign" }));

  // 16 deep in all, the message and the grant counted.
  const nested = (deep: number): Layer["terms"] => {
    let v: unknown = 1;
    for (let i = 0; i < deep; i++) v = [v];
    return { a: v } as Layer["terms"];
  };
  const g = first(layer(1, a, 0, { terms: nested(11) }));
  parse(g.withAction(signed(Action, newAction(g, "pay"))));
  refuses("malformed", () => build({ terms: nested(12) }));

  for (const [org, app] of [
    ["Acme", "demo"],
    ["acme", ""],
    ["acme", "demo\n"],
  ] as const) {
    refuses("malformed", () => Grant.first(org, app, layer(1, a, 0)));
  }
  refuses("malformed", () => Trust.first("Acme", a, a));
  refuses("malformed", () => Signed.make(Action, { ...newAction(g, "Pay") }));
  refuses("malformed", () => Signed.make(Action, { ...newAction(g, "pay"), until: NOW - 10 }));
  const long = { ...newAction(g, "pay"), body: { note: "a".repeat(MAX_BYTES) } };
  refuses("malformed", () => Signed.make(Action, long));
  // What can be made can be sent.
  refuses("malformed", () => Signed.make(Action, { ...newAction(g, "pay"), body: nested(14) }));
  g.withAction(signed(Action, { ...newAction(g, "pay"), body: nested(13) }));
  refuses("malformed", () => Signed.make(Action, { ...newAction(g, "pay"), note: "x" } as Action));
  refuses("malformed", () => build({ limits: {} } as Partial<Layer>));
});

test("what was made does not change with what it was made from", () => {
  const terms = { sats: 1, servers: ["node-1"] };
  const g = first(layer(1, holder(key("a")), 0, { terms }));
  terms.sats = 1_000;
  terms.servers.push("node-2");
  assert.equal(JSON.stringify(g.last.terms), '{"sats":1,"servers":["node-1"]}');
  assert.throws(() => ((g.last as { pass: number }).pass = 9), TypeError);
  assert.throws(() => (g.last.terms["servers"] as string[]).push("node-2"), TypeError);
  g.message.bytes.fill(0);
  assert.match(text(g.message.bytes), /^baklava\/v1\/layer\n/);
});

// Reading a key is what costs, so whatever is over a limit is refused unread.
test("a signer too large is refused before its keys are read", () => {
  const ones = (from: number, to: number): unknown[] =>
    Array.from({ length: to - from }, (_, i) => key(`member ${from + i}`).publicKey.toValue());
  const unknown = { alg: "p521", key: "00" };
  const group = (...of: unknown[]) => ({ need: 1, of });
  const read = (holder: unknown) => {
    const { holder: _, ...rest } = layer(1, Signer.single(key("a").publicKey), 0);
    return Grant.read({ v: 1, org: "acme", app: "demo", layers: [{ ...rest, holder, sigs: [] }] });
  };
  const all = [group(...ones(0, 16)), group(...ones(16, 32))];
  read(group(...all));
  refuses("unknown_alg", () => read(group(...ones(0, 15), unknown)));
  // The first of 17 members, and the 33rd key.
  refuses("malformed", () => read(group(unknown, ...ones(0, 16))));
  refuses("malformed", () => read(group(...all, unknown)));
});

// Section 8: a carried key is made for its one layer.
test("a carried key is not one the grant names already", () => {
  const g = first(layer(1, holder(key("a")), 3));
  for (const label of ["a", "org"]) refuses("wrong_proof", () => g.passOn(carried(2, key(label), 1)));
  g.passOn(carried(2, key("fresh"), 1));
  // Nor the organization's own, in the layer it signs.
  refuses("wrong_proof", () => Token.make(first(carried(1, key("org"), 1)), key("org")));
});

test("a token is passed on, and shows no secret", () => {
  const g = first(carried(1, key("a"), 1));
  refuses("bad_signature", () => Token.make(g, key("b")));
  const token = Token.make(g, key("a"));
  const next = token.passOn(carried(2, key("b"), 0), key("b"));
  refuses("bad_signature", () => token.passOn(carried(2, key("b"), 0), key("c")));
  refuses("wrong_proof", () => token.passOn(layer(3, holder(key("c")), 0), key("c")));

  const sent = next.toText();
  assert.equal(verifier().token(sent, 5, NOW, none()).stack.layers.length, 2);
  assert.equal(token.grant.id, g.id);
  // One spelling. `atob` takes each of these but the first two.
  const coded = sent.slice("bklv1_".length);
  const others = [coded, `bklv2_${coded}`, `bklv1_${coded}=`, `bklv1_ ${coded}`, `${sent}\n`, `${sent}==`];
  const standard = sent.replaceAll("_", "/").replace("bklv1/", "bklv1_").replaceAll("-", "+");
  if (standard !== sent) others.push(standard);
  for (const other of others) refuses("malformed", () => verifier().token(other, 5, NOW, none()), other);

  const secret = key("b");
  let shown = "";
  try {
    verifier().token(sent, 5, NOW + 99_999_999, none());
  } catch (e) {
    shown = inspect(e, { showHidden: true, depth: 9 });
  }
  assert.match(shown, /expired/);
  for (const one of [next, secret, { next, secret }]) {
    shown += `${String(one)} ${JSON.stringify(one)} ${inspect(one, { showHidden: true, depth: 9 })}`;
    shown += Object.values(one).join();
  }
  const raw = [...Buffer.from(secret.exposeHex(), "hex").subarray(0, 3)];
  for (const part of [secret.exposeHex().slice(0, 8), raw.join(", "), raw.join(), coded.slice(-40)]) {
    assert.ok(!shown.includes(part), `it shows ${part}`);
  }
});

test("an action used once is recorded before it is allowed", async () => {
  const [a, b, c] = [key("a"), key("b"), key("c")];
  const g = first(layer(1, Signer.group(2, [a, b, c].map(holder)), 0));
  const [v, used] = [verifier(), new Book()];
  const pay = async (...by: SecretKey[]) => {
    const checked = v.action(g.withAction(signed(Action, newAction(g, "pay"), ...by)), NOW, none());
    assert.ok(checked.used === "once" && !("allowed" in checked));
    return checked.unrecorded.record(NOW, used);
  };
  // Too few, twice over: the id is still free.
  await refusesAsync("not_enough", pay(a));
  await refusesAsync("not_enough", pay(a));
  assert.equal((await pay(a, b)).ask, 5);
  // The same one, by others.
  await refusesAsync("already_used", pay(b, c));
});

test("a record that fails allows nothing", async () => {
  const g = first(layer(1, holder(key("a")), 0));
  const action = newAction(g, "pay");
  const sent = g.withAction(signed(Action, action, key("a")));
  const record = (now: number, used: Used) => unrecorded(sent).record(now, used);
  const full = new Error("the disk is full");
  let asked: Use | undefined;
  const store = (record: (use: Use) => unknown) => ({ record }) as Used;
  const fails = store((use) => {
    asked = use;
    return Promise.reject(full);
  });
  await assert.rejects(record(NOW, fails), full);
  // `until`, and the 60 seconds a clock may be off.
  assert.deepEqual(asked, { org: "acme", app: "demo", id: action.id, keepUntil: NOW + 660 });
  for (const answer of [undefined, true, "New", 1, Promise.resolve(null)]) {
    const says = store(() => answer);
    await assert.rejects(record(NOW, says), TypeError);
  }
  // By then the store may have forgotten that it was used.
  await refusesAsync("expired", record(action.until, new Book()));
  await assert.rejects(record(NaN, new Book()), TypeError);
  await record(action.until - 1, new Book());

  // The layer ends before the action does.
  const long = signed(Action, { ...action, until: NOW + 6_000 }, key("a"));
  const short = first(layer(1, holder(key("a")), 0, { until: NOW + 600 }));
  const ends = Signed.make(Action, { ...long.content, grant: short.id });
  const soon = short.withAction(ends.add(key("a").sign(ends.message)));
  await refusesAsync("expired", unrecorded(soon).record(NOW + 600, new Book()));
  await unrecorded(soon).record(NOW + 599, new Book());
});

// In Rust, `record` takes the value away. Else two books would allow it twice.
test("what was checked once is recorded once", async () => {
  const g = first(layer(1, holder(key("a")), 0));
  const sent = g.withAction(signed(Action, newAction(g, "pay"), key("a")));
  const once = unrecorded(sent);
  const [one, two] = [once.record(NOW, new Book()), once.record(NOW, new Book())];
  await Promise.all([one, assert.rejects(two, TypeError)]);
  await assert.rejects(once.record(NOW, new Book()), TypeError);
  assert.equal(once.ask, 5, "it can still be looked at");
  // Nor again after a failure: check it again.
  const failed = unrecorded(sent);
  await refusesAsync("expired", failed.record(NOW + 600, new Book()));
  await assert.rejects(failed.record(NOW, new Book()), TypeError);
});

test("the last time there is is kept as it is", async () => {
  const until = Number.MAX_SAFE_INTEGER;
  const g = first(layer(1, holder(key("a")), 0));
  const sent = g.withAction(signed(Action, { ...newAction(g, "pay"), until }, key("a")));
  const v = new Verifier(new Demo({ types: { pay: { once: until } } }), trust, ["node-1"]);
  const book = new Book();
  await unrecorded(sent, v).record(NOW, book);
  assert.equal(book.last?.keepUntil, until);
});

test("only a verifier makes what allows", () => {
  for (const made of [Allowed, Carried, Signer, Stack, Unrecorded] as unknown as (new (
    ...a: unknown[]
  ) => unknown)[]) {
    assert.throws(() => new made(Symbol("baklava"), {}, []), TypeError);
    assert.throws(() => new made(), TypeError);
  }
});

test("enough is only said of signatures that are good", () => {
  const [a, b] = [key("a"), key("b")];
  const group = Signer.group(2, [holder(a), holder(b)]);
  const sigs = [a, b].map((k) => ({ by: k.publicKey.hex, sig: "00" }));
  const { message } = Signed.make(Revoke, { org: "acme", id: hex(0, 32) });
  refuses("bad_signature", () => group.check(message, sigs));
  assert.deepEqual(Object.getOwnPropertyNames(Signer.prototype), [
    "constructor",
    "toValue",
    "keys",
    "names",
    "check",
  ]);
});

test("what this package goes by cannot be changed", () => {
  for (const what of [Action, Revoke, RevokedList, Trust]) {
    const { kind } = what;
    assert.throws(() => ((what as { kind: string }).kind = "layer"), TypeError);
    assert.throws(() => ((what as { values: unknown }).values = () => ({})), TypeError);
    assert.throws(() => (what.names as string[]).push("more"), TypeError);
    assert.equal(what.kind, kind);
  }
  for (const list of [ALGS, CODES]) assert.throws(() => (list as unknown as string[]).pop(), TypeError);
});

// Else another's revoked layers would pass as good.
test("what another organization revoked is refused", () => {
  const [v, other] = [verifier(), new Revoked("other")];
  const g = first(layer(1, holder(key("erin")), 0));
  refuses("wrong_org", () => v.grant(g.toBytes(), NOW, other));
  const revoke = signed(Revoke, { org: "acme", id: g.id }, key("org"));
  refuses("wrong_org", () => v.revoke(g.withRevoke(revoke), other));
  const list = signed(RevokedList, { org: "acme", seq: 1, from: NOW, ids: [] }, key("org"));
  refuses("wrong_org", () => v.revokedList(list.toBytes(), NOW, other));
  assert.equal(JSON.stringify(other), JSON.stringify(new Revoked("other")), "a refused one changes nothing");
});

test("what stands may be checked again, until it is taken back", () => {
  const g = first(layer(1, holder(key("a")), 0));
  const sent = g.withAction(signed(Action, newAction(g, "publish"), key("a")));
  const [v, revoked] = [verifier(), none()];
  for (let i = 0; i < 3; i++) assert.equal(v.action(sent, NOW + i, revoked).used, "standing");
  v.revoke(g.withRevoke(signed(Revoke, { org: "acme", id: g.id }, key("a"))), revoked);
  // As it would be read back from a disk.
  const kept = Revoked.from(JSON.parse(JSON.stringify(revoked)));
  refuses("revoked", () => v.action(sent, NOW, kept));
});

test("what is revoked stays so until it ends by itself", () => {
  const [v, revoked] = [verifier(), none()];
  const take = (seq: number, from: number, ids: [string, number][]) => {
    const list = { org: "acme", seq, from, ids: ids.map(([id, until]) => ({ id, until })) };
    v.revokedList(signed(RevokedList, list, key("org")).toBytes(), NOW, revoked);
  };
  const [one, two, three] = [hex(1, 32), hex(2, 32), hex(3, 32)];
  take(5, 100, [
    [one, NOW + 5],
    [two, NOW + 50],
  ]);
  // Leaves one out, and says the other ends sooner.
  take(6, 90, [[two, NOW + 1]]);
  const ids = [
    { id: one, until: NOW + 5 },
    { id: two, until: NOW + 50 },
  ];
  const want = { org: "acme", seq: 6, from: 100, ids };
  refuses("list_too_old", () => take(5, 200, [[three, NOW + 5]]));
  revoked.forget(NOW + 4);
  assert.deepEqual(revoked.toJSON(), want);
  // By a clock in milliseconds, everything has ended.
  assert.throws(() => revoked.forget(NOW * 1_000), TypeError);
  assert.throws(() => revoked.forget(NaN), TypeError);
  revoked.forget(NOW + 5);
  assert.deepEqual(revoked.toJSON().ids, [{ id: two, until: NOW + 50 }]);
});

test("a change of keys, step by step", () => {
  let v = verifier();
  const [org, offline] = [key("new org"), key("new offline")];
  const change = v.trust.next(holder(org), holder(offline));
  for (const k of [key("offline"), org]) {
    change.add(k.sign(change.message));
    refuses("not_enough", () => v.change(change.toBytes()));
  }
  change.add(offline.sign(change.message));
  const taken = v.change(change.toBytes());
  assert.deepEqual([taken.seq, taken.id], [2, change.id]);

  const old = first(layer(1, holder(key("a")), 0)).toBytes();
  v.grant(old, NOW, none());
  v = new Verifier(new Demo(), Trust.from(JSON.parse(JSON.stringify(taken))), ["node-1"]);
  refuses("bad_signature", () => v.grant(old, NOW, none()));
  // The same change does not fit a second time.
  refuses("bad_signature", () => v.change(change.toBytes()));
});

/** Takes one term and forgets the rest, and swallows what is thrown at it. */
class Careless extends Demo {
  judged = 0;

  override terms(t: Terms): DemoTerms {
    try {
      const sats = t.take("sats", asWhole);
      return sats === undefined ? {} : { sats };
    } catch {
      return {};
    }
  }

  override judge({ terms }: OneLayer<DemoTerms>): true | string {
    this.judged++;
    return terms.sats === undefined ? "no sats" : true;
  }
}

test("a term an app forgets is refused, and every layer is judged", () => {
  const app = new Careless();
  const v = new Verifier(app, trust, ["node-1"]);
  const check = (terms: Layer["terms"]) => {
    app.judged = 0;
    const token = Token.make(first(carried(1, key("a"), 1, { terms: { sats: 1 } })), key("a"));
    const next = token.passOn(carried(2, key("b"), 0, { terms }), key("b"));
    v.token(next.toText(), 0, NOW, none());
  };
  check({ sats: 2 });
  assert.equal(app.judged, 2);
  assert.throws(() => check({}), AppSaysNo);
  assert.equal(app.judged, 2);
  const unknown: Layer["terms"][] = [
    { sats: 2, days: 3 },
    { sats: "2" },
    { sats: -2 },
    { sats: 2, constructor: 1 },
  ];
  for (const terms of [...unknown, JSON.parse('{"sats":2,"__proto__":1}')]) {
    refuses("unknown_term", () => check(terms));
    assert.equal(app.judged, 0);
  }
});

test("nothing but true is a yes", () => {
  const g = first(carried(1, key("a"), 0));
  const sent = Token.make(g, key("a")).toText();
  for (const said of [false, undefined, null, "", "yes", 1, {}, Promise.resolve(true)]) {
    const app = new Demo();
    app.judge = () => said as true;
    assert.throws(() => new Verifier(app, trust, ["node-1"]).token(sent, 0, NOW, none()), AppSaysNo);
  }
});

// Plain JavaScript has no types to say so.
test("an app that is async, or says nothing, is stopped", async () => {
  const token = Token.make(first(carried(1, key("a"), 0, { terms: { sats: 5 } })), key("a")).toText();
  const g = first(layer(1, holder(key("a")), 0, { terms: { sats: 5 } }));
  const sent = g.withAction(signed(Action, { ...newAction(g, "pay"), body: { sats: 6 } }, key("a")));
  const check = (change: object) => () =>
    new Verifier(Object.assign(new Demo(), change), trust, ["node-1"]).action(sent, NOW, none());
  assert.throws(check({}), AppSaysNo);
  const { terms, ask } = Demo.prototype;
  assert.throws(check({ terms: async (t: Terms) => terms(t) }), TypeError);
  assert.throws(check({ ask: async (a: Action) => ask(a) }), TypeError);
  assert.throws(check({ ask: () => undefined }), TypeError);
  const reader = { terms: (t: Terms) => ({ sats: t.take("sats", async (v) => v) }) };
  assert.throws(check(reader), TypeError);
  for (const asked of [undefined, Promise.resolve(6)]) {
    assert.throws(() => verifier().token(token, asked as unknown as number, NOW, none()), TypeError);
  }
  // A reader that throws, and an app that catches it.
  const swallows = (t: Terms) => {
    try {
      t.take("sats", () => assert.fail("a fault"));
    } catch {}
    return {};
  };
  refuses("unknown_term", check({ terms: swallows }));
  assert.throws(() => new Verifier(new Demo(), trust, "node" as unknown as string[]), Refusal);
  for (const raw of ["a".repeat(32), Array.from({ length: 32 }, () => 1), new ArrayBuffer(32)]) {
    assert.throws(() => new SecretKey("ed25519", raw as unknown as Uint8Array), TypeError);
  }
});

// A header that is not there, or there twice.
test("what does not arrive is malformed", () => {
  const v = verifier();
  for (const none of [undefined, null, 5, {}, ["a"], ["bklv1_e30"], new Date(0)] as unknown[]) {
    const [bytes, revoked] = [none as Uint8Array, new Revoked("acme")];
    refuses("malformed", () => v.token(none as string, 5, NOW, revoked), String(none));
    refuses("malformed", () => v.action(bytes, NOW, revoked), String(none));
    refuses("malformed", () => v.grant(bytes, NOW, revoked), String(none));
    refuses("malformed", () => v.revoke(bytes, revoked), String(none));
    refuses("malformed", () => v.revokedList(bytes, NOW, revoked), String(none));
    refuses("malformed", () => v.change(bytes), String(none));
  }
});

test("a verifier is set up right or not at all", () => {
  const make =
    (rules: object, ...names: string[]) =>
    () =>
      new Verifier(new Demo(rules), trust, names);
  const wrong: [Code, () => unknown][] = [
    ["malformed", make({})],
    ["malformed", make({}, "Node")],
    ["malformed", make({ name: "Demo" }, "node-1")],
    ["malformed", make({ listAge: -1 }, "node-1")],
    ["malformed", make({ listAge: NaN }, "node-1")],
    ["malformed", make({ listBytes: Infinity }, "node-1")],
    ["malformed", make({ types: { Pay: { once: 1 } } }, "node-1")],
    ["malformed", make({ types: { pay: {} } }, "node-1")],
    ["malformed", make({ types: { pay: { once: 1, standing: 1 } } }, "node-1")],
    ["unknown_alg", make({ algs: ["p256"] }, "node-1")],
  ];
  for (const [code, what] of wrong) refuses(code, what);

  const v = verifier();
  const g = first(layer(1, holder(key("a")), 0));
  // A clock nobody set, or in the wrong unit.
  for (const now of [NaN, undefined, NOW * 1_000, NOW + 0.5, -1, `${NOW}`, BigInt(NOW)]) {
    assert.throws(() => v.grant(g.toBytes(), now as number, none()), TypeError, String(now));
  }
  // `constructor` is a name, and no type of this app.
  const sent = g.withAction(signed(Action, newAction(g, "constructor"), key("a")));
  refuses("unknown_type", () => v.action(sent, NOW, none()));
  // An age of 0 is a real one, and asks for a list.
  const strict = new Verifier(new Demo({ listAge: 0 }), trust, ["node-1"]);
  refuses("list_too_old", () => strict.grant(g.toBytes(), NOW, none()));
});

test("a fresh key signs, and nonces differ", () => {
  const { message } = trust.next(holder(key("x")), holder(key("y")));
  const other = Signed.make(Revoke, { org: "acme", id: hex(0, 32) }).message;
  for (const alg of ALGS) {
    for (let i = 0; i < 40; i++) {
      const k = SecretKey.generate(alg);
      const again = new PublicKey(alg, k.publicKey.hex);
      const sig = Uint8Array.from(Buffer.from(k.sign(message).sig, "hex"));
      const bad = Uint8Array.from(sig);
      const [at, bit] = randomBytes(2);
      bad[at! % 64]! ^= 1 << (bit! % 8);
      assert.deepEqual(k.sign(message), k.sign(message));
      assert.ok(again.equals(k.publicKey) && again.verifies(message.bytes, sig), alg);
      assert.ok(!again.verifies(message.bytes, bad) && !again.verifies(other.bytes, sig), alg);
    }
    for (const raw of [new Uint8Array(31), new Uint8Array(33)]) {
      refuses("malformed", () => new SecretKey(alg, raw));
    }
  }
  refuses("malformed", () => new SecretKey("p256", new Uint8Array(32)));
  for (const alg of ["p521", "constructor", "__proto__"] as unknown as "p256"[]) {
    refuses("unknown_alg", () => SecretKey.generate(alg));
    refuses("unknown_alg", () => new SecretKey(alg, new Uint8Array(32)));
    refuses("malformed", () => new PublicKey(alg, key("a").publicKey.hex));
  }
  assert.notEqual(newNonce(), newNonce());
  assert.match(newNonce(), /^[0-9a-f]{32}$/);
});

// Any number of any group, for every choice of who signs.
test("thresholds hold for every choice of members", () => {
  const keys = Array.from({ length: 6 }, (_, i) => testKey(ALGS[i % 3]!, `member ${i}`));
  const ones = keys.map(holder);
  const { message } = Signed.make(Revoke, { org: "acme", id: hex(0, 32) });
  const sigs = keys.map((k) => k.sign(message));
  const count = (chosen: number) => chosen.toString(2).replaceAll("0", "").length;
  const bySign = (chosen: number) => sigs.filter((_, i) => (chosen >> i) & 1);
  const check = (s: Signer, chosen: number, want: "" | Code) => {
    const what = `${JSON.stringify(s.toValue())} by ${chosen.toString(2)}`;
    if (want) refuses(want, () => s.check(message, bySign(chosen)), what);
    else assert.equal(s.check(message, bySign(chosen)).length, count(chosen), what);
  };
  for (let n = 1; n <= 6; n++) {
    for (const need of [0, n + 1, -1, 0.5, NaN]) {
      refuses("malformed", () => Signer.group(need, ones.slice(0, n)));
    }
    for (let need = 1; need <= n; need++) {
      const group = Signer.group(need, ones.slice(0, n));
      for (let chosen = 0; chosen < 64; chosen++) {
        check(group, chosen, chosen >> n ? "bad_signature" : count(chosen) >= need ? "" : "not_enough");
      }
    }
  }
  // Two groups of two and one of two, each with every need there is.
  for (let needs = 0; needs < 2 * 2 * 2 * 3; needs++) {
    const inner = [(needs & 1) + 1, ((needs >> 1) & 1) + 1, ((needs >> 2) & 1) + 1];
    const need = (needs >> 3) + 1;
    const of = inner.map((n, i) => Signer.group(n, ones.slice(2 * i, 2 * i + 2)));
    const group = Signer.group(need, of);
    // Curves are slow in JavaScript. So one choice in three here; Go and Rust try every one.
    for (let chosen = needs % 3; chosen < 64; chosen += 3) {
      const met = inner.filter((n, i) => count((chosen >> (2 * i)) & 3) >= n).length;
      check(group, chosen, met >= need ? "" : "not_enough");
    }
  }
});

test("pass only falls", () => {
  for (let low = 0; low < 16; low++) {
    const g = Grant.first("acme", "demo", layer(1, holder(key("a")), low));
    for (let high = 0; high < 17; high++) {
      const passOn = () => g.passOn(layer(2, holder(key("b")), high));
      if (high < low) passOn();
      else refuses(high > 15 ? "malformed" : "not_allowed_to_pass", passOn, `${high} on ${low}`);
    }
  }
});

// `JSON.parse` is more lenient than section 2 in many of these.
test("JSON is strict", () => {
  const bad = [
    "",
    " 1",
    "1 ",
    "1\n",
    "1 2",
    "[1 2]",
    "[1,]",
    "[,1]",
    '{"a" 1}',
    '{"a":1,}',
    '{"a":1,"a":1}',
    '{"b":1,"a":1}',
    '{"A":1,"a":1,"A":2}',
    '{"":1}',
    '{"a b":1}',
    '{"é":1}',
    "null",
    "[null]",
    "1.0",
    "1e2",
    "1E2",
    "-0",
    "+1",
    "01",
    "0x1",
    "0.5",
    "9007199254740992",
    "-9007199254740992",
    "99999999999999999999",
    "1e999",
    "NaN",
    "Infinity",
    '"a',
    '"\\/"',
    '"\\u0061"',
    '"\\u001F"',
    '"\\u000a"',
    '"\\u007f"',
    '"\\ud800"',
    '"\\udc00\\ud800"',
    '"\\ud83d\\ude00"',
    '"\n"',
    "\ufeff1",
    "'a'",
    "{a:1}",
    "// a\n1",
    "/**/1",
    "[",
    "]",
    "{",
    "}",
    ":",
    "true ",
    "True",
    "tru",
    '{"a":1}}',
    "[1]]",
    "{1:1}",
    '{"a":[}',
    '{"__proto__":1,"__proto__":1}',
    '{"a\\n":1}',
    '{"2":1,"10":1}',
  ];
  for (const one of bad) refuses("malformed", () => parse(bytes(one)), one);
  for (const one of ["22ff22", "22c08022", "22eda08022", "22f4908080", "efbbbf31", "3100"]) {
    refuses("malformed", () => parse(Buffer.from(one, "hex")), one);
  }
  const good = [
    "0",
    "-1",
    "9007199254740991",
    "-9007199254740991",
    "true",
    "false",
    '""',
    "[]",
    "{}",
    '{"A":1,"_":2,"a":3}',
    '{"10":1,"2":1}',
    '"<>&\u2028\u2029\u007f\ufffd\ufeff\u{1F600}é/"',
    '"\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u001f"',
    '{"__proto__":{"a":[]}}',
    '{"constructor":1,"toString":2}',
  ];
  for (const one of good) assert.equal(text(write(parse(bytes(one)))), one);
  assert.equal(Object.hasOwn(parse(bytes('{"__proto__":{"a":[]}}')) as object, "a"), false);

  const long = (n: number) => bytes(`"${"a".repeat(n - 2)}"`);
  parse(long(MAX_BYTES));
  refuses("malformed", () => parse(long(MAX_BYTES + 1)));
  const deep = (n: number) => bytes("[".repeat(n) + "]".repeat(n));
  parse(deep(16));
  for (const n of [17, 30_000]) refuses("malformed", () => parse(deep(n)), `${n} deep`);
  for (let i = 0; i < 2_000; i++) refuses("malformed", () => parse(randomBytes(300)));
});

test("a name ends where it ends", () => {
  for (const good of ["a", "0", "a.b_c-d", "a".repeat(64)]) assert.ok(isName(good));
  for (const bad of ["", "A", "-a", ".a", "a\n", "a b", "é", "a".repeat(65), 1, null, undefined, ["a"]]) {
    assert.ok(!isName(bad), String(bad));
  }
  assert.equal(asText(1), undefined);
  assert.equal(asTexts(["a", 1]), undefined);
});

// What a verifier has in its own config is as strict, but for its layout.
test("a trust record may be written by hand", () => {
  const value = JSON.parse(JSON.stringify(trust, null, 2));
  assert.equal(Trust.from(value).id, trust.id);
  for (const more of [{ seq: 0 }, { seq: 1.5 }, { sigs: [] }, { prev: hex(1, 32) }, { org: "Acme" }]) {
    refuses("malformed", () => Trust.from({ ...value, ...more }));
  }
  refuses("wrong_version", () => Trust.from({ ...value, v: 2 }));
});
