/**
 * `samples/`: what every implementation of SPEC.md is tested against. It fails
 * if a file, a check, a rule or a code there is not covered, so nothing is
 * skipped silently. The layout grew out of `auth/ts/test/fixtures.test.ts` in
 * stakwork/mothership.
 */

import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { test } from "node:test";

import {
  Action,
  ALGS,
  CODES,
  Grant,
  Revoke,
  RevokedList,
  SecretKey,
  Signed,
  Token,
  Trust,
} from "../src/index.ts";
import type { Content, Kind } from "../src/index.ts";
import { plain, testKey, text } from "./demo.ts";
import { readSamples, run, sent, spec } from "./samples.ts";

const { setup, rules, samples } = readSamples();

test("every sample ends as it says", async (t) => {
  const wrong: string[] = [];
  const ran = new Map<string, Map<string, boolean>>(); // by rule, then by name: whether it is a good one
  const codes = new Set<string>();
  for (const s of samples) {
    const { end, gave } = await run(setup, s);
    if (end !== s.expect) wrong.push(`${s.name}: ${s.expect} expected, not ${end}`);
    else if (s.gives !== undefined) assert.deepEqual(plain(gave), s.gives, s.name);
    const same = ran.get(s.rule) ?? new Map<string, boolean>();
    assert.ok(!same.has(s.name), `${s.name}: twice`);
    ran.set(s.rule, same.set(s.name, s.expect === "ok"));
    codes.add(s.expect);
  }
  assert.deepEqual(wrong, []);
  const good = samples.filter((s) => s.expect === "ok").length;
  t.diagnostic(`${samples.length} samples: ${good} good, ${samples.length - good} refused`);

  // Every rule has just the samples it says, and each was run.
  for (const rule of rules) {
    const want = [...rule.good.map((name) => [name, true]), ...rule.refused.map((name) => [name, false])];
    const have = [...(ran.get(rule.id) ?? [])];
    assert.deepEqual(have.map(String).sort(), want.map(String).sort(), `rule ${rule.id}`);
    assert.equal(rule.refused.length === 0, rule.none_refused !== undefined, `rule ${rule.id}`);
    ran.delete(rule.id);
  }
  assert.deepEqual([...ran.keys()], [], "rules.json lacks these");
  for (const code of CODES) assert.ok(codes.has(code), `no sample has ${code}`);
});

test("every rule stands in the spec as it is quoted, and the codes are the spec's", () => {
  const flat = (s: string) => s.split(/\s+/).join(" ").trim();
  const whole = spec();
  for (const { id, says } of rules) assert.ok(says && flat(whole).includes(flat(says)), `rule ${id}`);
  const list = whole.split("Or one of:")[1]!.split("## 11")[0]!;
  assert.deepEqual(
    list.split("`").filter((_, i) => i % 2 === 1),
    CODES,
  );
});

/** Every key the good samples sign with, by its public half. */
function readSecrets(): Map<string, SecretKey> {
  const all = setup.keys.map(({ label, alg, key, secret }) => {
    const made = testKey(alg, label);
    assert.deepEqual([made.publicKey.hex, made.exposeHex()], [key, secret], label);
    return made;
  });
  for (let i = 0; i < 33; i++) {
    for (const who of ["member", "floor"]) all.push(testKey(ALGS[i % 3]!, `${who} ${i}`));
  }
  const small = new Uint8Array(32);
  small.set(createHash("sha256").update("baklava test key: small").digest().subarray(0, 16), 16);
  for (const alg of ["p256", "secp256k1"] as const) all.push(new SecretKey(alg, small));
  return new Map(all.map((key) => [key.publicKey.hex, key]));
}

// This package makes every good sample again from what it says and the test
// keys, byte for byte what Rust made. So whoever takes the one takes the other.
test("every good sample is made again", (t) => {
  const keys = readSecrets();
  let made = 0;
  for (const s of samples.filter((s) => s.expect === "ok" && s.check !== "json")) {
    const things: unknown[] = [];
    const thing = (kind: Kind, { message, sigs }: Pick<Grant, "message" | "sigs">) =>
      things.push({ kind, bytes: text(message.bytes), id: message.id, sigs });
    const signed = <T>(what: Content<T>, value: unknown): Signed<T> => {
      const old = Signed.read(what, value);
      const again = Signed.make(what, old.content);
      for (const { by } of old.sigs) again.add(keys.get(by)!.sign(again.message));
      thing(what.kind, again);
      return again;
    };
    const grant = (old: Grant): Grant => {
      let again: Grant | undefined;
      old.layers.forEach((layer, i) => {
        again = again ? again.passOn(layer) : Grant.first(old.org, old.app, layer);
        for (const { by } of old.upTo(old.ids[i]!)!.sigs) again.add(keys.get(by)!.sign(again.message));
        thing("layer", again);
      });
      return again!;
    };
    const bytes = sent(s);
    const value = s.check === "token" ? undefined : JSON.parse(text(bytes));
    let again: Uint8Array | string;
    switch (s.check) {
      case "grant":
        again = grant(Grant.parse(bytes)).toBytes();
        break;
      case "token": {
        const old = Token.parse(text(bytes)).grant;
        again = Token.make(grant(old), keys.get(old.last.holder.key!.hex)!).toText();
        break;
      }
      case "action":
        again = grant(Grant.read(value.grant)).withAction(signed(Action, value.action));
        break;
      case "revoke":
        again = grant(Grant.read(value.grant)).withRevoke(signed(Revoke, value.revoke));
        break;
      case "revoked":
        // One of them is larger than `parse` takes.
        again = signed(RevokedList, value).toBytes();
        break;
      case "root":
        again = signed<Trust>(Trust, value).toBytes();
        break;
      default:
        assert.fail(`${s.name}: no such check: ${s.check}`);
    }
    assert.equal(typeof again === "string" ? again : text(again), text(bytes), s.name);
    if (s.signed !== undefined) assert.deepEqual(plain(things), s.signed, s.name);
    made++;
  }
  t.diagnostic(`${made} made again`);
  assert.ok(made > 75, `only ${made}`);
});
