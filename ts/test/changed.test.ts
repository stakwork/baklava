/** What holds for more than the samples: a change anywhere is noticed, and nothing but a refusal comes out. */

import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

import { PREFIX } from "../src/index.ts";
import { bytes } from "./demo.ts";
import { readSamples, run, sent } from "./samples.ts";

const { setup, samples } = readSamples();
const good = samples.filter((s) => s.expect === "ok" && s.check !== "json" && s.signed !== undefined);

// Curves are slow in JavaScript. So one byte in STEP here, each good sample
// starting elsewhere; Go and Rust do every byte.
const STEP = 19;

test("a changed byte is refused", async (t) => {
  let tried = 0;
  for (const [i, s] of good.entries()) {
    const right = sent(s);
    for (let at = i % STEP; at < right.length; at += STEP) {
      const bad = Uint8Array.from(right);
      bad[at]! ^= 1 << ((at + i) % 7);
      const { end } = await run(setup, s, bad);
      assert.ok(end !== "ok" && end !== "app_says_no", `${s.name} at ${at}: ${end}`);
      tried++;
    }
  }
  t.diagnostic(`${tried} tried`);
  assert.ok(tried > 5_000, `only ${tried}`);
});

test("noise is refused, and nothing else is thrown", async () => {
  const checks = ["json", "action", "grant", "token", "revoke", "revoked", "root"];
  const text = [
    "",
    "0",
    "[]",
    "{}",
    '"a"',
    "null",
    PREFIX,
    `${PREFIX}e30`,
    `${PREFIX}!`,
    '{"v":2}',
    '{"v":1}',
  ];
  const noise = [
    ...text.map(bytes),
    ...Array.from({ length: 200 }, (_, i) => Uint8Array.from(randomBytes(i))),
  ];
  for (const one of noise) {
    for (const check of checks) {
      const { end } = await run(setup, { name: "noise", rule: "", check, expect: "" }, one);
      assert.ok(end !== "ok" || check === "json", `${check}: ${one}`);
    }
  }
});
