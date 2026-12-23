/**
 * The app the samples are for, and what the tests make things with. What it all
 * means is in samples/README.md; rust/tests/common is the same.
 */

import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { ALGS, AppSaysNo, asText, asTexts, asWhole, Refusal, SecretKey } from "../src/index.ts";
import type { Action, Alg, App, Code, JsonObject, OneLayer, Rules, Terms, Use, Used } from "../src/index.ts";

/** The one of samples/setup.json. */
export const NOW = 1_798_000_200;

export interface DemoTerms {
  readonly who?: string;
  readonly sats?: number;
  readonly servers?: readonly string[];
}

export class Demo implements App<DemoTerms, number> {
  readonly rules: Rules;
  /** This verifier's own name. */
  readonly server: string;

  constructor(rules: Partial<Rules> = {}, server = "node-1") {
    const types = { pay: { once: 86_400 }, publish: { standing: 31_536_000 } };
    this.rules = { name: "demo", algs: ALGS, types, listBytes: 70_000, ...rules };
    this.server = server;
  }

  terms(t: Terms): DemoTerms {
    const all = {
      who: t.take("who", asText),
      sats: t.take("sats", asWhole),
      servers: t.take("servers", asTexts),
    };
    return Object.fromEntries(Object.entries(all).filter(([, term]) => term !== undefined));
  }

  ask({ type, body }: Action): number {
    if (type !== "pay") return 0;
    const sats = asWhole(body["sats"] ?? "none");
    if (sats === undefined) throw new AppSaysNo("a payment has sats");
    return sats;
  }

  judge({ terms }: OneLayer<DemoTerms>, sats: number): true | string {
    if (terms.sats !== undefined && sats > terms.sats) return "more sats than this layer allows";
    if (terms.servers && !terms.servers.includes(this.server)) return "not on this server";
    return true;
  }
}

/** What was used so far. */
export class Book implements Used {
  readonly #seen = new Set<string>();
  last: Use | undefined;

  constructor(used: readonly Omit<Use, "keepUntil">[] = []) {
    for (const { org, app, id } of used) this.#seen.add(`${org} ${app} ${id}`);
  }

  record(use: Use): "new" | "known" {
    this.last = use;
    const one = `${use.org} ${use.app} ${use.id}`;
    if (this.#seen.has(one)) return "known";
    this.#seen.add(one);
    return "new";
  }
}

/** A key made from public text, as the samples' are. Never use one for anything. */
export function testKey(alg: Alg, label: string): SecretKey {
  return new SecretKey(alg, createHash("sha256").update(`baklava test key: ${label}`).digest());
}

export const repo = (path: string) => new URL(`../../${path}`, import.meta.url);

// A test reads its own files loosely, and says what it expects in them.
export const readJson = (path: string): any => JSON.parse(readFileSync(repo(path), "utf8"));

export const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
export const bytes = (s: string) => new TextEncoder().encode(s);

export function refuses(code: Code, what: () => unknown, message?: string): void {
  assert.throws(what, (e) => e instanceof Refusal && e.code === code, message ?? code);
}

/** Without the null prototypes, which a deep comparison sees. */
export const plain = (value: unknown): JsonObject => JSON.parse(JSON.stringify(value)) as JsonObject;
