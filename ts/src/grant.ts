/** Section 6: a grant, and the layers it is made of. */

import type { Action } from "./action.ts";
import { printable, Refusal } from "./errors.ts";
import { checkNoMore, Fields, normal, parse, writeMessage } from "./json.ts";
import type { JsonObject } from "./json.ts";
import { ALGS } from "./keys.ts";
import type { Alg, PublicKey } from "./keys.ts";
import type { Revoke } from "./org.ts";
import { Message } from "./signed.ts";
import type { Signed } from "./signed.ts";
import { readSigs, Signer, sigsValue, withSig } from "./signer.ts";
import type { Sig } from "./signer.ts";

export const MAX_LAYERS = 16;
const MAX_PASS = 15;
/** Every verifier a token meets sees its key. */
export const MADE_FOR_ONE = "a carried key is made for its one layer";
const LAYER = ["nonce", "from", "until", "holder", "proof", "pass", "terms"];

/**
 * How a layer's holder shows it is them: by signing each action (section 7), or
 * by showing the key itself, in a token (section 8).
 */
export type Proof = "sign" | "carry";

/** What one layer says. */
export interface Layer {
  /** Random, so that two layers that say the same have different ids: `newNonce()`. */
  readonly nonce: string;
  readonly from: number;
  readonly until: number;
  readonly holder: Signer;
  readonly proof: Proof;
  /** How many more layers may follow. */
  readonly pass: number;
  /** The app's own. */
  readonly terms: JsonObject;
}

function readLayer(f: Fields, algs: readonly Alg[]): Layer {
  const times = f.times();
  const holder = Signer.read(f.get("holder"), algs);
  const proof = f.text("proof");
  if (proof !== "sign" && proof !== "carry") {
    throw new Refusal("wrong_proof", `no such proof: ${printable(proof)}`);
  }
  if (proof === "carry" && !holder.key) throw new Refusal("wrong_proof", "a group cannot carry a key");
  const pass = f.whole("pass");
  if (pass > MAX_PASS) f.bad("pass", "0 to 15");
  return Object.freeze({
    ...times,
    holder,
    proof,
    pass,
    nonce: f.hex("nonce", 16),
    terms: f.object("terms"),
  });
}

function layerValue({ nonce, from, until, holder, proof, pass, terms }: Layer): Record<string, unknown> {
  return { nonce, from, until, holder: holder.toValue(), proof, pass, terms };
}

/** Its holder's key, if that is carried. */
export function carried(layer: Layer): PublicKey | undefined {
  return layer.proof === "carry" ? layer.holder.key : undefined;
}

/** `pass` falls with each layer, and `carry` is not turned into `sign`. */
function checkFollows(layer: Layer, before: Layer): void {
  if (layer.pass >= before.pass) {
    throw new Refusal("not_allowed_to_pass", "a layer passes on less than the one it stands on");
  }
  if (before.proof === "carry" && layer.proof !== "carry") {
    throw new Refusal("wrong_proof", "after a carried layer, only carried ones");
  }
}

interface Step {
  readonly layer: Layer;
  readonly message: Message;
  readonly sigs: readonly Sig[];
}

/**
 * A stack of layers, for one organization and app.
 *
 * Its shape is right and each layer may follow the one before. Whether its
 * signatures are good is for a `Verifier` to say.
 */
export class Grant {
  readonly org: string;
  readonly app: string;
  /** Never empty. */
  #steps: readonly Step[];

  private constructor(org: string, app: string, steps: readonly Step[]) {
    this.org = org;
    this.app = app;
    this.#steps = steps;
    Object.freeze(this);
  }

  /** The organization's own layer, not signed yet: its `grants` signer signs `message`, then `add`. */
  static first(org: string, app: string, layer: Layer): Grant {
    return new Grant(org, app, []).#with(layer);
  }

  /** This grant with a smaller one on top, not signed yet. The holder of the layer that is last now signs it. */
  passOn(layer: Layer): Grant {
    const key = carried(layer);
    if (key) this.checkSignsNothing(key);
    return this.#with(layer);
  }

  /**
   * Reads the result back, so that nothing is made that a verifier would refuse
   * to read, by itself or in a message, which nests it one deeper.
   */
  #with(layer: Layer): Grant {
    checkNoMore("layer", layer, LAYER);
    const layers = [...this.#layerValues(), { ...layerValue(layer), sigs: [] }];
    const value = { v: 1, org: this.org, app: this.app, layers };
    writeMessage({ grant: value });
    return Grant.read(value);
  }

  /** A key that has signed a layer here is not one to carry, even if no holder has it: it is the organization's. */
  checkSignsNothing(key: PublicKey): void {
    if (this.#steps.some((step) => step.sigs.some((sig) => sig.by === key.hex))) {
      throw new Refusal("wrong_proof", MADE_FOR_ONE);
    }
  }

  /** Reads one out of a message that was parsed. */
  static read(value: unknown, algs: readonly Alg[] = ALGS): Grant {
    const f = Fields.versioned(normal(value), "grant", ["org", "app", "layers"]);
    const [org, app, layers] = [f.name("org"), f.name("app"), f.list("layers")];
    if (layers.length < 1 || layers.length > MAX_LAYERS) {
      throw new Refusal("malformed", "a grant has 1 to 16 layers");
    }
    const steps: Step[] = [];
    for (const one of layers) {
      const f = new Fields(one, "layer", [...LAYER, "sigs"]);
      const layer = readLayer(f, algs);
      steps.push(follow(org, app, steps, layer, readSigs(f.get("sigs"))));
    }
    return new Grant(org, app, steps);
  }

  /** As `read`, for one that comes by itself. */
  static parse(bytes: Uint8Array, algs: readonly Alg[] = ALGS): Grant {
    return Grant.read(parse(bytes), algs);
  }

  #layerValues(): unknown[] {
    return this.#steps.map((step) => ({ ...layerValue(step.layer), sigs: sigsValue(step.sigs) }));
  }

  toValue(): JsonObject {
    return normal({ v: 1, org: this.org, app: this.app, layers: this.#layerValues() }) as JsonObject;
  }

  /** To send by itself. */
  toBytes(): Uint8Array {
    return writeMessage(this.toValue());
  }

  /** `{ "action", "grant" }`: what goes to a verifier. */
  withAction(action: Signed<Action>): Uint8Array {
    return writeMessage({ action: action.toValue(), grant: this.toValue() });
  }

  /** `{ "grant", "revoke" }`. The grant may be cut off above the layer that is revoked: see `upTo`. */
  withRevoke(revoke: Signed<Revoke>): Uint8Array {
    return writeMessage({ grant: this.toValue(), revoke: revoke.toValue() });
  }

  /** The grant that ends with this layer, if it is in here. */
  upTo(layer: string): Grant | undefined {
    const at = this.ids.indexOf(layer);
    return at < 0 ? undefined : new Grant(this.org, this.app, this.#steps.slice(0, at + 1));
  }

  /** Every layer, the organization's first. */
  get layers(): readonly Layer[] {
    return this.#steps.map((step) => step.layer);
  }

  /** Every layer's id, in the order of `layers`. */
  get ids(): readonly string[] {
    return this.#steps.map((step) => step.message.id);
  }

  get #top(): Step {
    return this.#steps[this.#steps.length - 1]!;
  }

  /** The last layer: whoever holds it holds the grant. */
  get last(): Layer {
    return this.#top.layer;
  }

  /** The last layer's id. It covers every layer under it. */
  get id(): string {
    return this.#top.message.id;
  }

  /** What signs the last layer. */
  get message(): Message {
    return this.#top.message;
  }

  /** The last layer's signatures. */
  get sigs(): readonly Sig[] {
    return this.#top.sigs;
  }

  /** Puts one more signature on the last layer. */
  add(sig: Sig): this {
    const top = this.#top;
    this.#steps = [...this.#steps.slice(0, -1), { ...top, sigs: withSig(top.sigs, sig) }];
    return this;
  }

  /** Whether each layer is signed by the holder of the one before, and the first by `grants`. */
  checkSignatures(grants: Signer): void {
    let signer = grants;
    for (const { layer, message, sigs } of this.#steps) {
      signer.check(message, sigs);
      signer = layer.holder;
    }
  }
}

function follow(org: string, app: string, under: readonly Step[], layer: Layer, sigs: readonly Sig[]): Step {
  const before = under[under.length - 1];
  if (before) checkFollows(layer, before.layer);
  // Else whoever sees the token could act from the layer below, and the one on
  // top could be taken off after all.
  const key = carried(layer);
  if (key && under.some((step) => step.layer.holder.names(key))) {
    throw new Refusal("wrong_proof", MADE_FOR_ONE);
  }
  const prev = before ? before.message.id : "";
  const message = new Message("layer", { v: 1, org, app, prev, layer: layerValue(layer) });
  return { layer, message, sigs };
}
