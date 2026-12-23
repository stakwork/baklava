/**
 * Baklava, version 1: who signed this, and what were they allowed?
 *
 * `SPEC.md` is the definition; section numbers here are its own. The package
 * keeps nothing and calls nobody: no network, no clock, no files. The caller
 * gives the time, the organization's {@link Trust} record, what is
 * {@link Revoked}, the names it answers to, and its {@link App}. Only
 * `SecretKey.generate` and `newNonce` use the system's randomness.
 *
 * **To check**, make a {@link Verifier}. `action` gives a {@link Checked}: an
 * action that stands may be done, and one used once only after `record`.
 * Functions that act should take an {@link Allowed}, which nothing else makes.
 *
 * **To sign**, make a {@link Grant}, or a {@link Signed} of anything else, sign
 * its {@link Message} with a {@link SecretKey} or anywhere outside
 * ({@link sigFromOutside}), and `add` the signatures.
 *
 * What a person is asked to sign must be shown to them whole (section 7). That
 * is for the software that asks, not for this package.
 */

export { Action } from "./action.ts";
export { AppSaysNo, CODES, Refusal } from "./errors.ts";
export type { Code } from "./errors.ts";
export { Grant, MAX_LAYERS } from "./grant.ts";
export type { Layer, Proof } from "./grant.ts";
export { isName, MAX_BYTES, MAX_DEPTH, newNonce, parse, write } from "./json.ts";
export type { Json, JsonObject } from "./json.ts";
export { ALGS, PublicKey, SecretKey } from "./keys.ts";
export type { Alg } from "./keys.ts";
export { Revoke, Revoked, RevokedList, Trust } from "./org.ts";
export type { RevokedLayer } from "./org.ts";
export { Signed } from "./signed.ts";
export type { Content, Kind, Message } from "./signed.ts";
export { MAX_KEYS, MAX_MEMBERS, sigFromOutside, Signer } from "./signer.ts";
export type { Sig } from "./signer.ts";
export { PREFIX, Token } from "./token.ts";
export { AHEAD, asText, asTexts, asWhole, Verifier } from "./verify.ts";
export type {
  Allowed,
  App,
  Checked,
  Lasts,
  OneLayer,
  Rules,
  Stack,
  Terms,
  Unrecorded,
  Use,
  Used,
} from "./verify.ts";
