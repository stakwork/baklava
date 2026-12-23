/** Section 7: one exact thing to do. */

import type { JsonObject } from "./json.ts";
import type { Content } from "./signed.ts";

/** Sign it as a `Signed.make(Action, ...)`, and send it with its grant: `Grant.withAction`. */
export interface Action {
  /** The last layer's id. */
  readonly grant: string;
  /** Who it is for: a verifier's name, or a group's. */
  readonly at: string;
  /** A name the app chose, which says how to read `body`. */
  readonly type: string;
  /** Random: `newNonce()`. An action used once is recorded under it. */
  readonly id: string;
  readonly from: number;
  readonly until: number;
  /** The app's own. */
  readonly body: JsonObject;
}

export const Action = Object.freeze<Content<Action>>({
  kind: "action",
  names: Object.freeze(["grant", "at", "type", "id", "from", "until", "body"]),
  readContent: (f) =>
    Object.freeze({
      ...f.times(),
      grant: f.hex("grant", 32),
      at: f.name("at"),
      type: f.name("type"),
      id: f.hex("id", 16),
      body: f.object("body"),
    }),
  values: ({ grant, at, type, id, from, until, body }) => ({ grant, at, type, id, from, until, body }),
});
