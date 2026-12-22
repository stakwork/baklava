# Baklava, version 1 (draft)

MUST, SHOULD and MAY are as in RFC 2119.

## 1. What it answers

A verifier asks one question: **who signed this, and what were they allowed?**
Baklava answers it from signatures alone, with no call to anyone.

It does not decide whether an action is wise, count what was spent, or store
anything but which actions were used. Those are the app's (section 9).

| Word | Meaning |
| --- | --- |
| **signer** | a key, or a group of keys of which some number must sign |
| **organization** | whoever the verifier trusts to begin with |
| **app** | the kind of system a grant is for, such as `strut-run` |
| **layer** | one signed step: these terms, held by this signer, until then |
| **grant** | an organization, an app and a stack of layers. Not a secret |
| **action** | one exact thing to do, signed by the holder of the last layer |
| **token** | a grant with its last key's private half. A secret |
| **verifier** | the server that must not be fooled |

## 2. Encoding

Every object is JSON, and there is one way to write it: the RFC 8785 (JCS) form.
A verifier MUST parse the bytes it received, write them again, and refuse them
unless the two are identical. That settles spacing, key order, escapes and
repeated keys in one rule.

It MUST also refuse:

- bytes that are not UTF-8, and strings with a lone surrogate;
- `null`, and any number that is not whole or is beyond 2^53 - 1 either way.
  Something with fractions uses a smaller unit: micro-dollars, not dollars;
- an object key that does not match `[A-Za-z0-9_.:/-]{1,128}`. Such keys sort the
  same in every language;
- nesting deeper than 16, or more than 64 KiB in all;
- a field this document does not name, or a missing one. Every field is required
  unless it says otherwise.

Times are whole seconds since 1970, UTC. Binary is lowercase hex. A **name**
matches `[a-z0-9][a-z0-9._-]{0,63}`.

## 3. Keys

```json
{ "alg": "ed25519", "key": "<hex>" }
```

| `alg` | `key` | Signature | Signs |
| --- | --- | --- | --- |
| `ed25519` | 32 bytes | 64 bytes, RFC 8032 | the bytes |
| `p256` | 33 bytes, compressed | `r` then `s`, 32 bytes each | their SHA-256 |
| `secp256k1` | 33 bytes, compressed | `r` then `s`, 32 bytes each | their SHA-256 |

- The algorithm is the key's. A signature never names one, so nobody can ask for
  a key to be read as another kind.
- For the two curves with `r` and `s`, `s` MUST be in the lower half. A signer
  whose hardware gives the upper one replaces it with `n - s`; that needs no key.
- For `ed25519`, `S` MUST be below the group order, and a verifier MUST refuse a
  key of small order and one that is not in its shortest form. Libraries differ
  here, so the samples (section 12) must cover it.
- A verifier's app says which algorithms it takes. All others are refused.

**The table is meant to grow**, and a new row does not change the version: nothing
else here depends on which algorithms there are. A verifier that lacks one refuses
it, as it does any its app did not list. A row needs:

- a name for the whole scheme, not only the curve: ECDSA and Schnorr over one
  curve are two rows;
- a published description, the exact form of its keys and signatures, and their
  lengths;
- one form only for each key, and for each signature unless ids and rules are
  shown not to mind, as here (section 5);
- samples, good and refused, in every language.

Wanted next: P-521 (ECDSA, Schnorr), a hash-based scheme that holds against
quantum computers, and passkeys, which sign inside a wrapper of their own. A group
of one old key and one new, both needed, already gives a hybrid of the two.

## 4. Signers and groups

A signer is a key, or a group:

```json
{ "need": 2, "of": [ <signer>, <signer>, <signer> ] }
```

- `need` is any number from 1 to the number of members, and `of` has 1 to 16 of
  them: 1 of 2, 2 of 3, 5 of 9, 4 of 4. The numbers in this text are examples.
- A member is a key, or another group of keys with a `need` of its own; groups go
  two deep, with at most 32 keys in all. A group inside counts as one member, once.
  With `need` 1 it is **one person's devices**: "2 of 3 people, each with phone or
  laptop" counts a person once, even if they use both. With all needed it is one
  person's two keys, or two departments that must both agree.
- No `key` text may appear twice anywhere in a signer, whatever its `alg`.

Signatures are always a list, for a single key too:

```json
[ { "by": "<public key, hex>", "sig": "<hex>" } ]
```

It is sorted by `by` and names no key twice. **Every** entry MUST be by a key in
the signer and MUST be good: one bad entry refuses the whole, even if enough
others are good. The signer is satisfied when a single key has signed, or at
least `need` members are satisfied.

## 5. What is signed

Every signature is over

```
utf8("baklava/v1/" + kind + "\n") ++ utf8(JCS(content))
```

where `kind` is `layer`, `action`, `root`, `revoke` or `revoked`. The content is the object
without its `sigs`; a layer's says where it stands too (section 6). So a signature of one
kind is never good for another, nor for anything outside Baklava.

The **id** of a signed thing is `hex(sha256(those bytes))`. Signatures are not in
it: the same action signed by other members of the group keeps its id.

## 6. Grants

```json
{
  "v": 1,
  "org": "acme",
  "app": "strut-run",
  "layers": [
    {
      "nonce": "<32 hex, random>",
      "from": 1798000000,
      "until": 1798600000,
      "holder": <signer>,
      "proof": "sign",
      "pass": 0,
      "terms": { "levels": ["fix"], "servers": ["node-1"], "sats": 500000 },
      "sigs": [ ... ]
    }
  ]
}
```

A layer's signed content is
`{ "v", "org", "app", "prev", "layer" }`: `prev` is the id of the layer before,
or `""` for the first, and `layer` is the layer without its `sigs`. `prev` is
worked out, never sent.

- The **first** layer is signed by the organization, each later one by the
  `holder` of the layer before.
- `until` is after `from`. Each layer MUST be good at the verifier's own time. No
  layer needs to end before the one it stands on: all are checked.
- `pass` is how many more layers may follow, 0 to 15. Each layer's MUST be less
  than the one before. With 0, the holder can act but hand nothing on.
- `proof` is how the holder shows it is them, not what for. There are two ways:
  `sign`, signing each action (section 7), or `carry`, showing the key itself
  (section 8). After a `carry` layer, only `carry` may follow: whoever stole a
  carried key could otherwise turn it into one that signs. A later version may
  add ways; one a verifier does not know is refused.
- `terms` is the app's (section 9).

`app` is signed into every layer, so a permission for one app is worthless in
another, even with the same organization keys.

## 7. Actions

For anything that matters. The key never leaves its holder. An action is whatever
the app says it is: a payment, a login, a deployment, a vote, a statement that
something happened.

```json
{
  "v": 1,
  "grant": "<id of the last layer>",
  "at": "node-1",
  "type": "run",
  "id": "<32 hex, random>",
  "from": 1798000100,
  "until": 1798003700,
  "body": { "workflow": "pay-invoice", "input": { ... } },
  "sigs": [ ... ]
}
```

The signed content is the action without its `sigs`. It is signed by the `holder`
of the last layer, whose `proof` MUST be `sign`. It travels with its grant:
`{ "action": ..., "grant": ... }`.

- `grant` ties it to that whole stack: a layer's id covers those under it.
- `at` is the name of the one verifier it is for. A verifier knows its own name
  and refuses any other.
- `type` is a name the app chose, and says how to read `body`. One the app does
  not know MUST be refused.
- `body` is the app's. If the real thing is large or not JSON (a file, an HTTP
  request), `body` holds its SHA-256 and enough for a person to read.
- `until - from` is at most what the app allows. SHOULD: 10 minutes for one
  person, and no more than a day while a group gathers signatures.

**Once.** Before it acts, a verifier MUST record `id`, in one step that fails if
it is already there, in storage that survives a crash. It keeps it until `until`
plus the clock allowance (section 10). An action cut short by a crash is not run
again: what became of it is unknown, and the app says so.

**Together.** For a group, whatever its size and `need`, each member signs the same content, and anyone may put
the signatures in one list. The verifier acts when enough are there. Too few is
`not_enough`, not a bad signature, and does not use the `id` up.

So "one person up to 50,000 sats, two of three above" is two kinds of grant: one
held by each person with a small limit, and one held by the group with a larger
one. There can be as many steps as an app wants.

**What a person signs.** Software that asks a person MUST make the content from
what it showed them, and MUST refuse to sign what it cannot show whole: hidden
characters, text direction marks, a value cut short, a field it does not know.

## 8. Tokens

For lower stakes, where signing each call is not practical: calls to a model, or
a program that can only send a header. Whoever has a token can use it until it
ends.

```
"bklv1_" ++ base64url(JCS({ "grant": ..., "secret": "<32 bytes, hex>" }))
```

The last layer's `proof` MUST be `carry` and its `holder` a single key, whose
private half is `secret`. The prefix lets scanners find a leaked one. A token
MUST only travel encrypted, and SHOULD end within a day.

Its holder can add a layer (if `pass` allows) with a fresh key, and hand on the
result: the secret inside is then the new key's, so the layer cannot be taken off.

A verifier sees the secret, so it could use it at another verifier of the same
app. An app with verifiers that do not trust each other names them in `terms`,
or uses actions.

**The verifier decides** which of the two an endpoint takes. Nothing in a grant or
token can ask for the weaker one.

## 9. The app's part

`terms` holds everything only the app understands: limits, places, names for
people to read. Baklava does not compare terms between layers. The app gives the
verifier, for each app name, the terms it knows and how each is written.

- A term the app does not know MUST be refused, never skipped. It could be a
  limit.
- The verifier returns **every layer separately**, with its id and terms, and each
  one's limits apply. For a list, something is allowed only if every layer that
  has the list has it.
- **Counters are the app's.** A token cannot know what has been spent. The app
  counts under each layer's id (or a term of its own), and checks every layer:
  ten agents with 5 dollars each still share the 50 of the person above them. It
  must reserve before it acts, or two calls at once both fit.

An app is specified by: its name, its terms, its action types and their bodies,
how long an action may last, which algorithms it takes, and which endpoints take tokens.

## 10. Verifying

Given the bytes, the trust record (section 11), the revoked ids, the app, the
verifier's name and the time. Any failure refuses the whole.

1. Read it strictly (section 2). At most 16 layers.
2. `org` and `app` are the ones expected.
3. For each layer in turn: its signatures satisfy the organization's `grants`
   signer (the first) or the `holder` before it; its times hold; its `pass` and
   `proof` follow from the one before; its id is not revoked; its terms are known.
4. For an action: `proof` is `sign`, `grant` and `at` match, its `type` is known,
   its times hold and are not too far apart, its signatures satisfy the last
   `holder`. For a token: `proof` is `carry`, and `secret` is the private half of the last `holder`.
5. The app checks its terms against the action.
6. For an action: record `id`. Then act.

`from` may be up to 60 seconds ahead of the verifier's clock. `until` gets no
allowance.

It returns the organization, every layer (id, holder, times, terms), the keys that
signed the action, and its `type` and `body`. Or one of:

`malformed`, `wrong_version`, `wrong_org`, `wrong_app`, `wrong_place`,
`bad_signature`, `not_enough`, `not_yet`, `expired`, `lasts_too_long`,
`not_allowed_to_pass`, `wrong_proof`, `revoked`, `list_too_old`, `unknown_term`,
`unknown_type`, `already_used`.

## 11. The organization

Each verifier holds one trust record per organization, put there by hand the
first time:

```json
{ "v": 1, "org": "acme", "seq": 1, "grants": <signer>, "changes": <signer> }
```

`grants` signs first layers and revocations. `changes` signs only the next record.
They SHOULD differ: day-to-day keys at hand, and keys for changes kept offline and
needing more people. If one key could change the record, whoever stole it could
lock everyone else out.

**Changing keys** (kind `root`): the next record, with `seq` one higher and
`sigs`. Its signatures MUST satisfy the `changes` signer of the record before
**and** both signers of the new one, so a mistyped key cannot lock everyone out.
Here alone, the list may hold signatures from all three. A verifier takes records
one by one and MUST keep the last it took where it survives a restart. First
layers that do not satisfy the new `grants` signer stop working at once. That is
the point when a key was stolen; after an ordinary change, those are granted again.

If enough `changes` keys to satisfy it are stolen, or too few are left, no format
helps: the record is replaced by hand on every verifier.

**Revoking one layer** (kind `revoke`) takes no one else's help:

```json
{ "v": 1, "org": "acme", "id": "<layer id>", "sigs": [ ... ] }
```

It travels with the grant, up to that layer at least:
`{ "revoke": ..., "grant": ... }`. It counts if the grant's signatures are good
(whether or not its times hold) and its own satisfy one of:

- the organization's `grants` signer;
- the `holder` of any layer below it, so whoever passed it on, or stood under that;
- the layer's own `holder`: giving up what one holds.

So someone who loses a laptop cancels what they passed to it, from the key they
passed it with; or, where phone and laptop are one member of a group, gives up the
layer from the phone. Someone whose only key was on the laptop needs the
organization. A thief can use a stolen key to cancel, which costs only a new grant.

**Revoking for the organization** (kind `revoked`):

```json
{ "v": 1, "org": "acme", "seq": 7, "from": 1798000200,
  "ids": [ { "id": "<layer id>", "until": 1798600000 } ], "sigs": [ ... ] }
```

Signed by `grants`. `until` is the layer's own, after which its entry can go; `ids` is sorted by `id`.
Each list holds all that are still in force, single ones too once the organization
has seen them. `seq` only goes up, and a verifier keeps the highest it has seen and
refuses a lower one.

A layer revoked either way takes everything above it with it, for good. A verifier
keeps both kinds together, each until its layer's own `until`.

Whoever delivers either can hold it back. An app where that matters sets the
greatest age it accepts, and refuses everything (`list_too_old`) past it; the
organization then signs a list that often, changed or not. Short grants remain
the better protection.

## 12. Samples

The samples, not this text, are what implementations share. Each language runs all
of them. They will hold, for every kind: the exact signed bytes, ids and
signatures of good ones; and for every rule here at least one that MUST be
refused, with its code. A rule without a sample is not finished.

## 13. What it does not protect against

- **A verifier that was broken into.** It can do whatever its own credentials
  allow. Keep those narrow; where the system behind it has limits of its own, set
  them there too.
- **A stolen device that signs without asking.** Use hardware that needs a touch,
  and groups.
- **A person who approves without reading.**
- **Whoever wrote the action's description** calling it something it is not. An
  app should show the exact name of what will run beside any description.
- **A verifier with a wrong clock.**
- **Being seen.** Grants and actions are signed, not encrypted.

## 14. From gatekey

| gatekey | Baklava |
| --- | --- |
| Fields for AI spending, fixed | The app's own terms |
| Always carries a private key | Signed actions, or carried tokens |
| Several signers for the first block only | Any number of any group, for any signer |
| Nothing signed says what it is for | `app`, `kind`, version and place are signed |
| The next block covers the signatures before it | It covers their content; ids do not move |
| Dates as text, amounts with fractions | Whole numbers |
| Ed25519, secp256k1 | and P-256, with room for more |
| Organization keys changed by hand | Signed changes |
| Revoked by the verifier's own list | Signed, by the organization or by whoever passed it on |

The two cannot be mistaken for each other: what is signed differs from the first
byte. A verifier can take both while its callers move.

## 15. Decided, and still open

Decided:

- A change of the organization's keys stops old grants at once (section 11).
- Holders can revoke what they passed on, and what they hold (section 11).
- Verifiers' own signed results are not part of version 1.

Open:

1. Are groups two deep enough, and is the limit of 32 keys?
2. Passkeys: which of their fields must be checked?
3. Which P-521 scheme comes first, and which hash-based one? Some of those keep
   state in the key, which a backup or a second device can break.
