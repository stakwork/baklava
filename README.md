![Baklava](examples/baklava.png)

# Baklava

Signed permissions for systems that must not be fooled: who may do what, passed
on in layers, where each layer can only take away.

- **Layers.** An organization grants a permission to a person, who can pass on a
  smaller one to a device, a server or an agent. Every layer's limits apply.
- **Groups anywhere.** Wherever a key is named, any number of any group can be
  named instead (1 of 2, 2 of 3, 5 of 9): for the organization, for a team, for
  approving one payment.
- **For any action.** A signature covers one exact action, in one place. A
  payment or a login is good for a short time, once; a workflow or a release
  stands until its permission ends. What an action is belongs to the app. For
  lower stakes, a token can simply be carried.
- **Any kind of key.** Ed25519, P-256 (Secure Enclave, security keys) and
  secp256k1 to begin with. More can be added without changing the format.
- **No rule language.** The app defines its own limits and does its own counting.
  A limit nobody understands is refused, never skipped.

**Status: version 1, draft.** The format can still change: what is open is in
[section 15 of the spec](SPEC.md#15-decided-and-still-open). Nobody outside the
project has reviewed it yet.

- [SPEC.md](SPEC.md) is the definition.
- [samples/](samples/README.md) are what every implementation must agree on: good
  ones, and for each rule that something sent can break, some that must be refused.
  In JSON, for any language.
- [rust/](rust) is the first implementation: a crate that makes and checks all of
  it, with no network, clock or storage of its own. `cd rust && cargo test`
- [go/](go) and [ts/](ts) are the same in Go and TypeScript. Each passes every
  sample, and makes every good one again byte for byte.
- [examples/payment.json](examples/payment.json) is a payment approved by two of
  three people, with real signatures by test keys; `node examples/payment.mjs`
  checks it.

## Using it from Go

`import baklava "github.com/stakwork/baklava/go"`. Your app is a type with four
methods (`Rules`, `Terms`, `Ask`, `Judge`); a verifier does the rest.

```go
v, err := baklava.NewVerifier(app, trust, "node-1")

checked, err := v.Action(body, time.Now(), revoked)
if err != nil {
	return err // baklava.CodeOf(err) is the code of section 10
}
allowed := checked.Standing
if checked.Once != nil {
	// Used once: recorded first, and only then allowed.
	allowed, err = checked.Once.Record(ctx, time.Now(), used)
	if err != nil {
		return err
	}
}
pay(allowed)
```

To test it: `cd go && go test ./...`

It has two dependencies, locked by `go.sum`. The rest is the standard library.

- `github.com/decred/dcrd/dcrec/secp256k1/v4`: the standard library has no
  secp256k1.
- `filippo.io/edwards25519`: the standard library's own curve code, which it does
  not export. It is there to refuse the Ed25519 keys and signatures that the
  standard library takes and the samples refuse.

**In Go, secp256k1 private keys leak through time.** How long it takes to load
one, or to sign with it, depends on the key: the library has no constant-time way
to do either. Checking a token that carries such a key loads it. Better keep these
keys in hardware, and take in what they sign with `SigFromOutside`. Let tokens
carry an Ed25519 or P-256 key, which the standard library handles in constant
time. Checking signatures is not affected: nothing in that is secret.

## Using it from TypeScript

`@stakwork/baklava` is for browsers and Node 22 and later. It is not published
yet: `cd ts && npm ci && npm run build`.

```ts
import { Verifier } from "@stakwork/baklava";

const now = () => Math.floor(Date.now() / 1000);
const v = new Verifier(app, trust, ["node-1"]);

// Throws a Refusal, with the code of section 10, or an AppSaysNo.
const checked = v.action(body, now(), revoked);
const allowed =
  checked.used === "standing"
    ? checked.allowed
    : // Used once: recorded first, and only then allowed.
      await checked.unrecorded.record(now(), used);
pay(allowed);
```

To test it: `cd ts && npm ci && npm test`

It has two dependencies, locked by `package-lock.json`.

- `@noble/curves`: Node and browsers have no secp256k1 in WebCrypto, and no check
  there that is not async.
- `@noble/hashes`: what `@noble/curves` hashes with, used for the ids too.

## Where it comes from

It grows out of gatekey (`auth/` in stakwork/mothership), which it is meant to
replace.
