# Baklava

Signed permissions for systems that must not be fooled: who may do what, passed
on in layers, where each layer can only take away.

- **Layers.** An organization grants a permission to a person, who can pass on a
  smaller one to a device, a server or an agent. Every layer's limits apply.
- **Groups anywhere.** Wherever a key is named, "2 of these 3" can be named
  instead: for the organization, for a team, for approving one payment.
- **Signed actions.** A signature covers one exact action, in one place, for a
  short time, once. For lower stakes, a token can simply be carried.
- **Hardware keys.** Ed25519, P-256 (Secure Enclave, security keys) and
  secp256k1.
- **No rule language.** The app defines its own limits and does its own counting.
  A limit nobody understands is refused, never skipped.

**Status: draft.** The format can still change, nothing here is reviewed, and
there is no code yet. Do not guard anything real with it.

Read [SPEC.md](SPEC.md). [examples/payment.json](examples/payment.json) is a
payment approved by two of three people, with real signatures by test keys;
`node examples/payment.mjs` checks it.

It grows out of gatekey (`auth/` in stakwork/mothership), which it is meant to
replace.
