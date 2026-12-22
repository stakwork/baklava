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

**Status: draft.** The format can still change, nothing here is reviewed, and
there is no code yet. Do not guard anything real with it.

Read [SPEC.md](SPEC.md). [examples/payment.json](examples/payment.json) is a
payment approved by two of three people, with real signatures by test keys;
`node examples/payment.mjs` checks it.

It grows out of gatekey (`auth/` in stakwork/mothership), which it is meant to
replace.
