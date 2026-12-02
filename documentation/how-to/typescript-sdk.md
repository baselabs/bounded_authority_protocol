# TypeScript verifier SDK: deployment notes

Use these notes to install the published TypeScript verifier and check its runtime targets
and corpus coverage.

The TypeScript verifier is **published to npm as
[`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier)**
and developed in its own repository,
[`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript).

SDKs are authored in this repository while unpublished and move to their own repository on first
publication; these notes stay
here because this package remains the normative entry point. That repository's README is the
reference for its API.

The SDK is a pure, deterministic implementation of contract-majors 1, 2, and 3, the
local-loopback HTTP proof profile, and the role-attestation and content-assertion sibling
profiles, with strict Ed25519 verification. It is a **verifier**: it returns redacted facts or a
single `Invalid` outcome, never an authorization decision. The normative authorities are
`spec/bap-v1.md`, `spec/bap-v2.md`, `spec/bap-v3.md`, and the profile specifications;
the SDK index in `sdks/README.md` records the packaging rules.

## Install

```bash
npm install @bounded-authority-protocol/verifier
```

## Runtime posture

- Node.js 22 or later, current browsers, Deno, Bun, and workers, with identical verdicts.
- Two crypto backends, chosen by the package's `"imports"` conditions: on Node.js, Ed25519,
  ES256, and SHA-256 run on `node:crypto`; elsewhere a portable pure-JavaScript backend runs
  them over three exact-pinned, MIT-licensed runtime dependencies (`@noble/ed25519`,
  `@noble/curves`, and `@noble/hashes`).
- ESM only, with no side effects on import. The published package carries the compiled
  library (`dist`); the conformance corpora and runners stay in the repository.
- Pure functions only: no clock, network, filesystem, or randomness in the verify path. Time,
  trusted keys, and expected context are explicit inputs.

## Releases

The repository's release workflow stages each version to npm with provenance (GitHub Actions
OIDC trusted publishing, no long-lived tokens), and a maintainer approves the staged version on
npmjs.com under the organization's two-factor requirement. CI cannot make a version live on
its own.

## Corpus updates

The SDK vendors certified snapshots of the v1, v2, and v3 corpora and the local-loopback, role-attestation, content-assertion,
producer-canonicality, selector-float-zero, and strict-Ed25519 corpora, runs them in CI, and asserts each `index.json` SHA-256
at load. The separately published verifier qualifies ES256 content assertions, action approval and holder custody with the
exact 1.5.0 indexes before the Hex release. Use the
[verifier's release documentation](https://baselabs.github.io/bounded_authority_protocol_typescript/api/) to confirm the SDK
version that supports your chosen profile. On corpus rotation, update the SDK's bound snapshot and verify the load-time pins.

Erratum 3 (producer canonicality) is implemented since release 0.8.0: compact assembly and
anchored-export encoding (for every profile it implements) refuse a non-canonical signature,
and the package runs the `bap-producer-canonicality/1` corpus. No verification verdict changes.

Erratum 6 (selector float zero) is covered by the certified
`bap-selector-float-zero/1` corpus (161 cases). It covers float-tagged zero rejection on grant
decode and integral-float selector refusal in grant signing-input producers. Keep this corpus
with the other certified snapshots when updating the verifier.
