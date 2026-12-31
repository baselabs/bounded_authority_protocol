# TypeScript verifier SDK: deployment notes

Use these notes to install the published TypeScript verifier and check its runtime targets
and corpus coverage.

The TypeScript verifier is **published to npm as
[`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier)**
and developed in its own repository,
[`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript).

That repository's README is the reference for its API.

The SDK is a pure, deterministic implementation of contract-majors 1, 2, and 3, the
local-loopback HTTP proof profile, and the role-attestation and content-assertion sibling
profiles, with strict Ed25519 verification. It is a **verifier**: it returns redacted facts or a
single `Invalid` outcome, never an authorization decision. The normative authorities are
`spec/bap-v1.md`, `spec/bap-v2.md`, `spec/bap-v3.md`, and the profile specifications.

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

## Provenance

Each npm version carries a provenance statement that links it to the source commit and the workflow
that built it. Check it with `npm audit signatures`.

## Corpus coverage

The SDK vendors certified snapshots for contract-majors 1, 2, and 3, the local-loopback,
role-attestation, and content-assertion profiles, and the producer-canonicality,
selector-float-zero, and strict-Ed25519 corpora. The runner checks each
`index.json` SHA-256 digest when it loads.

It also covers ES256 content assertions, action approval,
and holder custody against their certified indexes. Check
[the verifier's release documentation](https://baselabs.github.io/bounded_authority_protocol_typescript/api/)
for profile support.

Compact assembly and anchored-export encoding refuse noncanonical signatures under erratum 3.
The SDK checks that rule with the `bap-producer-canonicality/1` corpus.

Erratum 6 (selector float zero) is covered by the certified
`bap-selector-float-zero/1` corpus (161 cases). It covers float-tagged zero rejection on grant
decode and integral-float selector refusal in grant signing-input producers.
