# Bounded Authority Protocol™ browser profiles

This ESM module gives browser code the BAP profiles in the public TypeScript verifier.
It prepares detached artifact proofs and permission answers for caller-owned signing, checks
delegations and signed budgets, and verifies passkey approvals, signed responses and evidence.

It is not on npm. Build it from a tag of this repository, as described below. It needs a current
browser; the test suite runs on Node.js 22.

The module uses the published [TypeScript verifier](https://www.npmjs.com/package/@bounded-authority-protocol/verifier),
which resolves `node:crypto` on Node.js and its portable implementation in browsers. Both paths use
the same encoders and Ed25519 rules. The module performs no I/O, reads no clock, generates no
randomness and holds no keys.

**Verification and production are not authorization.** The host owns trust selection, grant and
withdrawal checks, replay reservation, current revocation and draw state, and execution decisions.

## Build from a repository tag

Check out the git tag you want and run `npm ci && npm run bundle` in `sdks/typescript-browser`. `npm ci` also builds the bundle through `prepare`.
The lockfile pins the inputs for reproducible builds.

Vendor `dist/bap-browser-profiles.mjs` alongside `dist/bap-browser-profiles.LICENSES.txt`. The
ES2022 module includes the verifier and its portable Noble backend and has no runtime dependency.
Import it by file path in a browser module and use WebCrypto for caller-owned signing. Record the
source tag, its commit and the SHA-256 of the `.mjs` file with the vendored copy.

`npm run build` emits the TypeScript declarations and individual modules under `dist/` for
tooling that uses the SDK as a local dependency.

Pass original compact JWS values as `Uint8Array`. Typed request arguments use the public verifier's
`Tagged` type. The module exports `jsonDecode` to construct tagged arguments from original UTF-8
JSON while preserving numeric distinctions such as `1` and `1.0`. Optional limits are a record
of tighten-only protocol bounds. Times, key IDs, proof IDs, invocation IDs, and challenges come
from the caller.

## API

| Profile | Browser exports |
| --- | --- |
| `hostProjection` | `project`, `canonicalBytes`, `ciphertextDigest`, `validateDeclaration` |
| `detachedArtifact` | `artifactDigest(bytes, limits?)`, `proofSigningInput(proof, limits?)`, `assembleCompact(input, signature)` |
| `permissionAnswer` | `requestDigest(request, limits?)`, `proofSigningInput(proof, limits?)`, `assembleCompact(input, signature)` |
| `delegation` | `grantSigningInput(grant, limits?)`, `assembleCompact(input, signature)` |
| `budgetWindow` | `decodeAttestation(compact, limits?)`, `verifyAttestation(compact, expected)`, `allotmentHeadroom(facts, draw)`, `grantDigest(compact, limits?)`, `attestationDigest(compact, limits?)` |

| Profile | Browser exports |
| --- | --- |
| `approvalDocument` | `grantPayload`, `invocationDigest`, `encode`, `decode`, `decodeGrant`, `digest`, `challenge`, `encodeAnswer`, `decodeAnswer`, `verifyAnswer`, `grantSigningInput` |
| `effectStatement` | `grantDigest`, `encode`, `decode`, `profileDigest`, `verify` |

These original functions take the optional tighten-only `limits` record. Where an original
verification function takes an expected context, its `bounds` field is also a limits record.

The following exports come directly from the verifier. Where they take bounds, supply a
verifier `Bounds` from `boundsNew({ ... })`. This applies to positional bounds and bounds in
expected contexts.

| Namespace | Verifier exports |
| --- | --- |
| `approvalDocumentV2` | `encode`, `decode`, `decodeGrant`, `digest`, `verifyAnswer`, `grantSigningInput` and `verifyEffectStatement` for approval documents that carry the digest of host terms |
| `offlineGrant` | Signing input, assembly, decoding, key location, grant and envelope verification |
| `budgetAssertion` | Signing input, assembly, decoding, verification, link checks and headroom |
| `sessionBounds` | Issuer statements, session proofs, enforcement acknowledgments and policy helpers |
| `signedResponse` | Body digest, signing input, assembly, decoding and response verification |
| `queryProjection` | `project`, `artifact`, `decode` |
| `toolCallArtifact` | `prepare` for a subsequent detached proof check |
| `evidenceArchive` | Inventory and record codecs, part measurement and verification of generations, segments, witness receipts and amendments |
| `holderAdmission` | Accessors for the grant, issuer, audience, holder key and invocation bound by a verified proof |
| `v2`, `v3` | Contract-major verifier APIs, including request digests and chain checks |

These functions in the original namespaces also use the verifier's `Bounds` contract.

| Namespace | Additional exports |
| --- | --- |
| `detachedArtifact` | `artifactDigestInit`, `artifactDigestUpdate`, `artifactDigestFinal`, `decodeProof`, `checkEnvelope`, `verifyHolder`, `checkRequest`, `classifyRequest`, `consumptionRecord`, `ingestionReferenceDigest`, `recoveryFingerprint`, `recoveryFingerprintForFacts` |
| `permissionAnswer` | `decodeProof`, `checkEnvelope` |
| `delegation` | `decodeGrant`, `checkChain`, `checkEnvelope`, `withdrawalContent` |
| `budgetWindow` | `attestationSigningInput`, `assembleCompact`, `verifySuccessor`, `equivocation` |

Top-level helpers include `boundsNew`, `jsonDecode`, `strUtf8`, `utf8Str`, `base64urlEncode`,
`base64urlDecode`, `publicKeyThumbprintRaw`, `verifyStrict`, and the major-1 `requestDigest`.
Offline chain helpers are also available at the top level: `encodeOfflineConsumptionEntry`,
`checkOfflineChain`, `countOfflineEntries`, `encodeOfflineAnchoredExport` and `verifyOfflineAnchoredExport`.
The [verifier reference](https://www.npmjs.com/package/@bounded-authority-protocol/verifier)
describes the input types and expected contexts.

The approval profiles take raw canonical bytes and the caller's trusted credential or attestor.

Await `approvalDocument.verifyAnswer(document, answer, expected)`. Use the returned choice
and bindings in the service's own grant issuance policy. The
[passkey approval guide](../../documentation/how-to/approve-a-grant-with-a-passkey.md) shows
the ceremony and original browser buffers.

Use `approvalDocumentV2` when the approval must also cover conditions the service enforces outside
the grant. `verifyAnswer` and `grantSigningInput` require the digest of the terms the service stores
and refuse a different one. The challenge and answer encoding are the same in both revisions, so
call `challenge`, `encodeAnswer` and `decodeAnswer` on `approvalDocument`. Each revision refuses the
other's documents. See [Approve a grant with host terms](../../documentation/how-to/approve-a-grant-with-host-terms.md).

Detached artifact and permission answer take a raw major-2 grant, raw holder public key, proof
ID, invocation ID, issue time, and a challenge string or `null`. Detached artifact also takes the
operation, typed arguments, nonempty opaque artifact bytes, and exact format identifier. Its
digest helper supports the tighten-only `artifact_bytes` limit. Permission answer takes
`{ operation, castArguments, sessionId }` and `selectedOption`. It computes the request digest
`R` and selector projection internally and binds the fixed operation `ba.acp.permission.approve`.

Delegation takes the raw ordinary major-2 parent, the parent holder public key, and the child
grant fields. The child has zero remaining delegation depth. The package checks the exact
parent digest, holder-key binding, issuer equality, narrower or equal time window and audience
set, and every required parent selector on each retained operation. Host chain verification also
checks issuer trust, root signature, time and withdrawal evidence.

Budget-window decoding returns claims with `verification: "not_evaluated"`. Verification takes
the trusted historical Ed25519 public key and key window, expected issuer, audience, budget, and
unit, raw grant digest, sequence floor, maximum age, current timestamp, and optional bounds.
It returns `verification: "signature_and_window"` and `trust: "not_evaluated"`. Use named field
access for facts and decoded values. Headroom computes `allot - draw` for a complete facts value and
an in-range draw. The host owns draw-state updates.

The original functions return `{ ok: true, value }` or `{ ok: false }`. Headroom uses
`{ ok: false, error: "exceeded" }`. Detached artifact, permission answer, and delegation assembly
verify the exact supplied 64-byte signature against the public key captured during preparation
under BAP rule S1. Their signing inputs expose a `message` getter that returns a copy. Pass the
original signing input object back for assembly.

## Caller-owned WebCrypto signing

The caller supplies an existing non-extractable Ed25519 signing key and its corresponding raw
public key. The proof fields and exact artifact bytes come from the caller's protocol context.

```js
import { detachedArtifact, jsonDecode } from "./bap-browser-profiles.mjs";

async function produceArtifactProof(signingKey, proofFields, argumentsJson) {
  const castArguments = jsonDecode(new TextEncoder().encode(argumentsJson));
  const prepared = detachedArtifact.proofSigningInput({ ...proofFields, castArguments });
  if (!prepared.ok) return prepared;

  const message = new Uint8Array(prepared.value.message);
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", signingKey, message));
  return detachedArtifact.assembleCompact(prepared.value, signature);
}
```

## Conformance

`npm test` checks the bundle and notices emitted by `npm ci`, rebuilds them to compare bytes, and
runs the repository's pinned profile indexes through the module build on the Node and portable
backends and through the standalone portable bundle. Signed bundle tests cover offline grants,
budget assertions, session bounds, responses, query projections, tool calls, holder admissions,
consumption records and evidence archive witness receipts. The tagged checkout
includes the [DetachedArtifact vectors](../../priv/conformance/application-profiles/detached-artifact/index.json)
and [detached-artifact digest vectors](../../priv/conformance/application-profiles/detached-artifact-digests/index.json).
The [holder admission corpus](../../priv/conformance/application-profiles/holder-admission/index.json)
also exercises Ed25519 verification and detached proof assembly on both browser crypto backends.
The [host projection corpus](../../priv/conformance/application-profiles/host-projection/index.json)
checks the exact bytes the browser and Elixir codecs produce.
The Elixir suite covers host operations such as artifact recovery and ingestion, root and
withdrawal verification, and budget-window successor and equivocation checks.

The integration test in
[`test/interop_test.exs`](test/interop_test.exs)
verifies fresh TypeScript output with the Elixir detached-artifact, permission-answer and
delegation verifiers. Its [emitter](test/emit-interop.mjs) uses ephemeral non-extractable test keys
and exercises detached-artifact production through both the module build and the standalone bundle.

Specifications: [detached artifact](../../spec/bap-detached-artifact.md),
[permission answer](../../spec/bap-permission-answer.md),
[delegated grant](../../spec/bap-delegated-grant.md), and
[budget window](../../spec/bap-budget-window-v1.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
