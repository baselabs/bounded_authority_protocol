# Content-assertion profile requirement map

This map traces the normative `REQ-CA1-*` requirements in
[BAP Content Assertion Profile 1](../../../spec/bap-content-assertion-v1.md).
It is a sibling attestation profile under [governance § Byte-distinct sibling attestation
profiles](../project/governance.md#byte-distinct-sibling-attestation-profiles).
The evidence column names the required checks.

This released profile keeps its bytes and verdicts except for a soundness repair that meets the
[governance](../project/governance.md) conditions. [API stability](../reference/api-stability.md)
covers the Elixir API.

Corpus: `priv/conformance/attestation-profiles/content-assertion/v1`, revision 1;
131 assertion cases, 9 digest cases, and 14 successor cases. Frozen index SHA-256:
`14b7436ccf7cc91fece52a1578c3760df6720a93494d147ee5ab523e2ce21876`.

Strict Ed25519 verification ([erratum 2](../project/errata.md)): the profile's signature and key checks follow the strict rule of
[`spec/bap-v1.md` § 14.1](../../../spec/bap-v1.md#strict-ed25519). Its requirements keep their contract-major ids
(`REQ1-SIGNING-ed25519-canonical-point`, `REQ1-SIGNING-ed25519-small-order-reject`, `REQ1-SIGNING-ed25519-scalar-range`,
`REQ1-SIGNING-ed25519-cofactorless`, `REQ1-KEY-ed25519-acceptable`) and are traced in the [requirement map](requirement-map.md). Their cases
for this profile are the 31 cases of the `ca1` family in the additive strict-Ed25519 corpus (`priv/conformance/strict-ed25519`, index SHA-256
`732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9` ). This profile's own corpus, index, and verdicts are unchanged.

Producer canonicality (erratum 3): this profile's assembler refuses a signature that fails the
keyless part of rule S1 (`R` canonical and not of small order, `S < L`) and emits accepted bytes
unchanged, through the one Ed25519 assembly call site every assembler shares. Its cases are the
4 `assemble-content-assertion-*` cases of the `ed25519-assemble` family in the additive
producer-canonicality corpus (`priv/conformance/producer-canonicality`, index SHA-256
`99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`): `S = L`, identity `R`, and `R` with `y = p` refused, `S = L - 1` emitted byte for byte.

RED PROOF: mutation `ed25519-assembly-gate-removed` reddens the family test. This profile's own
corpus, index, and verdicts are unchanged.

Historical first-release checks against this corpus: the Elixir corpus consumer, Python
`tests/test_content_assertion.py`, Go content-assertion tests, Rust
`cargo test --test content_assertion`, and TypeScript
`pnpm conformance:content-assertion` passed. The 131 assertions include seven URI
regressions added without rewriting the previous signed vectors. The independent
producer/assembly comparison covers 38 structurally valid assertions.

Historical first-release safety checks: `scripts/check_content_assertion_mutations.exs` killed
30 of 30 permissive changes. Python and TypeScript content-assertion mutation tests
and Go guard mutations passed. Rust killed 11 runtime guard mutations; deleting
marker comparisons survived because the markers have distinct singleton types.
Separate real-SDK compile checks accepted correct markers and rejected both swapped
markers with E0308. This is static type evidence, not a killed runtime mutant.

Source/test pointers: `test/bounded_authority_protocol/content_assertion/`, `scripts/check_content_assertion.exs`,
`scripts/check_content_assertion_mutations.exs`, and each SDK's content-assertion tests and corpus runner. These observations
prove local source behavior. The complete package gate (`mix quality`) passed on the release source. A real companion-signer
issuance and an independent Python consumption, including content-digest equality, ran against the built 0.7.0 package before
publication. The companion signer `bounded_authority_report_adapter` 0.9.0 pins the published 0.7.0 package and signs this
profile; its registry-installed output verified through the independent Python verifier.

| Requirements (`REQ-CA1-` prefix) | Required evidence | Status |
|---|---|---|
| `CORE-identity`, `CORE-separation`, `CORE-no-dispatch` | Explicit namespace/type; bidirectional cross-profile corpus against every contract-major, loopback proof, and role attestation; architecture checks; old corpus verdicts retained. | populated |
| `HEADER-closed` | Exact alg/kid/typ positive; missing/extra members, wrong alg/type, kid charset/length, signed-header tamper negatives. | populated |
| `CLAIM-closed` | Each of thirteen members omitted separately; unknown/duplicate members; wrong scalar types; each integer float-lexeme negative; identifier bounds and StringOrUri cases; audience array rejection. | populated |
| `CLAIM-digests` | Every digest field wrong-width, padding, alphabet, tagged-value, and noncanonical-base64url negatives. | populated |
| `CLAIM-time`, `CLAIM-genesis` | iat/nbf ordering and empty/inverted windows; generation bounds; both incorrect zero-predecessor/genesis pairings through producer, decode, assembly, verify. | populated |
| `CLAIM-canonical` | Canonical baseline; independently signed noncanonical header and payload; duplicate keys; exact producer bytes. | populated |
| `BOUND-symmetry` | Tightened valid limits; widened limits refused; emitted JSON/segment/compact bounds agree with consumption; both signs of numeric magnitude; fixed widths cannot change. | populated |
| `DIGEST-content` | Independent exact-byte/domain hash vectors; 1-byte and maximum content; empty/over-limit refusal; tightened content_bytes; changed byte changes digest. | populated |
| `DIGEST-profile` | Exact opaque schema identity comparison; profile digest not interpreted or recomputed. | populated |
| `DIGEST-assertion` | Exact compact SHA-256; malformed profile refusal before hashing; structurally valid bad-signature digest remains a non-verification result. | populated |
| `VERIFY-context` | Wrong/null/incomplete context, malformed key/window/digests, fractional and over-magnitude times, invalid bounds fail with one closed error. | populated |
| `VERIFY-key`, `VERIFY-identities`, `VERIFY-digests` | Each key ID and expected string/digest mismatch independently refused; matched baseline accepted; content-digest equality cannot be disabled. | populated |
| `VERIFY-containment`, `VERIFY-now` | iat before key window; nbf before key window; exp beyond window; exp equal ceiling accepted; now equal nbf accepted and equal exp refused. | populated |
| `VERIFY-signature` | Correct signature; changed meaningful signature bytes and wrong signer; ES256 confusion refused. | populated |
| `VERIFY-pure`, `VERIFY-facts` | Purity checks; exact facts field set/markers/digest/fingerprint; redacted Inspect; no raw key/signature/decision/authorization field. | populated |
| `SUCCESSOR-input` | Complete facts baseline; decoded/malformed/partial/forged-marker shapes refused; field types, bounds, genesis/time structure validated. | populated |
| `SUCCESSOR-context`, `SUCCESSOR-generation`, `SUCCESSOR-predecessor` | Each stable context field mismatch; jumps/regression/overflow; exact prior compact digest mismatch. | populated |
| `SUCCESSOR-time`, `SUCCESSOR-identity`, `SUCCESSOR-provenance` | Backdated issuance and repeated artifact ID refused; expired predecessor comparison accepted; changed signer/current content allowed; no current-time or provenance guarantee. | populated |
| `API-complete`, `API-no-signer`, `API-decoded`, `API-assembly` | Every public surface/return shape; no private-key/callback input; decode marker distinct from facts; kind and assembly revalidation gates. | populated |
| `SECURITY-not-authority`, `SECURITY-trust`, `SECURITY-knowledge` | Non-authorizing facts/pure boundary; documentation of explicit trust/windows and offline/restore knowledge limits; no implicit transition-derived trust. | populated |
| `CONFORMANCE-pin`, `CONFORMANCE-cases` | Certified index/file hashes, exact case census, independent bytes/verdicts, and mutation checks that fail when a guard is removed. | populated |
| `CONFORMANCE-sdks` | Elixir reference and independent Python/Rust/Go/TypeScript implementations against the same frozen corpus. | populated |
| `CONFORMANCE-receipts` | Issue with a signer, verify with an independent implementation in another language, and compare content digests against the same released package. | issuer and verifier obligation |
| `IANA-template` | Matching registry and RFC 6838 source/rendered template; specification requests registration without claiming completed registration. | populated; IANA registration is a separate step |
| `RELEASE-immutable` | A release is qualified as one exact source commit, package checksum, corpus and provenance record. See [verifying a release](https://github.com/baselabs/bounded_authority_protocol/blob/main/SECURITY.md). | release qualification |

A structural traceability check only establishes that requirements have entries.
Running the checks establishes observed outcomes. Neither proves live revocation,
trust admission, durable replay state, restored-state continuity, content truth,
or a host's operational decision.

## ES256 sibling coverage

The [ES256 sibling](../../../spec/bap-content-assertion-es256-v1.md) has its own `REQ-CAE1-`
range and 223-case corpus. Structure, verification, digest, assembly, successor and separation
cases cover the corresponding normative rules. The pinned signing known answer covers
signing-input and compact byte equality. The Elixir CLI and the in-tree Python, Rust and Go
source-checkout runners exercise the full index.

## Authenticated successor API revision

| Requirement | Required evidence |
|---|---|
| `REQ-CA1-AUTH-SUCCESSOR` | Run all 14 original compact pairs using their own contexts. Verify the historical predecessor through key rotation. Reject facts structs and a compact with an invalid signature. |
| `REQ-CA1-AUTH-SUCCESSOR-RESULT` | Return both verified EdDSA facts on success. Refuse mismatched lineage, generation, digest, issuance time, or JTI. |
| `REQ-CAE1-AUTH-SUCCESSOR` | Run the independent signed ES256 corpus. Verify historical context through rotation. Refuse foreign suites, wrong expected types, facts structs, and signature failure on either side. |
| `REQ-CAE1-AUTH-SUCCESSOR-RESULT` | Return both verified ES256 facts on success. Run the signed failure case for each relation comparison. |

The additive corpus has 15 cases and index SHA-256
`7d9c75d21d8040728e4e1ccbe346c6e9499dddc8747e1d2e6cd58686af9833df`. The
[legacy map](https://github.com/baselabs/bounded_authority_protocol/blob/baselabs_bounded_authority_protocol-v2.0.0/priv/conformance/authenticated-operations/legacy-map.json) marks three EdDSA
facts mutations as unrepresentable and maps twelve ES256 facts pairs to signed replacements.
The mutation gate checks that skipping
either signature and weakening each relation check fails the covering tests.
