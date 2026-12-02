# Role-attestation profile requirement map

This map traces every normative `REQ-RA1-*` requirement in
[`spec/bap-role-attestation-v1.md`](../../../spec/bap-role-attestation-v1.md) to executable
evidence or an explicit adoption or release obligation. The certified profile corpus is revision 1
(40 cases) at `priv/conformance/attestation-profiles/role-attestation/v1`, index SHA-256
`be5275c69539a0f31734242ff00a484c2f855f39181c55689d8b0f671195d62a`.

Current releases follow the package 1.x policy in [API stability](../reference/api-stability.md)
and the [release-candidate contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/release-candidate-contract.md). A new sibling profile
requires a minor release; changes to this released profile must preserve its bytes and verdicts,
except for a soundness repair meeting the published governance conditions. Release evidence
must identify the exact candidate and corpus and be understandable without private work tracking.

Strict Ed25519 verification ([erratum 2](../project/errata.md)): the profile's signature and key checks follow the strict rule of
[`spec/bap-v1.md` § 14.1](../../../spec/bap-v1.md#strict-ed25519). Its requirements keep their contract-major ids
(`REQ1-SIGNING-ed25519-canonical-point`, `REQ1-SIGNING-ed25519-small-order-reject`, `REQ1-SIGNING-ed25519-scalar-range`,
`REQ1-SIGNING-ed25519-cofactorless`, `REQ1-KEY-ed25519-acceptable`) and are traced in the [requirement map](requirement-map.md). Their cases
for this profile are the 82 cases of the `ra1` family in the additive strict-Ed25519 corpus (`priv/conformance/strict-ed25519`, index SHA-256
`732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9` ). This profile's own corpus, index, and verdicts are unchanged.

Producer canonicality (erratum 3): this profile's assembler refuses a signature that fails the
keyless part of rule S1 (`R` canonical and not of small order, `S < L`) and emits accepted bytes
unchanged, through the one Ed25519 assembly call site every assembler shares. Its cases are the
4 `assemble-role-attestation-*` cases of the `ed25519-assemble` family in the additive
producer-canonicality corpus (`priv/conformance/producer-canonicality`, index SHA-256
`99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`): `S = L`, identity `R`, and `R` with `y = p` refused, `S = L - 1` emitted byte for byte.

RED PROOF: mutation `ed25519-assembly-gate-removed` reddens the family test. This profile's own
corpus, index, and verdicts are unchanged.

| Requirements | Evidence | Status |
|---|---|---|
| `CORE-profile-identity`, `CORE-typ`, `HEADER-closed-set`, `HEADER-signed-identity` | `attestation-cases.json`; exact producer/assembly bytes; the unknown-header-member, wrong-typ, and tamper cases | populated |
| `CORE-cross-profile-reject`, `CORE-no-inference-fallback` | the wrong-typ and cross-profile-grant-rejected cases both directions; the separately named `BoundedAuthorityProtocol.RoleAttestation.V1` namespace; architecture export/import locks | populated |
| `CLAIM-v`, `CLAIM-jti`, `CLAIM-key-id`, `CLAIM-public-key`, `CLAIM-role-closed-set`, `CLAIM-window`, `CLAIM-closed-required`, `CLAIM-canonical` | the missing-member matrix (7 cases), role-outside-closed-set, public-key-wrong-width, inverted/empty window, v-float-lexeme, non-canonical-payload-order, duplicate-member cases | populated |
| `VERIFY-caller-supplied`, `VERIFY-fail-closed` | every corpus case drives `verify_attestation/2` to exactly `{:error, :invalid}` or facts; expected context (attestor, subject binding, now, bounds) is caller-supplied in every case | populated |
| `VERIFY-closed-sets`, `VERIFY-attestor-signature`, `VERIFY-subject-binding` | wrong-attestor-kid, signature-by-other-key, attestor-key-mismatch, subject-key-id-mismatch, subject-key-mismatch cases | populated |
| `VERIFY-no-self-attestation` | self-attestation-same-material and self-attestation-same-key-id cases; key-transition distinct-fingerprint precedent | populated |
| `VERIFY-window-containment` | nbf-before-attestor-window and exp-outliving-attestor-window rejects; nbf-at-attestor-valid-from and exp-at-attestor-valid-before boundary accepts | populated |
| `VERIFY-now-window` | now-at-nbf accept; now-before-window and now-at-exp rejects (half-open `[nbf, exp)`) | populated |
| `VERIFY-facts`, `VERIFY-facts-non-authorizing`, `VERIFY-policy-caller-side` | facts-shape ExUnit assertions (anchor posture, `trust: :not_evaluated`, no `authorization` marker, `Inspect` redaction, RFC 7638 fingerprints); no decision surface exists in the profile API | populated |
| `API-complete`, `API-namespace`, `API-return-shape`, `API-no-signer`, `API-assembly-revalidate`, `API-symmetry` | four separately named public surfaces; corpus producer/assembly/decode/verify checks; external-signature-only assembly | populated |
| `SECURITY-not-authority`, `SECURITY-holder-semantics`, `SECURITY-runtime-private` | normative security section; facts carry no decision; holder-role corpus case verifies without granting per-grant standing; pure-library architecture gate | populated |
| `SECURITY-trust-scope` | containment makes the attestor window the attestation-lifetime ceiling; documented posture (no new bound) | populated |
| `CONFORMANCE-complete` | 40-case certified corpus: both valid roles, missing-member matrix, every rejection family, boundary equalities, both self-attestation discriminating forms (same key id, same key material), outliving window, ES256 confusion, meaningful-byte tampers, cross-profile legs both directions; v1/v2/v3 corpora execute unchanged | populated |
| `CONFORMANCE-certified-pin` | index SHA-256 pinned independently by the ExUnit suite, this map, the profile spec, and every SDK consumer | populated |
| `CONFORMANCE-sdks` | Elixir plus in-repository Python/Rust/Go consumers and the separately published TypeScript verifier must agree on the certified corpus. Any byte or verdict disagreement blocks qualification. | populated |
| `IANA-template` | exact active registry entry plus machine-readable and rendered RFC 6838 templates; submission to IANA for registration remains externally gated | populated |
| `CONFORMANCE-cross-repo-receipts` | Independent authority-runtime issuance and companion-signer consumption evidence must identify the exact candidate and corpus. The artifact has no public transport, so this proves producer/consumer interoperability only. Evidence must state the checked public contract without depending on private closeouts. | release qualification |
| `RELEASE-immutable` | The release-candidate contract requires qualification of the exact source commit, package checksum, corpus, and provenance. Only the maintainers' release operator publishes from `main`; design approval does not authorize publication. | package 1.x release qualification |

“Populated” means the repository contains executable evidence for the public-library
obligation. It does not claim live revocation, trust selection, replay reservation, or a
business effect; those remain downstream authority-host responsibilities.
