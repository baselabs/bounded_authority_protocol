# Conformance contract

This contract describes the fixtures, independent checks, and agreement required of anyone
implementing or qualifying a BAP verifier.

## Normative artifacts

Each released protocol major ships language-neutral JSON fixtures containing:

- exact protected/payload JSON bytes, canonical base64url segments, standard JWS signing inputs,
  public keys, signatures, JWK thumbprints, request preimages, `ath`, and `ba_req`;
- explicit trusted issuer, expected grant/request context, and exact redacted successful facts;
- valid, boundary-near, exact-bound, and maximum-plus-one cases;
- invalid duplicate, encoding, algorithm, key, claim, time, nonce, URI, request, selector, limit,
  and meaningful-byte tamper cases.

Fixtures contain public keys only, no private key/seed, and no production values. Their schema and
ordering are versioned with the protocol major.

Decoded diagnostics and fully redacted facts follow the normative
[diagnostic rendering contract](../../../spec/diagnostic-rendering.md#diagnostic-rendering), with
exact byte equality against the shared rendering fixtures on every supported toolchain.

Every Draft 2020-12 schema validates against the canonical meta-schema with an independent
validator. Schemas remain structural companions: JSON Schema string length counts code points,
while annotated `x-bap-maximum-utf8-bytes` limits count bytes. Duplicate names, raw numeric
lexemes, decoded-size projection, depth, nodes, canonical encodings, and every byte limit remain
decoder-and-corpus checks.

## Key census integrity

The manifest partitions its canonical public-key fingerprints into exact sorted sets for each
independent verifier. Each set equals the keys observed at that verifier's standard-library public-key
import boundary, and the exact union equals the canonical manifest set across every tracked vector.
Repository-wide discovery remains a supplemental private-material and unlisted-key gate; it cannot
satisfy import reach. Every fixture key occupies a schema-declared key-bearing field, and the import
boundary computes RFC 7638 OKP thumbprints instead of trusting supplied fingerprints.

The gate fails in both directions: when a listed fingerprint is removed while its key remains
reachable, when a reached key is assigned to the wrong verifier, and when an unreferenced
fingerprint is added. Manifest membership is never a substitute for signature, holder, or issuer
verification.

## Independent implementation rule

A vector is normative only after a second implementation that imports no project code independently
recomputes canonical base64url, SHA-256/JWK thumbprints, standard JWS messages, Ed25519 validation,
`ath`, request JCS/preimage, `ba_req`, selector identity, URI normalization, and exact verdicts.
A self-round-trip proves only internal consistency. Byte drift or a manifest census mismatch exits
nonzero.

The contract-major 1 corpus has 283 cases across 28 surfaces, with a total surface by class
applicability matrix and `.raw` sidecars for oversize wire inputs. A second Node implementation,
`conformance/corpus_independent.mjs`, uses `node:*` modules only and recomputes every verdict from
scratch. Its key census is exact in both directions: the keys it imports equal the
`public_key_fingerprints` the index declares.

The verifier CLI (`bounded_authority_conformance --corpus DIR`) runs the pure core against any
corpus directory. Its report is deterministic JCS bytes that bind the index SHA-256, and it exits
`0`, `1`, or `2`.

Two rules keep the corpus honest:

- **Applicability is falsifiable.** A cell is `n_a` only when the input algebra cannot express that
  class for that surface. Every required cell has at least one case and every `n_a` cell has none.
- **An invalid vector has one defect.** On the cryptographic surfaces it differs from a passing case
  only in the dimension its class names, so a verifier that skips that check accepts it. Both
  implementations must reject it before it becomes normative.

## Local-loopback HTTP application profile

The byte-distinct profile `bap-application-proof/local-loopback-http/1` has its own certified corpus
under `priv/conformance/application-profiles/local-loopback-http/v1`. `index.json` SHA-256 binds the
profile fixture and proof-case file. The corpus contains public keys and signed compacts but no
private key, seed, nonce replay state, production identifier, or endpoint.

Elixir, TypeScript, Python, Rust, and Go consume the same files. They agree on URI verdicts,
deterministic producer and assembly bytes, local-versus-standard decode, mandatory nonce, exact
envelope verification, and meaningful signature/header/payload mutations. The complete 283-case
standard corpus still runs unchanged; this profile is additive and cannot alter a `dpop+jwt`
verdict.

`mix local_loopback_http.verify` checks the profile over real sockets. It opens real ephemeral HTTP listeners on
`127.0.0.1` and `::1`, derives expected targets from listener `sockname` plus the HTTP request line, signs
with fresh in-memory Ed25519 keys, verifies through the public profile API, and prints a secret-free JSON
report. It uses no mock server, proxy, canned response, or forwarded-header input. Passing this
check proves only direct local transport; the host still tracks nonce and invocation identities, trust configuration, replay, revocation, and effects.

## Strict-Ed25519 corpus

The strict Ed25519 rule ([erratum 2](../project/errata.md), `spec/bap-v1.md` § 14.1, `spec/bap-v2.md` § 7) has its own
additive certified corpus under `priv/conformance/strict-ed25519`: profile `bap-strict-ed25519/1`, revision 1, 2,410
cases in 14 families, index SHA-256 `732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9`. Its index has
its own closed format (per-file lowercase-hex SHA-256, family counts, and the `profile.json` and `revision.json`
sidecars). It is not a wire profile and creates no new protocol identity; it certifies one verification rule across
every Ed25519 surface.

- Every case names its surface, the requirement it isolates (`rule`), and, for signed artifacts,
  the major it targets. Each per-surface vector violates exactly one rule.
- Expected verdicts come from pure arithmetic in the independent generator
  (`conformance/generators/build_strict_ed25519.mjs`: strict decoding, an order test, and the
  cofactorless equation, with no blocklist and no backend), cross-checked at generation against a
  backend behind the gate; any disagreement fails generation.
- The `taming` family imports the 12 published ed25519-speccheck vectors byte for byte under the
  Apache License 2.0, attributed in `NOTICE`.
- Keys are public test keys whose private halves are derivable from the generator source by
  design, so the corpus can be regenerated byte for byte; they authorize nothing. The corpus
  tracks public keys, signatures, and messages only.
- The existing corpora run unchanged beside it; no existing index, case, or verdict changes. The
  verifier CLI accepts the directory with `--corpus` and binds the same deterministic report.

## Producer-canonicality corpus

Erratum 3 certifies the producer surfaces: compact assembly and anchored-export encoding frame a signature and verify none, so
each refuses a signature that no conforming signer emits and emits every accepted signature's bytes unchanged (`spec/bap-v3.md`
§ 3.2, `spec/bap-v1.md` § 16). The additive corpus lives under `priv/conformance/producer-canonicality`: profile
`bap-producer-canonicality/1`, revision 1, 75 cases in 4 families (`es256-assemble` 24, `es256-export-encode` 3,
`ed25519-assemble` 44, `ed25519-export-encode` 4; 60 refused, 15 accepted), index SHA-256
`99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`. Its index uses the strict-Ed25519 corpus's closed format.

- A case with `major` (1, 2 or 3) runs that contract-major's `assemble_compact` or
  `encode_anchored_export` with exactly that major corpus's input and expected shapes; a case with
  `profile` runs that sibling profile's assembler.
- The generator (`conformance/generators/build_producer_canonicality.mjs`) is keyless: it derives
  every signature from a certified signature by integer arithmetic. Verdicts come from the rule
  text in BigInt arithmetic and are cross-checked at generation by byte-level comparisons and the
  literal small-order table; any disagreement fails generation. Each natural high-S counterpart is
  shown to verify under raw ECDSA, so only the low-S rule refuses it.
- The `exact_bound` cases (`s = ⌊n/2⌋`, `S = L - 1`) pin the predicate's boundary and the
  emit-unchanged rule; they are not verifiable signatures.
- Every existing corpus, including the strict-Ed25519 corpus, runs unchanged beside it.

## Selector nesting corpus

The `bap-selector-nesting/1` corpus has 27 signed `check_envelope` cases, nine for each
contract major. It covers deeply nested `one_of` candidates and `equals` values, numeric type
distinctions inside objects, object member order, and array item order.

The 32-container JSON limit leaves room for 26 containers in a `one_of` candidate and 27 in
an `equals` value. A value that matches a request can have up to 14 containers because the
request digest adds a type wrapper at every level. The corpus tests both limits.

Give the corpus directory to `bounded_authority_conformance --corpus` to run the cases.
Each case contributes its `expected` verdict in index order as described in
[Corpus verdict digests](corpus-verdict-digests.md).

## Chain and archive vectors

The public-only chain and archive vectors include genesis, continuation, same-key boundaries,
one-step rollover, multi-step rollover, same-ID/equal-time rollover, and separately valid
shortened, relinked-omission, signed cross-chain, signed reverse-time, and signed
invalid-genesis artifacts. Its independent Node verifier imports no project code and recomputes
strict base64url, JCS, RFC 7638 fingerprints, standard JWS/Ed25519, row-domain hashes, binary
framing and digest, historical intervals, complete EOF, caller boundaries, and result verdicts.

Decoded-byte commitment/link/anchor/transition/signature/key/frame/prefix drift and transition
chronology/path mutations must exit nonzero at their intended verification stage.

## Public verifier API constraints

Conforming APIs:

- expose bounded `untrusted_key_locator/2`, returning only a closed untrusted `kid` hint;
- accept raw compact credentials, exact named structs, already-trusted public keys, expected
  context, evaluation time, and tightening-only bounds;
- revalidate every struct field at every public entry and return only closed verified facts or
  exactly `{:error, :invalid}`;
- permit standalone raw-grant verification to return `GrantFacts`, but never accept decoded/facts
  intermediates as credentials; combined verification re-verifies the raw grant;
- perform no I/O, trust discovery, private-key work, clock read, randomness, replay/state check, or
  effect;
- reject unknown extensions and ambiguous encodings and expose the protocol major in all results.
- require raw canonical rows and raw archived-object chunks, mandatory caller boundaries, exact
  out-of-band object version, exact historical public keys, and authenticated ordered rollover;
- never infer archive completeness from a self-consistent chain or treat current key status as
  evidence for a historical signature.

`GrantFacts` and `EnvelopeFacts` are value-bearing and redacted. They contain only their exact
documented fields, have fixed redacted inspection and no generic encoder, and carry
`authorization: :not_evaluated`.

`ChainFacts`, `AnchorFacts`, `KeyTransitionFacts`, and `AnchoredExportFacts` follow the same closed
redacted rule. They contain only bounded identifiers, times, counts, hashes/fingerprints, and
performed-verification labels; no row, commitment, compact JWS, signature, public-key container,
archive bytes, or object version is returned.

## Nonconforming claims

Passing public vectors does not certify live revocation, replay prevention, key custody, issuance,
database correctness, evidence durability, archive deletion, witnesses, transport authentication,
host policy, or business-effect safety. Test those in the host that owns them.

Successful decode is `verification: :not_evaluated`. Successful verification is non-authorizing
facts. The only production invalid result is `{:error, :invalid}`; offline tooling may classify
failures only if those classes cannot widen the runtime surface.

## Behaviors that implementations get wrong

Write a verifier from the specification and the corpus, without reading another implementation's
source. Each behavior below is one that a correct-looking implementation can miss. The table names
the rule and the case that catches it. Rows marked `(d)` depend on the host language, so the corpus
cannot express them; prove each with a mutation test in your own suite.

| Behavior | Surface | Class | Rule | Case |
|---|---|---|---|---|
| astral codepoint → 4-byte UTF-8 raw | `jcs.encode` | valid | RFC 8785 §3.2.2.2 | `jcs-encode-astral-raw` |
| DEL `U+007F` raw-emit (not `\u007f`) | `jcs.encode` | valid | RFC 8785 §3.2.2.2 + `protocol-v1.md` JCS subsection | `jcs-encode-del-raw` |
| ECMAScript float thresholds (`e<-6`,`e>=21`) | `jcs.encode` | valid | RFC 8785 §3.2.2.3 + ECMA §7.1.12.1 / TC39 §6.1.6.1.20 | `jcs-encode-float-*` (5 cases, both sides) |
| float `cast_arguments` digest | `request_digest` | valid | REQ1-SELECTOR-semantic-identity | `request-digest-float-cast-arguments` |
| malformed UTF-8 member name | `json.decode` | invalid_encoding | REQ1-JSON-no-normalization | `json-decode-malformed-utf8-member-name` |
| float magnitude over bound | `json.decode` | invalid_encoding | REQ1-JSON-raw-lexeme | `json-decode-float-magnitude` |
| malformed IPv6 literals | `uri.normalize` | invalid_uri | REQ1-URI-reject-list | `uri-normalize-ipv6-*` (3 cases) |
| locator decodes protected only | `untrusted_key_locator` | valid | REQ1-LOCATOR-opaque-payload | `untrusted-key-locator-empty-payload-signature` |
| canonical re-encode of raw rows | `check_chain` | invalid_encoding | REQ1-CHAIN-raw-rows-bounds | `check-chain-canonical-reencode` |
| rejects sequence 0 | `check_chain` | invalid_claim | `spec/bap-v1.md` § 15 | `check-chain-sequence-zero-row` |
| genesis previous_hash binding | `check_chain` | invalid_claim | REQ1-CHAIN-raw-rows-bounds | `check-chain-genesis-previous-hash-forge` |
| seq-1 + nonzero previous | `encode_consumption_entry` | invalid_encoding | `spec/bap-v1.md` § 15 (genesis row) | `encode-consumption-entry-invalid-seq1-nonzero-previous` |
| seq-0 + nonzero chain_hash | `boundary_anchor_signing_input` | invalid_key | `spec/bap-v1.md` § 15 (genesis anchor) | `boundary-anchor-signing-input-invalid-seq0-nonzero-chain-hash` |
| start-anchor binding (`seq == first_sequence-1`) | `encode_anchored_export` | invalid_encoding | `spec/bap-v1.md` § 15 | `encode-anchored-export-invalid-start-anchor-binding` |
| empty chunk | `verify_anchored_export` | invalid_encoding | REQ1-EXPORT-complete-scan | `verify-anchored-export-invalid-empty-chunk` |
| non-monotone `effective_at` | `verify_anchored_export` | invalid_time | `spec/bap-v1.md` § 15 "strictly increase" | `verify-anchored-export-invalid-non-monotone-transitions` |
| fingerprint cycle A→B→A | `verify_anchored_export` | invalid_key | `spec/bap-v1.md` § 15 "cannot cycle" | `verify-anchored-export-invalid-fingerprint-cycle` |
| one-key / zero-transition valid | `verify_anchored_export` | valid | `spec/bap-v1.md` § 15 (no minimum key count) | `verify-anchored-export-valid-one-key` |
| per-node encode bounds | `jcs.encode` | (d) | bounds threading (host closure) | per-SDK mutation-gate |
| transition-count bound (257) | `encode_anchored_export` | n_a | REQ1-BOUNDS at `bounds.new` | `index.json` `n_a` reason (representation-blocked) |
| chunk-count bound (65797) | `verify_anchored_export` | n_a | `bounds.new` `archive_chunks` | `index.json` `n_a` reason (representation-blocked) |

The two `maximum_plus_one` `n_a` reasons name the consuming-surface representation constraint: the over-bound
structured array (65797 chunks or 257 transitions) exceeds the loader's case-file `json_bytes` ceiling (65536) and the
`.raw` sidecar is single-blob only, so the input cannot be carried as a corpus case; the bound itself stays pinned at
`bounds.new` and is proven by the mutation tests. The upper JCS float threshold (`>= 21`)
is unreachable from the bounded algebra (the largest representable float has decimal exponent ≈ 15.95), so no corpus
case pins it. The spec subsection documents both thresholds and the reference implements both.

## Corpus distribution and computed verdict binding

The Hex package carries the complete `priv/conformance/` tree, including the sibling
`verdict-digests.json` manifest, and the CLI knows the index identity of every corpus in it. Each
SDK in this repository carries the shared corpora it runs in its own archive, with the same files
and verdict entries.

Each runner records actual results by unique case ID, rejects missing execution, and verifies
its computed digest. The [verdict digest contract](corpus-verdict-digests.md) defines index
order and outcome projections. Each corpus closes its indexed file set.

## ES256 content assertion, ES256 role attestation, holder custody, and action approval corpora

| Certified profile | Elixir CLI | Python, Rust, and Go source checkout |
|---|---:|---:|
| [ES256 content assertion](../../../spec/bap-content-assertion-es256-v1.md#8-conformance-and-release) | 223 | 223 each |
| [ES256 role attestation](../../../spec/bap-role-attestation-es256-v1.md#6-conformance-and-release) | 256 | 256 each, with the holder custody separation case checked in one direction |
| [Holder custody attestation](../../../spec/bap-holder-custody-attestation-v1.md#6-conformance-and-release) | 76 | No runner |
| [Action approval](../../../spec/bap-action-approval-v1.md#7-conformance-and-release) | 202 pure cases | 331 each, including 129 SDK-owned cases |

The independent generators check the immutable index, case counts, exact file hashes, and
expected outputs. The custody corpus includes a signing and assembly answer and two-way
rejection against other profiles. Approval's SDK-owned fixtures cover the host predicate
sequence and presenter behavior. The Elixir report counts those fixtures separately and
hashes the computed outcomes for the cases it executes.

## Other profile corpora

These profiles each have their own closed corpus. The Elixir package, Python, Rust, and Go run the
same indexed files, except where [Other languages](../sdks/other-languages.md) says a language
has no implementation.

| Profile | Corpus under `priv/conformance/` | Requirement map |
|---|---|---|
| Detached artifact | `application-profiles/detached-artifact` | [map](detached-artifact-requirement-map.md) |
| MCP tool-call artifact | `application-profiles/tool-call-artifact` | [map](tool-call-artifact-requirement-map.md) |
| Query projection | `application-profiles/query-projection` | [map](query-projection-requirement-map.md) |
| Permission answer | `application-profiles/permission-answer` | [map](permission-answer-requirement-map.md) |
| Approval document | `application-profiles/approval-document` | [map](approval-document-requirement-map.md) |
| Approval document, revision 2 | `application-profiles/approval-document-v2` | [map](approval-document-requirement-map.md) |
| Evidence archive | `application-profiles/evidence-archive` | [map](evidence-archive-requirement-map.md) |
| Delegated grant | `application-profiles/delegated-grant` | [map](delegated-grant-requirement-map.md) |
| Consumption record | `application-profiles/consumption-record` | [map](consumption-record-requirement-map.md) |
| Offline grant | `application-profiles/offline-grant` | [map](offline-grant-requirement-map.md) |
| Offline chain | `application-profiles/offline-chain` | [map](offline-chain-requirement-map.md) |
| Cross-surface identity | `application-profiles/cross-surface` | [map](cross-surface-requirement-map.md) |
| Session bounds | `attestation-profiles/session-bounds` | [map](session-bounds-requirement-map.md) |
| Signed response | `attestation-profiles/signed-response-http/v1` | [map](signed-response-requirement-map.md) |
| Budget window | `attestation-profiles/budget-window/v1` | [map](budget-window-requirement-map.md) |
| Budget assertion | `attestation-profiles/budget-assertion` | [map](budget-assertion-requirement-map.md) |

## Authenticated content succession corpus

The CLI executes all 15 signed successor cases in `bap-authenticated-operations/1`.
The EdDSA runner executes the original compact pairs through authenticated succession.
For the ES256 profile corpus, the CLI preserves the twelve archived facts-only verdicts under
their published identity. The additive [legacy map](https://github.com/baselabs/bounded_authority_protocol/blob/baselabs_bounded_authority_protocol-v2.0.0/priv/conformance/authenticated-operations/legacy-map.json)
links those cases to signed replacements and records the three unrepresentable EdDSA facts mutations.
