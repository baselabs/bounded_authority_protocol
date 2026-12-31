# Detached artifact proof profile

Profile: `bap-application-proof/detached-artifact`  
Protected type: `ba+artifact-proof`  
Media type: `application/ba-artifact-proof+jwt`  
Requirement prefix: `REQ-DA-`  
Available in package 2.1.0.

This normative sibling profile binds an exact nonempty artifact to a contract-major 2 grant,
holder, invocation, operation, and typed arguments. Uppercase MUST, MUST NOT, and SHOULD carry
their normative meanings. This specification activates the closed profile.
The [requirement map](../documentation/topics/implementers/detached-artifact-requirement-map.md) names its evidence.

## Identity and inherited mechanics

**REQ-DA-IDENTITY.** A verifier MUST select this profile through its named public API. It MUST
accept only `ba+artifact-proof`, `EdDSA`, Ed25519, and payload `v: 2`. It MUST NOT infer a profile,
negotiate one, or retry another verifier after refusal. The reserved ES256 type
`ba+artifact-proof-es256` MUST be refused. Every other existing profile MUST refuse these bytes.

**REQ-DA-GRANT.** The verifier MUST verify the raw contract-major 2 grant under the caller's
already-trusted issuer key, expected issuer, audience, evaluation time, skew, and effective bounds.
All [major-2 grant rules](bap-v2.md), including strict Ed25519 verification, unique operation
selection, and conjunctive `all`, `equals`, `one_of`, `lte`, and `gte` selectors apply unchanged.
No caller-supplied decoded grant or facts value substitutes for raw credentials.

## Exact artifact digest

**REQ-DA-DIGEST.** Given the exact received artifact bytes `A`, compute:

```text
SHA-256(ASCII("BAP-ARTIFACT-PROOF") || 0x00 || ASCII("ARTIFACT") || 0x00 || A)
```

The result is 32 raw bytes. This profile-owned domain does not change the inherited major-2
request or grant digest domains. No encoding, normalization, salt, transport envelope, filename,
or parser output enters `A`. A changed artifact byte changes the digest input.

**REQ-DA-BOUNDS.** `artifact_bytes` has a compiled maximum of 1,073,741,824. A caller MAY tighten
it to any integer from 1 through that maximum. Zero, larger values, nonintegers, unknown keys,
and malformed bounds MUST be refused. The whole-byte helper MUST refuse empty and over-bound
input before hashing. The incremental helper MUST refuse a chunk that would cross the limit
before hashing that chunk. Zero-length chunks are allowed; finalization of an empty stream is
refused. Whole and incremental forms MUST produce equal digests for the same concatenated bytes.
The implementation MUST NOT allocate a prefix-plus-artifact copy.

Elixir states are immutable. Updating or finalizing one state does not consume another state
derived from it. A refused Python update leaves the previous state usable; its digest is a
snapshot that allows further updates. Go digesters refuse every later call after a failed `Write`.
Rust digesters refuse after a failed update, and finalization consumes the state. Inspection
MUST NOT expose the hash context or artifact. A context containing only a digest cannot prove
source length: the host MUST use the bounded helper on received bytes.

**REQ-DA-CLAIM-nonzero.** A producer, decoder, and expected-context validator MUST each independently
refuse artifact digests other than 32 bytes and the all-zero 32-byte value. Wire `ba_art` MUST be
canonical unpadded base64url. Malformed expected digests MUST be refused before cryptography.

| Bound | Maximum |
|---|---|
| `artifact_bytes` | 1,073,741,824 |

## Protected header and payload

**REQ-DA-HEADER.** The protected header has exactly `alg`, `jwk`, and `typ`. Their values are
`EdDSA`, a public-only Ed25519 JWK under the inherited strict key rules, and `ba+artifact-proof`.
Private key members, unknown or duplicate members, alternate encodings, and every other type
or algorithm MUST be refused.

**REQ-DA-CLAIMS.** The payload has exactly the following members, plus `nonce` only in challenged
mode. Unknown, missing, duplicate, malformed, wrong-type, or over-bound members MUST be refused.
In particular, `htm` and `htu` are not members of this profile.

| Member | Meaning |
|---|---|
| `v` | Integer 2 |
| `jti` | Proof identifier under the inherited StringOrURI grammar |
| `iat` | Integral proof issuance time |
| `ba_inv` | Invocation UUID |
| `ba_op` | Operation name |
| `ath` | Existing digest of the exact raw grant compact |
| `ba_req` | Existing major-2 request digest over operation and typed arguments |
| `ba_art` | Canonical base64url of the nonzero raw artifact digest |
| `ba_art_f` | Exact immutable projection-format identifier |
| `nonce` | Required only when the host explicitly selects challenged mode |

**REQ-DA-FORMAT.** The format identifier is 1 through 128 printable ASCII bytes (0x20 through 0x7E,
inclusive), subject to the same grammar and tightened `operation_bytes` bound as operation names.
Matching is byte for byte. A changed projection requires a different descriptive format name. The verifier MUST NOT
resolve, discover, parse, or dynamically dispatch by this name.

## Verification

**REQ-DA-CONTEXT.** `ExpectedArtifact` is a closed typed value with trusted issuer, issuer,
audience, invocation, operation, host-derived typed arguments, raw artifact digest, exact format,
evaluation time, clock skew, proof maximum age, nonce mode, and bounds. All members MUST be
validated before cryptography. HTTP target members, callbacks, keys selected by a presenter,
and storage handles are not accepted. `Credentials` carries the raw grant and proof compacts.

The [staged holder verifier](bap-holder-admission.md) splits creation of the holder admission
from the typed invocation check. REQ-DA-CONTEXT applies to the combined call.

**REQ-DA-BINDINGS.** The combined verifier MUST match the verified grant's holder thumbprint,
exact grant digest, expected invocation, operation, recomputed request digest, artifact digest,
and format. Fixed-width byte comparisons use the existing fixed-byte primitive. It MUST select
the unique granted operation and evaluate all selectors against the same host-derived typed
arguments used for the request digest. Holder signature verification uses the original JWS
segments and the strict Ed25519 rule in spec/bap-v1.md §14.1.

**REQ-DA-TIME-NONCE.** The inherited freshness inequalities apply exactly. With `t` the expected
evaluation time, `s` skew, and `a` maximum proof age, proof `iat` is accepted iff
`t - a - s <= iat <= t + s`. Grant `iat` and `nbf` MUST be at most `t + s`, and grant `exp` MUST
be greater than `t - s`. In unchallenged mode a nonce MUST be absent. In challenged mode the
required nonce MUST be present and match exactly. The verifier reserves no nonce or replay key.

**REQ-DA-ERRORS.** Every refusal returns the existing closed, value-free invalid result. A decoder
returns `verification: :not_evaluated`; decoding alone does not establish signature validity,
trust, freshness, scope, or authority.

## Producer and facts

**REQ-DA-PRODUCER.** The proof producer takes a raw artifact digest, never artifact bytes or a
private key. It returns exact standard JWS signing input with the signing kind
`:detached_artifact_proof`. Its `Proof` fields are holder public key, proof id, issuance time,
optional nonce, invocation, operation, raw grant compact, typed arguments, raw artifact digest,
and format. The producer MUST validate all fields and final serialized segments under the same
effective bounds. Compact assembly MUST revalidate the entire supplied signing input, signature
canonicality, encoded compact size, and decoded profile; forged signing-input fields do not bypass
parsing. Assembly MUST emit accepted signature bytes unchanged and makes no signature-validity claim.

**REQ-DA-FACTS.** Successful combined verification returns exactly: `version: 2`, issuer, grant id,
issuer-key fingerprint, holder thumbprint, matched audience, grant issuance/not-before/expiry,
`authorization: :not_evaluated`, proof id, invocation, operation, grant hash, request hash,
proof issuance time, artifact digest, and artifact format. Digest/fingerprint fields are raw
32-byte values. Facts contain no arguments, raw credentials, signatures, keys, artifacts, or
nonce. Elixir inspection is fixed and redacted. Facts are ordinary values, not execution credentials.

## Conformance and scope

**REQ-DA-CONFORMANCE.** The additive corpus identity is this profile identity. Its index and
every file hash MUST be checked before execution. Corpus generation uses an independent real
signer/verifier importing no library implementation. Producer byte comparisons, decode and
combined verdicts, fixed digest vectors, mutation checks, and unchanged legacy corpora are
required. The generated compiled-ceiling case is exercised at runtime rather than stored.

Elixir, Python, Go, and Rust implement this profile. [The host guide](../documentation/how-to/detached-artifact.md) defines the
composition contract. Trust discovery, replay reservation, durable ingestion, revocation,
business decisions, and effects remain host responsibilities.

## Recovery fingerprint

**REQ-DA-RECOVERY-MEMBERS.** `recovery_fingerprint(members, limits)` returns a raw 32-byte
SHA-256 fingerprint or the fixed invalid result. `RecoveryMembers` has exactly
`authority_scope`, `caller_identity`, `invocation_id`, `grant_hash`, `artifact_digest`,
`artifact_format`, `operation`, and `cast_arguments`. This value authorizes nothing and carries
no verification claim. An authority service can compute it from independently derived expected
context before verification or after a uniqueness conflict. Scope and stable caller identity
MUST come from authenticated host context.

Scope and caller MUST satisfy the existing StringOrURI identifier predicate: nonempty valid
UTF-8, at most the resolved `identifier_bytes` ceiling (512 at maximum), and a colon-bearing value
MUST be a valid URI. Embedded NUL without a colon is allowed. Implementations MUST preserve exact
bytes without trimming, normalization, case folding, coercion, or identity lookup. Invocation
MUST satisfy the inherited lowercase UUID grammar. Operation and format MUST be nonempty printable
ASCII (0x20 through 0x7E), bounded by `operation_bytes` (128 at maximum). Grant and artifact digests
MUST each be nonzero raw 32-byte values. All typed-argument bounds apply.

**REQ-DA-RECOVERY-FACTS.** `recovery_fingerprint_for_facts(facts, context, limits)` returns the
same fingerprint through the same framing. `RecoveryContext` has exactly `authority_scope`,
`caller_identity`, and `cast_arguments`. The wrapper MUST validate the exact 18-field ArtifactFacts
shape, `authorization: :not_evaluated`, integer major 2, identifier/UUID/operation/format rules,
all digest widths, and nonzero grant/artifact digests. It MUST reuse the verifier's native time
coherence: integral grant times, `issued_at < expires_at`, and `not_before < expires_at`, plus an
integral proof time. No ordering between issuance and not-before, proof-before-expiration rule,
new verification window, or positivity constraint is added. Excluded fact times and the fixed
major do not acquire recovery's caller-tightened argument magnitude. They do not enter its bytes.
The wrapper MUST compute the existing raw major-2 request hash over the supplied arguments and
facts operation and require equality with `facts.request_hash`. A constructed facts value is a
value contract, never proof that raw credentials were verified.

**REQ-DA-RECOVERY-BYTES.** Let `L(x) = unsigned_big_endian_64(byte_length(x)) || x` and
`P = JCS([operation, typed(cast_arguments)])` under the existing major-2 typed algebra. Then:

```text
SHA-256(ASCII("BAP-ARTIFACT-PROOF") || 0x00 || ASCII("RECOVERY") || 0x00 ||
  L(authority_scope) || L(caller_identity) || L(invocation_id) || L(grant_hash) ||
  L(artifact_digest) || L(artifact_format) || L(P))
```

Each field MUST be framed independently; digests are raw bytes, and text is exact UTF-8.
The encoder MUST refuse length or aggregate overflow before forming an unsigned length or
aggregate buffer. Existing public bounds limit this preimage to 66,872 bytes. Implementations
MUST encode bounded `P` once and reuse it for request binding and recovery; hash framed pieces
without a second aggregate copy. Work is linear in bounded bytes plus JCS object-key sorting;
memory is bounded by the canonical encoding. No ambient state, I/O, clock, or randomness enters
computation. Private framing owns the domain and length rule beside the artifact digest domain.

**REQ-DA-RECOVERY-IDENTITY.** Scope, stable caller, invocation, exact grant hash, artifact digest,
format, operation, and typed arguments define identity. Integer and integral float remain distinct;
object-member order does not; negative and positive floating zero have equal canonical bytes.
Proof ID, proof time, nonce, transport signature, channel, connection, delivery attempt,
processing time, output status, matched audience, and a separate holder thumbprint MUST NOT be
framed. Audience belongs to each verifier context; the holder is already bound through the grant.
A reissued grant changes the fingerprint. A holder recovering an arrival re-signs under the same
original grant while valid. The host's durable invocation reservation still prevents a second
effect when that grant changes or expires; fingerprint equality never overrides live authority.

**REQ-DA-RECOVERY-ERRORS.** Wrong/extra/missing shapes, invalid markers, malformed identifiers,
UUIDs or digests, invalid argument trees, duplicate names, nonfinite numbers, over-bound values,
invalid limits, and request mismatch MUST produce the fixed value-free invalid result. Native
types may prevent construction of some malformed values; compiler or constructor refusal MUST
be reported separately from a runtime API verdict. A successful result remains a digest, never
an operational decision, receipt, replacement credential, or facts record.

**REQ-DA-RECOVERY-CONFORMANCE.** The additive known-answer corpus is
`priv/conformance/application-profiles/detached-artifact-digests`. Its independently generated
signed arrivals, exact request material, framed preimages, hash encodings, refusals, and relations
MUST match Elixir, Python, Go, and Rust. Each consumer MUST pin the index and verify every indexed
byte before evaluating cases. Bounded metadata recipes construct malformed native input only
after the metadata is decoded; a loader error or skipped case is never an API refusal.

## Ingestion reference digest

**REQ-DA-INGESTION-INPUTS.** `ingestion_reference_digest(facts, record, limits)` MUST return
32 raw bytes or the fixed invalid result. `facts` MUST be the exact closed `ArtifactFacts`
value shape, with `version: 2` and `authorization: :not_evaluated`. Validate every inherited
identifier, UUID, operation/format, hash, and coherent-time rule through the shared artifact
facts validator. A constructed facts value does not establish verification provenance.
There is no members-only ingestion entry point.

`IngestionRecord` MUST contain exactly `record_id`, `evaluation_time`, and `retention`.
`record_id` MUST satisfy the StringOrURI identifier rule and tightened `identifier_bytes`.
The host MUST supply its own recorded arrival evaluation time. The fixed major, four facts
times, and record evaluation time MUST be integers within the caller's symmetric
`integer_magnitude` bound before signed 64-bit conversion. This extra encoded-integer rule
MUST NOT change Recovery's treatment of its excluded facts times.

**REQ-DA-INGESTION-RETENTION.** `retention` MUST be exactly one of:

- `{:bytes_digest, digest}`: the nonzero raw 32-byte profile artifact digest over the exact
  retained bytes, computed by the bounded whole or incremental artifact helper.
- `{:immutable_pointer, %RetainedPointer{location: location, generation: generation}}`:
  exactly two nonempty valid UTF-8 strings. `location` uses `retention_location_bytes`;
  `generation` uses the existing `object_version_bytes`. Both preserve exact bytes, including
  spaces and NUL; neither is interpreted as a URI or resolved.

Unknown tags, mixed alternatives, extra or missing fields, invalid native types, invalid UTF-8,
wrong digest widths, all-zero byte digests, invalid bounds, and over-bound values MUST be
refused before hashing. The location bound is additive and tightening-only:

| Bound | Maximum |
|---|---|
| `retention_location_bytes` | 8,192 |

The host MUST bind a pointer to an immutable generation under its own retention contract.
A mutable path without a generation is insufficient. This helper performs no retrieval and
establishes no storage durability. When the retained bytes equal the artifact, use
`facts.artifact_digest`. Plain SHA-256 over those bytes has another value and produces another
reference digest. Retaining transformed bytes produces a reference to those transformed bytes,
not proof that they are the received artifact. Retained objects above the compiled artifact
limit MUST use the pointer alternative.

**REQ-DA-INGESTION-BYTES.** Let `L(x) = uint64be(byte_length(x)) || x`. Each integer below is
signed 64-bit big-endian two's complement. Each string is exact UTF-8 and each hash is raw
32 bytes. Encode these 17 independently framed values in this exact order:

| Order | Facts member | Encoding |
|---|---|---|
| 1 | `version` | `int64be(2)` |
| 2 | `issuer` | UTF-8 |
| 3 | `grant_id` | UTF-8 |
| 4 | `matched_audience` | UTF-8 |
| 5 | `issuer_key_fingerprint` | raw hash |
| 6 | `holder_thumbprint` | raw hash |
| 7 | `issued_at` | `int64be` |
| 8 | `not_before` | `int64be` |
| 9 | `expires_at` | `int64be` |
| 10 | `proof_id` | UTF-8 |
| 11 | `invocation_id` | UTF-8 |
| 12 | `operation` | UTF-8 |
| 13 | `proof_issued_at` | `int64be` |
| 14 | `grant_hash` | raw hash |
| 15 | `request_hash` | raw hash |
| 16 | `artifact_digest` | raw hash |
| 17 | `artifact_format` | UTF-8 |

The fixed non-authorizing marker is validated, never encoded as caller-defined text.

```text
facts_bytes = L(field_1) || ... || L(field_17)
record_bytes = L(record_id) || L(int64be(evaluation_time))
retention_bytes = 0x00 || L(bytes_digest)
               OR 0x01 || L(location) || L(generation)
preimage = ASCII("BAP-ARTIFACT-PROOF") || 0x00 || ASCII("INGESTION") || 0x00 ||
           L(facts_bytes) || L(record_bytes) || retention_bytes
reference_digest = SHA-256(preimage)
```

Alternative tags are single binary octets. Bounds and length arithmetic MUST be checked before
forming length prefixes or hashing their input. The purpose-specific encoder MUST NOT expose
an arbitrary map serializer. Work and auxiliary memory are linear in the bounded field bytes;
there is no repeated growing-prefix concatenation or storage access.

**REQ-DA-INGESTION-COMPOSITION.** The raw result MAY be the commitment of an existing consumption
row, with that API's complete chain context supplied separately. No frozen row changes.
The digest conveys no authority, replay reservation, or storage guarantee. Re-signing can change
it because proof ID/time are evidence members; stable submitted-work identity remains the
separate Recovery construction. This digest is unsalted, exposes equality, and is guessable
for low-entropy inputs; the host MUST protect its record, pointer, facts, and retained bytes
under their content confidentiality requirements.

**REQ-DA-INGESTION-CONFORMANCE.** The additive `detached-artifact-digests` snapshot MUST pin every
file before execution. Its ingestion family has 278 records (108 valid, 170 invalid), 32 verified
contexts from 31 signed arrivals, 37 relations, and 17 independently encoded omitted-field
controls. Runtime-specific API, compiler, and constructor outcomes MUST be reported separately.
Every fact, record member, retention tag, framing rule, and validation family has a red-capable
mutation check. The full preimage maxima are 3,298 inline bytes and 11,978 pointer bytes.
The historical unmaterialized 2**64 allocation is not an executed case or passing result.
