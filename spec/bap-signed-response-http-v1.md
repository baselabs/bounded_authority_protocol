# BAP Signed Response Profile 1 (HTTP)

Document status: normative contract for `bap-signed-response/http/1`, revision 1;
available in package 2.1.0. This specification defines the closed profile.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and **MAY** are
interpreted as described in BCP 14 only when they appear in all capitals.

## 1. Identity and purpose

A signed response binds an HTTP final status, the digest of the HTTP message content, an opaque
request identity, an opaque host-context identity, and ordered provenance tokens to a responder
identity and a requester identity under one responder key. The profile identity is
`bap-signed-response/http/1`; its suite is `BAP1-Ed25519-SHA256`, using Ed25519 and protected
`alg: "EdDSA"`, payload `v: 1`. The profile binds an HTTP final status and HTTP content
(`REQ-SR1-CORE-identity`).

The separately named API is `BoundedAuthorityProtocol.SignedResponse.V1`. Selection MUST be
explicit, never inferred from bytes or retried after another profile fails. This profile and
every existing contract-major, loopback proof, role-attestation, and content-assertion profile
MUST reject one another's bytes, and this profile MUST reject the reserved protected type
`ba+signed-response-es256` (`REQ-SR1-CORE-separation`). No runtime registry, schema dispatch,
negotiation, retry, or fallback is introduced (`REQ-SR1-CORE-no-dispatch`). Each response stands
alone: the profile carries no generation or predecessor member, so concurrent responses cannot
fork a lineage (`REQ-SR1-CORE-no-lineage`). Verification is not authority.

## 2. Wire contract

The compact is the standard three-segment JWS. Its protected header contains exactly
`alg: "EdDSA"`, `typ: "ba+signed-response"`, and `kid`, a nonempty ASCII identifier under the
existing BAP1 `[A-Za-z0-9._~-]` and `kid_bytes` rules. `kid` is a lookup hint, never a trust
selector. Every header byte is signed (`REQ-SR1-HEADER-closed`, `REQ-SR1-HEADER-kid`).

The payload contains exactly nine required members:

| Member | Type and rule |
|---|---|
| `v` | Integer exactly 1; the float lexeme `1.0` is invalid. |
| `iss` | Nonempty StringOrUri responder identity, at most `identifier_bytes`. |
| `aud` | One nonempty StringOrUri requester identity, at most `identifier_bytes`; never an array. |
| `iat` | Integer NumericDate within both signs of caller `integer_magnitude`; never compared with a clock. |
| `status` | Integer HTTP final status from 200 through 599 inclusive. |
| `request_digest` | Canonical unpadded base64url of exactly 32 bytes, not all zero: the opaque request identity. |
| `body_digest` | Canonical unpadded base64url of exactly 32 bytes: `body_digest(content)` of section 3. |
| `context_digest` | Canonical unpadded base64url of exactly 32 bytes, not all zero: the opaque host-context identity. |
| `provenance` | Array of 0 through 8 strings; each token 1 through 256 bytes of `[A-Za-z0-9._~:@/+=-]`; no duplicate tokens; order significant and preserved. |

Every listed member is required; additional members, duplicate members, wrong types, and float
lexemes for integers are invalid (`REQ-SR1-CLAIM-closed`). `status` accepts both edges and
rejects 199, 600, float, and string lexemes (`REQ-SR1-CLAIM-status`). Digest widths are fixed; no
algorithm tag, padding, or alternate alphabet is accepted (`REQ-SR1-CLAIM-digests`). Producer,
decoder, and verifier MUST reject an all-zero `request_digest` or `context_digest`
(`REQ-SR1-CLAIM-nonzero`). The provenance rules apply to every token; BAP never interprets or
compares tokens (`REQ-SR1-CLAIM-provenance`). `iat` is integral and bounded on both signs
(`REQ-SR1-CLAIM-time`). Both decoded header and payload bytes MUST equal their RFC 8785 canonical
re-encoding (`REQ-SR1-CLAIM-canonical`).

The compact MUST fit `anchor_bytes` and `compact_bytes`, at their maxima and at any caller
tightening, plus the applicable segment, JSON, JCS, structural, identifier, `kid`, and integer
bounds, on both the producer and the consumer path (`REQ-SR1-BOUND-compact`,
`REQ-SR1-BOUND-symmetry`). Callers may tighten ceilings, never widen them or change fixed widths.
At every per-member maximum at once (a 128-byte `kid`, 512-byte `iss` and `aud`, the negative
integer magnitude, eight distinct 256-byte tokens) the compact is 4,806 bytes and fits
`anchor_bytes`; a host that tightens `compact_bytes` to 4,096 gets producer refusal before signing
for an oversized combination.

## 3. Digest contract

`body_digest(content, bounds)` accepts exactly 0 through `response_body_bytes` bytes. The new
`response_body_bytes` maximum is 16,777,216 and may be tightened.

| Bound | Maximum |
|---|---:|
| `response_body_bytes` | 16,777,216 |

The result is raw 32-byte SHA-256 of the following concatenation:

```text
UTF8("BAP1-RESPONSE-BODY") || 0x00 || content
```

`content` is the HTTP message content with no content coding applied: the application's bytes
as the responder signed them, before any `Content-Encoding` is applied and after any is removed.
A verifier hashes the decoded bytes. BAP MUST NOT parse, decompress, transcode, or normalize
content; decoding is the caller's transport step. Empty content (a 204 response, a HEAD response)
is valid (`REQ-SR1-DIGEST-body`). The content bound is checked before any hashing
(`REQ-SR1-BOUND-content`).

`request_digest` and `context_digest` are caller-pinned opaque 32-byte identities. BAP compares
them in constant time and never derives them; the host binding library defines and versions
their input layouts (`REQ-SR1-DIGEST-opaque`).

`response_digest(compact, bounds)` first validates the compact as this profile, including closed
shape, canonical encoding, nonzero opaque digests, and bounds, then returns unprefixed SHA-256 of
its exact received bytes. It does not verify the signature or trust. The verified facts `digest`
uses this same hash domain (`REQ-SR1-DIGEST-response`).

## 4. Verification

`verify_response(compact, %ExpectedSignedResponse{})` requires all these members:

| Expected member | Required value |
|---|---|
| `responder` | `V1.HistoricalPublicKey` with exact key ID, raw 32-byte public key, integral `valid_from`, and integral `valid_before` or `:unbounded`. |
| `issuer`, `audience` | Expected nonempty bounded StringOrUri values. |
| `request_digest`, `context_digest` | Expected raw 32-byte values, not all zero. |
| `status` | Expected integer from 200 through 599. |
| `content` | The received content bytes with no content coding applied, at most `response_body_bytes`. |
| `bounds` | Valid bounds under the common tightenable-ceiling contract. |

There is no `now`. Malformed expected values MUST return the closed error before any parse or
hash; finite key-window endpoints obey integer magnitude and `valid_from < valid_before`
(`REQ-SR1-VERIFY-context`). Verification MUST check, in this order
(`REQ-SR1-VERIFY-order`):

1. Context validation with no hashing: the expected struct, bounds, responder key, identifiers,
   nonzero digests, status range, and the content bound.
2. Profile parsing and canonical bytes from section 2.
3. Header `kid` equals `responder.key_id` (`REQ-SR1-VERIFY-key`); `iss` and `aud` exactly equal
   their expected strings (`REQ-SR1-VERIFY-identities`); `status` equals the expected status
   (`REQ-SR1-VERIFY-status`); `request_digest` equals the expected bytes
   (`REQ-SR1-VERIFY-request`); `context_digest` equals the expected bytes
   (`REQ-SR1-VERIFY-host-context`).
4. `valid_from <= iat` and, when bounded, `iat < valid_before` (`REQ-SR1-VERIFY-containment`).
   No clock, skew, or validity window is consulted (`REQ-SR1-VERIFY-no-clock`).
5. The exact JWS signing input's Ed25519 signature verifies against the supplied public key
   (`REQ-SR1-VERIFY-signature`).
6. `body_digest` equals `body_digest(expected.content)`; there is no opt-out
   (`REQ-SR1-VERIFY-body`).

The body is hashed at most once, only after the structure, the cheap bindings, and the signature
passed; every other refusal performs no body hash. All checks are conjunctive, so the order
changes cost, never the verdict, except that step 1 alone enforces a caller-tightened content
bound on an otherwise valid response.

The signature check of step 5 MUST follow the strict Ed25519 rule of
[BAP v1 § 14.1](bap-v1.md#strict-ed25519) (`REQ1-SIGNING-ed25519-canonical-point`,
`REQ1-SIGNING-ed25519-small-order-reject`, `REQ1-SIGNING-ed25519-scalar-range`,
`REQ1-SIGNING-ed25519-cofactorless`), and the responder public key MUST pass key acceptance
(`REQ1-KEY-ed25519-acceptable`).

No key discovery, rotation walk, revocation query, replay reservation, clock, host decision,
response-header check, or provenance comparison is performed (`REQ-SR1-VERIFY-pure`).
Provenance tokens are returned verbatim and never compared
(`REQ-SR1-VERIFY-provenance-uncompared`).

Success returns `%SignedResponseFacts{}` with exactly these value fields: `version: 1`,
`responder_key_id`, `responder_key_fingerprint`, `iss`, `aud`, `iat`, `status`,
`request_digest`, `body_digest`, `context_digest`, `provenance`, `digest`,
`verification: :signature_and_binding`, and `trust: :not_evaluated`. The fingerprint uses
RFC 7638 Ed25519 JWK thumbprint bytes. Digests and the fingerprint are raw 32-byte values.
Inspection MUST redact values; facts contain no raw key, signature, content, decision, receipt,
or authorization marker (`REQ-SR1-VERIFY-facts`).

## 5. Public API and assembly

The profile namespace provides:

| Surface | Successful result |
|---|---|
| `response_signing_input/2` | `{:ok, V1.SigningInput.t()}` with the profile's distinct kind; computes `body_digest` from the producer's `content`. |
| `assemble_compact/2`, `assemble_compact/3` | `{:ok, compact_bytes}` from an external raw 64-byte signature; `/2` uses default bounds. |
| `decode_response/2` | `{:ok, DecodedSignedResponse.t()}`; no signature, binding, or trust claim. |
| `verify_response/2` | `{:ok, SignedResponseFacts.t()}`. |
| `body_digest/2`, `response_digest/2` | `{:ok, raw_32_byte_digest}`. |

Every failure is exactly `{:error, :invalid}`; no values leak in errors (`REQ-SR1-API-complete`).
All runtime functions are pure. No private key or signing callback enters this package
(`REQ-SR1-API-no-signer`).

The producer `%SignedResponse{}` carries `responder_key_id`, `iss`, `aud`, `iat`, `status`,
`request_digest`, `content`, `context_digest`, and `provenance`; `v` is fixed by the profile and
`body_digest` is computed, so producer and verifier share one digest path. The decoded struct
carries `version: 1`, `responder_key_id`, the nine payload values, and
`verification: :not_evaluated`. It MUST NOT masquerade as verified facts (`REQ-SR1-API-decoded`).

Assembly MUST admit only this profile's signing-input kind, revalidate all header and payload
structure and bounds, and refuse a signature that fails the keyless signature rule of BAP1 rule
S1 (`R` canonical and not of small order, `S < L`; erratum 3), before returning bytes; it emits
accepted signature bytes unchanged. It MUST NOT infer the profile from a failed generic assembler
(`REQ-SR1-API-assembly`). Signature input is standard ASCII
`base64url(protected) || "." || base64url(payload)` with no domain prefix.

## 6. Security and host obligations

One successful verification proves byte equality and a signature under a caller-supplied key.
It does not prove the responder's trustworthiness, the request's freshness, the content's
meaning, or permission to act (`REQ-SR1-SECURITY-not-authority`). The responder key, its window,
and the expected issuer are caller-supplied as one trust bundle; nothing is derived from key
transitions (`REQ-SR1-SECURITY-trust`).

BAP proves no freshness itself. A conforming deployment MUST satisfy two obligations that a pure
verifier cannot enforce: the verifier MUST pass as `request_digest` only a digest that commits to
a request the verifier itself authenticated, and MUST NOT reuse a request digest for another
request (the committed request carries a never-reused element such as a nonce)
(`REQ-SR1-SECURITY-freshness-request`); the responder MUST sign at most one final response per
request digest (`REQ-SR1-SECURITY-freshness-single`). Together with `REQ-SR1-CLAIM-nonzero`, these
make a replayed response fail on its request binding.

No response header is authenticated, including `Content-Type` and `Content-Encoding`. A host that
needs a header bound folds it into its context-digest input (`REQ-SR1-SECURITY-headers`).

A retired or leaked key can sign a response with an `iat` backdated into its old window; the
containment check cannot detect this. Deployments pass only currently active keys for live
verification and reserve retired keys for archival re-verification. Offline verification cannot
discover unseen revocation (`REQ-SR1-SECURITY-knowledge`).

The registries reserve the identity `bap-signed-response-es256/http/1` and the protected type
`ba+signed-response-es256`. Until a separate specification activates them with their own corpus, every
implementation MUST reject those bytes (`REQ-SR1-SUITE-es256-reserved`).

## 7. Conformance and release

The profile corpus location is
`priv/conformance/attestation-profiles/signed-response-http/v1`. Revision 1 contains 193
response cases (55 structure, 55 claim, 41 verification, and 42 bound cases) and 13 body-digest
cases. The frozen index SHA-256 is `5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc`. Every consumer MUST pin this
exact index and verify its indexed file hashes (`REQ-SR1-CONFORMANCE-pin`). Corpus agreement is
local source qualification; package publication and connected companion receipts remain separate
requirements.

Required cases cover every missing and unknown member; wrong type, algorithm, and version; the
reserved ES256 type; status edges and lexemes; every digest width and encoding; all-zero request
and context digests; every provenance rule; duplicate and noncanonical encodings; each expected
binding mismatch, including a one-byte content change and empty versus nonempty content; a
caller-tightened content bound on an otherwise valid response; both key-window edges and an
unbounded window; meaningful signature tampering; ES256 confusion; both sides of every relevant
size and numeric limit, including `compact_bytes` tightened to 4,096; bidirectional rejection
with every existing profile and a neutral non-JWS fixture; and, for every case, the number of
body-domain hashes a verifier performs. The body-digest cases include empty content and the
generated 16,777,216-byte maximum (byte `i` is `i mod 251`), stored as a generator rule. Producer
and assembly bytes and digest output MUST agree independently. Named safety checks require
red-capable mutation evidence (`REQ-SR1-CONFORMANCE-cases`).

The Python, Rust, and Go SDKs MUST implement and certify the surface before the first package
release bearing it (`REQ-SR1-CONFORMANCE-sdks`). A real companion signer and an independent
non-Elixir verifier MUST retain issuance and consumption receipts against the exact immutable
candidate (`REQ-SR1-CONFORMANCE-receipts`).

A release that carries this profile MUST have immutable source, package, and corpus identities and
completed package gates (`REQ-SR1-RELEASE-immutable`).

## 8. IANA considerations

IANA is asked to register `application/ba-signed-response+jwt` using the RFC 6838 field template
under LIMITED USE. The registration submission source and rendered form live in
`documentation/topics/implementers/iana/media-types.json` and `documentation/topics/implementers/iana/media-types.md`. Submission remains gated
on the protocol's first external submission; this profile and its protected `ba+signed-response`
wire `typ` do not claim an existing registration (`REQ-SR1-IANA-template`).
