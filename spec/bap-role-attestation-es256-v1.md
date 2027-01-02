# BAP ES256 Role Attestation Profile 1

This normative specification defines `bap-role-attestation-es256/1` for implementers
who need to attest the role of a P-256 key.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**,
**SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in BCP 14 when, and only when, they appear in all capitals.

## 1. Profile identity

A role attestation is a standalone compact JWS in which an attestor binds a subject
key to a role for a bounded time window. This
[sibling attestation profile](../documentation/topics/project/governance.md#byte-distinct-sibling-attestation-profiles)
uses the P-256 suite of [BAP v3 § 3](bap-v3.md#suite-rules) and has its own protected
`typ`, `ba+role-attestation-es256` (`REQ-RAE1-CORE-profile`).

This profile MUST reject every other compact profile, and every other compact
profile MUST reject it. The caller selects the profile through its named API.
Implementations MUST NOT infer a profile from input bytes, negotiate a suite,
or fall back after failure (`REQ-RAE1-CORE-separation`).

## 2. Wire format and bounds

The protected header has exactly three members (`REQ-RAE1-HEADER-closed`):

| Member | Required value |
|---|---|
| `alg` | `"ES256"` |
| `kid` | Attestor key ID under the BAP v1 `kid` rules, a nonempty bounded ASCII string drawn from `A-Z`, `a-z`, `0-9`, `.`, `-`, `_`, and `~`. |
| `typ` | `"ba+role-attestation-es256"` |

The payload has exactly the following seven required members
(`REQ-RAE1-CLAIM-closed`):

| Member | Type | Rule |
|---|---|---|
| `v` | integer | Exactly `1` (`REQ-RAE1-CLAIM-version`). |
| `jti` | string | Nonempty, bounded StringOrURI under the BAP v1 grant `jti` rules (`REQ-RAE1-CLAIM-identifier`). |
| `key_id` | string | Subject key ID under the `kid` rules (`REQ-RAE1-CLAIM-key-id`). |
| `public_key` | string | Canonical unpadded base64url of exactly 65 bytes in uncompressed SEC1 form. Both coordinates MUST be in the P-256 field and the point MUST be on the curve (`REQ-RAE1-CLAIM-public-key`). |
| `role` | string | Exactly `"issuer"` or `"holder"` (`REQ-RAE1-CLAIM-role`). |
| `nbf` | integer NumericDate | Signed integer within the caller's integer magnitude bound (`REQ-RAE1-CLAIM-window`). |
| `exp` | integer NumericDate | Signed integer within the same bound. It MUST be greater than `nbf` (`REQ-RAE1-CLAIM-window`). |

The compact has exactly three nonempty canonical unpadded base64url segments.
Protected header and payload MUST equal their RFC 8785 JCS re-encoding. Duplicate
members and floating-point spellings of integer members are invalid. The
signature covers the original ASCII `protected_segment || "." || payload_segment`
(`REQ-RAE1-WIRE-canonical`).

The full compact, including both periods and the signature segment, MUST fit
both `anchor_bytes` (maximum 8,192 bytes) and `compact_bytes` (maximum 65,536 bytes).
Each segment MUST fit `encoded_segment_bytes` (maximum 32,768 bytes) and its decoded
bytes MUST fit `decoded_segment_bytes` (maximum 24,576 bytes). Bounds are inclusive
and may be tightened independently. The inherited BAP v1 JSON, JCS, identifier,
key ID, and number bounds apply. The fixed SEC1 key and signature widths come
from BAP v3 (`REQ-RAE1-BOUNDS-ceilings`).

## 3. Verification

Verification uses an explicit context containing the attestor key ID, raw P-256
public key, key validity window `[valid_from, valid_before)`, expected subject
key ID and raw P-256 public key, integral `now`, and bounds. A caller may supply
an unbounded attestor end. A finite end MUST exceed the start. All finite window
endpoints and `now` MUST fit the signed integer magnitude bound. Key IDs follow
the header `kid` rules. Both caller-supplied keys MUST pass the same SEC1
validation as the payload key (`REQ-RAE1-VERIFY-context`).

Verification MUST establish all six conditions:

1. The compact satisfies section 2 (`REQ-RAE1-VERIFY-structure`).
2. The protected `kid` equals the attestor key ID and the ES256 signature verifies
   against the supplied attestor public key over the exact signing input.
   The signature MUST be raw 64-byte `r || s` with `1 <= r < n` and
   `1 <= s <= floor(n/2)`, where `n` is the P-256 group order. Backend
   rejection or an exception yields the closed error
   (`REQ-RAE1-VERIFY-signature`).
3. The payload subject key ID and raw public key equal the expected subject
   binding (`REQ-RAE1-VERIFY-subject`).
4. The attestor and subject have distinct key IDs and distinct RFC 7638
   P-256 thumbprints (`REQ-RAE1-VERIFY-no-self`).
5. `nbf >= valid_from` and `exp <= valid_before` when bounded. Equality at
   either endpoint is allowed (`REQ-RAE1-VERIFY-containment`).
6. `nbf <= now < exp`. The verifier uses the caller's time without skew
   (`REQ-RAE1-VERIFY-now`).

Success returns an `AttestationFacts` value with `version: 1`, `attestor_key_id`,
`attestor_key_fingerprint`, `subject_key_id`, `subject_key_fingerprint`, `role`,
`jti`, `nbf`, `exp`, `verification: :signature_and_window`, and
`trust: :not_evaluated`. The fingerprints are raw 32-byte SHA-256 RFC 7638
thumbprints computed as in BAP v3. Facts carry no raw key, signature, or
authorization. Diagnostic inspection MUST use the fully redacted form of the
[diagnostic rendering contract](diagnostic-rendering.md) with the
`BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts` name
(`REQ-RAE1-VERIFY-facts`).

## 4. Public API

The Elixir namespace is `BoundedAuthorityProtocol.RoleAttestation.ES256.V1`.
A binding MUST expose separately named equivalents of the four operations
(`REQ-RAE1-API-surface`):

| Operation | Successful result |
|---|---|
| `attestation_signing_input/2` | `V1.SigningInput` of kind `:role_attestation_es256`, with the canonical protected and payload segments and their exact signing input. |
| `assemble_compact/2`, `assemble_compact/3` | Compact JWS from this profile's signing input and a supplied raw signature. Two arguments use default bounds. |
| `decode_attestation/2` | `DecodedAttestation` with `version: 1`, `attestor_key_id`, the six non-version payload fields, and `verification: :not_evaluated`. |
| `verify_attestation/2` | The facts from section 3. |

Signing-input production MUST validate the producer values and check the
projected compact using the full 64-byte signature width. Assembly MUST check
the input kind, revalidate all structure and bounds, require the exact signing
input, and enforce the signature width, scalar range, and low-S rules. It MUST
emit accepted signature bytes unchanged and performs no signature equation check
(`REQ-RAE1-API-assembly`).

Decode checks signature framing and width. Scalar and signature equation checks
belong to verification, and assembly applies only the scalar rules. Inspection
of the decoded value MUST be fully redacted under the ES256-qualified
`BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation` name
(`REQ-RAE1-API-decoded`).

Every failure from these surfaces is exactly `{:error, :invalid}`. The
operations are pure and accept no private key, signer callback, or implicit
clock (`REQ-RAE1-API-closed-error`).

## 5. Trust and authorization

The attestation proves a key binding against the supplied context. It carries
no audience, scope, grant binding, proof of subject key possession, or execution
authority. The caller chooses the trusted attestor, required role, and key
window. The host owns replay, revocation, and live key-state selection.
Per-grant holder standing still comes from the grant's `cnf.jkt` binding
(`REQ-RAE1-SECURITY-scope`).

## 6. Conformance and release

The corpus is in
`priv/conformance/attestation-profiles/role-attestation-es256/v1`. Revision 1
pins the SHA-256 of `index.json` to `e7e5fbd33a8cbabc65df3629f2c7b09401a021e99dbf357a3fd76635c0664d03` (256 cases).
Implementations MUST check the pinned index, exact indexed file set,
profile identity, revision, per-file hashes, and case counts. Every case has a
declared kind and MUST execute. An unrecognized kind fails the conformance run
(`REQ-RAE1-CONFORMANCE-pin`).

The corpus includes independently generated exact signing inputs and assembled
compacts, both valid roles, every structural and verification check, the
bounds and time boundary equalities, invalid points, width and scalar failures,
tampers, and bidirectional rejection with every distinct active compact
profile. A shipped SDK implementing the profile MUST pass the whole corpus
(`REQ-RAE1-CONFORMANCE-cases`).

First publication is a package minor with immutable package, source, and corpus
identities. A real companion signer and independent verifier MUST retain
issuance and verification evidence for the same candidate before publication
under the [governance policy](../documentation/topics/project/governance.md)
(`REQ-RAE1-RELEASE-evidence`).

## 7. IANA considerations

The RFC 6838 LIMITED USE template for
`application/ba-role-attestation-es256+jwt` appears in
[JSON](../documentation/topics/implementers/iana/media-types.json) and
[rendered form](../documentation/topics/implementers/iana/media-types.md).
The wire `typ` is `ba+role-attestation-es256`. Submission is gated on the
protocol's first external submission (`REQ-RAE1-IANA-template`).
