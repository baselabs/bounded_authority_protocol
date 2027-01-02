# ES256 role attestation requirement map

Use this map to find the conformance evidence for each requirement in the
[ES256 role attestation specification](../../../spec/bap-role-attestation-es256-v1.md).

The specification pins the index. The corpus contains 182 attestation cases,
46 assembly cases, and 28 separation cases. Run the corpus with
`bounded_authority_conformance --corpus priv/conformance/attestation-profiles/role-attestation-es256/v1`.

| Requirement | Evidence |
|---|---|
| `REQ-RAE1-CORE-profile` | Named ES256 API, `valid-issuer`, and the protected `typ` cases |
| `REQ-RAE1-CORE-separation` | Every `separation` case and the EdDSA algorithm and signing-input kind cases |
| `REQ-RAE1-HEADER-closed` | Missing, extra, null, mistyped, and noncanonical header cases |
| `REQ-RAE1-CLAIM-closed` | Missing, extra, null, mistyped, and noncanonical payload cases |
| `REQ-RAE1-CLAIM-version` | `v-wrong`, `v-float`, `v-string`, and `v-boolean` |
| `REQ-RAE1-CLAIM-identifier` | `jti` emptiness, size, invalid URI, and exact boundary cases |
| `REQ-RAE1-CLAIM-key-id` | `key_id` emptiness, size, alphabet, and exact boundary cases |
| `REQ-RAE1-CLAIM-public-key` | The `payload-key-*` cases and the successful issuer and holder claims |
| `REQ-RAE1-CLAIM-role` | Both valid roles and the empty, unknown, and uppercase role cases |
| `REQ-RAE1-CLAIM-window` | Numeric type, signed magnitude, and `nbf < exp` boundary cases |
| `REQ-RAE1-WIRE-canonical` | Duplicate member, noncanonical JSON and base64url, malformed framing, and signed-byte tamper cases |
| `REQ-RAE1-BOUNDS-ceilings` | Each compact and segment ceiling at equality and one byte below the required size, plus the producer size test |
| `REQ-RAE1-VERIFY-context` | Wrong-suite and invalid expected keys, malformed context, and attestor-window cases |
| `REQ-RAE1-VERIFY-structure` | Attestation cases declare both decode and verification results |
| `REQ-RAE1-VERIFY-signature` | Attestor ID and key mismatches, signed-byte tampers, width, scalar range, and high-S cases |
| `REQ-RAE1-VERIFY-subject` | `wrong-subject-id` and `wrong-subject-key` |
| `REQ-RAE1-VERIFY-no-self` | `self-by-id` and `self-by-key` |
| `REQ-RAE1-VERIFY-containment` | Equality at each attestor window endpoint, refusal one second outside, and the unbounded-end case |
| `REQ-RAE1-VERIFY-now` | Before the window, at `nbf`, just before `exp`, at `exp`, and after expiration |
| `REQ-RAE1-VERIFY-facts` | Complete successful facts and fingerprints in the corpus and redacted inspection in the Elixir test |
| `REQ-RAE1-API-surface` | Stable module exports and all four operations exercised against the corpus |
| `REQ-RAE1-API-assembly` | Exact signing input and compact for each role, scalar boundaries, inconsistent input, foreign kinds, and tightened size bounds |
| `REQ-RAE1-API-decoded` | Complete successful decoded claims in the corpus and redacted inspection in the Elixir test |
| `REQ-RAE1-API-closed-error` | Closed failure assertions and the architecture gate |
| `REQ-RAE1-SECURITY-scope` | Verified facts contain the binding and leave trust evaluation to the host |
| `REQ-RAE1-CONFORMANCE-pin` | CLI index pin and tests that refuse unknown, omitted, or miscounted cases |
| `REQ-RAE1-CONFORMANCE-cases` | Independent fixture generator and computed verdict digest |
| `REQ-RAE1-RELEASE-evidence` | Exact package, corpus, issuance, and verification receipts required by the release policy |
| `REQ-RAE1-IANA-template` | The [media type registry](iana/media-types.md) |
