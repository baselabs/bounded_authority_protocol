# Signed-response profile requirement map

This map connects each `REQ-SR1-*` requirement in
[BAP Signed Response Profile 1 (HTTP)](../../../spec/bap-signed-response-http-v1.md) to the checks
that cover it. Implementers use it to find the cases for one requirement.

Corpus: `priv/conformance/attestation-profiles/signed-response-http/v1`, revision 1;
193 response cases (55 structure, 55 claim, 41 verification, and 42 bound cases) and 13
body-digest cases. Frozen index SHA-256: `5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc`.

Strict Ed25519 verification (erratum 2):
the profile's signature and key checks follow the strict rule of
[`spec/bap-v1.md` § 14.1](../../../spec/bap-v1.md#strict-ed25519) through the one public owner
`BoundedAuthorityProtocol.Ed25519`; the requirements keep their contract-major ids and are traced
in the [requirement map](requirement-map.md). Producer canonicality (erratum 3): the assembler
refuses a signature that fails the keyless part of rule S1 and emits accepted bytes unchanged,
through the one Ed25519 assembly call site every assembler shares.

`mix signed_response.verify` runs the corpus against the Elixir verifier and counts the body hashes of
each case. `mix signed_response.mutations` removes one guard at a time and requires a failure. The
Python, Go and Rust suites run the same corpus. `scripts/build_signed_response_corpus.py` is the
independent generator. Go and Rust types cannot express a digest of the wrong width, so those cases
are refused by the compiler there.

| Requirements (`REQ-SR1-` prefix) | Required evidence |
|---|---|
| `CORE-identity`, `CORE-separation`, `CORE-no-dispatch`, `CORE-no-lineage` | Explicit namespace and type; bidirectional cross-profile corpus against every contract-major, the loopback proof, the role attestation, and the content assertion; the reserved ES256 type and a neutral non-JWS fixture refused; no `gen`/`prev` member; architecture checks; old corpus verdicts retained. |
| `HEADER-closed`, `HEADER-kid` | Exact alg/kid/typ positive; missing/extra members, wrong alg/type, kid charset (`:`, `/`, `@`), kid length 128 accepted and 129 refused, signed-header tamper negatives. |
| `CLAIM-closed`, `CLAIM-status`, `CLAIM-digests`, `CLAIM-nonzero`, `CLAIM-provenance`, `CLAIM-time`, `CLAIM-canonical` | Each of nine members omitted separately; unknown/duplicate members; wrong scalar types; float lexemes; `v` 0, 3, `"1"`; status 199, 600, float, string, both edges accepted; every digest field wrong-width, padding, alphabet, tagged, and noncanonical-base64url negatives; all-zero request and context digests through producer, decoder, and verifier; nine tokens, empty and 257-byte tokens, adjacent and separated duplicates, eight out-of-alphabet bytes, non-string, nested, object, and null items, the full alphabet and a 256-byte token accepted; `iat` both magnitude signs; canonical baseline, independently signed noncanonical header, payload order, and payload whitespace; duplicate keys; exact producer bytes. |
| `BOUND-content`, `BOUND-compact`, `BOUND-symmetry` | Content bound exact and over on the digest, the producer, and an otherwise valid response (refused in step 1 with no hash); `anchor_bytes` and `compact_bytes` exact and minus-one; `compact_bytes` 4,096 accepts the baseline and refuses the 4,806-byte all-maximum compact; every deciding segment, JSON, JCS, kid, identifier, array, node, and numeric bound exact and minus-one; widening and fixed-width changes refused; producer and consumer enforce the same bounds. |
| `DIGEST-body`, `DIGEST-opaque`, `DIGEST-response` | Independent exact-byte/domain hash vectors: empty content, one byte, non-UTF-8 bytes, a changed byte, the digest differs from plain SHA-256, content-coded versus decoded bytes differ, the generated 16,777,216-byte maximum accepted and one more byte refused, tightened `response_body_bytes`; request and context digests compared only, in constant time; exact compact SHA-256 after a structural parse, equal to `facts.digest`. |
| `VERIFY-context`, `VERIFY-order` | Wrong/null/incomplete expected values, zero or wrong-width expected digests, out-of-range expected status, content over the bound, and invalid bounds fail with one closed error before any parse or hash (traced); the body hash runs once after the signature on an accepted or body-refused response and never on any other refusal (traced per corpus case). |
| `VERIFY-key`, `VERIFY-identities`, `VERIFY-status`, `VERIFY-request`, `VERIFY-host-context`, `VERIFY-body` | Each binding mismatch independently refused; matched baseline accepted; a one-byte content change and empty versus nonempty content refused; body equality cannot be disabled (the self-comparison mutation is killed). |
| `VERIFY-containment`, `VERIFY-no-clock` | `iat` at `valid_from` accepted and one below refused; at `valid_before` refused and one below accepted; unbounded window accepted; rotated key accepted inside and refused before its window; no `now`, skew, or validity window. |
| `VERIFY-signature` | Correct signature; a changed meaningful signature byte, a wrong signer, and a signature over another payload refused; ES256 confusion and the reserved ES256 variant refused. |
| `VERIFY-pure`, `VERIFY-facts`, `VERIFY-provenance-uncompared` | Purity checks; exact facts field set, markers, digest, and fingerprint; redacted Inspect; no raw key, signature, content, decision, or authorization field; provenance returned verbatim and never compared. |
| `API-complete`, `API-no-signer`, `API-decoded`, `API-assembly` | Every public surface and return shape; no private-key or callback input; the decoded marker distinct from facts; the kind gate, header revalidation after signing-input construction, the bound-aware assembly, and the signature-width gate. |
| `SECURITY-not-authority`, `SECURITY-trust`, `SECURITY-freshness-request`, `SECURITY-freshness-single`, `SECURITY-headers`, `SECURITY-knowledge` | Non-authorizing facts and the pure boundary; documentation of the caller-supplied trust bundle, the two deployment freshness obligations a pure verifier cannot enforce (evidence is the documented host mechanism and the release receipts), the unauthenticated response headers, and the retired-key limit. |
| `SUITE-es256-reserved` | The reserved identity and type are registry rows and refused by the decoder and the verifier. |
| `CONFORMANCE-pin`, `CONFORMANCE-cases` | Certified index and file hashes, exact case census, independent bytes and verdicts, the per-case body-hash count, and named red-capable mutation receipts. |
| `CONFORMANCE-sdks` | The Elixir, Python, Rust and Go implementations agree on the same frozen corpus. |
| `CONFORMANCE-receipts` | Each release qualification issues a real artifact and verifies it with an independent implementation. |
| `IANA-template` | The registry entry matches the machine-readable and rendered RFC 6838 templates. |
| `RELEASE-immutable` | Each release qualification records the exact source, package checksum and corpus. |

These checks do not prove live revocation, trusted keys, a fresh request or a host's decision to act.
