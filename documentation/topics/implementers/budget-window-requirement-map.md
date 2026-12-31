# Budget-window profile requirement map

This map connects each `REQ-BW1-*` requirement in
[BAP Budget Window Profile 1](../../../spec/bap-budget-window-v1.md) to the checks that cover it.
Implementers use it to find the cases for one requirement.

Corpus: `priv/conformance/attestation-profiles/budget-window/v1`, revision 1;
150 attestation cases (33 structure, 70 claim, and 47 verification cases), 18 headroom cases,
8 equivocation cases, 10 grant-digest cases, and 19 successor cases. Frozen index SHA-256:
`f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143`.

Strict Ed25519 verification (erratum 2)
and producer canonicality (erratum 3) apply through the one public owner
`BoundedAuthorityProtocol.Ed25519` and the one Ed25519 assembly call site every assembler shares;
the requirements keep their contract-major ids and are traced in the
[requirement map](requirement-map.md).

`mix budget_window.verify` runs the corpus against the Elixir verifier, and
`mix budget_window.mutations` removes one guard at a time and requires a failure. The Python, Go and
Rust suites run the same corpus. `scripts/build_budget_window_corpus.py` is the independent generator.
Go and Rust types cannot express some invalid inputs, such as a string amount, so those cases are
refused by the compiler there.

| Requirements (`REQ-BW1-` prefix) | Required evidence |
|---|---|
| `CORE-identity`, `CORE-separation`, `CORE-no-dispatch`, `CORE-not-authority`, `CORE-restrict-only` | Explicit namespace and type; bidirectional cross-profile corpus against every contract-major, the loopback proof, the role attestation, the content assertion, and the signed response; a typ-swap re-signed artifact refused; no major's verifier reads the artifact (architecture checks, old corpus verdicts retained); facts carry no authorization marker; the composition procedure is documented as restrict-only. |
| `HEADER-closed` | Exact alg/kid/typ positive; missing/extra members, wrong alg/type, kid charset, signed-header tamper negatives. |
| `CLAIM-closed`, `CLAIM-types`, `CLAIM-integers`, `CLAIM-allot`, `CLAIM-time`, `CLAIM-seq`, `CLAIM-aud-single`, `CLAIM-grant-digest-width`, `CLAIM-canonical` | Each of fourteen members omitted separately; unknown members including `cap` and `spent`; wrong scalar types; float, string, and null lexemes for every integer; `-0`; `v` 0, 2, 1.0, "1"; `aud` array; `allot` 0 and M accepted, M+1 and -1 refused; `seq` 0 and -1 refused, M accepted; every structural law on both sides; each negative time; every digest width and encoding; canonical baseline and independently signed noncanonical header and payload; duplicate keys; exact producer bytes. |
| `BOUND-symmetry`, `BOUND-arithmetic`, `BOUND-shared-magnitude` | Tightened `integer_magnitude` 1,000 accepts 1,000 and refuses 1,001; `anchor_bytes`, `compact_bytes`, and identifier bounds exact and minus-one; widening and fixed-width changes refused; producer and consumer enforce the same bounds; the two subtractions stay in `[0, M]` (`max_age = M` with `now = M - 1` and `iat = 0` accepted, `M - 2` refused; the headroom at `allot = M`). |
| `DIGEST-grant`, `DIGEST-attestation` | The digest of the certified v1, v2, and v3 envelope grants equals their proofs' raw `ath`; non-compact, two-segment, empty, over-bound, and widened inputs refused; an attestation's own bytes hash without parsing; a domain-prefix mutation reddens L9; exact compact SHA-256 after a structural parse equals `facts.digest`. |
| `VERIFY-context` | Wrong/null/incomplete expected values, boolean or negative or over-ceiling `now`, `min_seq`, and `max_age`, wrong-width digests, and invalid bounds fail with one closed error. |
| `VERIFY-key`, `VERIFY-identities`, `VERIFY-grant`, `VERIFY-unit` | Each binding mismatch independently refused, including `usd` versus `USD` and another major's grant digest; matched baseline accepted. |
| `VERIFY-containment`, `VERIFY-now`, `VERIFY-freshness`, `VERIFY-sequence` | `iat` and `nbf` before the key window refused; `exp` at the ceiling accepted and beyond refused; an unbounded key accepted; `now` at `nbf` accepted, one below refused, at `exp` refused, one below accepted; `now - iat` at `max_age` accepted and one more refused; `seq` at `min_seq` accepted, one below refused, `min_seq` 0 accepted. |
| `VERIFY-signature` | Correct signature; tampered `R` and `S` bytes, a wrong signer, and an `allot` altered under the original signature refused; ES256 confusion refused. |
| `VERIFY-pure`, `VERIFY-facts` | Purity checks; exact facts field set, markers, digest, and fingerprint; redacted Inspect; no raw key, signature, cap, spent, decision, or authorization field; no draw input. |
| `HELPER-headroom`, `HELPER-equivocation` | `draw == allot` gives 0 and `allot + 1` refuses; the pause at 0; `allot = M` with draws 0 and M; negative, boolean, float, string, and null draws refused; a decoded value and marker-altered or malformed facts refused with the same value; equivocation true only for same lineage and `seq` with different digests, symmetric, false for decoded or marker-altered input. |
| `SUCCESSOR-input`, `SUCCESSOR-context`, `SUCCESSOR-sequence`, `SUCCESSOR-time`, `SUCCESSOR-window`, `SUCCESSOR-provenance` | Same window with a higher `seq`, a disjoint later window, a sequence gap, and changed audience, grant, allotment, and key accepted; the same `jti` accepted; overlapping and earlier windows, equal and decreasing `seq`, backdated `iat`, changed issuer, budget, or unit, forged markers, malformed digests, decoded values, and an invalid artifact refused or not run; `seq = M` has no successor. |
| `API-complete`, `API-no-signer`, `API-decoded`, `API-assembly` | Every public surface and return shape; no private-key or callback input; the decoded marker distinct from facts and refused by the helper and the audit tools; the kind gate, header revalidation, bound-aware assembly, and the signature-width gate. |
| `SECURITY-not-authority`, `SECURITY-composition`, `SECURITY-issuer`, `SECURITY-exposure`, `SECURITY-draw-state`, `SECURITY-meter-config`, `SECURITY-meter-omission`, `SECURITY-delivery`, `SECURITY-trust`, `SECURITY-knowledge` | Non-authorizing facts and the pure boundary; the composition procedure, the issuer and acceptor obligations, the exposure bound, the delivery assumption, attestor admission, and the offline knowledge limits are stated in the specification; their evidence is the documented host mechanism and the release receipts. |
| `CONFORMANCE-pin`, `CONFORMANCE-cases` | Certified index and file hashes, exact case census, independent bytes and verdicts, and named red-capable mutation receipts. |
| `CONFORMANCE-sdks` | The Elixir, Python, Rust and Go implementations agree on the same frozen corpus. |
| `CONFORMANCE-receipts` | Each release qualification issues a real artifact and verifies it with an independent implementation. |
| `IANA-template` | The registry entry matches the machine-readable and rendered RFC 6838 templates. |
| `RELEASE-immutable` | Each release qualification records the exact source, package checksum and corpus. |

These checks do not prove live revocation, trusted keys, an unspent budget or a host's decision to act.
