# Requirement-to-conformance map (contract-major 1)

This is the requirement traceability map: it maps every normative requirement identifier
(`REQ1-<SURFACE>-<tag>` for the [normative profile](../../../spec/bap-v1.md) and `REQ1-EVO-*` for the
[evolution contract](standards-track.md)) to the conformance corpus cells that prove it.

The acceptance bar: *every MUST maps to at least one conformance applicability cell (surface × class) or a named falsifiable
gap, with the mapping published.* A cell satisfies the bar only when it is **populated** (the `(surface, class)` pair has at
least one executed case in `priv/conformance/v1/corpus/index.json` ). `n/a` and `gap` rows do not satisfy the bar on their own;
they are recorded with a falsifiable reason and are reviewed against the [conformance contract](conformance-contract.md) 's
`n_a` criterion: the reason must be an input-algebra impossibility, not a process or deployment constraint. A
process-constraint reason contradicts that criterion and is a blocking finding.

## Schema

| Column | Meaning |
|---|---|
| REQ-id | The stable identifier from the profile/charter (`REQ1-*` / `REQ1-EVO-*`). |
| Requirement | One-line restatement of the normative requirement. |
| Surface(s) | Corpus surface name(s) (one of the 28 in `index.json`). |
| Cell class(es) | The conformance class(es) on that surface proving the requirement. |
| Cell-type | `populated` (≥1 executed case satisfying the bar) · `n/a` (matrix marks it not-applicable, with reason) · `gap` (no cell on any surface; falsifiable reason required). |
| Evidence / falsifiable reason | The `index.json` cell count for populated; the input-algebra reason for n/a/gap. |
| Corpus rev | The corpus revision integer (`revision.json` sidecar) this row was validated against. |

**Corpus revision for every row:** `1`.
A successor-corpus slice that changes the applicability matrix MUST re-walk this map and bump
the cited integer; the revision qualifier makes a stale mapping a detectable drift rather than a
silent false claim (the `format` string this column once cited is constant across revisions and
could detect nothing, so the sidecar's monotone integer replaced it). See § Maintenance.

## CORE: profile-level invariants

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-CORE-reject-unlisted | A conforming implementation rejects every unlisted member/value/encoding/extension with `{:error, :invalid}` | (profile-level invariant; the rationale for every per-surface closed-set MUST below) | None | `gap` | Input-algebra impossibility: this is a profile-wide invariant, not a single check on one surface. It is operationalized by the per-surface closed-set MUSTs (HEADER/CLAIM/SELECTOR/...), each of which maps to its own rejection cells below. There is no single corpus surface that "is" the closed-rejection rule; the rule is proven by the union of the per-surface closed-set cells. |
| REQ1-CORE-cross-major-reject | An artifact of any other major or suite fails closed | verify_grant | invalid_algorithm | populated | index.json verify_grant.invalid_algorithm=1 (the `alg:none`/wrong-alg case) |
| REQ1-CORE-proof-major-equals-grant | A proof's contract-major MUST equal its grant's | check_envelope | invalid_request | populated | index.json check_envelope.invalid_request=3 (mixed-major envelope rejected) |

## JSON: decoder algebra (`json.decode`, `jcs.encode`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-JSON-no-duplicate | A duplicate name at any depth is rejected before map conversion | json.decode | invalid_duplicate | populated | json.decode.invalid_duplicate=2 |
| REQ1-JSON-single-value | Input is one complete RFC 8259 value followed only by whitespace | json.decode | invalid_encoding | populated | json.decode.invalid_encoding=2 |
| REQ1-JSON-no-normalization | Strings preserved without Unicode normalization | jcs.encode | tamper_meaningful_byte | populated | jcs.encode.tamper_meaningful_byte=1 (canonical-encoding byte fidelity) |
| REQ1-JSON-raw-lexeme | Number lexemes scanned raw, 64-byte ceiling, exact decimal magnitude | json.decode | exact_bound, maximum_plus_one | populated | json.decode.exact_bound=8, maximum_plus_one=8 |
| REQ1-JSON-number-bounds | Integers/floats bounded to ±9007199254740991 | json.decode | exact_bound, maximum_plus_one | populated | json.decode.exact_bound=8 (numeric magnitude bounds), maximum_plus_one=8 |
| REQ1-JSON-jcs-exact | JCS emits exact RFC 8785 bytes (escaping, sorting, number text) | jcs.encode | invalid_encoding, valid | populated | jcs.encode.invalid_encoding=1, valid=2; the strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) `jcs-utf8` family adds 82 cases at every UTF-8 sequence-length boundary: jcs.encode valid=14, invalid_encoding=6; json.decode invalid_encoding=6; request_digest valid=28; check_envelope valid=28 |

## B64: base64url (`base64url.decode`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-B64-alphabet; REQ1-B64-no-padding; REQ1-B64-length; REQ1-B64-canonical | Segments use only the base64url alphabet, no padding/whitespace, length mod 4 ≠ 1, canonical re-encode reproduces input | base64url.decode | invalid_encoding | populated | base64url.decode.invalid_encoding=2 provides **partial coverage**: the two cases exercise padding rejection (`AAA=`) and alphabet rejection (`a+b`); they do NOT exercise length-mod-4-equals-1, whitespace, non-zero pad bits, or alternate canonical encodings. Full coverage of every B64 trigger requires corpus growth, which cannot be supplied by editing this map. |

## HEADER: protected headers (`decode_grant`, `decode_proof`, `verify_grant`, jwk surfaces)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-HEADER-closed-set | Member sets are exact; `crit`, `b64`, embedded grant keys, unknown alg, unlisted member are invalid | decode_grant, decode_proof | invalid_encoding, invalid_algorithm | populated | decode_grant.invalid_encoding=7, invalid_algorithm=1; decode_proof.invalid_encoding=6, invalid_algorithm=1 |
| REQ1-HEADER-kid-bytes | Grant `kid` is 1 to 128 byte ASCII letters/digits/`-`.`_``~` | decode_grant | exact_bound, maximum_plus_one | populated | decode_grant.exact_bound=1, maximum_plus_one=1 (kid width bounds) |
| REQ1-HEADER-kid-not-selector | `kid` is an untrusted hint, not a trust selector | untrusted_key_locator | valid | populated | untrusted_key_locator.valid=1 (returns `trust: :not_evaluated`) |
| REQ1-HEADER-proof-jwk; REQ1-HEADER-no-private-jwk | Proof JWK is exactly `{crv,kty,x}`; private `d` and extra members invalid | jwk.decode_public | invalid_encoding, tamper_meaningful_byte | populated | jwk.decode_public.invalid_encoding=1, tamper_meaningful_byte=1 |
| REQ1-HEADER-thumbprint; REQ1-HEADER-digest-width; REQ1-HEADER-issuer-fingerprint | Thumbprint = unpadded b64url SHA-256 of the canonical preimage; 32-byte digest; issuer fingerprint over raw 32-byte key, kid excluded | jwk.thumbprint, jwk.thumbprint_raw, jwk.public_key_thumbprint_raw | invalid_encoding, invalid_key, tamper_meaningful_byte, valid | populated | jwk.thumbprint.invalid_encoding=1, tamper_meaningful_byte=1; jwk.public_key_thumbprint_raw.invalid_key=1; valid cells present |

## CLAIM: grant/proof claims (`verify_grant`, `check_envelope`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-CLAIM-closed-set; REQ1-CLAIM-no-extra | All claim objects closed; no other claim accepted | verify_grant, check_envelope | invalid_claim, invalid_encoding | populated | verify_grant.invalid_claim=1, invalid_encoding=5; check_envelope.invalid_claim=4 |
| REQ1-CLAIM-case-sensitive | Names and string values case-sensitive | verify_grant | invalid_claim | populated | verify_grant.invalid_claim=1 |
| REQ1-CLAIM-v; REQ1-CLAIM-proof-v | Grant/proof `v` MUST be exactly integer 1 | verify_grant | invalid_claim | populated | verify_grant.invalid_claim=1 |
| REQ1-CLAIM-operation-shape | Operation = `{name, selectors}`; unique 1 to 128 byte names; 1 to 64 selector array | verify_grant | invalid_claim, invalid_selector | populated | verify_grant.invalid_selector=2 |
| REQ1-CLAIM-proof-required | Every proof row required except `nonce` | check_envelope | invalid_claim, invalid_request | populated | check_envelope.invalid_claim=4, invalid_request=3 |
| REQ1-CLAIM-ath | `ath` = SHA-256 over ASCII bytes of complete received grant compact value | check_envelope | invalid_request | populated | check_envelope.invalid_request=3 (request-binding mismatch) |
| REQ1-CLAIM-htm-bytes; REQ1-CLAIM-htm-no-case-normalize | `htm` is 1 to 32 byte RFC 9110 token; compared byte-for-byte, never case-normalized | check_envelope | invalid_request | populated | check_envelope.invalid_request=3 |

## SELECTOR: selector algebra (`verify_grant`, `check_envelope`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-SELECTOR-closed-set | Selectors are closed ordered objects (`all`/`equals`/`one_of`) | verify_grant, check_envelope | invalid_selector | populated | verify_grant.invalid_selector=2; check_envelope.invalid_selector=3 |
| REQ1-SELECTOR-path-shape | Path 1 to 32 member names, 1 to 128 bytes, objects only | verify_grant | invalid_selector | populated | verify_grant.invalid_selector=2 |
| REQ1-SELECTOR-one-of-size | `one_of` ≤ 256 values | verify_grant | invalid_selector | populated | verify_grant.invalid_selector=2 |
| REQ1-SELECTOR-path-required | `equals`/`one_of` require the path to exist | verify_grant | invalid_selector | populated | verify_grant.invalid_selector=2 |
| REQ1-SELECTOR-semantic-identity; REQ1-SELECTOR-no-tag-collapse | Tagged scalar distinctions preserved; arrays positional; objects unordered; int/float not collapsed | verify_grant, request_digest | invalid_selector, valid | populated | verify_grant.invalid_selector=2; request_digest.valid float projection present |
| REQ1-SELECTOR-not-authorization | No selector grants business authorization | verify_grant | valid | populated | verify_grant.valid=1 (facts carry `authorization: :not_evaluated`) |
| REQ1-SELECTOR-float-zero | Grant decode rejects an `equals` value or `one_of` member holding a float-tagged zero at any depth, any sign or spelling; inert `all` members unaffected (erratum 6) | decode_grant, check_envelope | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 1` cases: grant-decode invalid_selector=14 (nine zero spellings, nested array/object, three `one_of` shapes), valid=8 (integer `0` and `-0`, `0.5`, `10.0`, `1e1`, mixed array, `one_of` control, inert `all`); envelope invalid_selector=6 (float-zero `equals` against host `0.0`/`-0.0`). RED PROOF: with the decode check removed the corpus disagrees on 14 grant-decode and 3 envelope cases (the sign-matched pairs the earlier matcher accepted) |
| REQ1-SIGNING-integral-float-selector | `grant_signing_input` refuses a float-tagged integral number in any selector value (RFC 8785 would re-tag it integer) (erratum 6) | grant_signing_input | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 1` grant-signing-input invalid_selector=8, valid=4 (exact JCS signing input for non-integral floats and integers). RED PROOF: with the producer check removed all 8 refusals disagree |

## URI: URI normalization (`uri.normalize`, `proof_signing_input`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-URI-reject-list; REQ1-URI-pre-normalized; REQ1-URI-no-network | HTTPS-only, hierarchical, bounded ASCII; rejects HTTP/other-scheme/authority-less/malformed; expected+proof URIs already normal; no DNS/IDNA/network | uri.normalize | invalid_uri, invalid_encoding, tamper_meaningful_byte | populated | uri.normalize.invalid_uri=7, invalid_encoding=1, tamper_meaningful_byte=1; valid=14 |

## SIGNING: signing and digest inputs (`grant_signing_input`, `proof_signing_input`, `request_digest`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-SIGNING-exact-input; REQ1-SIGNING-any-order; REQ1-SIGNING-deterministic-produce | Exact RFC 7515 signing input, no bytes before/after; received segments; producers emit one deterministic JCS | grant_signing_input, proof_signing_input | valid | populated | grant_signing_input.valid=1; proof_signing_input.valid=2 |
| REQ1-SIGNING-backend-reject | Backend rejection/exception after the strict Ed25519 gate returns exactly `{:error, :invalid}` (restated by erratum 2) | verify_grant, check_envelope, ed25519.verify_strict | tamper_meaningful_byte, invalid | populated | verify_grant.tamper_meaningful_byte=1; check_envelope.tamper_meaningful_byte=1; the strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) primitive family adds 4 gate-passing inputs the backend rejects (ed25519.verify_strict invalid=4) |
| REQ1-SIGNING-ed25519-canonical-point | Ed25519 `A` and `R` are canonical encodings (`y < p`; no sign bit when `x = 0`), checked before any backend call | ed25519.verify_strict, verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export, local_loopback_http, role_attestation, content_assertion | invalid, invalid_key, invalid_encoding, invalid_signature | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 237 cases: ed25519.verify_strict invalid=172 (including 4 published speccheck vectors); verify_grant invalid_key=6, invalid_encoding=2; check_envelope invalid_key=12, invalid_encoding=4; verify_historical_anchor invalid_key=6, invalid_encoding=2; verify_key_transition invalid_key=6, invalid_encoding=2; verify_anchored_export invalid_key=1; local_loopback_http 8; role_attestation 8; content_assertion invalid_signature=8. Every surface case violates only this rule |
| REQ1-SIGNING-ed25519-small-order-reject | Neither Ed25519 `A` nor `R` is one of the eight points of order dividing 8, checked before any backend call | ed25519.verify_strict, verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export, local_loopback_http, role_attestation, content_assertion | invalid, invalid_key, invalid_encoding, invalid_signature | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 294 cases: ed25519.verify_strict invalid=146 (including the key-holder-built small-order-`R` vectors and 3 published speccheck vectors); verify_grant invalid_key=9, invalid_encoding=9; check_envelope invalid_key=18, invalid_encoding=18; verify_historical_anchor and verify_key_transition invalid_key=9, invalid_encoding=9 each; verify_anchored_export invalid_key=3, invalid_encoding=1; local_loopback_http 18; role_attestation 18; content_assertion invalid_signature=18 |
| REQ1-SIGNING-ed25519-scalar-range | The Ed25519 scalar `S` is below the group order `L`, checked before any backend call | ed25519.verify_strict, verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export, local_loopback_http, role_attestation, content_assertion | invalid, invalid_encoding, invalid_signature | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 158 cases: ed25519.verify_strict invalid=141; verify_grant, verify_historical_anchor, and verify_key_transition invalid_encoding=2 each; check_envelope invalid_encoding=4; verify_anchored_export invalid_encoding=1; local_loopback_http 2; role_attestation 2; content_assertion invalid_signature=2. Backends also reject `S >= L`, so the gate check's load-bearing proof is the unit and mutation tier, not a corpus verdict |
| REQ1-SIGNING-ed25519-cofactorless | Ed25519 verification uses the cofactorless equation `encode([S]B - [k]A) == R`, byte for byte; a cofactored verifier is non-conforming | ed25519.verify_strict, verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export, local_loopback_http, role_attestation, content_assertion | valid, invalid, invalid_encoding, invalid_signature | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 693 cases: ed25519.verify_strict valid=276, invalid=392 (the 1,024-case differential family contributes 655, including mixed-order inputs on which cofactored and cofactorless verifiers disagree); signed surfaces carry valid and invalid legs on every surface (verify_grant valid=2, invalid_encoding=1; check_envelope valid=3, invalid_encoding=2; anchors and transitions valid=2, invalid_encoding=1 each; verify_anchored_export valid=2; local_loopback_http 3; role_attestation 3; content_assertion valid=2, invalid_signature=1) |
| REQ1-SIGNING-ed25519-producer-canonical | Compact assembly and anchored-export encoding refuse a signature that fails the keyless part of rule S1 (`R` canonical and not of small order, `S < L`) with the closed error, and emit accepted signature bytes unchanged (erratum 3) | assemble_compact, encode_anchored_export | invalid_encoding, exact_bound | populated | The producer-canonicality corpus (`bap-producer-canonicality/1`, revision 1, index SHA-256 `99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`) has 18 `major: 1` cases: assemble_compact (grant, proof, boundary_anchor, key_transition) invalid_encoding=12 (`S = L`, identity `R`, `R` with `y = p`), exact_bound=4 (`S = L - 1` emitted byte for byte); encode_anchored_export invalid_encoding=2 (start anchor `S = L`, transition identity `R`). RED PROOF: mutations `ed25519-assembly-gate-removed`, `ed25519-export-encode-gate-removed`, and one per keyless clause (`ed25519-signature-gate-scalar-range-removed`, `-canonical-r-removed`, `-small-order-r-removed`) each redden the corpus family test. At verify the cofactorless backend hides the `S < L` and canonical-`R` clauses; at assembly the corpus proves them |
| REQ1-SIGNING-digest-prefix | Request-digest prefix `BAP1-REQUEST\0` exact ASCII incl. final zero byte | request_digest | valid | populated | request_digest.valid=1 |
| REQ1-SIGNING-retired-prefixes | Retired `BAP1-GRANT\0`/`BAP1-PROOF\0` strings are invalid signing prefixes | verify_grant | invalid_encoding | populated | verify_grant.invalid_encoding=5 |

## KEY: Ed25519 public-key acceptance (`ed25519.acceptable_public_key`, jwk surfaces, producers)

The strict-Ed25519 rows above and below cite the additive strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1), certified index SHA-256
`732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9` (2,410 cases;
erratum 2). In these rows `populated` means at
least one executed case in that corpus; the v1 corpus and its cells are unchanged.

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-KEY-ed25519-acceptable | A public key entering any verification input or producer is 32 bytes, canonical, not of small order, and on the curve | ed25519.acceptable_public_key, jwk.decode_public, jwk.encode_public, jwk.thumbprint, jwk.thumbprint_raw, jwk.thumbprint_preimage, jwk.public_key_thumbprint_raw, verify_key_transition, role_attestation | valid, invalid, invalid_key | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 541 cases: ed25519.acceptable_public_key valid=27, invalid=52 (all 48 weak encodings, an off-curve key, honest keys, and torsion variants); each of the six jwk surfaces valid=10, invalid_key=50; verify_key_transition valid=1, invalid_key=50 (successor key); role_attestation 51 (subject key in the payload and in the expected binding) |

## HOST: host obligations mapped to corpus cells

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-HOST-ed25519-torsion-free | A host rejects any key that is not torsion-free (`[L]A = O`, in addition to key acceptance) at key enrollment, at trust install, and before any deny-list or revocation comparison | ed25519.torsion_free | valid, invalid | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 79 cases: ed25519.torsion_free valid=3, invalid=76, including the mixed-order pin that verification accepts and this check rejects. The host's obligation to call the check is a deployment property no corpus case expresses; the corpus pins the check's verdicts |

## VERIFY: public verification contract (`verify_grant`, `check_envelope`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-VERIFY-return-shape | Every function returns `{:ok, value}` or exactly `{:error, :invalid}` | verify_grant, check_envelope | invalid_* (all), valid | populated | verify_grant invalid_algorithm/claim/encoding/key/selector/time/tamper + valid = full accept/reject coverage |
| REQ1-VERIFY-revalidate | Each public entry revalidates every field | verify_grant | invalid_claim, invalid_time, invalid_key | populated | verify_grant.invalid_claim=1, invalid_time=1, invalid_key=1 |
| REQ1-VERIFY-no-signer-callback | `assemble_compact/2,3` accept only SigningInput + 64-byte signature, never a key/signer/callback; `/3` additionally accepts tightening-only bounds | assemble_compact | valid | populated | assemble_compact.valid=1 (no key/signer input path exists); native bounds-aware facade tests pin `/2`/`/3` byte equality and tightened rejection |
| REQ1-VERIFY-decode-not-evaluated | Decode results carry `verification: :not_evaluated` | decode_grant, decode_proof | valid | populated | decode_grant.valid=1, decode_proof.valid=1 |
| REQ1-VERIFY-grant-exact; REQ1-VERIFY-grant-times; REQ1-VERIFY-no-iat-nbf-order | Grant verification requires exact key-id/signature/issuer/audience; time invariants; does not require `iat <= nbf` | verify_grant | invalid_key, invalid_claim, invalid_time | populated | verify_grant.invalid_key=1, invalid_claim=1, invalid_time=1 |
| REQ1-VERIFY-time-bounds | Skew ≤ 60s, proof max age ≤ 300s | verify_grant, check_envelope | invalid_time | populated | verify_grant.invalid_time=1; check_envelope.invalid_time=1 |
| REQ1-VERIFY-nonce-mode | Nonce absent in `:not_required`, present-once-and-equal in required mode | check_envelope | invalid_nonce | populated | check_envelope.invalid_nonce=1 |
| REQ1-VERIFY-envelope-binding | Combined verification re-verifies raw grant; binds holder thumbprint/ath/method/URI/invocation/op/ba_req/time/nonce/selectors | check_envelope | invalid_claim, invalid_request, invalid_nonce, invalid_selector, invalid_time | populated | check_envelope.invalid_claim=4 (holder-thumbprint/ath/ba_req/ba_op binding, exercising the holder-proof bindings under invalid_claim), invalid_request=3 (URI/method/invocation/op binding), invalid_nonce=1, invalid_selector=3, invalid_time=1 |
| REQ1-VERIFY-facts-redacted; REQ1-VERIFY-facts-not-credentials; REQ1-VERIFY-grant-not-authorized | Facts value-bearing, redacted, no generic encoder, not accepted as credentials, `authorization: :not_evaluated` | verify_grant, check_envelope | valid | populated | verify_grant.valid=1, check_envelope.valid=4 (facts carry `authorization: :not_evaluated`, no credential fields) |

## BOUNDS: hard maxima (`bounds.new`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-BOUNDS-tighten-only | Callers MAY tighten ceilings with a positive integer | bounds.new | valid | populated | bounds.new.valid=2 (tightening accepted) |
| REQ1-BOUNDS-fixed-widths | 32-byte key/digest, 64-byte signature widths are exact constants | bounds.new | invalid_limit | populated | bounds.new.invalid_limit=6 (width-change rejected) |
| REQ1-BOUNDS-reject-list | Unknown/non-integer/zero/negative/widening/fixed-width-changing limits invalid | bounds.new | invalid_limit | populated | bounds.new.invalid_limit=6 |
| REQ1-BOUNDS-ordering | Raw/encoded sizes precede decode; decoded-size precedes allocation; structure/scalar limits during decode; all precede crypto | bounds.new, json.decode, decode_grant | exact_bound, maximum_plus_one | populated | bounds.new.exact_bound=38, maximum_plus_one=33; json.decode.exact_bound=8, maximum_plus_one=8 |

## LOCATOR: untrusted key locator (`untrusted_key_locator`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-LOCATOR-three-segments; REQ1-LOCATOR-opaque-payload | Bounds complete compact input, exactly 3 segments, validates only grant header; payload/signature opaque | untrusted_key_locator | invalid_encoding, valid | populated | untrusted_key_locator.invalid_encoding=1, valid=1 |
| REQ1-LOCATOR-not-authority; REQ1-LOCATOR-no-value-leak | Does not select key/decode claims/verify/trust/authorize; failures return `{:error, :invalid}` without input values | untrusted_key_locator | valid | populated | untrusted_key_locator.valid=1 (returns `trust: :not_evaluated`) |

## CHAIN / EXPORT: consumption chain and anchored export (`check_chain`, `verify_*`, `encode_*`)

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason |
|---|---|---|---|---|---|
| REQ1-CHAIN-raw-rows-bounds | Chain verification accepts raw canonical row bytes and mandatory caller boundaries | check_chain | valid, invalid_encoding, invalid_claim | populated | check_chain.valid=1, invalid_encoding=2, invalid_claim=3 |
| REQ1-CHAIN-no-deletion-cert | A self-consistent chain does not certify no row deleted; shortened/relinked artifacts fail only vs original boundaries | check_chain | tamper_meaningful_byte | populated | check_chain.tamper_meaningful_byte=1 |
| REQ1-CHAIN-facts-not-evaluated; REQ1-CHAIN-facts-shape | Successful facts state performed checks, retain `trust: :not_evaluated`; chain/anchor/transition facts make no authorization field | check_chain, verify_historical_anchor, verify_key_transition | valid | populated | check_chain.valid=1; verify_historical_anchor.valid=1; verify_key_transition.valid=1 |
| REQ1-EXPORT-input-shape; REQ1-EXPORT-complete-scan | Export accepts only `%ArchivedObject{}` + ordered historical key chain + complete expected context; scans/hashes complete archive, exact EOF, authenticates both boundaries + every transition, checks every row | verify_anchored_export | valid, invalid_encoding, invalid_claim, invalid_key, invalid_time, tamper_meaningful_byte | populated | verify_anchored_export.valid=1, invalid_encoding=1, invalid_claim=1, invalid_key=1, invalid_time=1, tamper_meaningful_byte=1 |
| REQ1-EXPORT-version-exact; REQ1-EXPORT-preimage-private | Stored-object version is exact out-of-band context; commitment preimages opaque/private | verify_anchored_export | invalid_claim | populated | verify_anchored_export.invalid_claim=1 |

## EVO: evolution contract (`standards-track.md`)

These requirements govern the evolution mechanism above the wire format. They are not exercised by the v1 conformance
corpus (the corpus verifies the *current* closed profile, not successor-major behavior, which does not yet exist). Each
is recorded as a `gap` with a falsifiable input-algebra reason (per the gap gate and the conformance contract's `n_a`
criterion): the current corpus's input algebra cannot express a successor contract-major, a deprecation window, or an
erratum, because none of those artifacts exist yet in v1. They become mappable when a successor-major corpus ships; the
corpus-revision qualifier + re-walk obligation (§ Maintenance) makes that the successor slice's job.

| REQ-id | Requirement | Cell-type | Falsifiable reason (input-algebra impossibility) |
|---|---|---|---|
| REQ1-EVO-closed-format-permanent | Closed-rejection posture permanent | `gap` | Input-algebra impossibility: "the closed-rejection posture is permanent across all future time" is a cross-release governance commitment; a v1 corpus case is a fixed `(compact bytes, bounds)→verdict` pair that cannot express a property over future releases. The posture *as implemented in v1* is exercised by the per-surface closed-set cells (verify_grant invalid_algorithm, etc.); the "permanent" commitment is the governance invariant over those cells. |
| REQ1-EVO-evolution-above-wire | Evolution via parallel majors, never in-place extension | `gap` | The v1 corpus contains only standard v1 artifacts; its input algebra cannot express an in-place extension to reject because the closed standard profile already rejects every unlisted member. The requirement is proven structurally by REQ1-CORE-reject-unlisted + the per-surface closed-set cells. A separately identified byte-distinct application profile is not an in-place evolution of standard v1: it carries a separate spec, identifier, API, and corpus and does not alter this map's standard-profile verdicts. |
| REQ1-EVO-proof-major-equals-grant | Proof major MUST equal grant major | `populated` | See REQ1-CORE-proof-major-equals-grant: `check_envelope.invalid_request=3` proves mixed-major rejection. (Mirrors REQ1-CORE row; listed under EVO because the charter states it as an evolution-contract invariant.) |
| REQ1-EVO-mixed-major-invalid | Mixed-major envelopes invalid by construction | `populated` | check_envelope.invalid_request=3 (same cell family). |
| REQ1-EVO-no-downgrade | No cross-major fallback/downgrade/best-effort parsing | `gap` | Input-algebra impossibility: "no fallback/downgrade path exists" is the absence of a code path, and a v1 corpus case is a single `(artifact, bounds)→verdict` pair that cannot express the non-existence of an alternative resolution path. The closed rejection any other major hits is exercised by `verify_grant.invalid_algorithm=1` (the mechanism no-downgrade relies on); the "no fallback path" governance invariant is over the codebase's structure, not a v1 input. |
| REQ1-EVO-deprecation-prerequisites | Deprecation requires successor profile + corpus + 2 independent passing implementations | `gap` | Input-algebra impossibility: the v1 corpus input algebra is `(compact bytes, bounds)` and has no axis for "a successor contract-major exists, with a published corpus and two independent passing implementations." That is an industry-adoption state, not a v1 input→verdict pair, so no v1 corpus case can express it. |
| REQ1-EVO-deprecation-window-minimum | Deprecation window never shorter than 12 months (except for a security contract-major, per charter § Security policy) | `gap` | Input-algebra impossibility: the v1 corpus input algebra has no temporal/policy axis; a 12-month minimum duration cannot be expressed as a v1 `(compact bytes, bounds)` input (the v1 verifier has no wall-clock input to test a duration against). |
| REQ1-EVO-parallel-support-during-window | Conforming deployments support both majors during the window | `gap` | Input-algebra impossibility: a v1 corpus case is a single `(artifact, bounds)→verdict` pair against the v1 closed profile; "a deployment accepts both v1 and a successor major in parallel" is a multi-artifact, multi-major deployment state with no successor major in scope to express. |
| REQ1-EVO-sunset-is-deployment-decision | Sunset is a deployment decision after the window, never a silent library change; a soundness repair is not a sunset (governance § Soundness repairs) | `gap` | Input-algebra impossibility: "sunset is a deployment decision, never a silent library change" is a cross-release governance property over the library's version history; a v1 corpus case is a fixed `(compact bytes, bounds)→verdict` pair that cannot express a property spanning releases. |
| REQ1-EVO-no-verdict-flip | No erratum may flip a verdict of an existing certified corpus; a soundness repair adds its cases in a new corpus and flips none (governance § Soundness repairs) | `gap` | Input-algebra impossibility: "no future erratum flips a corpus verdict" is a governance invariant over the errata process across releases; a v1 corpus case is a fixed `(compact bytes, bounds)→verdict` pair that cannot express a property over future errata. Verdict stability *within v1* is exercised by the mutation battery (conformance mutation gate, 55 mutations); the no-verdict-flip invariant is over the errata process, not a v1 input. |

## v2: the contract-major 2 profile (`spec/bap-v2.md`, corpus `priv/conformance/v2/corpus`, revision 1)

The v2 profile activates the `lte` /`gte` range selector kinds ([`spec/bap-v2.md` §
4](../../../spec/bap-v2.md#selectors)). Its requirement ids carry the `REQ2-*` range; cells cite the v2
index (`bounded-authority-protocol-v2-conformance-corpus-index`, 268 cases). The six new v2 gates' red
proofs were executed against the mutation battery (`scripts/check_conformance_mutations.exs`, entries
`v2-*`) on 2026-09-13. Each mutation was applied, the shipped contract-major 2 corpus agreement test
in `test/conformance/cli_test.exs` observed failing, and the source restored byte-identical.

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason + red proof |
|---|---|---|---|---|---|
| REQ2-CORE-cross-major-reject | A v2 verifier rejects every artifact whose `v` is not exactly 2 (all v1 bytes); v1 rejects v2 symmetrically; no fallback/downgrade | verify_grant, decode_grant, decode_proof, check_envelope, check_chain, verify_historical_anchor, verify_key_transition, verify_anchored_export | invalid_claim, invalid_encoding | populated | verify_grant.invalid_claim=1 (v1 bytes); decode_grant.invalid_claim=1; decode_proof.invalid_claim=1; check_envelope.invalid_claim=2 (v1 grant and v1 proof); check_chain.invalid_claim=2 (v1 rows); verify_historical_anchor/verify_key_transition.invalid_claim=1 each; verify_anchored_export.invalid_encoding=1 (v1 archive, prefix-bound). RED PROOF: mutation `v2-cross-major-grant-v-accepted` (grant decode accepts `v:1`) → cli_test.exs:43 fails |
| REQ2-CORE-v1-incorporation | The v1 normative sections are incorporated with the enumerated substitutions (spec/bap-v2.md §2) | (all 28 surfaces) | (all classes) | populated | every surface carries at least one populated cell in the v2 index; the version-neutral primitive surfaces execute the identical shared modules via byte-carried v1 cases |
| REQ2-CLAIM-v; REQ2-CLAIM-proof-v | Grant/proof `v` MUST be exactly integer 2 | verify_grant, check_envelope | invalid_claim | populated | see REQ2-CORE-cross-major-reject cells |
| REQ2-EVO-proof-major-equals-grant; REQ2-EVO-mixed-major-invalid | A v2 proof MUST pair with a v2 grant; mixed-major credentials are invalid by construction | check_envelope | invalid_claim | populated | the check_envelope cross-major pair: `check-envelope-v2-invalid-cross-major-v1-grant` (v2 proof over a v1 grant, so proof major ≠ grant major) and `check-envelope-v2-invalid-cross-major-v1-proof` (v1 proof over a v2 grant, producing mixed-major credentials) |
| REQ2-SIGNING-digest-prefix | Request-digest prefix `BAP2-REQUEST\0` exact ASCII incl. final zero byte | request_digest | valid, exact_bound | populated | request_digest.valid=2, exact_bound=1 (digests are prefix-bound). RED PROOF: mutation `v2-request-digest-prefix-downgraded` (BAP2→BAP1) → cli_test.exs:43 fails |
| REQ2-SELECTOR-closed-set | The kind set is exactly {all, equals, one_of, lte, gte}; unknown kinds and non-recognized member sets invalid | verify_grant, check_envelope | invalid_selector | populated | verify_grant.invalid_selector=4 (unknown kind `lt`, non-numeric bound, empty path, over-maxima); check_envelope.invalid_selector=8. RED PROOF: mutation `v2-selector-kinds-swapped` (decode lte⇄gte) → cli_test.exs:43 fails |
| REQ2-SELECTOR-range-same-tag | Both range operands must carry the same numeric tag; cross-tag never matches | check_envelope | invalid_selector | populated | check_envelope.invalid_selector includes both cross-tag directions (integer-bound/float-argument and float-bound/integer-argument). RED PROOF: mutation `v2-selector-same-tag-removed` (both kind fall-throughs compare numerically) → cli_test.exs:43 fails |
| REQ2-SELECTOR-range-inclusive | Bounds are inclusive: argument == bound MUST pass | check_envelope | exact_bound | populated | check_envelope.exact_bound=8 (lte/gte boundary-equal, both interval endpoints, integer extremes). RED PROOF: mutation `v2-selector-lte-strict` (`<=` → `<`) → cli_test.exs:43 fails |
| REQ2-SELECTOR-range-numeric | A non-numeric `value` bound makes the whole grant invalid; non-numeric operands at the path never match | verify_grant, check_envelope | invalid_selector | populated | verify_grant.invalid_selector (string bound); check_envelope.invalid_selector (string argument at path). RED PROOF: mutation `v2-selector-non-numeric-bound-accepted` (decode drops the numeric-bound check) → cli_test.exs:43 fails |
| REQ2-SELECTOR-range-signed-zero | −0.0 = 0.0 by numeric comparison; a float-tagged zero bound (reachable through non-JCS bytes, which verifiers accept) stays valid and compares numerically | decode_grant, check_envelope | valid | populated | Corrected by erratum 6: the earlier claim that the wire cannot carry a float-tagged zero was false, because verification accepts non-JCS payload bytes. selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 2` grant-decode valid=6 (`lte`/`gte` bounds `0.0`, `-0.0`, `-0e0`) and envelope valid=4 (`lte`/`gte` zero bounds against host `0.0`/`-0.0`) |
| REQ2-SELECTOR-float-zero | v1 § 12 float-zero rule bound to contract-major 2 (`equals`/`one_of` only) (erratum 6) | decode_grant, check_envelope | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 2` grant-decode invalid_selector=14, valid=14; envelope invalid_selector=8, valid=5. RED PROOF: with the decode check removed the corpus disagrees on 14 grant-decode and 3 envelope cases |
| REQ2-SIGNING-integral-float-selector | `grant_signing_input` refuses a float-tagged integral number in any selector value, `lte`/`gte` bounds included (erratum 6) | grant_signing_input | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 2` grant-signing-input invalid_selector=12, valid=6. RED PROOF: with the producer check removed all 12 refusals disagree |
| REQ2-SELECTOR-attenuation-unchanged | Attenuation (when a successor major activates delegation) composes conjunctively over selector tuples, never inspects kind, and never widens; a cross-tag conjunct is unsatisfiable | (no v2 surface) | None | `gap` | Delegation is not active in contract-major 2 (successor-major charter scope), so no corpus surface exists to populate. The invariant is carried normatively by spec/bap-v2.md §4, and becomes cell-populatable at the activating major. |
| REQ2-SELECTOR-range-path-required; REQ2-SELECTOR-path-shape; REQ2-SELECTOR-range-interval; REQ2-SELECTOR-no-strict-kinds; REQ2-SELECTOR-count | Missing path fails closed; path/selector maxima bind range kinds; intervals are conjunctive; crossed endpoints unsatisfiable-not-error; strict kinds excluded | verify_grant, check_envelope | invalid_selector, valid, exact_bound | populated | verify_grant.invalid_selector=4 (empty path, over-maxima 65 selectors); check_envelope valid interval cases (endpoints exact_bound) and the equals-mix valid case; `lt` unknown-kind reject |
| REQ2-SELECTOR-not-authorization; REQ2-SELECTOR-verdict-internal | No selector grants authorization; standalone grant verification never evaluates selectors | verify_grant, check_envelope | valid | populated | verify_grant.valid=1, check_envelope.valid=6 (facts carry `authorization: :not_evaluated`; range-bearing grants verify standalone without selector evaluation) |
| REQ2-BOUNDS-inherited | Every v1 bound carries over unchanged; no new bound (range-selector bounds review) | bounds.new | exact_bound, maximum_plus_one, invalid_limit | populated | bounds.new.exact_bound=38, maximum_plus_one=33, invalid_limit=6 (byte-carried v1 cells; the bounds module is shared) |
| REQ2-SIGNING-ed25519-canonical-point | v2 Ed25519 `A` and `R` are canonical encodings, checked before any backend call | verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export | invalid_key, invalid_encoding | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 41 `major: 2` cases: verify_grant invalid_key=6, invalid_encoding=2; check_envelope invalid_key=12, invalid_encoding=4; verify_historical_anchor and verify_key_transition invalid_key=6, invalid_encoding=2 each; verify_anchored_export invalid_key=1 |
| REQ2-SIGNING-ed25519-small-order-reject | Neither v2 Ed25519 `A` nor `R` is of small order, checked before any backend call | verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export | invalid_key, invalid_encoding | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 94 `major: 2` cases: verify_grant invalid_key=9, invalid_encoding=9; check_envelope invalid_key=18, invalid_encoding=18; verify_historical_anchor and verify_key_transition invalid_key=9, invalid_encoding=9 each; verify_anchored_export invalid_key=3, invalid_encoding=1 |
| REQ2-SIGNING-ed25519-scalar-range | The v2 Ed25519 scalar `S` is below `L`, checked before any backend call | verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export | invalid_encoding | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 11 `major: 2` cases: verify_grant, verify_historical_anchor, and verify_key_transition invalid_encoding=2 each; check_envelope invalid_encoding=4; verify_anchored_export invalid_encoding=1 |
| REQ2-SIGNING-ed25519-cofactorless | v2 Ed25519 verification uses the cofactorless equation, byte for byte | verify_grant, check_envelope, verify_historical_anchor, verify_key_transition, verify_anchored_export | valid, invalid_encoding | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 16 `major: 2` cases: verify_grant valid=2, invalid_encoding=1; check_envelope valid=3, invalid_encoding=2; anchors and transitions valid=2, invalid_encoding=1 each; verify_anchored_export valid=2 |
| REQ2-SIGNING-ed25519-producer-canonical | v2 compact assembly and anchored-export encoding refuse a signature that fails the keyless part of rule S1, and emit accepted bytes unchanged (erratum 3, incorporated through v1 § 16) | assemble_compact, encode_anchored_export | invalid_encoding, exact_bound | populated | The producer-canonicality corpus has 18 `major: 2` cases: assemble_compact invalid_encoding=12, exact_bound=4; encode_anchored_export invalid_encoding=2. RED PROOF: `ed25519-assembly-gate-removed` and `ed25519-export-encode-gate-removed-major-two` |
| REQ2-KEY-ed25519-acceptable | A v2 public key entering any verification input or producer is 32 bytes, canonical, not of small order, and on the curve | verify_key_transition | valid, invalid_key | populated | The strict-Ed25519 corpus (`bap-strict-ed25519/1`, revision 1) has 51 `major: 2` cases: verify_key_transition valid=1, invalid_key=50; the version-neutral JWK and primitive key-acceptance cells are shared with REQ1-KEY-ed25519-acceptable |
| REQ2-CORPUS-certified-identity | The v2 corpus is a certified artifact with its own pinned index identity | (CLI + SDK runners) | (not class-scoped) | populated | certified SHA-256 `6de6289b…f13d0` pinned in the CLI (major-keyed map), the CLI test, and all four SDK v2 runners; `mix conformance.verify` runs both corpora (v1 = 283 unchanged pin, v2 = 268) |

## v3: the contract-major 3 ES256 suite (`spec/bap-v3.md`, corpus `priv/conformance/v3/corpus`, revision 1)

The v3 profile activates the `BAP3-ES256-SHA256` suite ([`spec/bap-v3.md`](../../../spec/bap-v3.md)): `alg: "ES256"` over EC P-256, the RFC 7518 §3.4 raw `r || s`
signature form with the low-S canonicality rule, EC JWKs and RFC 7638 EC thumbprints, uncompressed-SEC1 raw keys, and `BAP3-*` domain separators, under the five-kind
selector algebra inherited from v2. Its requirement ids carry the `REQ3-*` range; cells cite the v3 index (`bounded-authority-protocol-v3-conformance-corpus-index`,
292 cases). The v3 mutation gates' red proofs were executed against the battery (`scripts/check_conformance_mutations.exs`, entries `v3-*`) on 2026-09-21. Each
mutation was applied, `mix test test/conformance/cli_test.exs` (the shipped-v3-corpus CLI agreement test) observed failing, and the source restored byte-identical; the
one entry the battery itself adjudicated as not verdict-provable is disclosed in its row below.

| REQ-id | Requirement | Surface(s) | Cell class(es) | Cell-type | Evidence / reason + red proof |
|---|---|---|---|---|---|
| REQ3-CORE-cross-major-reject | A v3 verifier rejects every artifact whose `v` is not exactly 3 (all v1 AND v2 bytes); v1 and v2 reject v3 symmetrically; no fallback/downgrade | verify_grant, decode_grant, decode_proof, check_envelope, check_chain, verify_historical_anchor, verify_key_transition, verify_anchored_export | invalid_claim, invalid_encoding | populated | verify_grant.invalid_claim=2 (v1 bytes + v2 bytes); decode_grant.invalid_claim=2; decode_proof.invalid_claim=2; check_envelope.invalid_claim=2 (v1 grant and v1 proof); check_chain.invalid_claim=3 (v1 rows + v2 rows); verify_historical_anchor/verify_key_transition.invalid_claim=2 each (v1 + v2); verify_anchored_export.invalid_encoding=2 (v1 and v2 archives, prefix-bound). RED PROOF: mutation `v3-cross-major-grant-header-and-v-accepted` (grant decode accepts the EdDSA header and `v:1`/`v:2`) → the shipped-v3-corpus CLI test fails. This battery-adjudicated composite pins v3 cross-major rejection at both the alg and the v claim |
| REQ3-CORE-v1-incorporation | The v1 normative sections are incorporated with the enumerated substitutions (spec/bap-v3.md §2) and the v2 selector algebra by reference | (all 28 surfaces) | (all classes) | populated | every surface carries at least one populated cell in the v3 index; the version-neutral primitive surfaces execute the identical shared modules via byte-carried v1 cells |
| REQ3-CLAIM-v; REQ3-CLAIM-proof-v | Grant/proof `v` MUST be exactly integer 3 | verify_grant, check_envelope | invalid_claim | populated | see REQ3-CORE-cross-major-reject cells |
| REQ3-EVO-proof-major-equals-grant; REQ3-EVO-mixed-major-invalid | A v3 proof MUST pair with a v3 grant; mixed-major credentials are invalid by construction | check_envelope | invalid_claim | populated | the check_envelope cross-major pair: `check-envelope-v3-invalid-cross-major-v1-grant` (v3 proof over a v1 grant) and `check-envelope-v3-invalid-cross-major-v1-proof` (v1 proof over a v3 grant); the v2-bytes twins live on the decode surfaces |
| REQ3-HEADER-alg | Protected-header `alg` is exactly `"ES256"` on every v3 artifact | decode_grant, decode_proof, verify_grant, check_envelope, verify_historical_anchor, verify_key_transition | invalid_algorithm | populated | decode_grant/decode_proof/verify_grant.invalid_algorithm=1 each; check_envelope.invalid_algorithm=2 (grant-side and proof-side none); anchor and transition .invalid_algorithm=1 each. RED PROOF (suite-level): mutations `v3-signature-low-s-removed` and `v3-cross-major-grant-v-accepted` both reddened via the CLI test; the alg pin itself is load-borne by every none-alg cell above |
| REQ3-HEADER-closed-set | Header member sets are exactly the closed sets (`{alg,kid,typ}` grants/anchors/transitions, `{alg,jwk,typ}` proofs); payload cnf is exactly `{jkt}` | decode_grant, decode_proof, check_envelope | invalid_encoding, invalid_claim | populated | check_envelope.invalid_encoding=1 (`check-envelope-v3-invalid-encoding-cnf-extra-member`, carrying cnf with an extra member); the framing-defect decode cells (1 segment) exercise the header/payload split |
| REQ3-HEADER-digest-width | Every digest-shaped member (`cnf.jkt`, `ath`, `ba_req`, `chain_hash`, fingerprints) is exactly 32 bytes, base64url-encoded | verify_grant, check_envelope, jwk.thumbprint_raw | valid, invalid_encoding | populated | the valid cells carry 32-byte thumbprints/hashes end to end; jwk thumbprint surfaces reject non-digest shapes (invalid_encoding=1 each) |
| REQ3-HEADER-no-private-jwk | The proof JWK never carries private material (`d`) or extra members | jwk.decode_public | invalid_key | populated | `jwk-decode-public-invalid-extra-member-d` (jwk.decode_public.invalid_key=8 includes the `d`-member case) |
| REQ3-HEADER-proof-jwk | The proof holder key is the EC JWK exactly `{"crv":"P-256","kty":"EC","x":…,"y":…}` | decode_proof, check_envelope, jwk.decode_public | valid, invalid_key | populated | decode_proof.valid=1 and check_envelope.valid=6 carry the EC JWK in every proof header; the OKP-shape and wrong-crv JWK rejects live in jwk.decode_public.invalid_key=8. RED PROOF: mutation `v3-jwk-curve-accepted` (any crv string decodes) → the CLI test fails |
| REQ3-HEADER-thumbprint | The holder binding is the RFC 7638 EC thumbprint over `{crv,kty,x,y}` (lexicographic member order, unpadded coordinates) | jwk.thumbprint, jwk.thumbprint_raw, jwk.thumbprint_preimage, jwk.public_key_thumbprint_raw | valid, invalid_encoding, tamper_meaningful_byte | populated | jwk.thumbprint/.thumbprint_raw/.thumbprint_preimage each: valid=1, invalid_encoding=1, tamper_meaningful_byte=1; jwk.public_key_thumbprint_raw.valid=1; the OKP-member preimage and member-order rejects in jwk.decode_public. RED PROOF: mutation `v3-thumbprint-member-set-wrong` (preimage without `y`) → the CLI test fails |
| REQ3-KEY-point-on-curve | A decoded JWK point MUST satisfy the curve equation (pure arithmetic y² = x³ − 3x + b mod p) | jwk.decode_public | invalid_key | populated | `jwk-decode-public-invalid-off-curve` (jwk.decode_public.invalid_key=8 includes it) |
| REQ3-KEY-uncompressed-sec1 | Raw public keys are exactly the 65-byte uncompressed SEC1 form `0x04 ‖ x ‖ y` | jwk.encode_public, jwk.public_key_thumbprint_raw, boundary_anchor_signing_input | invalid_key, valid | populated | jwk.encode_public.invalid_key=2 (`invalid-length-64`, `invalid-compressed-form`); jwk.public_key_thumbprint_raw.invalid_key=1 (short key); boundary_anchor_signing_input.invalid_key rejects short anchor keys |
| REQ3-SIGNING-raw-rs | The wire signature is exactly 64 bytes: fixed-width 32-byte unsigned big-endian `r ‖ s` (no DER on the wire) | verify_grant, decode_grant, decode_proof, assemble_compact | valid, invalid_encoding, tamper_meaningful_byte | populated | every valid cell verifies the 64-byte form; verify_grant.invalid_encoding=6 (see the canonicality matrix below); assemble_compact.invalid_key rejects short signatures; verify_grant.tamper_meaningful_byte=3 includes the tampered-`r` and tampered-`s` legs |
| REQ3-SIGNING-low-s | `s` MUST be ≤ n/2 (low-S); a high-S signature is invalid even though raw ECDSA accepts it | verify_grant | invalid_encoding | populated | `verify-grant-v3-invalid-signature-high-s` (inside verify_grant.invalid_encoding=6) carries a genuinely verifying high-S signature (backend malleability, probe-observed). RED PROOF: mutation `v3-signature-low-s-removed` (half-order rule dropped) → the high-S case agrees as valid → the CLI test fails |
| REQ3-SIGNING-range | `0 < r < n` and `0 < s ≤ n/2`; zero and out-of-range scalars invalid | verify_grant, assemble_compact | invalid_encoding | populated | `verify-grant-v3-invalid-signature-{zero-r,zero-s,r-at-n,s-at-n}` (inside verify_grant.invalid_encoding=6) all reject; at verify the backend independently rejects out-of-range scalars, so no verify verdict isolates the check. RED PROOF (erratum 3): the producer surfaces apply the same predicate before any backend. In the producer-canonicality corpus, mutations `v3-signature-range-removed` (`r < n` dropped), `v3-signature-r-positive-removed` (`r > 0` dropped), and `v3-signature-s-positive-removed` (`s > 0` dropped) each redden the `es256-assemble` family test (the `r = n`, `r = 0`, and `s = 0` cases), isolating each clause. The earlier survival disclosure is withdrawn on those receipts |
| REQ3-SIGNING-producer-canonical | Compact assembly and anchored-export encoding refuse any framed signature outside `0 < r < n`, `0 < s ≤ n/2` with the closed error, never normalize, and emit accepted bytes unchanged (erratum 3) | assemble_compact, encode_anchored_export | invalid_encoding, exact_bound | populated | The producer-canonicality corpus (`bap-producer-canonicality/1`, revision 1, index SHA-256 `99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`) has 27 `major: 3` cases: assemble_compact (grant, proof, boundary_anchor, key_transition) invalid_encoding=20 (`r = 0`, `r = n`, `s = 0`, `s = ⌊n/2⌋ + 1`, and the natural high-S counterpart of each certified signature, which raw ECDSA verifies), exact_bound=4 (`s = ⌊n/2⌋` emitted byte for byte); encode_anchored_export invalid_encoding=3 (high-S start anchor, end anchor, transition). RED PROOF: `v3-assembly-canonicality-removed`, `v3-export-encode-canonicality-removed`, and `v3-assembly-normalizes` (refusal replaced by `s ← n − s`) each redden their family test; `v3-decode-canonicality-added` reddens the decode-scope architecture test (decode does not apply the rule) |
| REQ3-SELECTOR-float-zero; REQ3-SELECTOR-range-signed-zero | The v2 float-zero and signed-zero range rules carried into contract-major 3 with the algebra (erratum 6) | decode_grant, check_envelope | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 3` grant-decode invalid_selector=14, valid=14; envelope invalid_selector=8, valid=5 (four numeric signed-zero range controls). RED PROOF: with the decode check removed the corpus disagrees on 14 grant-decode and 3 envelope cases |
| REQ3-SIGNING-integral-float-selector | `grant_signing_input` refuses a float-tagged integral number in any selector value, range bounds included (erratum 6) | grant_signing_input | invalid_selector, valid | populated | selector float-zero corpus (`bap-selector-float-zero/1`, revision 1, index SHA-256 `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`), `major: 3` grant-signing-input invalid_selector=12, valid=6. RED PROOF: with the producer check removed all 12 refusals disagree |
| REQ3-SIGNING-backend-reject | Backend rejection or exception (off-curve point raises at :crypto.verify) returns exactly closed invalid, never a crash | verify_grant, check_envelope, jwk.decode_public | invalid_key, tamper_meaningful_byte | populated | verify_grant.tamper_meaningful_byte=3 and check_envelope.tamper_meaningful_byte=1 (backend rejects wrong-math signatures); the off-curve JWK is rejected BEFORE the backend by the pure-arithmetic on-curve check (REQ3-KEY-point-on-curve). Since erratum 3 the public `BoundedAuthorityProtocol.Es256.verify_strict/3` admits the backend only for a binary message, a canonical signature, and an acceptable key (coordinates below `p`, on the curve; P-256 has prime order), so no input on which the backend raises reaches it; the former rescue clause was unreachable and is removed |
| REQ3-SIGNING-digest-prefix | Request-digest prefix `BAP3-REQUEST\0` exact ASCII incl. final zero byte; archive prefix `BAP3-ARCHIVE\0EXPORT\0`; row hash domain `BAP3-CHAIN\0` | request_digest, encode_consumption_entry, check_chain, encode_anchored_export | valid, exact_bound | populated | request_digest.valid=2, exact_bound=1 (digests are prefix-bound); check_chain.valid=1 and encode_anchored_export.valid=1 (BAP3-CHAIN/BAP3-ARCHIVE framing end to end); the v1/v2 archive and row cross-major rejects are prefix-caught. RED PROOF: mutation `v3-request-digest-prefix-downgraded` (BAP3→BAP1) → the CLI test fails |
| REQ3-BOUNDS-inherited | Every v1 bound carries over unchanged; no new bound | bounds.new | exact_bound, maximum_plus_one, invalid_limit | populated | bounds.new.exact_bound=38, maximum_plus_one=33, invalid_limit=6 (byte-carried v1 cells; the bounds module is shared). The suite's own fixed-width rules (65-byte keys, 64-byte signatures, 32-byte coordinates) are fixed suite widths (`spec/bap-v3.md` § 5), not new Bounds entries |
| REQ3-BOUNDS-fixed-widths | The EC fixed widths: 65-byte raw keys, 32-byte coordinates, 64-byte raw signatures, 32-byte digests | jwk.decode_public, jwk.encode_public, assemble_compact | invalid_key, invalid_encoding | populated | short/padded-coordinate rejects (jwk.decode_public.invalid_key=8); length-64/compressed key rejects (jwk.encode_public.invalid_key=2); short-signature reject (assemble_compact) |
| REQ3-BOUNDS-ordering | Raw/encoded size checks precede decode; width checks precede the backend call; all precede crypto (the v1 ordering under EC shapes) | bounds.new, json.decode, decode_grant, jwk.decode_public | exact_bound, maximum_plus_one, invalid_key | populated | bounds.new.exact_bound=38, maximum_plus_one=33; json.decode byte-carried exact_bound cells; the short-coordinate JWK is rejected at width before any curve arithmetic |
| REQ3-CORPUS-certified-identity | The v3 corpus is a certified artifact with its own pinned index identity | (CLI + SDK runners) | (not class-scoped) | populated | certified SHA-256 pinned in the CLI (major-keyed map), the CLI test, and every SDK v3 runner; `mix conformance.verify` runs all three corpora (v1 = 283 unchanged pin, v2 = 268 unchanged pin, v3 = 292) |

## What a populated cell does and does not prove (reading guide)

A `populated` mapping row certifies that the named conformance cell **directly exercises** the
requirement's named trigger: the cell's defect IS the requirement's violation (or, for a
closed-set requirement, one class of it). This section exists because several requirements are
exercised only *partially* by the current v1 corpus, and the map must not overstate that as full
proof. Three categories a standards reader must distinguish:

1. **Direct proof** means the cell's defect is exactly the requirement's violation (e.g. `REQ1-CLAIM-v`
   ← `verify_grant.invalid_claim=1`, where the case mutates the `v` claim). The cell directly proves
   the requirement. A `populated` row certifies this where it can.
2. **Partial coverage** means the cell exercises ONE dimension of a multi-dimension requirement, but not
   every trigger the requirement names (e.g. `REQ1-B64-*` ← `base64url.decode.invalid_encoding=2`: the two cases
   exercise padding and alphabet rejection, but NOT length-mod-4-equals-1, whitespace, non-zero pad bits, or
   alternate canonical encodings, so the four B64 requirements are only *partially* proven by the current corpus).
   Where a requirement is only partially covered, the row is `populated` (the cell exists and rejects the inputs
   it names) but the partial coverage is disclosed in the evidence column; full coverage of every named trigger is
   a corpus-growth obligation, not this map's (adding corpus cases would change verdict evidence).
3. **Family proof** means a closed-set requirement (e.g. `REQ1-HEADER-closed-set`) is proven by the union
   of that surface's rejection cells (`invalid_algorithm`, `invalid_encoding`, `invalid_claim`, ...),
   each of which rejects one class of unlisted member. No single cell is "the" closed-set proof; the
   union is.

**This reading guide does NOT lower the `populated` bar.** A row is `populated` only when a real corpus cell exists and rejects
a real input exercising the requirement's subject; it is `gap` when no cell exercises the requirement on any surface. The
category-2 disclosure ("partial coverage") is honesty about the *breadth* of the existing corpus's coverage of a multi-trigger
requirement, not an acceptance of non-proving evidence. The named cells DO prove what they exercise, and what they do not
exercise is disclosed so a successor-corpus slice can close it. Gaps (rows where no cell exercises the requirement on any
surface) are recorded as `gap` with their input-algebra reason, never silently overstated as `populated`.

## Coverage summary

- **152 requirement ids** across all three contract-majors: 95 for contract-major 1,
  30 for contract-major 2, and 27 for contract-major 3, counted from the requirement columns above.
- **Contract-major 1:** 85 `REQ1-*` (spec/bap-v1.md) + 10 `REQ1-EVO-*` (standards-track.md).
  Six of the 85 (the four strict-Ed25519 `SIGNING` rows, `REQ1-KEY-ed25519-acceptable`, and
  `REQ1-HOST-ed25519-torsion-free`) were added by erratum 2
  and map to populated cells of the additive strict-Ed25519 corpus; one
  (`REQ1-SIGNING-ed25519-producer-canonical`) was added by erratum 3 and maps to populated cells of
  the additive producer-canonicality corpus. Erratum 6 adds two requirements, float-zero
  decode rejection and integral-float producer refusal, mapped to the selector float-zero corpus.
- **v2:** 30 `REQ2-*` ids over `spec/bap-v2.md` (22 at activation plus the
  five strict-Ed25519 ids of erratum 2, which map to the strict corpus's `major: 2` cells, and the
  producer-canonicality id of erratum 3, and two new ids from erratum 6). The selector float-zero
  corpus also supplies the previously missing signed-zero range controls. The attenuation row
  remains a gap because delegation is not active in major 2; every other row has populated
  corpus cells. Base corpus: `bounded-authority-protocol-v2-conformance-corpus-index` (268 cases, 28
  surfaces, 16 classes).
- **v3:** 27 `REQ3-*` ids over `spec/bap-v3.md`; the original 23 map to populated
  v3 corpus cells and `REQ3-SIGNING-producer-canonical` (erratum 3) to the producer-canonicality
  corpus. Erratum 6 adds three ids for float-zero decode rejection, signed-zero range
  comparison, and integral-float producer refusal, all mapped to the selector float-zero corpus.

  The earlier `REQ3-SIGNING-range` red-proof adjudication is withdrawn: its clauses are
  backend-coincident at verify, and the producer surfaces now isolate each of them, so
  `v3-signature-range-removed`, `-r-positive-removed`, and `-s-positive-removed` run red. Corpus:
  `bounded-authority-protocol-v3-conformance-corpus-index` (292 cases, 28 surfaces,
  16 classes).
- **MUST/MUST NOT requirements mapped to populated cells:** 84 of the 85 spec `REQ1-*` ids
  map to at least one populated conformance cell. One profile-level invariant (`REQ1-CORE-reject-unlisted`) is recorded as
  a `gap` with its input-algebra reason (it is the rationale for the per-surface closed-set MUSTs, each
  of which maps to populated rejection cells, proving the rule by their union).
- **Evolution-contract `REQ1-EVO-*` gaps:** 8 of 10 are `gap` (governance/process invariants the v1
  corpus cannot express); 2 are `populated` (mirror CORE rows on `check_envelope`). Every gap carries
  a falsifiable input-algebra reason per the gap gate.
- **Corpus revision:** `bounded-authority-protocol-v1-conformance-corpus-index` (283 cases, 28 surfaces,
  16 classes).

## Maintenance

This map is a living artifact. It was validated against the corpus revision named above. Obligations:

- A successor-corpus slice that adds surfaces or classes, or changes a cell from `n/a` to populated
  (or vice versa), MUST re-walk this map and update the affected rows + the corpus-revision qualifier.
- A `gap` row may become `populated` when a future corpus (e.g., a successor-major corpus) can express
  the requirement; that promotion is the owning slice's job.
- The corpus-revision qualifier on each row is the drift detector: a row whose qualifier no longer
  matches `index.json`'s `format` field is stale and must be re-validated before the map is cited.

## ES256 content assertion, holder custody, and action approval

The package adds no requirement to a contract-major by activating these separate profiles.
Use the [custody requirement map](holder-custody-attestation-requirement-map.md), the
[content assertion map](content-assertion-requirement-map.md#es256-sibling-coverage),
and the [action approval conformance table](../../../spec/bap-action-approval-v1.md#7-conformance-and-release)
for the profile-scoped evidence. Erratum 7 has its own StringOrURI corpus and keeps the
historical affected-version range in the [errata registry](../project/errata.md).
