# Detached artifact requirement map

This map connects each requirement in [the specification](../../../spec/bap-detached-artifact.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Executable evidence |
|---|---|
| `REQ-DA-IDENTITY`, `REQ-DA-HEADER`, `REQ-DA-CLAIMS` | Additive `proof-cases.json` and `proof-edge-cases.json`; cross-profile tests and profile-local parser mutations |
| `REQ-DA-GRANT`, `REQ-DA-BINDINGS` | Isolated holder, issuer, grant hash, request, operation and selector corpus cases; unchanged major-1/2/3 corpora; binding mutation battery |
| `REQ-DA-DIGEST`, `REQ-DA-BOUNDS` | `digest-cases.json`; whole/incremental chunk-split, tightened-bound, generated 1 GiB and hash-before-refusal tests |
| `REQ-DA-CLAIM-nonzero`, `REQ-DA-CONTEXT` | Producer, decoder and expected-context zero/width checks; pre-crypto refusal tests and separate guard mutations |
| `REQ-DA-FORMAT` | Exact format, grammar, width and mismatch tests; complete operation-byte alphabet and real signed space-name cases; comparison/grammar mutations |
| `REQ-DA-TIME-NONCE` | Exact boundary pairs for skew 0/60 and age 1/300 in independent corpus, all SDK consumers, and time/nonce mutations |
| `REQ-DA-PRODUCER` | Exact producer/assembly byte comparisons; forged input, signature canonicality, final JSON/segment and compact-bound tests |
| `REQ-DA-ERRORS`, `REQ-DA-FACTS` | Closed result/field/inspection tests; corpus verdicts; architecture export and import inventory |
| `REQ-DA-CONFORMANCE` | Independent builder; pinned corpus loader, Runner/report/CLI; SDK consumers and mutations; package inventory |
| `REQ-DA-RECOVERY-MEMBERS` | Closed members/context, StringOrURI/NUL/length and every included-member property; actual typed boundary controls in every SDK |
| `REQ-DA-RECOVERY-FACTS` | All 31 independently signed arrivals reverified by each native verifier; exact 18 facts; request mismatch, marker/shape, coherent/skewed time and tightened-magnitude tests |
| `REQ-DA-RECOVERY-BYTES` | Independent exact P, seven L64 frames, complete preimage, raw/hex/base64 SHA-256 vectors; domain/length/width/endian/order/omission and single-encoding mutations |
| `REQ-DA-RECOVERY-IDENTITY` | Real grant reissue, fresh nonce/proof ID/time/signature, audience/holder exclusion, integer/float, negative-zero and object-order cases; 26 relations on both surfaces |
| `REQ-DA-RECOVERY-ERRORS` | Invalid structs/records, duplicate raw JSON, native malformed values, symmetric magnitude and tight bounds; compiler/constructor refusals reported separately from API calls |
| `REQ-DA-RECOVERY-CONFORMANCE` | Pinned `detached-artifact-digests/index.json`; every indexed file, arrival, case, relation and explicit recipe; all four native consumers, mutation controls and packed-resource consumer |
| `REQ-DA-INGESTION-INPUTS` | Actual signed arrivals; closed facts/record tests; all six encoded integer bounds and Recovery RF8 controls |
| `REQ-DA-INGESTION-RETENTION` | Inline and pointer vectors; nonzero width, native types, UTF-8, exact-byte preservation, 1/8,192/8,193 location and 512-byte generation controls |
| `REQ-DA-INGESTION-BYTES` | Complete independent 17-field, record, retention and preimage material; raw/hex/base64 outputs; per-field omission, endian, width, order, domain and tag mutants |
| `REQ-DA-INGESTION-COMPOSITION` | Real retained-byte digest spelling and existing chain commitment example; native purity and package-boundary checks |
| `REQ-DA-INGESTION-CONFORMANCE` | Pinned shared index, standalone ingestion reference, 278 case records, 32 verified contexts, 37 relations and 17 independent omitted-field controls; SDK compiler/constructor/API partitions |

The Elixir tests live under `test/bounded_authority_protocol/application_profile/`; SDK tests
live in each SDK's detached-artifact test surface. `mix detached_artifact.verify` and
`mix detached_artifact.mutations` run in `mix quality`, together with a drill that sends real
artifacts through files and pipes.

Your host still owns: trustworthy argument projection from actual arrivals, bounded
receiving, arrival-time evaluation, per-ingestion audience, immutable retention, durable reservation
before acknowledgment, verified duplicate handling, and live checks before deferred effects.
See [the host guide](../../how-to/detached-artifact.md).
