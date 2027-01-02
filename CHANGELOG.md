# Changelog

All notable changes to `bounded_authority_protocol` are documented here.

## [Unreleased]

## [2.3.0] (2027-01-02)

This release adds role attestations for P-256 keys. Existing profiles keep their bytes, functions and
verdicts. See [Upgrading](documentation/how-to/upgrading.md) for the steps.

### Added

- Browser package 0.3.0 exposes approval document revision 2 as `approvalDocumentV2`. It uses
  TypeScript verifier 3.2.0.
- [ES256 role attestations](spec/bap-role-attestation-es256-v1.md) bind a P-256 key to
  the issuer or holder role for a bounded window. Use
  `BoundedAuthorityProtocol.RoleAttestation.ES256.V1` to build signing inputs, assemble
  externally signed compacts, decode claims, and verify attestations. The Python, Go and Rust
  verifiers have the same functions.
- The `bap-selector-nesting/1` conformance corpus covers nested `one_of` and `equals` values
  through signed envelope checks on all three contract majors.

## [2.2.0] (2027-01-01)

This release adds revision 2 of the approval document. Existing profiles, including approval document
revision 1, keep their bytes, functions and verdicts. See
[Upgrading](documentation/how-to/upgrading.md) for the steps.

### Added

- A passkey approval can cover conditions that a host enforces outside the grant. Approval document
  revision 2 carries the digest of the host's terms, and answer verification and the grant signing
  input refuse a different digest. Use `ApprovalDocument.V2`, or the revision 2 functions in the
  Python, Go and Rust verifiers. Revision 1 keeps its bytes, functions and verdicts. See
  [Approve a grant with host terms](documentation/how-to/approve-a-grant-with-host-terms.md).
- The governance policy adds the application document revision, a change class for a new integer `v`
  under an existing application document profile.
- The standalone browser module exposes the TypeScript verifier's offline grants, budget assertions,
  session bounds, signed responses, query projections, tool-call artifacts, evidence archives and
  holder admissions. It also exposes incremental artifact digests and consumption-record checks.

### Changed

- Browser package 0.2.0 uses TypeScript verifier 3.1.0 for its existing profile APIs. Existing
  callers can keep using tighten-only limits records and browser signing inputs.

### Fixed

- Python selector matching handles deeply nested valid `one_of` candidates in all three
  contract majors while preserving the distinction between integers and floats.
- The detached-artifact specification describes the proof ID as a StringOrURI.

## [2.1.0] (2026-12-31)

This release adds profiles for files, tool calls, agent sessions, delegation, offline use, budgets,
approvals and evidence. Contract-majors 1, 2 and 3 and the existing profiles keep their bytes,
functions and verdicts.

### Added

- Verify a holder's proof over exact bytes, such as a file or message, with
  `ApplicationProfile.DetachedArtifact`. It covers
  [tool calls](documentation/how-to/tool-call-artifact.md),
  [queries](documentation/how-to/query-projection.md) and a holder's signed record of what a request
  used. See [Verify a file or message](documentation/how-to/detached-artifact.md).
- Let a holder pass a smaller share of its grant to another holder, with signed withdrawal. See
  [Delegate part of a grant](documentation/how-to/delegation.md).
- Accept a grant within signed limits while the issuer is out of reach, and count that use in a chain.
  See [Accept a grant while offline](documentation/how-to/offline-grant.md) and
  [Record and count offline use](documentation/how-to/offline-chain.md).
- Limit the total use of a grant with a signed ceiling, or with an amount for one service and time
  window. See [Check a signed budget](documentation/how-to/budget-assertion.md).
- Check an agent session against an issuer's signed policy, and a person's answer to a permission
  request. See [Session bounds](documentation/how-to/session-bounds.md) and
  [Permission answers](documentation/how-to/permission-answer.md).
- Verify a person's approval of a grant with a passkey, the application's statement of its effect, and
  a signed archive of the evidence. See
  [Approve a grant with a passkey](documentation/how-to/approve-a-grant-with-a-passkey.md) and
  [Verify an evidence archive](documentation/how-to/verify-an-evidence-archive.md).
- Verify a signed HTTP response with `SignedResponse.V1`.
- Verify the holder first and the request later with `verify_holder/2` and `classify_request/2` in
  every contract-major. See [Verify a holder](documentation/how-to/verify-a-holder.md).
- Build request arguments from a declared host operation with `HostProjection`.
- Refuse the published test keys with `Conformance.denied_public_key_fingerprints/0`.
- Run the verifier in a WebAssembly sandbox from the module in the package. See
  [Embed the sandboxed verifier](documentation/how-to/sandboxed-verifier.md).
- The Python, Go and Rust verifiers in the repository cover the new profiles, except evidence
  archives, two-stage holder verification and host projection.
- Add notebooks for artifact workflows, for offline grants, delegation and budgets, and for evidence
  archives.

### Changed

- The Python, Go and Rust verifiers apply one identifier rule in every profile and refuse a malformed
  bracketed host everywhere.

## [2.0.1] (2026-12-28)

This release corrects and reorganizes the documentation. The Elixir API, wire formats and verdicts
are unchanged.

### Changed

- Reorganize the HexDocs guides into tutorials, topics, and how-to guides. See
  [Compatibility](documentation/topics/reference/compatibility.md) for supported toolchains and
  security floors.
- Python action-approval verification does less repeated work.

### Fixed

- Correct the documented unit of `anchored_at`, `effective_at` and the key windows that cover them.
  The signer chooses seconds or microseconds; the docs said seconds. The Rust verifier's field
  comments carry the same correction. Verification is unchanged.

## [2.0.0] (2026-12-01)

Content assertion succession now authenticates both compacts under separate expected contexts.
The package-major API revision preserves both profile wire formats and the lineage relation.
All three contract-majors expose their selector matcher as `Selector.match_all/3` for tagged
arguments and the selected operation's selectors.

### Migrate from facts-taking operations

| Removed | Replacement |
|---|---|
| `ContentAssertion.V1.verify_successor/3` | `ContentAssertion.V1.verify_successor/4` with the two signed compacts and their respective expected contexts. |
| `ContentAssertion.ES256.V1.verify_successor/3` | `ContentAssertion.ES256.V1.verify_successor/4` with the two signed compacts and ES256 expected contexts. |

Pass the predecessor's historical acceptance time and trusted key in its context.
Read the verified pair from `{:ok, %Succession{predecessor: facts, successor: facts}}`.
Either verification or a failed lineage comparison returns `{:error, :invalid}`.
If you retain lineage evidence, keep the original compacts and the host's expected contexts.

The Python, Rust, and Go verifier SDKs adopt the same succession contract for both profiles.
Each SDK verifies the independently signed successor cases and preserves the archived corpus
verdicts using the legacy mapping.

The [authenticated-operations corpus](https://github.com/baselabs/bounded_authority_protocol/blob/baselabs_bounded_authority_protocol-v2.0.0/priv/conformance/authenticated-operations/index.json)
adds 15 independently signed ES256 cases under index SHA-256
`7d9c75d21d8040728e4e1ccbe346c6e9499dddc8747e1d2e6cd58686af9833df`. Legacy corpora retain their published bytes.
Request-verification examples use one server-derived argument binding for verification and
dispatch after host admission. The [request-admission example](documentation/how-to/testing-your-integration.md)
uses Mnesia to exercise replay, chain ordering, revocation, store failure, and delivery
recovery across fresh BEAM processes.

## [1.5.0] (2026-11-28)

### Added

- Release `bap-holder-custody-attestation/1`, with a separate Elixir API
  and pinned conformance corpus for bounded, non-authorizing holder custody evidence.
- Add Rust verification for the ES256 content-assertion and action-approval
  profiles, including the bounded canonical record codec and host-local diagnostics.
- Add source-checkout Python verification for `bap-content-assertion-es256/1` and
  `bap-action-approval/1`, including the canonical approval record codec.
- Release the ES256 content assertion sibling with a distinct protected
  type, strict low-S verification and assembly, the shared exact-content digest and suite-specific successor verification.
- Release the action-approval record codec and pure verification
  with ordered host-local diagnostics. Pin the record descriptor and corpus. Specify atomic claims and retry delivery of a durable intent.
- Package all three profile corpora and certify their Elixir outcomes with the
  conformance CLI. Each profile has a distinct report format identifier. The approval
  report separately counts SDK-owned cases.
- Add Go verification for ES256 content assertions and action approval, with a canonical
  record codec and ordered host-local diagnostics.
- `BoundedAuthorityProtocol.V1.Json.from_term/2` converts already-parsed, cast Elixir terms into
  the tagged JSON algebra shared by all contract-majors. It preserves numeric tags, sorts
  object names, rejects unsupported terms and colliding names, and enforces the decoder's
  structural and numeric bounds. Raw-text byte and number-lexeme limits do not apply.

### Changed

- Rename the unpublished Python verifier distribution to `bounded-authority-protocol-verifier`.
  The `bounded_authority_verifier` import is unchanged.
- Remove the conformance CLI `:invalid` failure class. Report encoding cannot fail for
  the fixed, bounded report members, so no run reported it.
- Raise the Python SDK minimum to 3.11.

### Fixed

- Erratum 7 clarifies that a bracketed host in a StringOrURI identifier must be an IPv6 address. The
  Python, Go, and Rust SDKs apply the rule to grant, attestation, and approval identifiers.
- Expose suite-specific Go action approval assertion facts for EdDSA and ES256 successor verification.
- Reject floating-point overrides for fixed cryptographic widths.

## [1.1.0] (2026-11-18)

### Added

- A documented, byte-exact diagnostic rendering stability guarantee through the `Inspect`
  protocol for decoded diagnostics and fully redacted facts, with fixed limits and nonce
  redaction across supported Elixir versions. See the
  [diagnostic rendering contract](spec/diagnostic-rendering.md).
- `Inspect` implementations for the V1, V2, and V3 decoded grants and operations, and
  `RoleAttestation.V1.DecodedAttestation`, following that rendering contract.

### Changed

- The Python, Rust, and Go SDK roots carry the corpora they run, so a copied SDK can be checked on
  its own. Python wheels stay runtime-only.
- Each corpus has a verdict digest that every implementation can compute and compare. See the
  [verdict digest contract](documentation/topics/implementers/corpus-verdict-digests.md).
- **Breaking changes to the unpublished Python SDK:** protocol primitives now return the
  closed `Result` (`Ok(value)` or `Err(InvalidError())`), including JSON, UTF-8, JCS,
  base64url, bounds, URI, JWK, thumbprint, digest, selector, and compact primitives.
  Migration: match `Ok` / `Err` and read `Ok.value` instead of using a raw return value or
  catching caller-input exceptions.
- Python's `verify_strict`, `acceptable_public_key`, and `torsion_free` return plain `bool`;
  malformed input returns `False`. Migration: use their boolean directly, without unwrapping
  a Result. These three predicates are the exception to the protocol Result API.
- Python Results refuse implicit truth testing. Migration: replace `if result:` with
  `isinstance(result, Ok)`, explicit pattern matching, or `result.is_ok`.
- Python's internal rejection and validation helpers are private; `fail` and `require` are
  removed from `__all__`. Migration: consume the public Result API instead of importing
  `fail`, `require`, `invalid_error`, or `unwrap`; those helpers have private names.
- Python byte parameters accept `bytes`, `bytearray`, and `memoryview`, copied to immutable
  bytes. Text parameters accept `str` subclasses by their underlying character data.
  Migration: pass one of those types; wrong types, released views, and invalid Unicode
  return `Err` (or `False` for Ed25519 predicates).
- Python verified facts are slotted objects with read-only properties rather than
  dataclasses, and refuse generic enumeration, copying, and pickling. Migration: read named
  properties and explicitly construct any new facts object; replace `asdict`, `fields`,
  `vars`, `dataclasses.replace`, copy reduction, and pickle use.
- Python, Rust, and Go facts render the exact full Elixir module name, preserving each
  contract-major and sibling namespace. Migration: update display assertions such as
  `#GrantFacts<redacted>` to `#BoundedAuthorityProtocol.V1.GrantFacts<redacted>`.
- Rust and Go diagnostic facts retain the contract-major in `version` / `Version()`.
  Migration: set Rust's `version` when constructing chain, anchor, transition, or export facts
  directly; read Go's `Version()` accessor. Verifiers populate the major automatically.
- Go facts refuse JSON, text, and gob serialization with `ErrInvalid`. Migration: read
  explicitly named accessors instead of passing facts to a generic encoder.
- **Breaking change in the unpublished Go SDK:** facts, decoded proofs, and decoded content
  assertions keep values behind private closure storage and expose read-only accessor methods.
  Migration: replace `facts.GrantID` with `facts.GrantID()` (likewise every other field),
  remove direct field literals and assignments, and obtain values from the verifier or decoder.
  Slice accessors return copies. Values are no longer comparable with `==`; compare named
  accessor results. Every fmt fallback and nested form keeps redacted values private.
- **Breaking change in the unpublished Python SDK:** bounds and façade structs require their
  exact SDK class. Migration: construct the SDK type directly instead of subclassing it.
  Scalar and native container subclasses retain their underlying builtin data semantics.
- Python `MAXIMA` is a read-only `MappingProxyType`. Migration: pass tightenings to `bounds_new`
  instead of editing the shared maxima. Invalid `Bounds(...)` builds an unusable value rather
  than raising; migrate validation to `bounds_new(...)` and match its `Ok` or `Err`.
- **Breaking change in the unpublished Python SDK:** redacted decoded proofs and content
  assertions use slotted, read-only properties and refuse bulk enumeration, pickling, and
  reduction. Migration: read named properties and construct explicit application projections.
  Bounds, facts, and these decoded values also refuse repeated initialization.
- Python, Rust, and Go decoded diagnostics match the Elixir rendering, including full namespaces
  and proof nonce redaction. Migration: update display assertions. Python grants now expose
  `version` and `operations`; Python proofs expose the complete decoded claim set. Rust grants
  add `operations`, and Rust proofs add `version` and `holder_public_key`; add these fields to
  direct struct construction. Go proofs add hash, key, and thumbprint accessors.

### Fixed

- Decoded diagnostics use identical, fixed-budget rendering on every supported Elixir version
  and in the Python, Rust, and Go SDKs, including shortest round-trip float notation, DEL,
  and controls or invalid UTF-8 beyond the printability prefix. Unsupported hand-built decoded
  values in every implementation render as `#unrenderable` without raising or exposing a proof nonce. Redaction binds
  the `Inspect` protocol; `structs: false` bypasses it and must never be used for logging
  redacted values. Diagnostic binary conversion is bounded before expansion.
- Python rejects oversized URI ports before numeric conversion, validates malformed host
  values before arithmetic or recursion, and catches only protocol rejections. SDK and
  runner bugs propagate instead of becoming `Err`.
- Python bounds validate once at construction and resolve limits without revalidation. Native
  subclasses are normalized before range and size checks; overridden methods cannot widen a
  limit or bypass numeric selector validation. Mapping callback failures return the closed error.
- Python JSON decoding copies caller input once. Immutable bytes pass between primitives without
  repeated copies.

### Security

- The unpublished Rust SDK uses `p256` 0.14 and `crypto-bigint` 0.7.11, fixing
  RUSTSEC-2026-0387. Its minimum Rust version is 1.88, required by the backend's
  `sha2` 0.11 dependency. Ed25519 uses stable `ed25519-dalek` 3.0 and direct `sha2`
  0.11, sharing one RustCrypto generation with P-256. The unused direct `zeroize` pin is removed.
- The Python SDK requires `cryptography` 50.0.0 or later.

## [1.0.0] (2026-11-10)

### Changed

- `inspect/2` no longer prints credentials. `V1.Credentials` redacts both compacts;
  `V1.ExpectedRequest` redacts `cast_arguments` and a required nonce (`{:required, :redacted}`);
  the `Proof` input of every contract-major redacts `grant_compact`, `cast_arguments` and the
  nonce; every major's `DecodedProof` redacts the nonce; `V1.SigningInput` redacts its segments
  and message. The other fields still render, as `#Module<field: value, …>`. Facts structs keep
  their fixed `#Module<redacted>` form. Deliberately logging a field still logs it.
- `V1.Bounds` no longer enforces its keys: every field defaults to its profile maximum, so
  `%Bounds{}` equals `Bounds.maximum()` and `%Bounds{depth: 8}` tightens one ceiling. A bound added
  in a later minor release defaults to its maximum and leaves existing literals compiling.
  `coerce/1` still rejects widened, zero, negative, non-integer and fixed-width-changing values;
  no maximum changes. The module documents every field with its maximum and unit.
- The request-digest projection enforces its depth, node, container and string budgets while it
  walks `cast_arguments`, on every contract-major (`request_digest/3`, proof production and
  envelope verification all share it). Before, it projected the whole host-supplied tree and only
  then checked bounds, so a two-million-item argument cost a full walk; it now stops at the first
  exceeded budget. The accepted set and the digest bytes are unchanged.
- `Conformance.Corpus`, `Conformance.Runner` and `Conformance.Report` are now internal
  (`@moduledoc false`) and outside the stable surface; `Conformance.Cli.run/1` and the
  `bounded_authority_conformance` escript are the supported way to run a corpus. The CLI now exits
  0 only when the executed cases are exactly the certified census: unique case ids, the same id set
  and count as the index, each case executed from the file that declares it. Before, a run that
  dropped a case (or dropped one and repeated another) still reported agreement. The report's
  members (`format`, `agreement`, `exit_status`, `total`, `agreed`, `disagreed`,
  `index_sha256_base64url`), the flags and the exit statuses are a stable CLI contract, documented
  on `Conformance.Cli`.
- The conformance CLI verifies the three sibling-profile corpora (local-loopback HTTP, role
  attestation, content assertion), recognized from their index like the other six, so every
  packaged corpus runs from an installed package.
- The conformance CLI reads `index.json` and then only the files it names, never following a
  symbolic link: it refuses a link or other non-regular entry inside the corpus directory, a file
  the index does not name, an unsafe index path, a file over 1 MiB and a directory over 4,096
  entries. `--help`/`-h` and `--version` print to standard output and exit 0 (`--help` used to
  exit 2). Usage errors go to standard error. Every failure writes one value-free line to standard
  error naming its class, and the report ends with a newline.
- Package versions ("package 1.x") and contract-majors ("contract-major N") are separate numbers.
  [Governance](documentation/topics/project/governance.md#package-versions) states which change
  raises which part of the package version.
- The specifications link every RFC citation and state which errata each revision carries.

### Documentation

- Every public input, decoded and facts struct has a `@typedoc` and a "Fields" section giving each
  field's meaning, unit, limit (the `Bounds` key that caps it) and normalization, and every
  `V1`, `V2`, `V3` and local-loopback façade function has a `@spec`. No behavior change.
- `V1.Jwk.thumbprint_raw/2`, `V1.Jwk.public_key_thumbprint_raw/2`, `V3.EcJwk.thumbprint_raw/2` and
  `V3.EcJwk.public_key_thumbprint_raw/2` are now documented public API (they were `@doc false`
  although the quickstart uses them), with executable examples. `V1.Jwk.thumbprint_digest_unchecked/1`
  stays undocumented and outside the stable surface.
- New guides: Choosing a profile, Recipes, Evidence, Troubleshooting, API stability, Other languages,
  Glossary, FAQ, and a cheatsheet. The threat model covers ES256 and the sibling profiles.
- Two new Livebooks: service integration, and chains and archives.

### Fixed

- Erratum 6, a soundness repair (selector float zero). Grant decode on every contract-major now
  rejects an `equals` value or `one_of` member that contains a float-tagged zero at any depth,
  whatever its sign or spelling (`0.0`, `-0.0`, `-0e0`, an underflowing `1e-400`). Before, the
  reference compared floats with `===`, so `0.0` and `-0.0` were different selector values here
  while the Python, Go, Rust and TypeScript verifiers treated them as equal: the same
  issuer-signed grant verified in one and failed in another. No conforming producer emits such a
  value (RFC 8785 writes a float zero as `0`, which decodes integer-tagged); verifiers accept the
  non-JCS bytes that carry one. Range bounds are unchanged and compare numerically.
  `grant_signing_input` on every major now refuses a float-tagged integral selector value
  (`0.0`, `10.0`), which it used to sign as an integer. The new corpus
  `bap-selector-float-zero/1` has 161 cases (index SHA-256
  `97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003`). Every existing corpus index and
  verdict is unchanged.
- The Python, Go, and Rust SDKs implement erratum 6 and run its corpus.
- The Python, Go, and Rust SDKs implement erratum 3: every assembler and anchored-export encoder
  refuses a non-canonical signature. No verification verdict changes.

## [0.9.1] (2026-10-31)

Documentation only. Installation examples, the Livebook, and the security guidance refer to this
release. The runtime, public API, wire formats, and verdicts are unchanged.

## [0.9.0] (2026-10-29)

Signature producers refuse signatures that no conforming signer emits (erratum 3). Verification
verdicts are unchanged.

### Added

- `BoundedAuthorityProtocol.Es256`, the ES256 rules as a public module: `canonical_signature?/1`,
  `acceptable_public_key?/1`, `verify_strict/3`, `normalize_low_s/1`, and `der_to_raw/1`.
- The producer-canonicality corpus `bap-producer-canonicality/1` (75 cases; index SHA-256
  `99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`). The verifier CLI runs it.
- Requirement ids `REQ1-SIGNING-ed25519-producer-canonical`,
  `REQ2-SIGNING-ed25519-producer-canonical`, and `REQ3-SIGNING-producer-canonical`.
- Livebook sections for strict Ed25519 verification and for contract-major 3 (ES256).

### Changed

- Compact assembly and anchored-export encoding return `{:error, :invalid}` for a non-canonical
  signature and never rewrite accepted signature bytes. Contract-major 3 refuses `r` or `s` equal
  to zero or at least `n`, and high-S. The Ed25519 profiles refuse `S >= L` and an `R` that is
  non-canonical or of small order. Normalize an ES256 signature to low-S before assembly
  (`spec/bap-v3.md` section 3.2).

### Fixed

- Erratum 4, editorial: `spec/bap-v1.md` section 14.1 counts the mixed-order encodings of one key
  correctly.
- Erratum 5, editorial: section anchors and cross-references in the contract-major specifications
  resolve on HexDocs and GitHub.

## [0.8.0] (2026-10-13)

Strict Ed25519 verification (erratum 2). Upgrade from every earlier release. See
[GHSA-jwvm-w9r9-qqf8](https://github.com/baselabs/bounded_authority_protocol/security/advisories/GHSA-jwvm-w9r9-qqf8)
for affected versions and details.

### Security

- Ed25519 verification accepted signatures under small-order and non-canonical public-key and
  point encodings, which can verify without any private key. Every Ed25519 surface now requires
  canonical point encodings, rejects small-order keys and `R` values, requires a scalar below the
  group order, and applies the cofactorless equation. This covers grants, holder proofs, boundary
  anchors, key transitions, anchored exports, local-loopback proofs, role attestations, and
  content assertions under contract-majors 1 and 2. Contract-major 3 (ES256) is unaffected.

### Added

- `BoundedAuthorityProtocol.Ed25519` with `verify_strict/3`, `acceptable_public_key?/1`, and
  `torsion_free?/1`. Hosts must call `torsion_free?/1` at key enrollment, at trust install, and
  before any deny-list or revocation comparison (`REQ1-HOST-ed25519-torsion-free`).
- The strict-Ed25519 corpus `bap-strict-ed25519/1` (2,410 cases in 14 families; index SHA-256
  `732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9`). It includes the 12 published
  "Taming the many EdDSAs" vectors, attributed in `NOTICE`. The verifier CLI runs it.
- A soundness-repair change class in the governance policy.

### Changed

- Producers and key functions refuse a public key that has the wrong width, is non-canonical, has
  small order, or is off the curve with `{:error, :invalid}`. This covers proof, boundary-anchor,
  key-transition, and role-attestation signing input, `V1.Jwk.encode_public/2`,
  `V1.Jwk.decode_public/2`, and the JWK thumbprint functions. RFC 8032 keys are unaffected.
- `spec/bap-v1.md` and `spec/bap-v2.md` move to revision 2.

## [0.7.0] (2026-09-28)

### Added

- The `bap-content-assertion/1` profile (`BoundedAuthorityProtocol.ContentAssertion.V1`): a signed
  assertion over exact content and context, with bounded content hashing and pairwise successor
  checks. See `spec/bap-content-assertion-v1.md`. The Python, Rust, Go, and TypeScript verifiers
  implement it.
- The content-assertion corpus, revision 1 (131 assertion, 9 content-digest, and 14 successor
  cases; index SHA-256 `14b7436ccf7cc91fece52a1578c3760df6720a93494d147ee5ab523e2ce21876`).
- A `content_bytes` bound of 65,536 bytes, which callers can tighten.
- A content-assertion section in the Livebook walkthrough.

### Changed

- `%BoundedAuthorityProtocol.V1.Bounds{}` enforces the `content_bytes` key. Code that builds the
  struct literally must add it. `Bounds.new/1`, `Bounds.maximum/0`, and override maps are
  unaffected.
- `V1.SigningInput` admits the `:content_assertion` kind.

## [0.6.2] (2026-09-24)

### Fixed

- The role-attestation codec compiles to the same Erlang calls on every supported Elixir version.
  Verdicts, wire formats, and the public API are unchanged.

### Documentation

- The guides name the TypeScript verifier's own repository and npm scope,
  `@bounded-authority-protocol/verifier`, and state the corpora each SDK runs.

## [0.6.1] (2026-09-23)

### Fixed

- Role-attestation signing input applies the same caller-tightened limits as assembly, decoding,
  and verification. The Python, Rust, and Go SDKs also enforce the `anchor_bytes` bound.
- Python rejects ambiguous member names, identifiers with a trailing newline, invalid URI
  literals, malformed Unicode, and unknown bounds through the closed error result. Go and Rust
  align role-attestation URI validation with the profile's StringOrURI rules.
- Elixir returns `{:error, :invalid}` instead of raising `KeyError` for incomplete attestation,
  signing-input, expected-context, and attestor-key structs.
- The Python, Rust, and Go SDKs check segment limits before base64 decoding.

## [0.6.0] (2026-09-23)

### Added

- The `bap-role-attestation/1` profile (`BoundedAuthorityProtocol.RoleAttestation.V1`): a
  standalone compact JWS with protected `typ: "ba+role-attestation"` that binds a subject key to
  `issuer` or `holder` for a bounded window. See `spec/bap-role-attestation-v1.md`. The Python,
  Rust, and Go SDKs implement it.
- The role-attestation corpus, revision 1 (40 cases).

### Fixed

- `V1` and `V2` `decode_grant/2`, `decode_proof/2`, and the verify functions return
  `{:error, :invalid}` instead of a bare `false` when a signature segment has the wrong width.
- The Python and Go SDKs bound the attestor window endpoints in `verify_attestation`, as the
  Elixir reference does.

## [0.5.1] (2026-09-22)

Documentation only. The package and HexDocs carry the specifications, guides, and reference pages
for integrators and implementers.

## [0.5.0] (2026-09-22)

### Added

- Contract-major 3, suite `BAP3-ES256-SHA256` (`BoundedAuthorityProtocol.V3`): ECDSA over P-256
  with SHA-256, raw `r || s` signatures with required low-S, EC JWK holder keys with RFC 7638
  thumbprints, 65-byte uncompressed SEC1 raw keys, `BAP3-*` domain separators, payload `v: 3`, and
  the five selector kinds of contract-major 2. Each major rejects the bytes of the others. See
  `spec/bap-v3.md`.
- The contract-major 3 corpus (292 cases across 28 surfaces, revision 1).
- Contract-major 3 namespaces in the Python, Rust, and Go SDKs.

## [0.4.2] (2026-09-20)

Documentation and repository maintenance. The runtime, public API, wire formats, and verdicts are
unchanged.

## [0.4.1] (2026-09-17)

### Documentation

- The privacy considerations state that facts carry unkeyed digests, so a request digest over a
  small argument space can be confirmed by hashing candidates.
- The residual risks state that the evaluation time and the cast arguments belong to the expected
  context. Taking either from the presenter reopens time and request substitution.
- `spec/bap-v2.md` advises issuers to pair a range selector with an `equals` selector on its unit
  member, and to keep bounded values in object members, because paths never index arrays.

## [0.4.0] (2026-09-14)

### Added

- Contract-major 2, suite `BAP2-Ed25519-SHA256` (`BoundedAuthorityProtocol.V2`): payload `v: 2`,
  `BAP2-*` domain separators, and the inclusive range selectors `lte` and `gte`, which compare
  same-tag numbers. Contract-major 1 bytes and verdicts are unchanged, each major rejects the
  other's bytes, and contract-major 1 is not deprecated. See `spec/bap-v2.md`.
- The contract-major 2 corpus (268 cases across 28 surfaces, revision 1; index SHA-256
  `6de6289b7f47b0e0a78ea4610e7844a0f1d5247d8eace02ec9cf9841308f13d0`). The verifier CLI runs it.
- Contract-major 2 support in the TypeScript, Python, Rust, and Go verifiers.

### Changed

- The TypeScript verifier moved to
  [its own repository](https://github.com/baselabs/bounded_authority_protocol_typescript) and is
  published to npm as
  [`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier).

## [0.3.0] (2026-08-30)

### Added

- The `bap-application-proof/local-loopback-http/1` profile: a holder proof with protected
  `typ: "ba+loopback-proof"`, a mandatory nonce, and exact `127.0.0.1` or `[::1]` HTTP targets.
  Standard `dpop+jwt` functions and this profile reject each other's bytes. Elixir, TypeScript,
  Python, Rust, and Go implement it.
- The local-loopback corpus (36 URI cases and 8 proof cases, revision 1; index SHA-256
  `10fc4cf05affcddc9e6340ff392c247e25ab038cd938f2557829a7ce63b1a5e4`).
- The guides and the Livebook ship in the package.

### Fixed

- The TypeScript and Python verifiers reject path characters outside RFC 3986. The Go proof
  producer checks the grant compact before hashing it, and the Go assembler validates the complete
  proof payload.

## [0.2.0] (2026-08-26)

Wire bytes, bounds, verdicts, and SDK behavior are unchanged.

### Added

- `spec/bap-v1.md`, the complete language-neutral specification of contract-major 1, with
  generated worked examples, security and privacy considerations, IANA considerations, and an
  informative CDDL summary. `docs/protocol-v1.md` is a generated view of it.
- The requirement map, which traces each `REQ1-*` requirement to its conformance cases.
- A formal model of the core exchange in ProVerif.
- A corpus revision number in `revision.json`, and generators that rebuild and check the corpus.
- The Go verifier SDK in `sdks/go`, standard library only.
- The interoperability report, the upgrading guide, the Livebook walkthrough, and deployment
  guides for each SDK.

### Fixed

- The specification and both selector schemas describe the released `all` selector: it accepts
  exactly three member sets and ignores `path`, `value`, and `values`. The Go, TypeScript, Python,
  and Rust verifiers reject every other member combination, as the Elixir reference does.

## [0.1.2] (2026-08-20)

### Changed

- `mix conformance.verify` fails unless the corpus index matches its certified SHA-256, so a
  regenerated smaller corpus cannot pass.

## [0.1.1] (2026-08-20)

### Added

- The package includes the conformance vectors, so a Hex user can check request production against
  them.

## [0.1.0] (2026-08-20)

First public release.

### Added

- Contract-major 1, suite `BAP1-Ed25519-SHA256` (`BoundedAuthorityProtocol.V1`): signed grants with
  `all`, `equals`, and `one_of` selectors, holder proofs in RFC 9449 DPoP form bound to one request,
  request digests, consumption chains, boundary anchors, key transitions, and anchored exports.
- Deterministic signing-input producers and compact assembly. The package never accepts a private
  key.
- Redacted verification facts marked `:not_evaluated`, and the single error `{:error, :invalid}`.
- The contract-major 1 corpus (283 cases across 28 surfaces) and the
  `bounded_authority_conformance` verifier CLI.
- Verifier SDKs for TypeScript, Python, and Rust.
