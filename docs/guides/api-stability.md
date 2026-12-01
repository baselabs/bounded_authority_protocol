# API stability and versioning

This page lists exactly what the Hex package promises across a release line, and what it does
not. The repository's test suite checks the module lists below against the architecture gate
that pins the package's public exports and struct fields, so the page and the code cannot drift
apart.

## Two version numbers

- **Package versions** (`0.9.1`, `1.0.0`, `2.0.0`) are Hex releases of this library, following
  [Semantic Versioning](https://semver.org). "Package 2.x" means every release from 2.0.0 before
  3.0.0.
- **Contract-majors** (1, 2, 3) are closed wire profiles, each with its own namespace
  (`BoundedAuthorityProtocol.V1`, `V2`, `V3`), suite (`BAP1-Ed25519-SHA256`,
  `BAP2-Ed25519-SHA256`, `BAP3-ES256-SHA256`), specification, and corpus.

The numbers are independent. One package release carries several contract-majors, a new
contract-major arrives in a package minor release, and a package major release changes no wire
profile.

## What a release may change

From package 1.0.0 ([governance § Package versions](../governance.md#package-versions) is the
normative text):

| Release | May contain |
|---|---|
| Patch (1.0.x) | An editorial erratum, or a fix that changes no documented behavior or verdict. |
| Minor (1.x.0) | A new contract-major or sibling profile; a new public function, optional argument, or struct field with a default; a soundness repair that meets every governance condition; a raised Elixir or Erlang/OTP floor, announced in the changelog. |
| Major (2.0.0) | A package-major API revision, removing a namespace, or changing a struct field, a function arity, a return shape, an enforced key, or a documented error. |

A soundness repair is the one way a verdict changes inside a contract-major: it changes verdicts
only from accept to reject, only on inputs no conforming producer emits, and it is recorded in
the [errata registry](../errata.md). Use the major-bounded requirement `~> 2.0`, which admits
every 2.x release at or above 2.0.0, and run the packaged corpora after each upgrade
([Recipes](recipes.md#run-every-packaged-corpus)).

Within a contract-major, the accepted bytes and verdicts never change except through such a
repair. The contract-major and sibling-profile producers, decoders, and credential/evidence
verifiers return `{:ok, value}` or `{:error, :invalid}`. Action approval verification returns
verified facts or an ordered local diagnostic. Each suite's
`verify_successor/4` verifies both compacts before comparing lineage and returns a pair of
verified facts in `{:ok, %Succession{}}` or `{:error, :invalid}`. Facts retain their not-evaluated markers. Public crypto
predicates, including `BoundedAuthorityProtocol.Ed25519.verify_strict/3` and
`BoundedAuthorityProtocol.Es256.verify_strict/3`, return booleans instead.

## Stable surface

Within package 2.x, these modules keep their public functions (name, arity, argument and return
shapes), their struct fields, and their documented errors. New functions and new defaulted
fields may be added.

Contract-major 1 facade and structs:

- `BoundedAuthorityProtocol.V1`
- `BoundedAuthorityProtocol.V1.AnchorFacts`
- `BoundedAuthorityProtocol.V1.AnchoredExportFacts`
- `BoundedAuthorityProtocol.V1.AnchoredExportInput`
- `BoundedAuthorityProtocol.V1.ArchivedObject`
- `BoundedAuthorityProtocol.V1.BoundaryAnchor`
- `BoundedAuthorityProtocol.V1.ChainFacts`
- `BoundedAuthorityProtocol.V1.ChainInput`
- `BoundedAuthorityProtocol.V1.ConsumptionEntry`
- `BoundedAuthorityProtocol.V1.Credentials`
- `BoundedAuthorityProtocol.V1.DecodedGrant`
- `BoundedAuthorityProtocol.V1.DecodedProof`
- `BoundedAuthorityProtocol.V1.EncodedAnchoredExport`
- `BoundedAuthorityProtocol.V1.EncodedConsumptionEntry`
- `BoundedAuthorityProtocol.V1.EnvelopeFacts`
- `BoundedAuthorityProtocol.V1.ExpectedAnchor`
- `BoundedAuthorityProtocol.V1.ExpectedAnchoredExport`
- `BoundedAuthorityProtocol.V1.ExpectedChain`
- `BoundedAuthorityProtocol.V1.ExpectedExport`
- `BoundedAuthorityProtocol.V1.ExpectedGrant`
- `BoundedAuthorityProtocol.V1.ExpectedKeyTransition`
- `BoundedAuthorityProtocol.V1.ExpectedRequest`
- `BoundedAuthorityProtocol.V1.Grant`
- `BoundedAuthorityProtocol.V1.GrantFacts`
- `BoundedAuthorityProtocol.V1.HistoricalKeyChain`
- `BoundedAuthorityProtocol.V1.HistoricalPublicKey`
- `BoundedAuthorityProtocol.V1.KeyLocator`
- `BoundedAuthorityProtocol.V1.KeyTransition`
- `BoundedAuthorityProtocol.V1.KeyTransitionFacts`
- `BoundedAuthorityProtocol.V1.Operation`
- `BoundedAuthorityProtocol.V1.Proof`
- `BoundedAuthorityProtocol.V1.Selector`
- `BoundedAuthorityProtocol.V1.SigningInput`
- `BoundedAuthorityProtocol.V1.TrustedIssuer`

Shared building blocks:

- `BoundedAuthorityProtocol.V1.Base64Url`
- `BoundedAuthorityProtocol.V1.Bounds`
- `BoundedAuthorityProtocol.V1.Jcs`
- `BoundedAuthorityProtocol.V1.Json`
- `BoundedAuthorityProtocol.V1.Jwk`
- `BoundedAuthorityProtocol.V1.Uri`

`BoundedAuthorityProtocol.V1.Json.from_term/2` is an additive Elixir API on this shared stable
surface, with a default limits argument and the same tagged return algebra as `decode/2`.
It serves every contract-major without changing a wire profile or corpus. It preserves numeric
tags, sorts converted object names, and returns only `{:ok, value}` or `{:error, :invalid}`.

Contract-major 2 facade and structs:

- `BoundedAuthorityProtocol.V2`
- `BoundedAuthorityProtocol.V2.AnchorFacts`
- `BoundedAuthorityProtocol.V2.AnchoredExportFacts`
- `BoundedAuthorityProtocol.V2.ChainFacts`
- `BoundedAuthorityProtocol.V2.DecodedGrant`
- `BoundedAuthorityProtocol.V2.DecodedProof`
- `BoundedAuthorityProtocol.V2.EnvelopeFacts`
- `BoundedAuthorityProtocol.V2.Grant`
- `BoundedAuthorityProtocol.V2.GrantFacts`
- `BoundedAuthorityProtocol.V2.KeyTransitionFacts`
- `BoundedAuthorityProtocol.V2.Operation`
- `BoundedAuthorityProtocol.V2.Proof`
- `BoundedAuthorityProtocol.V2.Selector`

Contract-major 3 facade and structs:

- `BoundedAuthorityProtocol.V3`
- `BoundedAuthorityProtocol.V3.AnchorFacts`
- `BoundedAuthorityProtocol.V3.AnchoredExportFacts`
- `BoundedAuthorityProtocol.V3.ChainFacts`
- `BoundedAuthorityProtocol.V3.DecodedGrant`
- `BoundedAuthorityProtocol.V3.DecodedProof`
- `BoundedAuthorityProtocol.V3.EcJwk`
- `BoundedAuthorityProtocol.V3.EnvelopeFacts`
- `BoundedAuthorityProtocol.V3.Grant`
- `BoundedAuthorityProtocol.V3.GrantFacts`
- `BoundedAuthorityProtocol.V3.KeyTransitionFacts`
- `BoundedAuthorityProtocol.V3.Operation`
- `BoundedAuthorityProtocol.V3.Proof`
- `BoundedAuthorityProtocol.V3.Selector`

Signature suites:

- `BoundedAuthorityProtocol.Ed25519`
- `BoundedAuthorityProtocol.Es256`

Sibling profiles:

- `BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1`
- `BoundedAuthorityProtocol.RoleAttestation.V1`
- `BoundedAuthorityProtocol.RoleAttestation.V1.AttestationFacts`
- `BoundedAuthorityProtocol.RoleAttestation.V1.DecodedAttestation`
- `BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation`
- `BoundedAuthorityProtocol.RoleAttestation.V1.RoleAttestation`
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1`
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1.AttestationFacts`
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1.DecodedAttestation`
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1.ExpectedAttestation`
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1.HolderCustodyAttestation`
- `BoundedAuthorityProtocol.ContentAssertion.V1`
- `BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts`
- `BoundedAuthorityProtocol.ContentAssertion.V1.DecodedContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.V1.Succession`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertionFacts`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.DecodedContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion`
- `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession`
- `BoundedAuthorityProtocol.ActionApproval.V1`
- `BoundedAuthorityProtocol.ActionApproval.V1.Record`
- `BoundedAuthorityProtocol.ActionApproval.V1.VerifiedApprovalFacts`

Conformance:

- `BoundedAuthorityProtocol.Conformance.Cli`: `run/1` and the `bounded_authority_conformance`
  command. Its flags (`--corpus DIR`, required; `--report PATH`; `--help`; `--version`), its exit statuses
  (`0` complete agreement, `1` any disagreement, integrity, completeness, or I/O failure, `2` a
  usage error), and its report's JSON fields (`format`, `agreement`, `exit_status`, `total`,
  `agreed`, `disagreed`, `index_sha256_base64url`) are part of the contract.

Package 1.5.0 added [ES256 content assertions](../../spec/bap-content-assertion-es256-v1.md),
[action approval](../../spec/bap-action-approval-v1.md), and
[holder custody attestations](../../spec/bap-holder-custody-attestation-v1.md) to this stable surface.
The CLI reports for those profiles and the authenticated-operations corpus use [distinct format identifiers](../design/corpus-verdict-digests.md)
and include `profile`, `elixir_verdict_sha256`, and `sdk_owned`. Their `total` counts only
Elixir-run cases.
Use `BoundedAuthorityProtocol.ActionApproval.V1.encode_record/4` to author exact
bytes. The fourth argument explicitly enables resource sorting and deduplication.
Use `BoundedAuthorityProtocol.ActionApproval.V1.verify_eddsa/3` or
`BoundedAuthorityProtocol.ActionApproval.V1.verify_es256/3` with the independently
configured suite, expected operation, clock and snapshot. Successful facts carry
`trust: :not_evaluated`. Keep detailed failure codes local and use the same
`invalid` result for every presenter-facing failure.

## Not covered

These are public only because Elixir has no private modules, are hidden from these docs, and may
change in any release:

- `BoundedAuthorityProtocol.V1.Runtime`, `BoundedAuthorityProtocol.V2.Runtime`,
  `BoundedAuthorityProtocol.V3.Runtime`, and every other `Runtime` module;
- `BoundedAuthorityProtocol.DiagnosticRendering`, the internal diagnostic formatter;
- `BoundedAuthorityProtocol.Conformance.Corpus`, `BoundedAuthorityProtocol.Conformance.Runner`,
  `BoundedAuthorityProtocol.Conformance.Report`, and
  `BoundedAuthorityProtocol.Conformance.ProfileRunner`, the CLI's internals;
- `BoundedAuthorityProtocol.Conformance.Cli.Main`, the escript entry point;
- `BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec`, the internal codec;
- `BoundedAuthorityProtocol.V1.Jwk.thumbprint_digest_unchecked/1`;
- `BoundedAuthorityProtocol.V1.Json.decode_approval_record/3`,
  `BoundedAuthorityProtocol.V1.Jcs.encode_approval_record/4`, and
  `BoundedAuthorityProtocol.V1.Jcs.escaped_string_bytes/2`;
- the signature gate helpers `BoundedAuthorityProtocol.Ed25519.signature_gate?/1` and
  `BoundedAuthorityProtocol.Ed25519.strict_gate?/2`;
- the selector helpers that verification and the producers share, in each of `BoundedAuthorityProtocol.V1.Selector`, `BoundedAuthorityProtocol.V2.Selector`, and `BoundedAuthorityProtocol.V3.Selector`:
  - `BoundedAuthorityProtocol.V1.Selector.float_zero_free?/1`, `BoundedAuthorityProtocol.V1.Selector.integral_float_free?/1`,
    `BoundedAuthorityProtocol.V1.Selector.semantic_equal?/2`;
  - `BoundedAuthorityProtocol.V2.Selector.float_zero_free?/1`, `BoundedAuthorityProtocol.V2.Selector.integral_float_free?/1`,
    `BoundedAuthorityProtocol.V2.Selector.semantic_equal?/2`;
  - `BoundedAuthorityProtocol.V3.Selector.float_zero_free?/1`, `BoundedAuthorityProtocol.V3.Selector.integral_float_free?/1`,
    `BoundedAuthorityProtocol.V3.Selector.semantic_equal?/2`;
- every function or module marked `@doc false` or `@moduledoc false`.

Decoded diagnostics and fully redacted facts follow the
[diagnostic rendering contract](../../spec/diagnostic-rendering.md), including fixed limits and
nonce redaction on every supported Elixir version, when rendered through the `Inspect`
protocol. `inspect(value, structs: false)` bypasses that protocol and prints raw fields;
never use it to log decoded proofs, facts, or other redacted values. Other `inspect/2` output may change while
preserving redaction. The order of keys in maps you did not build and the wording of any message
the CLI writes to standard error are also not covered.

## What never changes

Whatever the package version:

- contract-major and sibling-profile producers, decoders, and credential/evidence verifiers
  return `{:ok, value}` or exactly `{:error, :invalid}`. Crypto predicates return `false` for
  invalid inputs, while the ES256
  conversion and normalization helpers use the success/error tuple convention;
- the facts are redacted and never authorize (`authorization: :not_evaluated`,
  `trust: :not_evaluated`);
- the package performs no I/O, reads no clock, and has no private-key access or custody. Trusted
  public keys and time are explicit inputs. The conformance CLI's documented file reads are
  outside that pure boundary.

## Result families

| Family | Success | Refusal | Boundary |
|---|---|---|---|
| Contract-major producers, assembly, decoders, credential and evidence verifiers | `{:ok, value}` | `{:error, :invalid}` | contract-major 1, contract-major 2, contract-major 3 |
| Sibling-profile producers, assembly, decoders and verifiers | `{:ok, value}` | `{:error, :invalid}` | Local loopback, role and holder custody attestations, content assertions |
| Content digests and assertion digests | `{:ok, digest}` | `{:error, :invalid}` | No content interpretation or trust selection |
| Content assertion `verify_successor/4` in both suites | `{:ok, %Succession{}}` | `{:error, :invalid}` | Independent compact verification and pairwise lineage |
| `Selector.match_all/3` in contract-majors 1, 2, and 3 | `:ok` | `{:error, :invalid}` | Tagged arguments match the selected operation's selectors |
| `Ed25519.verify_strict/3`, `acceptable_public_key?/1`, `torsion_free?/1` | `true` | `false` | Signature/key predicates |
| `Es256.verify_strict/3`, `acceptable_public_key?/1`, `canonical_signature?/1` | `true` | `false` | Signature/key predicates |
| `Es256.der_to_raw/1`, `normalize_low_s/1` | `{:ok, raw_signature}` | `{:error, :invalid}` | Conversion/normalization, no trust |
| JSON, JCS, base64url, URI and JWK primitives; bounds construction/coercion | `{:ok, value}` | `{:error, :invalid}` | Bounded protocol data |
| `Bounds.maximum/0` | bounds struct | none | Immutable profile maxima |
| `Conformance.Cli.run/1` | `0` | `1` or `2` | Offline CLI; see [errors](errors.md) |

The public function doctests execute these shapes; a currency test binds this matrix and the
entry-page descriptions to every visible function's actual specification and executed examples.
