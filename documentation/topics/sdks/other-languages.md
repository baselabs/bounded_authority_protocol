# Other languages

Use this page to choose a verifier for a non-Elixir application and find its deployment guide.

The protocol is defined by its specifications and certified corpora, not by this package's
code, so a verifier in any language can conform. Four verifiers besides this Elixir package cover
contract-majors 1, 2 and 3 and the local loopback, role attestation and content assertion profiles.
The Python, Rust and Go verifiers also cover the profiles in this table:

| Profile | Python | Rust | Go |
|---|---|---|---|
| Detached artifact, tool call and query projection | Yes | Yes | Yes |
| Consumption record | Yes | Yes | Yes |
| Permission answer and session bounds | Yes | Yes | Yes |
| Delegation, offline grant and offline chain | Yes | Yes | Yes |
| Budget assertion and budget window | Yes | Yes | Yes |
| Signed response | Yes | Yes | Yes |
| Approval document (revisions 1 and 2), effect statement | Yes | Yes | Yes |
| Evidence archive, holder admission and host projection | No | No | No |

Elixir and the TypeScript verifier provide the last row. The TypeScript namespaces are
`evidenceArchive`, `holderAdmission`, and `hostProjection`.

[ES256 role attestations](../../../spec/bap-role-attestation-es256-v1.md) use a separate API and
conformance corpus. The Elixir namespace is `BoundedAuthorityProtocol.RoleAttestation.ES256.V1`.
The TypeScript verifier exports `roleAttestationEs256` from release 3.3.0.
The Python and Rust module is `role_attestation_es256`, and the Go type is `RoleAttestationES256`.

A [sandboxed WebAssembly module](../../how-to/sandboxed-verifier.md) runs the Rust verifier in a host
that has no native SDK.

Each SDK recomputes every applicable verdict in its certified snapshots and asserts the index
digests at load. The [interoperability results](../implementers/interoperability-report.md) records
which runners cover each corpus.

Like this package, each is a pure verification library: no I/O, clock, randomness, or network,
and no authorization decision. Verification returns facts or one value-free rejection. Facts
exclude raw credentials and secrets; that is distinct from field-redacted display. Decoded
diagnostics and redacted facts use the exact
[diagnostic rendering contract](../../../spec/diagnostic-rendering.md).

| Language | Package | Status | Runtime | Notes |
|---|---|---|---|---|
| TypeScript | [`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier) | Published on npm | Node.js 22 or later, browsers, Deno, Bun, workers | [Repository](https://github.com/baselabs/bounded_authority_protocol_typescript) and [deployment notes](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/typescript-sdk.md) |
| Python | `bounded-authority-protocol-verifier` | Not yet published; install from a pinned commit | Python 3.11 or later, `cryptography` | [README](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/python/README.md) and [deployment notes](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/python-sdk.md) |
| Rust | `bounded-authority-protocol` | Not yet published; use a path or Git dependency | Rust 1.88 or later | [README](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/rust/README.md) and [deployment notes](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/rust-sdk.md) |
| Go | `github.com/baselabs/bounded_authority_protocol_go` | Not yet published; use a `replace` to a checkout | Go 1.25 or later, standard library only | [README](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/go/README.md) and [deployment notes](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/go-sdk.md) |

The Python, Rust, and Go verifiers live under
[`sdks/`](https://github.com/baselabs/bounded_authority_protocol/tree/main/sdks) in this
package's repository. The commit you install from is the identity of what you deployed. A package with one of the planned names on a public registry is not this project's
until that SDK's README says it is published.

Each of the three bundles the corpora it runs, so you can check a copied SDK on its own. The
[SDK overview](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/README.md#conformance) and
the [verdict digest contract](../implementers/corpus-verdict-digests.md) explain how a run is checked. These test
inputs add no I/O to the libraries.

## Signing in other languages

The verifiers never sign. For holder-side signing:

- Elixir:
  [`bounded_authority_report_adapter`](https://hex.pm/packages/bounded_authority_report_adapter)
  signs grants, holder proofs, anchors, key transitions, and content assertions through a key handle
  you supply. Check [signer compatibility](../reference/compatibility.md#optional-signer)
  before selecting the release line.
- TypeScript:
  [`@bounded-authority-protocol/signer`](https://www.npmjs.com/package/@bounded-authority-protocol/signer)
  ([repository](https://github.com/baselabs/bounded_authority_signer_typescript)) signs grants,
  proofs, anchors, and key transitions on all three contract-majors through a key handle that
  reaches your KMS, HSM, WebCrypto key, or test key.

## Mixing languages

A deployment can verify with one language and sign with another, or run two verifiers side by
side. Conforming implementations return the same verdict for the same bytes and the same
expectations; that is what the shared corpora certify. When a verdict differs, it is a defect in
one implementation or in the specification: report it as the
[security policy](https://github.com/baselabs/bounded_authority_protocol/blob/main/SECURITY.md)
describes, because a disagreement between conforming verifiers is a soundness failure.

To build a verifier in a new language, start with the [implementer's guide](../implementers/implementers-guide.md).
