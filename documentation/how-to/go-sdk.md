# Go verifier SDK: deployment notes

Use these notes to deploy the Go verifier, select the correct module source, and qualify the
resulting build against the packaged corpus.

The Go verifier SDK (`sdks/go/`, module path `github.com/baselabs/bounded_authority_protocol_go`)
is a pure, deterministic implementation of the BAP verification profiles: contract-majors 1, 2,
and 3 plus the local-loopback, role-attestation, and content-assertion sibling profiles. It is a
**verifier**: it returns redacted facts or the single error `ErrInvalid`, never an authorization
decision. The [SDK README](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/go/README.md)
has the quickstart and the full API list.

## Not published yet

The module has no tagged version and the Go module proxy does not serve it, so `go get` fails.
It moves to its own repository when it is first published.
Use the [empty-project, selected-commit install and executed
quickstart](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/go/README.md#install-from-a-checkout). It fetches an exact commit, verifies
the checkout identity, declares the module replacement, and runs the success/refusal example.
Without a published version, that full commit is the deployment identity.

Erratum 3 (producer canonicality) is implemented: `AssembleCompact`,
`EncodeAnchoredExport` (and their `Profile` and `EcdsaProfile` methods),
`AssembleLocalLoopbackHTTPCompact`, `AssembleAttestationCompact`, and
`AssembleContentAssertionCompact` refuse a non-canonical signature. No verification verdict
changes. See the SDK README.

## Runtime posture

- Go 1.25 or later. No third-party dependencies: the standard library's `crypto/ed25519`,
  `crypto/ecdsa`, `crypto/elliptic` (P-256 for contract-major 3), `crypto/sha256`,
  `crypto/subtle`, and `math/big` are the whole cryptographic closure.
- Pure functions only: no clock, network, filesystem, or randomness in the library. Time,
  trusted keys, and expected context are explicit inputs.
- `gofmt` and `go vet` clean. `tools/purity_check.sh` scans every non-test source file for
  forbidden APIs and allowlists its imports; it is a shell check, not a Go test.
- 64-bit platforms only.

## Deployment targets

| Target | Notes |
|---|---|
| Any Go service | Verify at the request boundary and pass the raw compact strings, never pre-decoded values |
| Static binaries and distroless containers | With no dependencies, `CGO_ENABLED=0` builds need no build tags |
| AWS Lambda (`provided.al2023` custom runtime) | Build the `bootstrap` binary statically; cold start is the binary load |

## Local-loopback application profile

Local development listeners select `LocalLoopbackHTTPUriNormalize`,
`LocalLoopbackHTTPProofSigningInput`, `AssembleLocalLoopbackHTTPCompact`,
`DecodeLocalLoopbackHTTPProof`, and `CheckLocalLoopbackHTTPEnvelope` explicitly. Admit only direct
literal `127.0.0.1`/`[::1]` HTTP targets and require the server nonce. Never derive the target from
`Forwarded`/`X-Forwarded-*`, accept `localhost`, or retry standard `dpop+jwt` after rejection.

## Strict Ed25519 verification

Every Ed25519 verification in the SDK applies rule S1 of the contract-major 1 specification (`spec/bap-v1.md` § 14.1)
at its single Ed25519 verification point: canonical point encodings, no small-order key or `R`, a scalar below the
group order, and the cofactorless equation. Key import, JWK encode and decode, and thumbprint functions refuse a key
that fails key acceptance. Call `TorsionFree` at key enrollment, at trust install, and before any deny-list or
revocation comparison. A vendored snapshot of the strict-Ed25519 corpus under
`conformance/priv/conformance/strict-ed25519/` runs in `conformance/strict_test.go` with its index SHA-256 pinned.

## Supply chain

No third-party modules: `go list -m all` prints only this module, and `tools/license_check.sh`
fails if any other module appears. The conformance runners and the permissiveness battery run
under `go test` and add nothing to a consumer's build.

## Verification is not authority

A successful verification proves byte-level properties against the inputs the caller supplied.
Trust selection, replay reservation, and revocation belong to your service or a stateful
authority runtime; the specification's verification-contract section states the boundary in
normative terms.

The ten standalone corpora at `conformance/priv/conformance/` run from a copied SDK root
and its unpacked package. Source-checkout tests also verify ES256 content assertions and
action approval against the pinned profile indexes. Holder custody is verified by the
Elixir package. See the [verdict digest contract](../topics/implementers/corpus-verdict-digests.md).

## Migration

Follow the [before/after source-snapshot migration](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/go/README.md#migration-from-earlier-source-snapshots)
before adopting a newer commit. There is no published earlier SDK major to migrate from.
