# Bounded Authority Protocol™ verifier for Go

A pure, deterministic Go implementation of the Bounded Authority Protocol (BAP) verification
profiles: contract-majors 1 and 2 (Ed25519) and 3 (ES256), the local-loopback HTTP proof
profile, the Ed25519 and ES256 role-attestation and content-assertion profiles, and the action
approval profile.

It checks the exact bytes of a grant, a holder proof, or an evidence object against public keys
and expected context that you supply. The host owns trust, replay reservations, revocation state,
and execution.
Facts exclude raw credentials and secrets; the logging notes below describe their display limitations.

Already-trusted public keys, expected context, and time are explicit inputs. The SDK has no
private-key access or custody and reads no clock.

Its behavior is defined by the specifications ([v1](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v1.md),
[v2](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v2.md), [v3](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v3.md), and the sibling profiles under
[`spec/`](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/)) and the certified conformance corpora.

## Status

**Not published.** There is no tagged module version and the Go module proxy does not serve
this module, so `go get github.com/baselabs/bounded_authority_protocol_go` fails. Use it from a
checkout of this repository.

- Go **1.25** or later (`go.mod`). The suite runs on exactly Go **1.25.0**, the declared floor.
  Build with a current patch release to get standard-library security fixes.
- **No third-party dependencies**: only the standard library (`crypto/ed25519`, `crypto/ecdsa`,
  `crypto/elliptic`, `crypto/sha256`, `crypto/subtle`, `math/big`, and pure parsing and
  formatting packages). `tools/license_check.sh` asserts the module graph stays empty.
- **64-bit platforms only**: the bounds hold 9,007,199,254,740,991 in an `int`.
- **Producer canonicality (erratum 3).** Compact assembly and anchored-export encoding for every profile refuse a signature no
  conforming signer emits under spec/bap-v1.md §16 and spec/bap-v3.md §3.2. The certified
  `bap-producer-canonicality/1` corpus (75 cases) runs with this SDK's conformance suite.
- **Selector float zero (erratum 6).** Grant decode for contract-majors 1, 2,
  and 3 rejects an `equals` value or `one_of` member holding a float-tagged zero at any depth
  (any sign or spelling; range bounds and inert `all` members are unchanged), and the grant
  signing-input producer refuses any float-tagged integral selector value, range bounds
  included. The certified `bap-selector-float-zero/1` corpus (161 cases) runs with this SDK's
  conformance suite.

## Install from a checkout

From an empty directory, fetch this selected commit and declare a local module replacement.
The full source commit is the identity of this unpublished SDK.

<!-- sdk-install:go -->

```bash
git init upstream
git -C upstream remote add origin https://github.com/baselabs/bounded_authority_protocol.git
git -C upstream fetch --depth 1 origin c8b3bab8e4caf0b7f93e6f240570673534c331e2
git -C upstream checkout --detach FETCH_HEAD
test "$(git -C upstream rev-parse HEAD)" = "c8b3bab8e4caf0b7f93e6f240570673534c331e2"
go mod init example.com/bap-consumer
go mod edit -require=github.com/baselabs/bounded_authority_protocol_go@v0.0.0
go mod edit -replace=github.com/baselabs/bounded_authority_protocol_go=./upstream/sdks/go
```

Save the quickstart below as `quickstart_test.go`, then run `go test -v .`.

## Quickstart

This is [`example_test.go`](example_test.go): `go test` runs it and checks its output, and a
test keeps this copy identical to the file.

<!-- sdk-quickstart:go -->

```go
package verifier_test

import (
	"crypto/ed25519"
	"fmt"

	verifier "github.com/baselabs/bounded_authority_protocol_go"
)

// Example issues a grant, signs a holder proof for one request, and verifies both, then shows
// that the same proof fails for other arguments. The keys come from fixed seeds so the output is
// stable; in production the private keys stay with the issuer and the holder, and the verifier
// receives only public keys.
func Example() {
	issuerKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	holderSeed := make([]byte, ed25519.SeedSize)
	holderSeed[0] = 1
	holderKey := ed25519.NewKeyFromSeed(holderSeed)
	issuerPublic := issuerKey.Public().(ed25519.PublicKey)
	holderPublic := holderKey.Public().(ed25519.PublicKey)

	// The bytes to sign: ASCII(base64url(protected) || "." || base64url(payload)).
	message := func(si verifier.SigningInput) []byte {
		return []byte(verifier.Base64urlEncode(si.Protected) + "." + verifier.Base64urlEncode(si.Payload))
	}
	mustJSON := func(text string) verifier.Value {
		value, err := verifier.JsonDecode([]byte(text), nil)
		if err != nil {
			panic(err)
		}
		return value
	}

	// The issuer grants one operation, restricted to one argument value.
	holderThumbprint, err := verifier.PublicKeyThumbprintRaw(holderPublic, nil)
	if err != nil {
		panic(err)
	}
	grantInput, err := verifier.GrantSigningInput(verifier.Grant{
		KeyID:            "issuer-1",
		Issuer:           "https://issuer.example",
		GrantID:          "grant-001",
		Audiences:        []string{"https://docs.example"},
		IssuedAt:         1800000000,
		NotBefore:        1800000000,
		ExpiresAt:        1800003600,
		HolderThumbprint: verifier.Base64urlEncode(holderThumbprint[:]),
		Operations: []verifier.OperationDef{{
			Name:      "publish_article",
			Selectors: []verifier.Value{mustJSON(`{"kind":"equals","path":["section"],"value":"science"}`)},
		}},
	}, nil)
	if err != nil {
		panic(err)
	}
	grant, err := verifier.AssembleCompact(grantInput, ed25519.Sign(issuerKey, message(grantInput)), nil)
	if err != nil {
		panic(err)
	}

	// The holder binds one request to the grant.
	arguments := mustJSON(`{"section":"science","title":"Tides"}`)
	proofInput, err := verifier.ProofSigningInput(verifier.Proof{
		ProofID:         "proof-001",
		HolderPublicKey: holderPublic,
		InvocationID:    "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80",
		Operation:       "publish_article",
		Method:          "POST",
		TargetURI:       "https://docs.example/articles",
		IssuedAt:        1800000100,
		GrantCompact:    grant,
		CastArguments:   arguments,
	}, nil)
	if err != nil {
		panic(err)
	}
	proof, err := verifier.AssembleCompact(proofInput, ed25519.Sign(holderKey, message(proofInput)), nil)
	if err != nil {
		panic(err)
	}

	// The service verifies the raw bytes against what it derived from the request.
	expected := verifier.ExpectedRequest{
		TrustedIssuer:  verifier.TrustedIssuer{KeyID: "issuer-1", PublicKey: issuerPublic},
		Issuer:         "https://issuer.example",
		Audience:       "https://docs.example",
		EvaluationTime: 1800000100,
		ClockSkew:      60,
		Method:         "POST",
		TargetURI:      "https://docs.example/articles",
		InvocationID:   "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80",
		Operation:      "publish_article",
		CastArguments:  arguments,
		ProofMaxAge:    300,
		Nonce:          verifier.NonceNotRequired(),
	}
	credentials := verifier.Credentials{Grant: grant, Proof: proof}

	facts, err := verifier.CheckEnvelope(credentials, expected)
	fmt.Println(facts.Operation(), facts.GrantID(), facts.Authorization() == verifier.AuthorizationNotEvaluated, err)

	// The same proof against other arguments fails closed, with no detail.
	expected.CastArguments = mustJSON(`{"section":"sports","title":"Tides"}`)
	_, err = verifier.CheckEnvelope(credentials, expected)
	fmt.Println(err == verifier.ErrInvalid)

	// Output:
	// publish_article grant-001 true <nil>
	// true
}
```

The bytes to sign are always `base64url(protected) + "." + base64url(payload)` of the
`SigningInput` a producer returns. The SDK never sees a private key.

## API

Contract-major 1 functions are package-level. Contract-major 2 and 3 are stateless namespace
types whose methods have the same names and shapes: `verifier.Profile{}` (v2, adds the `lte`
and `gte` range selectors) and `verifier.EcdsaProfile{}` (v3, ES256 with 65-byte uncompressed
SEC1 keys and 64-byte raw `r || s` signatures). Each major rejects the others' bytes.

| Group | Functions |
|---|---|
| Producers | `GrantSigningInput`, `ProofSigningInput`, `BoundaryAnchorSigningInput`, `KeyTransitionSigningInput`, `AssembleCompact`, `EncodeConsumptionEntry`, `EncodeAnchoredExport`, `RequestDigest` |
| Decoders (no signature check) | `DecodeGrant`, `DecodeProof`, `UntrustedKeyLocator` |
| Verifiers | `VerifyGrant`, `CheckEnvelope`, `CheckChain`, `VerifyHistoricalAnchor`, `VerifyKeyTransition`, `VerifyAnchoredExport` |
| Local-loopback HTTP proofs | `LocalLoopbackHTTPUriNormalize`, `LocalLoopbackHTTPProofSigningInput`, `AssembleLocalLoopbackHTTPCompact`, `DecodeLocalLoopbackHTTPProof`, `CheckLocalLoopbackHTTPEnvelope` |
| Role attestations | `AttestationSigningInput`, `AssembleAttestationCompact`, `DecodeAttestation`, `VerifyAttestation` |
| ES256 role attestations | `RoleAttestationES256` with `AttestationSigningInput`, `AssembleCompact`, `DecodeAttestation`, `VerifyAttestation` |
| Content assertions | `AssertionSigningInput`, `AssembleContentAssertionCompact`, `DecodeContentAssertion`, `VerifyContentAssertion`, `ContentDigest`, `AssertionDigest`, `VerifyContentAssertionSuccessor` |
| ES256 content assertions | `ContentAssertionES256` with `AssertionSigningInput`, `AssembleCompact`, `DecodeAssertion`, `VerifyAssertion`, `ContentDigest`, `AssertionDigest`, `VerifySuccessor` |
| Action approval | `NewApprovalRecord`, `EncodeApprovalRecord`, `DecodeApprovalRecord`, `VerifyApprovalEdDSA`, `VerifyApprovalES256`, `CheckApproval` |
| Strict Ed25519 | `VerifyStrict`, `AcceptablePublicKey`, `TorsionFree` |
| Primitives | `JsonDecode`, `JcsEncode`, `Base64urlDecode`, `Base64urlEncode`, `UriNormalize`, `JwkDecodePublic`, `JwkEncodePublic`, `JwkThumbprintPreimage`, `JwkThumbprint`, `JwkThumbprintRaw`, `PublicKeyThumbprintRaw`, `BoundsMaximum`, `BoundsNew`, `NonceNotRequired`, `NonceRequired` |

`EcdsaProfile` also carries its own EC JWK and thumbprint methods. The package-level loopback,
role-attestation, and content-assertion functions use Ed25519. The ES256 assertion facade uses
a distinct protected type, signing-input kind, and successor facts.

For P-256 role attestations, sign `ES256AttestationSigningInput.Message` and pass the raw,
low-S `r || s` signature to `RoleAttestationES256{}.AssembleCompact`. For verification, supply
both uncompressed SEC1 public keys, the attestor's validity window, the expected subject key ID,
and the evaluation time.

**Errors.** Error-returning functions use `nil` or exactly `ErrInvalid`.
The action approval facades return a closed host-local `ApprovalDiagnostic`.
`VerifyContentAssertionSuccessor` (EdDSA) and `ContentAssertionES256{}.VerifySuccessor` (ES256)
take the predecessor compact and expected context followed by the successor compact and expected
context. Supply the predecessor's historical acceptance time and trusted key. These functions
return the verified pair or `ErrInvalid`.

`VerifyStrict`,
`AcceptablePublicKey`, and `TorsionFree` return `bool`; `Base64urlEncode` and `BoundsMaximum`
cannot fail. A `nil` `*Bounds` means the profile maxima; build tighter limits with `BoundsNew`.

**Facts.** `GrantFacts`, `EnvelopeFacts`, `ChainFacts`, `AnchorFacts`, `KeyTransitionFacts`, `AnchoredExportFacts`, `AttestationFacts`, and `ContentAssertionFacts` hold identifiers, digests, times, and counts, never raw
signatures, keys, nonces, or arguments. `GrantFacts`, `EnvelopeFacts`, and `AnchoredExportFacts` carry `Authorization() == AuthorizationNotEvaluated`; the chain, anchor, transition, export, attestation, and content-assertion
facts carry `Trust() == TrustNotEvaluated`. There is no `Authorized` or decision field. The facts types implement `String`, `GoString`, and `Format`: values and pointers match the specified diagnostic rendering (for example,
`#BoundedAuthorityProtocol.V1.GrantFacts<redacted>` ), including `%v`, `%+v`, and `%#v`. Contract-majors retain their `V1`, `V2`, or `V3` namespace; sibling facts use `RoleAttestation.V1` and `ContentAssertion.V1`.
`MarshalJSON`, `MarshalText`, and `GobEncode` return `ErrInvalid` without encoded field values. Read individual values through named accessor methods, for example `facts.GrantID()` and `facts.Operation()`. Anchor facts expose
the authenticated `ChainHash()` and `KeyFingerprint()` digests as 32-byte values. Facts store their values behind an unexported closure; slice accessors return copies. A zero value has zero-valued accessors.

All formatting verbs, flags, pointer forms, and nested containers preserve redaction. Go's
`fmt` can skip methods for an unexported containing field or a bad verb, but its fallback
sees only the private closure, never the stored values. It may print pointer or type
metadata instead of the fixed rendering. Facts cannot be compared with `==`;
compare the named values that matter to the caller.

**Decoded diagnostics.** Grants and role attestations use the specified inspection
notation. Proofs expose named accessors and redact their nonce; content assertions expose
named accessors and render fully redacted. Both refuse JSON, text, and gob encoding.
Decoded proofs now include `GrantHash()`, `RequestHash()`, `HolderPublicKey()`, and
`HolderThumbprint()`; the returned public-key slice is a copy.

## Action approval

Choose `VerifyApprovalEdDSA` or `VerifyApprovalES256` from trusted operation configuration.
Pass the exact canonical record bytes and compact assertion with an `ApprovalContext` built from
the operation, current time, policy ceilings, and the corresponding trust snapshot. Resources
are an exact set ordered by UTF-8 bytes on the wire. Pass `true` to `EncodeApprovalRecord` to
sort and deduplicate validated authoring input.

Pure verification returns redacted facts with `Trust() == TrustNotEvaluated` or a host-local
diagnostic. Keep diagnostic codes in host-local logs. For a presenter-facing failure use
`invalid`. The `CheckApproval` helper calls the supplied read-only revocation predicate and
then the replay predicate after pure verification succeeds. Use its `PresenterResult` or
`RenderPresenterResult` for the presenter.

Use `AssertionEdDSA` or `AssertionES256` to read the corresponding verified assertion facts from
an approval result. Both accessors return zero facts and `false`
for a different suite or a zero approval value. `Assertion()` provides the common assertion
fields for inspection. To verify a lineage step, supply the original signed assertion compacts
and their separate expected contexts to the selected content-assertion verifier.

At execution, atomically claim both the artifact identity and the request's current revision.
When the effect is external to that transaction, use a durable intent, destination idempotency,
and reconciliation. The approval contract specifies the full matching and disclosure rules.
[Action approval specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-action-approval-v1.md)

## Other profiles

Each profile below has its own artifact type and its own verifier. Choose one from trusted host
configuration; a verifier refuses every other profile's bytes. The guides use Elixir, and the
functions here take the same inputs.

| Profile | Main functions | Read |
|---|---|---|
| Detached artifact | `CheckDetachedArtifactEnvelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/detached-artifact.md) |
| Tool call | `PrepareToolCall` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/tool-call-artifact.md) |
| Query projection | `ProjectQuery`, `QueryArtifact` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/query-projection.md) |
| Consumption record | `CheckConsumptionRecord` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/detached-artifact.md) |
| Permission answer | `CheckPermissionAnswerEnvelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/permission-answer.md) |
| Session bounds | `CheckBoundsStatement`, `CheckSessionProof` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/session-bounds.md) |
| Delegated grant | `CheckDelegationChain`, `CheckDelegationEnvelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/delegation.md) |
| Offline grant | `VerifyOfflineGrant`, `CheckOfflineEnvelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/offline-grant.md) |
| Offline chain | `CheckOfflineChain`, `VerifyOfflineAnchoredExport` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/offline-chain.md) |
| Budget assertion | `VerifyBudgetAssertion`, `BudgetAssertionHeadroom` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/budget-assertion.md) |
| Budget window | `VerifyBudgetWindow`, `AllotmentHeadroom` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/budget-assertion.md) |
| Signed response | `VerifySignedResponse` | [specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-signed-response-http-v1.md) |
| Approval document and answer | `DecodeApprovalDocument`, `VerifyApprovalAnswer` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-a-passkey.md) |
| Approval document with host terms | `DecodeApprovalDocumentV2`, `VerifyApprovalAnswerV2` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-host-terms.md) |
| Effect statement | `VerifyEffectStatement` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-a-passkey.md) |

Every verifier returns facts or one refusal without a reason. Your service still reserves replay,
checks revocation, counts use and decides whether to act.

## Strict Ed25519

Every Ed25519 signature check goes through one function (`verifyEd25519` in `ed25519.go`) that applies rule S1 of
[erratum 2](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/errata.md) before the
standard-library backend: exact widths, canonical `A` and `R`, neither of small order, `S < L`, then the cofactorless
equation. `AcceptablePublicKey` is the key-entry check (canonical, not small order, on the curve), and every JWK and thumbprint
function returns `ErrInvalid` for a key that fails it. `TorsionFree` adds `[L]A = O` in pure `math/big` arithmetic; call it at
key enrollment, at trust install, and before any deny-list or revocation comparison, never on the verification path.

## Conformance

`conformance/priv/conformance/` holds byte-identical copies of the corpora in this table from the
Hex package's `priv/conformance/` tree, along with schemas and focused vectors. Its
`verdict-digests.json` contains the package's manifest entries for those corpora.
Copying the SDK directory alone is sufficient to run the certified suite.

| Corpus | Cases |
|---|---:|
| v1 / v2 / v3 | 283 / 268 / 292 |
| Local-loopback HTTP | 44 (36 URI, 8 proof) |
| Role attestation | 40 |
| ES256 role attestation | 256 |
| Content assertion | 154 (131 assertion, 9 digest, 14 successor) |
| Producer canonicality | 75 |
| Selector float zero | 161 |
| Strict Ed25519 | 2,410 |
| StringOrURI identifiers | 24 |
| Detached artifact | 118 (112 proof, 6 digest) |
| Tool call | 745 |
| Permission answer | 115 (96 proof, 19 digest) |
| Session bounds | 287 |
| Budget window | 205 |
| Signed response | 206 (193 response, 13 body digest) |
| Approval document | 170 |
| Approval document, revision 2 | 193 |
| Effect statement | 24 |

The tree also holds the query projection, delegated grant, offline grant, offline chain, budget
assertion and consumption record corpora.

Each runner pins its index, hashes every indexed file, including `.raw` inputs, and rejects
extra or missing files, duplicate IDs, and skipped cases. It records computed outcomes,
orders them by the index's file and case order, and checks their JCS/SHA-256 verdict digest
against the vendored manifest. Expected-value comparison cannot substitute for this check.
Outcome projections and index ordering are specified in the
[verdict digest contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/corpus-verdict-digests.md).

The contract-major runners also retain their public-key import censuses.
The source-checkout suite reads 223 ES256 content assertion cases and 331 action approval
cases from the protocol source. It checks the complete verdict digests and the shared subset
of outcomes computed by the protocol's Elixir runner.

Run from this SDK directory:

```bash
go test ./...
```

Do not edit individual cases. A corpus update replaces the whole bundled tree.

## What this SDK does not do

No I/O, filesystem, clock, randomness, network, environment, or process access in the library
(`tools/purity_check.sh` scans every non-test file and allowlists its imports). No trust
discovery, key custody, signing, replay reservation, revocation state, issuance, or
authorization decisions.

## Development

```bash
unformatted=$(gofmt -l .) && test -z "$unformatted" && go vet ./...
go test ./...
go test -run '^(TestCandidate|TestApprovalProfileDigest)' -count=1 -v -args -candidate-source "$(git rev-parse --show-toplevel)"
go test -run '^TestApprovalP99$' -count=1 -v -args -approval-p99
bash tools/purity_check.sh && bash tools/license_check.sh
```

Deployment notes: [`documentation/how-to/go-sdk.md`](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/go-sdk.md).

## Migration from earlier source snapshots

When you move from an older source commit, apply these changes. The quickstart uses the current forms.

| Earlier usage | Current usage |
|---|---|
| `facts.GrantID` and direct facts literals/assignments | Obtain facts from verification and read `facts.GrantID()`. Every value uses read-only accessors; slices are copies. |
| `a == b` for facts | Compare the specific accessor results needed by the application; closure-backed values are not comparable. |
| Generic JSON, text or gob serialization | Read named accessors into an explicit application projection. Generic exports return `ErrInvalid`. |
| Omit diagnostic major or match `#GrantFacts<redacted>` | Read `facts.Version()` and expect full namespaces such as `#BoundedAuthorityProtocol.V1.GrantFacts<redacted>`. |
| Read a subset of decoded proof fields | Use the hash, holder-key and thumbprint accessors; every formatting fallback still redacts the nonce. |

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE),
and [IPR.md](IPR.md) for contributions and use of the name.
