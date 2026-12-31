# Bounded Authority Protocol verifier SDKs

Typed, provider-neutral verifier libraries for the Bounded Authority Protocol in Python, Rust, and Go,
and a browser package. Use one when a service outside Elixir must check BAP artifacts itself.

Python, Rust, and Go implement contract-majors 1, 2, and 3 and the profiles
[listed below](#profiles-each-sdk-implements). They follow the specifications
([v1](../spec/bap-v1.md), [v2](../spec/bap-v2.md), [v3](../spec/bap-v3.md), and the profile
specifications under [`spec/`](../spec/)) and pass the certified corpora under
[`priv/conformance/`](../priv/conformance/). The specifications are normative; the SDKs are not.

Verification takes already-trusted public keys, expected context, and time as explicit inputs.
The SDKs have no private-key access or custody and do not choose trust or authorize execution.

## Install

No package in this directory is published to a registry. Install one from this repository by local
path or Git commit; each README shows how. The TypeScript verifier is on npm as
[`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier),
from [`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript).

<a id="publication-boundary"></a>
An SDK publishes only from its own repository. A
[guard](../scripts/check_sdk_publish_infra.sh) rejects registry-publish setup under `sdks/`.

## What is here

- **[`python/`](python/)**: `bounded-authority-protocol-verifier` (planned PyPI name; import
  `bounded_authority_verifier`). Python 3.11 or later; one dependency, `cryptography`, for
  Ed25519 and ECDSA P-256.
- **[`rust/`](rust/)**: `bounded-authority-protocol` (planned crates.io name). Rust 1.88 or
  later; `ed25519-dalek`, `p256`, `sha2`, and `ryu-js` (with transitive `zeroize`). See the
  [deployment notes](../documentation/how-to/rust-sdk.md) for AWS Lambda and PostgreSQL.
- **[`go/`](go/)**: module path `github.com/baselabs/bounded_authority_protocol_go`. Go 1.25 or
  later; standard library only (`crypto/ed25519`, `crypto/ecdsa`, `crypto/elliptic`,
  `crypto/sha256`, `crypto/subtle`, `math/big`). See the
  [deployment notes](../documentation/how-to/go-sdk.md).
- **[`typescript-browser/`](typescript-browser/)**: an ES module built on the npm
  verifier that prepares and checks BAP artifacts in a web page. It covers detached artifacts, tool
  calls, query projection, permission answers, approval documents, delegated and offline grants,
  budgets, session bounds, signed responses, and evidence archives. Build it from source.

The Python, Rust, and Go packages are pure verification libraries: no I/O, clock, randomness, or
network. Their verification functions return facts or a single value-free rejection, never an
authorization decision. Facts exclude raw credentials and secrets; field-redacted display is a separate
requirement.

Every facts type, such as `GrantFacts`, `EnvelopeFacts`, or `ContentAssertionFacts`, carries a
not-evaluated marker and follows the same redaction contract. Each package README names the facts
its functions return.

Decoded diagnostics and redacted facts follow the
[diagnostic rendering contract](../spec/diagnostic-rendering.md#diagnostic-rendering).

## Rules to know before you import

- **Producer canonicality (erratum 3).** Compact assembly and anchored-export encoding refuse a
  signature no conforming signer emits, for every profile.
- **Selector float zero (erratum 6).** Grant decode rejects a float-tagged zero inside an `equals`
  value or `one_of` member on every contract-major. The grant producer refuses a float-tagged
  integral selector value.
- **Python `v3`.** `bounded_authority_verifier.v3` is not listed in the package's `__all__`; import
  it explicitly.

## Profiles each SDK implements

All three SDKs implement every profile here. Each package README lists the function names under
"Other profiles", and [Other languages](../documentation/topics/sdks/other-languages.md)
compares them with the Elixir package.

- **Local-loopback HTTP proofs**: five surfaces, protected `typ: "ba+loopback-proof"`, a
  mandatory nonce, literal `127.0.0.1`/`[::1]` targets only, and mutual rejection with standard
  `dpop+jwt`. Each SDK pins the profile corpus index SHA-256 and runs its 36 URI and 8 proof
  cases.
- **[Role attestations](../spec/bap-role-attestation-v1.md)**: the four
  attestation surfaces and the 40-case corpus.
- **[Content assertions](../spec/bap-content-assertion-v1.md)**:
  verification, both digest functions, authenticated succession, the producer, and assembly.
  The standalone runner authenticates all 14 compact pairs and preserves the three archived
  facts-mutation verdicts.
- **Strict Ed25519** ([erratum 2](../documentation/topics/project/errata.md)): rule S1
  at each SDK's single Ed25519 verification point, the `verify_strict`, `acceptable_public_key`, and `torsion_free` helpers in the language's
  naming, and the strict-Ed25519 corpus (`bap-strict-ed25519/1`, [`priv/conformance/strict-ed25519`](../priv/conformance/strict-ed25519/), 2,410
  cases in 14 families, index SHA-256 `732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9` ). All three SDKs carry it inside the
  whole snapshot at `conformance/priv/conformance/strict-ed25519/`. Its 12 "Taming the many EdDSAs" vectors come from
  [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck) (Apache-2.0), attributed in the root and per-SDK `NOTICE` files.
- **Artifacts and tool calls**: [detached artifacts](../spec/bap-detached-artifact.md) with
  received-operation and retry checks, [MCP tool-call bytes](../spec/bap-tool-call-artifact.md), and
  [query projection](../documentation/how-to/query-projection.md).
- **Approvals and sessions**: [permission answers](../spec/bap-permission-answer.md),
  [session bounds](../spec/bap-session-bounds.md), [approval documents](../spec/bap-approval-document.md),
  and [action approvals](../spec/bap-action-approval-v1.md).
- **Delegation and budgets**: [delegated grants](../spec/bap-delegated-grant.md),
  [budget windows](../spec/bap-budget-window-v1.md), [budget assertions](../spec/bap-budget-assertion.md),
  and [offline grants](../spec/bap-offline-grant.md) and [chains](../spec/bap-offline-chain.md).
- **Responses and evidence**: [signed responses](../spec/bap-signed-response-http-v1.md) and
  [consumption records](../spec/bap-consumption-record.md).

## Conformance

Each SDK passes every case of the 283-case v1, 268-case v2, and 292-case v3 corpora and the
profile corpora above, recomputing each verdict with its own language's primitives. Each pins
the SHA-256 of every corpus `index.json` it was certified against and fails at load on a
mismatch. To check:

```bash
# Python (from sdks/python): one runner each for v1, v2, v3, and strict Ed25519; pytest runs the
# profile corpora and the quickstart
uv run python tests/conformance/run.py
uv run python tests/conformance/run_v2.py
uv run python tests/conformance/run_v3.py
uv run python tests/conformance/run_strict.py
uv run python tests/conformance/run_producer_canonicality.py
uv run python tests/conformance/run_selector_float_zero.py
uv run pytest -q

# Rust (from sdks/rust): every corpus and the README quickstart run inside the test suite
cargo test --locked

# Go (from sdks/go): every corpus and the quickstart example run inside the test suite
go test ./...
```

Python, Rust, and Go each carry the corpora they run under their own
`conformance/priv/conformance/` directory, including erratum 7's StringOrURI corpus. Every indexed
input is hashed, exact file and ID sets are required, and a skipped case fails. Each runner hashes computed outcomes in index
order and compares the result with the sibling `verdict-digests.json` manifest. See the
[projection and ordering contract](../documentation/topics/implementers/corpus-verdict-digests.md).

Two corpora run from a source checkout: the 223 ES256 content-assertion cases and all 331
action-approval cases, including the 129 SDK-owned helper cases.

Beyond the corpora, each SDK has a permissiveness battery: for every parser closure that guards
against a host-language trap (duplicate-rejecting decoding, raw numeric-lexeme limits, a single
value with no trailing content, the integer and float distinction), a test builds the defect
the closure exists to reject and proves the closure catches it. This applies the
[independent-runner discipline](../documentation/topics/implementers/conformance-contract.md) per language,
covering a class the corpus has no cases for.

To run those mutation tests, run `python scripts/check_sdk_closures.py python` (or `rust` or `go`)
from the repository root. It removes each closure in a temporary copy and requires its named test to
fail.
