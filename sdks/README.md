# Bounded Authority Protocol verifier SDKs

Typed, provider-neutral verifier libraries for the Bounded Authority Protocol in Python, Rust, and Go. Each
implements contract-majors 1, 2, and 3 and the local-loopback, role-attestation, and content-assertion sibling
profiles, from the specifications ([v1](../spec/bap-v1.md), [v2](../spec/bap-v2.md), [v3](../spec/bap-v3.md),
and the profile specifications under [`spec/`](../spec/)) and the certified conformance corpora under
[`priv/conformance/`](../priv/conformance/). They are distribution surfaces for third-party verifiers, not
additional normative text.

Verification takes already-trusted public keys, expected context, and time as explicit inputs.
The SDKs have no private-key access or custody and do not choose trust or authorize execution.

## Publication boundary

**None of the three is published to a registry yet.** Install them from this repository by local path or Git commit; each README shows how. Each SDK moves to its own
repository when it is first published, never publishing from this one ([publication guard](../scripts/check_sdk_publish_infra.sh)); a pre-commit hook and a CI job
reject SDK registry-publish setup here in every `kci/<sha>` qualification run. Pull requests, including forks, get no CI run of their own; a maintainer's landing run
qualifies the exact commit before `main` moves. The sole publication exception is the Elixir package in `.github/workflows/publish.yml`. The release operator
dispatches it from `main` for a qualified commit, and the shared Hex action uses workload identity to publish the archives. Each SDK root already contains its full
test suite and corpus inputs; CI proves that closure from a copied directory and from the language's distributable format.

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

The TypeScript verifier was the first to move (September 14, 2026). It is published to npm as
[`@bounded-authority-protocol/verifier`](https://www.npmjs.com/package/@bounded-authority-protocol/verifier)
from [`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript);
its source and conformance runners no longer live here.

All four are pure verification libraries (no I/O, clock, randomness, or network in the library).
Their verification facades return facts or a single value-free rejection, never an authorization
decision. Facts exclude raw credentials and secrets; field-redacted display is a separate
requirement.

The standalone snapshot suites cover `GrantFacts`, `EnvelopeFacts`, `ChainFacts`,
`AnchorFacts`, `KeyTransitionFacts`, `AnchoredExportFacts`, `AttestationFacts`, and
`ContentAssertionFacts`. The last two belong to the role-attestation and content-assertion
profiles. All carry a not-evaluated marker and follow the same redaction contract. Action approval
adds verified approval facts and suite-specific assertion facts in source checkouts.

Decoded diagnostics and redacted facts follow the
[diagnostic rendering contract](../spec/diagnostic-rendering.md#diagnostic-rendering).
Their behavior is defined by the specifications and the corpora; the in-repository SDKs' source
comments cite the tracked normative specifications and independent conformance corpora.

## Implemented corrections and import notes

- **Erratum 3 (producer canonicality) is implemented in all three** (compact assembly for every
  profile and anchored-export encoding refuse a signature no conforming signer emits, and each
  SDK runs all 75 cases in the certified `bap-producer-canonicality/1` corpus). The npm verifier
  implemented it in 0.8.0.
- **Erratum 6 (selector float zero) is implemented in all three.** Grant decode rejects a
  float-tagged zero inside an `equals` value or `one_of` member on every contract-major, and the
  grant producer refuses a float-tagged integral selector value; each SDK runs the certified
  `bap-selector-float-zero/1` corpus (161 cases).
- **Python `v3` export.** `bounded_authority_verifier.v3` is not listed in the package's
  `__all__`; import it explicitly.

## Profiles each SDK implements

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

The TypeScript verifier publishes and runs its vendored corpora in its own repository.
Python, Rust, and Go each carry ten standalone corpora under their own
`conformance/priv/conformance/` directory, including erratum 7's StringOrURI corpus. Every indexed input is hashed, exact file and ID
sets are required, and a skipped case fails. Each runner hashes computed outcomes in index
order and compares the result with the sibling `verdict-digests.json` manifest. See the
[projection and ordering contract](../documentation/topics/implementers/corpus-verdict-digests.md).

CI copies each SDK root alone and runs its suite there. It also tests the Python sdist and
Rust crate after unpacking, keeps the Python wheel runtime-only, and checks that the Go
module zip includes all standalone conformance inputs. CI compares the shared bytes and
verdict entries against an actual Hex build and verifies every corpus generator's inputs.

Separate source-checkout suites exercise the 223 ES256 content-assertion cases and all 331
action-approval cases, including the 129 SDK-owned helper cases. They authenticate all 15
signed ES256 successor pairs and use the migration map to project the original twelve
ES256 facts-only verdicts. Those two corpora ship
in Hex, alongside the 76-case holder custody corpus that Elixir executes. The published
TypeScript verifier qualifies the profiles in its own repository.

Beyond the corpora, each SDK has a permissiveness battery: for every parser closure that guards
against a host-language trap (duplicate-rejecting decoding, raw numeric-lexeme limits, a single
value with no trailing content, the integer and float distinction), a test builds the defect
the closure exists to reject and proves the closure catches it. This applies the
[independent-runner discipline](../documentation/topics/implementers/conformance-contract.md) per language,
covering a class the corpus has no cases for.

CI also runs `python scripts/check_sdk_closures.py python` (or `rust` or `go`) from the
repository root. After a green baseline, it removes each closure independently in a temporary
SDK copy and requires its named test to fail an assertion. Compilation errors, missing tests,
and unrelated failures fail the gate. Numeric byte limits and exact magnitude limits are
removed separately; Rust's tagged-value construction guards are also tested. Temporary copies
and build outputs are removed on exit.
