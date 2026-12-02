# Rust verifier SDK: deployment notes

Use these notes to deploy the Rust verifier in a native application, a container, or a managed
runtime and confirm which targets can verify each profile.

The Rust verifier SDK (`sdks/rust/`, crate `bounded-authority-protocol`) is a pure,
deterministic implementation of the BAP verification profiles: contract-majors 1, 2, and 3 plus
the local-loopback, role-attestation, and content-assertion sibling profiles. It is a
**verifier**: it returns redacted facts or `Invalid`, never an authorization decision. The
[SDK README](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/rust/README.md)
has the quickstart and the full API list.

Rust **1.88** or later is required by the locked dependency set (`sha2` 0.11.1
shared by the Ed25519 and `p256` 0.14 backends). CI builds on Rust 1.88.0.

## Not published yet

The crate is not on crates.io, and any crate of this name there is not ours until this page
says otherwise. It moves to its own repository when it is first published.
Choose one of these complete manifests. Each is a separate `Cargo.toml`, with one
declaration per dependency. Both consumer setups run in GitHub CI.

### Path consumer

From an empty directory, fetch and verify the selected source commit:

<!-- sdk-install:rust -->

```bash
git init upstream
git -C upstream remote add origin https://github.com/baselabs/bounded_authority_protocol.git
git -C upstream fetch --depth 1 origin c8b3bab8e4caf0b7f93e6f240570673534c331e2
git -C upstream checkout --detach FETCH_HEAD
test "$(git -C upstream rev-parse HEAD)" = "c8b3bab8e4caf0b7f93e6f240570673534c331e2"
mkdir src
```

Save this as `Cargo.toml`:

<!-- sdk-manifest:path -->

```toml
[package]
name = "bap-consumer"
version = "0.1.0"
edition = "2021"

[dependencies]
bounded-authority-protocol = { path = "upstream/sdks/rust" }
ed25519-dalek = { version = "3.0", default-features = false }
```

### Git consumer

From another empty directory, create `src/` and save this independent `Cargo.toml`.
Cargo fetches the selected commit itself:

<!-- sdk-manifest:git -->

```toml
[package]
name = "bap-consumer"
version = "0.1.0"
edition = "2021"

[dependencies]
bounded-authority-protocol = { git = "https://github.com/baselabs/bounded_authority_protocol.git", rev = "c8b3bab8e4caf0b7f93e6f240570673534c331e2" }
ed25519-dalek = { version = "3.0", default-features = false }
```

For either setup, save the [SDK README quickstart](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/rust/README.md#quickstart)
as `src/main.rs`, run `cargo generate-lockfile`, then `cargo run --locked`.
Keep the generated application `Cargo.lock` and audit it. The quickstart verifies a grant
and holder proof and demonstrates a wrong-arguments refusal.

Erratum 3 (producer canonicality) is implemented: `assemble_compact`,
`encode_anchored_export` (and their `v2` and `v3` forms), `assemble_local_loopback_http_compact`,
`assemble_attestation_compact`, and `assemble_content_assertion_compact` refuse a non-canonical
signature. No verification verdict changes. See the SDK README.

## Local-loopback application profile

The crate exposes `local_loopback_http_uri_normalize`,
`local_loopback_http_proof_signing_input`, `assemble_local_loopback_http_compact`,
`decode_local_loopback_http_proof`, and `check_local_loopback_http_envelope` for direct local
development listeners. Select them explicitly, admit only literal `127.0.0.1`/`[::1]` HTTP
targets, require the server nonce, and never infer or retry the standard profile.

## Strict Ed25519 verification

Every Ed25519 verification in the SDK applies rule S1 of the contract-major 1 specification (`spec/bap-v1.md` § 14.1)
at its single Ed25519 verification point: canonical point encodings, no small-order key or `R`, a scalar below the
group order, and the cofactorless equation. Key import, JWK encode and decode, and thumbprint functions refuse a key
that fails key acceptance. Call `torsion_free` at key enrollment, at trust install, and before any deny-list or
revocation comparison. A vendored snapshot of the strict-Ed25519 corpus under
`conformance/priv/conformance/strict-ed25519/` runs through `conformance/run_strict.rs` with its index SHA-256 pinned.

## Supply chain

Runtime dependencies (`sdks/rust/tools/license_check.sh` checks the license of every crate in the runtime tree):

| Crate | License | Role |
|---|---|---|
| `ed25519-dalek` 3.0 (default features off) | BSD-3-Clause | Ed25519 verification |
| `curve25519-dalek` 5.0 (transitive) | BSD-3-Clause | curve arithmetic |
| `p256` 0.14 (default features off, `ecdsa`) | Apache-2.0 OR MIT | ECDSA P-256 verification for contract-major 3 |
| `zeroize` 1.8.2 (transitive; no direct pin) | Apache-2.0 OR MIT | memory zeroing |
| `sha2` 0.11 | MIT OR Apache-2.0 | SHA-256 |
| `ryu-js` 1.0 | Apache-2.0 OR BSL-1.0 | ECMAScript float formatting (JCS) |
| `ctutils`, `digest`, `hybrid-array`, `typenum`, `elliptic-curve`, `crypto-bigint`, and others | MIT, Apache-2.0, or BSD-3-Clause | transitive cryptographic support |

**Backend selection.** `default-features = false` on `ed25519-dalek` does not choose the
`curve25519-dalek` backend. `curve25519-dalek` picks it in its build script: on 64-bit
`x86_64` it compiles in the `simd` backend and uses AVX2 when the CPU has it, falling back to
`serial` at run time (its AVX-512 code needs a nightly compiler); on other targets, such as
`aarch64`, it builds only the portable `serial` backend. To compile only `serial` on `x86_64`,
build with `RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'`.

**Unsafe code.** `#![forbid(unsafe_code)]` covers this crate's own source only. The cryptographic backends and their transitive dependencies may use `unsafe`
for arithmetic, processor intrinsics, and memory handling; the crate's prohibition does not
extend into dependencies. Using reviewed cryptographic implementations is the reason for
that trade. The committed lock identifies the precise versions to review for a deployment.

## AWS Lambda (`provided.al2023`)

Lambda's `provided.al2023` runtime runs a `bootstrap` executable directly, so the transitive
`unsafe` above is ordinary native code there. The crate is a library: build your own binary
crate (the Lambda handler) that depends on it, then build that binary for a static `musl`
target and ship it as `bootstrap`:

```bash
rustup target add aarch64-unknown-linux-musl   # or x86_64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl   # in your handler crate
# rename the binary to `bootstrap`, zip it, and deploy it as an arm64 function
```

This repository does not build or test a `musl` target or a Lambda handler; verify the build in
your own pipeline. The handler wraps a verifier call in your request format (the SDK does no
I/O) and keeps the trusted inputs explicit: the trusted public key, the expected audience, the
evaluation time, and the bounds.

## PostgreSQL (`plrust`)

[`plrust`](https://plrust.io/) runs Rust functions inside PostgreSQL. Its trusted mode restricts
what a function's code and dependencies may do, and the transitive `unsafe` listed above may
keep this crate from building there. This repository does not test a `plrust` build, so check
against the documentation and dependency policy of the `plrust` version you run before relying
on it. Two postures avoid the question:

1. **Verify outside the database.** Keep PostgreSQL for storage and verify in a service, a
   worker, or a Lambda function (the binary above), then store the redacted facts.
2. **Use an untrusted language mode**, if your database operator allows it. It runs the code
   without the trusted-mode restrictions, so weigh that against your database's threat model.

## What to deploy, and what to leave to the host

The SDK verifies caller-supplied bytes against caller-supplied trusted inputs and returns
redacted facts. Keep these out of the verifier:

- trusted-key discovery and custody,
- replay reservation and live revocation state,
- the operational authorization decision,
- evidence and consumption writes, and archive removal.

A verifier result is one input to that decision, never the decision itself
([protocol charter](../topics/project/protocol-charter.md)).

The ten standalone corpora at `conformance/priv/conformance/` run from a copied SDK root
and its unpacked package. Source-checkout tests also verify ES256 content assertions and
action approval against the pinned profile indexes. Holder custody is verified by the
Elixir package. See the [verdict digest contract](../topics/implementers/corpus-verdict-digests.md).

## Migration

Follow the [before/after source-snapshot migration](https://github.com/baselabs/bounded_authority_protocol/blob/main/sdks/rust/README.md#migration-from-earlier-source-snapshots)
before adopting a newer commit. There is no published earlier SDK major to migrate from.
