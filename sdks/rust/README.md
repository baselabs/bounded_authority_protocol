# Bounded Authority Protocol™ verifier for Rust

A pure, deterministic Rust implementation of the Bounded Authority Protocol (BAP) verification
profiles: contract-majors 1 and 2 (Ed25519) and 3 (ES256), the local-loopback HTTP proof
profile, and the Ed25519 and ES256 role-attestation and content-assertion profiles, with strict Ed25519
verification on every Ed25519 surface.

It checks the exact bytes of a grant, a holder proof, or an evidence object against public keys
and expected context that you supply. The protocol facades return facts or `Invalid`. The
action-approval facade exposes value-free reason codes for local inspection.
Facts exclude raw credentials and secrets; the logging notes below describe their display limitations.
It is a **verifier, not an authority**: it never selects trusted keys, reserves replay, checks
revocation, or decides whether a request may run. Those stay in your service.

Already-trusted public keys, expected context, and time are explicit inputs. The SDK has no
private-key access or custody and reads no clock.

Its behavior is defined by the specifications ([v1](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v1.md),
[v2](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v2.md), [v3](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-v3.md), and the sibling profiles under
[`spec/`](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/)) and the certified conformance corpora.

## Status

**Not published.** The crate is not on crates.io; the name `bounded-authority-protocol` is the
one it will use, and any crate of that name there is not ours until this page says otherwise.
Depend on a checkout of this repository.

- Rust **1.88** or later (`rust-version` in `Cargo.toml`; `rust-toolchain.toml` pins 1.88.0 for
  development).
- Runtime dependencies: `ed25519-dalek` 3.0 (default features off), `p256` 0.14 (ECDSA only, for
  contract-major 3 and ES256 content assertions), `sha2` 0.11 and `ryu-js` 1.0. `zeroize` is a transitive dependency. See the
  [deployment notes](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/rust-sdk.md) for the full tree and its `unsafe` use.
- `#![forbid(unsafe_code)]` covers this crate's own source.
- **Producer canonicality (erratum 3).** Compact assembly and anchored-export encoding for every profile refuse a signature no
  conforming signer emits under spec/bap-v1.md §16 and spec/bap-v3.md §3.2. The certified
  `bap-producer-canonicality/1` corpus (75 cases) runs with this SDK's conformance suite.
- **Selector float zero (erratum 6).** Grant decode on every contract-major
  rejects an `equals` value or `one_of` member holding a float-tagged zero at any depth, of any
  sign or spelling (range bounds and inert `all` members are unchanged), and the grant producer
  refuses any float-tagged integral selector value (spec/bap-v1.md §12,
  REQ1-SIGNING-integral-float-selector; spec/bap-v2.md §4; spec/bap-v3.md §4). The certified `bap-selector-float-zero/1` corpus (161 cases) runs with this SDK's
  conformance suite.

The SDK ships its `Cargo.lock`.
The dependency MSRVs top out at Rust 1.88 (`sha2` 0.11.1). Use `--locked` when building or
testing this checkout. A consuming application maintains and audits its own lockfile.

## Install from a checkout

Start from an empty directory and choose either the [complete path manifest or the
complete Git manifest](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/rust-sdk.md#not-published-yet), both pinned to a
selected full source commit.

## Quickstart

Save the following as `src/main.rs` in either consumer, then run `cargo generate-lockfile`
and `cargo run --locked`. The manifests include `ed25519-dalek` for this demonstration's
caller-owned signer. `cargo test` also executes this block as a native doctest.

The example signs with keys from fixed demonstration seeds. Production private keys stay with
the issuer and holder; the verifier receives public keys only.

<!-- sdk-quickstart:rust -->

```rust
use bounded_authority_protocol::types::{
    Credentials, ExpectedRequest, GrantInput, GrantOperation, NonceMode, ProofInput,
    ProducedSigningInput, SigningInput, SigningKind, TrustedIssuer,
};
use bounded_authority_protocol::{
    assemble_compact, check_envelope, grant_signing_input, json_decode, proof_signing_input,
    public_key_thumbprint_raw, Bounds, Invalid,
};
use ed25519_dalek::{Signer, SigningKey};

// assemble_compact takes the two encoded segments and the kind; sign `message`.
fn for_assembly(kind: SigningKind, produced: &ProducedSigningInput) -> SigningInput {
    SigningInput {
        kind,
        protected_segment: produced.protected_segment.clone(),
        payload_segment: produced.payload_segment.clone(),
    }
}

fn main() -> Result<(), Invalid> {
    let bounds = Bounds::maximum();
    let issuer_key = SigningKey::from_bytes(&[0u8; 32]);
    let holder_key = SigningKey::from_bytes(&[1u8; 32]);
    let issuer_public = issuer_key.verifying_key().to_bytes();
    let holder_public = holder_key.verifying_key().to_bytes();

    // The issuer grants one operation, restricted to one argument value.
    let grant_input = grant_signing_input(
        &GrantInput {
            issuer: "https://issuer.example".into(),
            grant_id: "grant-001".into(),
            key_id: "issuer-1".into(),
            holder_thumbprint: public_key_thumbprint_raw(&holder_public)?,
            issued_at: 1_800_000_000,
            not_before: 1_800_000_000,
            expires_at: 1_800_003_600,
            audiences: vec!["https://docs.example".into()],
            operations: vec![GrantOperation {
                name: "publish_article".into(),
                selectors: vec![json_decode(
                    br#"{"kind":"equals","path":["section"],"value":"science"}"#,
                    &bounds,
                )?],
            }],
        },
        &bounds,
    )?;
    let grant_signature = issuer_key.sign(&grant_input.message).to_bytes();
    let grant = assemble_compact(&for_assembly(SigningKind::Grant, &grant_input), &grant_signature, None)?;

    // The holder binds one request to the grant.
    let arguments = json_decode(br#"{"section":"science","title":"Tides"}"#, &bounds)?;
    let proof_input = proof_signing_input(
        &ProofInput {
            proof_id: "proof-001".into(),
            method: "POST".into(),
            target_uri: "https://docs.example/articles".into(),
            invocation_id: "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80".into(),
            operation: "publish_article".into(),
            cast_arguments: arguments.clone(),
            grant_compact: grant.clone(),
            holder_public_key: holder_public,
            issued_at: 1_800_000_100,
        },
        &bounds,
    )?;
    let proof_signature = holder_key.sign(&proof_input.message).to_bytes();
    let proof = assemble_compact(&for_assembly(SigningKind::Proof, &proof_input), &proof_signature, None)?;

    // The service verifies the raw bytes against what it derived from the request.
    let mut expected = ExpectedRequest {
        issuer: "https://issuer.example".into(),
        audience: "https://docs.example".into(),
        evaluation_time: 1_800_000_100,
        skew: 60,
        bounds: bounds.clone(),
        method: "POST".into(),
        target_uri: "https://docs.example/articles".into(),
        invocation_id: "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80".into(),
        operation: "publish_article".into(),
        cast_arguments: arguments,
        proof_max_age: 300,
        nonce_mode: NonceMode::NotRequired,
        trusted_issuer: TrustedIssuer { key_id: "issuer-1".into(), public_key: issuer_public },
    };
    let credentials = Credentials { grant, proof };

    let facts = check_envelope(&credentials, &expected)?;
    assert_eq!(facts.operation, "publish_article");
    assert_eq!(facts.grant.grant_id, "grant-001");

    // The same proof against other arguments fails closed, with no detail.
    expected.cast_arguments = json_decode(br#"{"section":"sports","title":"Tides"}"#, &bounds)?;
    assert_eq!(check_envelope(&credentials, &expected), Err(Invalid));
    Ok(())
}
```

## API

Contract-major 1 functions are re-exported at the crate root from the `v1` module, except
`request_digest`, which the root re-exports from an internal module.
Contract-major 2 and 3 functions live in the `v2` and `v3` modules under the same names, because
each major has its own byte-distinct contract: `v2` adds the `lte` and `gte` range selectors,
and `v3` uses ES256 with 65-byte uncompressed SEC1 keys and 64-byte raw `r || s` signatures (it
also has its own EC JWK and thumbprint functions). Each major rejects the others' bytes.

| Group | Functions |
|---|---|
| Producers | `grant_signing_input`, `proof_signing_input`, `boundary_anchor_signing_input`, `key_transition_signing_input`, `assemble_compact`, `encode_consumption_entry`, `encode_anchored_export`, `request_digest` |
| Decoders (no signature check) | `decode_grant`, `decode_proof`, `untrusted_key_locator` |
| Verifiers | `verify_grant`, `check_envelope`, `check_chain`, `verify_historical_anchor`, `verify_key_transition`, `verify_anchored_export` |
| Local-loopback HTTP proofs | `local_loopback_http_uri_normalize`, `local_loopback_http_proof_signing_input`, `assemble_local_loopback_http_compact`, `decode_local_loopback_http_proof`, `check_local_loopback_http_envelope` |
| Role attestations | `attestation_signing_input`, `assemble_attestation_compact`, `decode_attestation`, `verify_attestation` |
| ES256 role attestations | `role_attestation_es256` with `attestation_signing_input`, `assemble_compact`, `decode_attestation`, `verify_attestation` |
| Content assertions | `assertion_signing_input`, `assemble_content_assertion_compact`, `decode_content_assertion`, `verify_content_assertion`, `content_digest`, `assertion_digest`, `verify_content_assertion_successor` |
| Strict Ed25519 | `verify_strict`, `acceptable_public_key`, `torsion_free` |
| Primitives | `json_decode`, `jcs_encode`, `base64url_decode`, `base64url_encode`, `uri_normalize`, `jwk_decode_public`, `jwk_encode_public`, `thumbprint_preimage`, `thumbprint`, `thumbprint_raw`, `public_key_thumbprint_raw`, `Bounds::maximum`, `Bounds::new`, `resolve_bounds`, `require_bounds_equal` |

For P-256 role attestations, sign `SigningInput.message` and pass the raw, low-S `r || s`
signature to `role_attestation_es256::assemble_compact`. For verification, supply both
uncompressed SEC1 public keys, the attestor's validity window, the expected subject key ID,
and the evaluation time.

Use `verify_content_assertion_successor` for EdDSA and `content_assertion_es256::verify_successor`
for ES256. Pass the predecessor compact and expected context followed by the successor compact
and expected context. The predecessor context carries its historical acceptance time and trusted
key. Both functions return `Result<Succession>` with verified predecessor and successor facts.

The argument structs are in `types`, the facts in `facts`, and the content-assertion structs
(`ContentAssertionInput`, `ExpectedContentAssertion`, `DecodedContentAssertion`,
`ContentAssertionFacts`) in `content_assertion`, also re-exported at the root.

**Errors.** Fallible functions return `Result<T>`, which is `std::result::Result<T, Invalid>`;
`Invalid` carries no reason. Some functions cannot fail and return plain values:
`verify_strict`, `acceptable_public_key`, and `torsion_free` return `bool`, `base64url_encode`
returns `Vec<u8>`, `resolve_bounds` returns `Bounds`, and `Bounds::maximum` returns `Bounds`.

**Facts.** `GrantFacts`, `EnvelopeFacts` (which embeds the re-verified `GrantFacts` as `grant` ), `ChainFacts`, `AnchorFacts`, `KeyTransitionFacts`, `AnchoredExportFacts`, `AttestationFacts`, and
`ContentAssertionFacts` hold identifiers, digests, times, and counts, never raw signatures, keys, nonces, or arguments. `GrantFacts` and `EnvelopeFacts` carry `authorization: NotEvaluated`; `ChainFacts`,
`AnchorFacts`, and `KeyTransitionFacts` carry `trust: NotEvaluated`; `AnchoredExportFacts` carries both; `AttestationFacts` and `ContentAssertionFacts` carry `verification: SignatureAndWindow` and
`trust: NotEvaluated`. Every facts type derives `Clone` and `PartialEq` (`ContentAssertionFacts` also `Eq` ), and none implements `Serialize`. Content-assertion and approval facts also support redacted `Display`.
`Debug` matches the specified diagnostic rendering (for example, `#BoundedAuthorityProtocol.V1.GrantFacts<redacted>` ), including alternate formatting and nested Results. Each contract-major retains its `V1`, `V2`
, or `V3` namespace; sibling facts include `RoleAttestation.V1`, `ContentAssertion.V1`, `ContentAssertion.ES256.V1`, and `ActionApproval.V1`. Read individual fields explicitly when needed.

**Decoded diagnostics.** `GrantDecoded` includes ordered `operations`; `ProofDecoded` includes
`version` and `holder_public_key` and redacts its optional nonce in `Debug`.
`DecodedContentAssertion` renders fully redacted. No decoded type implements serde serialization.
Read named fields explicitly.

## Action approval

Use `approval_record::encode_record` to produce canonical record bytes and
`approval_record::decode_record` to inspect them. The encoder sorts and deduplicates the
resources only when explicitly requested. Verification matches the supplied revision, action
and exact resource set under the operation's expected approver role set.

Choose `action_approval::verify_approval_eddsa` or `verify_approval_es256` from independent
host configuration. Each requires the expected operation, explicit time and an enrolled key
snapshot for the selected suite. Errors carry only a stable, host-local diagnostic code.
`action_approval::verify` adds read-only revocation and replay observations. Use
`render_presenter_result` for a presenter-facing result. The host owns the atomic claim
and revision check at execution.

The `content_assertion_es256` module also verifies standalone ES256 assertions over opaque
content with an explicitly supplied P-256 public key. Its successor verifier authenticates both
compacts under the ES256 profile.

## Other profiles

Each profile below has its own artifact type and its own verifier. Choose one from trusted host
configuration; a verifier refuses every other profile's bytes. The guides use Elixir, and the
functions here take the same inputs.

| Profile | Module and main functions | Read |
|---|---|---|
| Detached artifact | `detached_artifact`: `check_detached_artifact_envelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/detached-artifact.md) |
| Tool call | `tool_call_artifact`: `prepare` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/tool-call-artifact.md) |
| Query projection | `query_projection`: `project`, `artifact` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/query-projection.md) |
| Consumption record | `consumption_record`: `check` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/detached-artifact.md) |
| Permission answer | `permission_answer`: `check_envelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/permission-answer.md) |
| Session bounds | `session_bounds`: `check_bounds_statement`, `check_session_proof` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/session-bounds.md) |
| Delegated grant | `delegation`: `check_chain`, `check_envelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/delegation.md) |
| Offline grant | `offline_grant`: `verify_grant`, `check_envelope` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/offline-grant.md) |
| Offline chain | `v1`: `check_offline_chain`, `verify_offline_anchored_export` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/offline-chain.md) |
| Budget assertion | `budget_assertion`: `verify`, `headroom` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/budget-assertion.md) |
| Budget window | `budget_window`: `verify_budget_window`, `allotment_headroom` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/budget-assertion.md) |
| Signed response | `signed_response`: `verify_signed_response` | [specification](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/bap-signed-response-http-v1.md) |
| Approval document and answer | `approval_document`: `decode`, `verify_answer` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-a-passkey.md) |
| Approval document with host terms | `approval_document_v2`: `decode`, `verify_answer` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-host-terms.md) |
| Effect statement | `effect_statement`: `verify` | [guide](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/approve-a-grant-with-a-passkey.md) |

Every verifier returns facts or one refusal without a reason. Your service still reserves replay,
checks revocation, counts use and decides whether to act.

## Strict Ed25519

Every Ed25519 signature check goes through one function (`ed25519::verify`, internal) that
applies rule S1 of [erratum 2](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/errata.md) before
the `ed25519-dalek` backend: exact widths, canonical `A` and `R`, neither of small order,
`S < L`, then the cofactorless equation (dalek's `verify`, not its `verify_strict`).

`acceptable_public_key` is the key-entry check (canonical, not small order, on the curve), and
the JWK and thumbprint functions return `Err(Invalid)` for a key that fails it. `torsion_free`
adds `[L]A = O`; call it at key enrollment, at trust install, and before any deny-list or
revocation comparison. The action-approval facade admits the caller's snapshot before processing artifacts.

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

The detached artifact index has SHA-256
`537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3`.

Each runner pins its index, hashes every indexed file, including `.raw` inputs, and rejects
extra or missing files, duplicate IDs, and skipped cases. It records computed outcomes,
orders them by the index's file and case order, and checks their JCS/SHA-256 verdict digest
against the vendored manifest.
Outcome projections and index ordering are specified in the
[verdict digest contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/corpus-verdict-digests.md).

The contract-major runners also retain their public-key import censuses.

The ES256 content-assertion (223 cases) and action-approval (331 cases) corpora ship in the
Hex package. The Rust source-checkout suite reads them alongside the bundled corpora.

`conformance_approval` reads them from the protocol checkout named by `BAP_CANDIDATE_SOURCE`,
checks each frozen index and its verdict digest, and also checks the Elixir verdict digest for
cases covered by Elixir. These cases cover erratum 7's IPv6 requirement for bracketed
StringOrURI authority hosts, including rejection of IPvFuture. Without `BAP_CANDIDATE_SOURCE`,
the runner reports that it skipped the source-checkout corpora.

Run from this SDK directory:

```bash
cargo test --locked
BAP_CANDIDATE_SOURCE=../.. cargo test --locked --test conformance_approval -- --nocapture
cargo test --locked --release --lib approval_verification_p99 -- --ignored --nocapture
```

The performance gate reports verification and snapshot admission separately at 500 resources
of 64 bytes and at the encoded record ceiling.

The crate archive includes its tests and the complete input tree, including `.raw` sidecars.

Do not edit individual cases. A corpus update replaces the whole bundled tree.

## What this SDK does not do

No I/O, filesystem, clock, randomness, network, environment, or process access in the library
(`tools/purity_check.sh` enforces it for `src/`). No trust discovery, key custody, signing,
replay reservation, revocation state, issuance, or authorization decisions.

## Development

```bash
cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash tools/purity_check.sh && bash tools/license_check.sh
```

Deployment notes, including AWS Lambda and PostgreSQL: see
[`documentation/how-to/rust-sdk.md`](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/rust-sdk.md).

## Migration from earlier source snapshots

When you move from an older source commit, apply these changes. The quickstart uses the current forms.

| Earlier usage | Current usage |
|---|---|
| Construct chain, anchor, transition or export facts without a major | Set `version` explicitly in direct struct construction. Verifiers populate it automatically. |
| Match `#GrantFacts<redacted>` | Match the full namespace, for example `#BoundedAuthorityProtocol.V1.GrantFacts<redacted>`. Sibling profiles retain their own namespaces. |
| Construct decoded grants without operations | Include `operations`; decoded proofs also require `version` and `holder_public_key`. Prefer obtaining diagnostics from decoding. |
| Log a decoded proof's nonce through generic debugging | Use its specified diagnostic rendering, which redacts the nonce; read named fields only for explicit host logic. |

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE),
and [IPR.md](IPR.md) for contributions and use of the name.
