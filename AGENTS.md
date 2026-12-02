# Contributor guide for bounded_authority_protocol

## Where to read, by area

- Status: [`CHANGELOG.md`](CHANGELOG.md).
- Wire formats and verification: the normative specs under [`spec/`](spec/), the protocol
  [charter](documentation/topics/project/protocol-charter.md),
  [threat model](documentation/topics/concepts/threat-model.md),
  [conformance contract](documentation/topics/implementers/conformance-contract.md), and
  [governance policy](documentation/topics/project/governance.md).
- Verifier SDKs and their publication boundary: [`sdks/README.md`](sdks/README.md).

## What this is

`bounded_authority_protocol` is the public, provider-neutral, deterministic protocol and
verification library for bounded proof-of-possession authority. Its package and namespace are
`:bounded_authority_protocol` and `BoundedAuthorityProtocol`.

It defines canonical grant, DPoP, request-binding, consumption-chain, and archive formats;
pure verification functions; independent conformance vectors; and a verifier CLI. It does not
grant operational authority by itself.

## Publication

- Cross-language verifier SDKs under `sdks/` are unpublished. Each graduates to its own
  repository on first publication; the SDK publish pre-commit hook and qualification gate
  reject registry-publish infrastructure in this repository. The TypeScript verifier graduated to
  [`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript);
  a corpus rotation is a snapshot-bump commit there.

## Critical rules

1. **Verification is not authority.** A successful pure verification result proves only that
   caller-supplied bytes satisfy caller-supplied trusted inputs and expected context. It never
   selects trusted keys, reserves replay, checks live revocation, grants execution, or overrides a
   host policy. Public verified results are `GrantFacts`, `EnvelopeFacts`, `ChainFacts`,
   `AnchorFacts`, `KeyTransitionFacts`, `AnchoredExportFacts`, `AttestationFacts`, and
   `ContentAssertionFacts`. Only
   `GrantFacts`, `EnvelopeFacts`, and `AnchoredExportFacts` carry `authorization: :not_evaluated`;
   the diagnostic chain, anchor, transition, role-attestation, and content-assertion facts carry only
   `trust: :not_evaluated`. There is no `allowed?`,
   `authorized?`, `decision`, or receipt. Facts are value-bearing and redacted, never execution
   credentials.
2. **Pure and deterministic.** Runtime code has no database, filesystem, network, environment,
   process dictionary, clock, random-number generator, supervisor, or application callback.
   Time, expected audience, already-trusted public keys, request context, and limits are explicit
   inputs.
3. **Fail closed.** Unknown versions, algorithms, headers, claims, selectors, holder modes,
   duplicate keys, invalid encodings, and over-limit structures return closed, value-free errors.
4. **No private-runtime responsibilities.** Key custody, trusted-key discovery, issuance,
   revocation state, replay reservation, invocation claims, outcomes, consumption writes, archive
   removal, witnesses, recovery, and operational health belong to the host or its stateful
   authority runtime.
5. **No product vocabulary.** Runtime and wire surfaces contain no host-product, Ash, AshAI,
   ScopeAxis, tenant, merchant, asset, partition, or provider-specific semantics.
6. **No secret material.** The verifier accepts public keys only. Private keys, signing callbacks,
   KMS/HSM clients, credentials, and secrets cannot enter the package or conformance fixtures.
7. **Canonical bytes are the contract.** Grant and proof signatures use the exact standard JWS
   signing input. Request digests, chain links, archives, duplicate handling, normalization,
   limits, and errors are versioned and independently tested.
8. **Public compatibility is deliberate.** Once released, wire formats and public APIs follow
   SemVer and the contract-major discipline. No permissive compatibility parser is added.
9. **Apache-2.0 is the stable release license.** Do not introduce proprietary source, private
   package dependencies, or a timed license conversion.

## Repository relationships

- Public protocol: [`baselabs/bounded_authority_protocol`](https://github.com/baselabs/bounded_authority_protocol)
- Holder-side signer companion:
  [`baselabs/bounded_authority_report_adapter`](https://github.com/baselabs/bounded_authority_report_adapter)
  (public Hex package `bounded_authority_report_adapter`; its dependency is one-directional: it depends on this
  package, which never depends on it)
- Stateful runtime consumers own operational authorization and live state; this package
  supplies only pure verification.
- Product consumers: private; their repository identities and deployment topology are not part of
  this public protocol's documentation or history

```text
private authority runtime  -> bounded_authority_protocol + runtime dependencies
private product consumers  -> private authority runtime
holder report adapter      -> bounded_authority_protocol (holder-side signing; never the reverse)
bounded_authority_protocol -> pure protocol/crypto dependencies only
```

A production consumer obtains an operational decision from a stateful authority runtime. It does
not treat a direct public-verifier result as execution authority or call this package directly.
The runtime accepts raw credentials at its public boundary, not a caller-provided `EnvelopeFacts`.

## Build and test

Make the change and commit it with named paths. A maintainer lands it through the
qualification run: CI starts only on a push to a `kci/<sha>` branch, and `main` moves to that
exact commit only when the run's last job, `qualified`, is green. Pull requests get no CI run of
their own; the landing run qualifies them.

- The covering command is `mix quality [BASE_REF]`. Run it in the GitHub qualification
  environment with the toolchains and check tools provisioned by `gate`. It first runs
  `bash scripts/quality_gate.sh`, the same command as `gate`. Stage new package files so
  the declaration check can compare the tracked package tree. The base defaults to
  `origin/main`. The covering command uses the diff from the merge base and includes
  staged, unstaged, and untracked changes when choosing proofs.
- The covering command runs the selected `mix quality.*` stages, focused ExUnit files,
  local Livebook execution, and the ProVerif proof when its inputs change. Changes to shared
  inputs select every Mix proof stage and local Livebook execution. The source stage builds
  ExDoc with warnings as errors and checks links in the generated site.
- Run builds, tests, and documentation generation only in the GitHub qualification run. Use
  source reads, Git, and static checks that compile nothing while preparing the change.
- Contributors and agents never publish, tag a version, deploy or dispatch a workflow.
  The maintainers' release operator dispatches `publish.yml` for an exact qualified commit
  and `pages.yml` for the site, both from `main`.
- A test that fails on every run is a defect: fix it, or quarantine it with a reason, in the
  change that finds it.
- Update the CHANGELOG when behavior, a dependency or a contract changes; other docs only when
  a contract changes.
- A changed public contract updates its vectors, normative specification and consumer documentation in the
  same commit.
- Do not claim interoperability from self-round-trips. Normative vectors require an independent
  implementation and exact-byte comparison.

### CI-only qualification checks

| Job or step | Reason |
| --- | --- |
| `gate` checkout and tool provisioning, compatibility matrix output | Actions supplies full Git history and pinned tools and publishes the BEAM lanes for downstream jobs. Both commands still run the same edit checks. |
| `compatibility` and `coverage` | Every supported BEAM pair runs the full suite. The coverage jobs enforce the floor independently for each pair and the seeded suite using their Actions artifacts. |
| `quality-source`, `quality-corpus`, `quality-tests`, `quality-mutations`, `livebooks-local`, and `formal-analysis` outside their covering slices | Qualification runs these proofs unconditionally on the complete candidate. The seeded suite also exports coverage. |
| `conformance-setup` and `quality-conformance` matrix | The jobs exchange the candidate's compiled build through a same-run artifact. Cell 0 checks corpora and profiles. Cells 1 through 3 partition the complete mutation set. The covering uses the same proof commands without the handoff. |
| `hex-qualification` and the qualification archive steps of `package` | The pinned Hex action builds the release archives. The package job checks the exact same-run archive, including the checksum, uploads its evidence, and removes the download on every result. |
| `sdks` reusable workflow | Python dependency and floor audits, installed-consumer checks, closure mutations, unit and conformance runners, and performance checks use resolved SDK environments. Rust documentation, Clippy, audit, path and Git install, tests, and performance require the Rust toolchain. Go vet, consumer install, tests, performance, and advisory scanning require Go builds or the advisory service. Python version lanes and the Python, Rust, and Go isolated-distribution cells exercise their own environments and conditional build/install steps. |
| `dependency-review` reusable workflow | GitHub compares the candidate with the default branch using its current dependency and advisory data. |
| `attest` reusable workflow | Build provenance and SBOM attestations require the checked package artifact and GitHub workload identity. |
| `qualified` | Actions supplies every prerequisite result, including skipped or cancelled jobs, to the final verdict. |
