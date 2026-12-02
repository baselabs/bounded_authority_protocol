# Security policy

This policy tells users and researchers how to report a vulnerability in the verifier or its
in-tree SDKs and how to verify the provenance of a release archive. See
[Compatibility](documentation/topics/reference/compatibility.md) for supported releases and
security floors.

## Reporting a vulnerability

Report privately through GitHub: open the repository's
[Security tab](https://github.com/baselabs/bounded_authority_protocol/security) and choose
**Report a vulnerability** (or go straight to the
[private report form](https://github.com/baselabs/bounded_authority_protocol/security/advisories/new)).

Private vulnerability reporting is enabled for this repository; only the maintainers see the
report. Do not open a public issue or pull request containing an exploit, credential, private
key, production data, or undisclosed vulnerability detail.

A report should identify the affected version or commit, the violated protocol property, a minimal
value-free reproduction, and the expected security outcome. We acknowledge, triage, fix, and
coordinate disclosure in the private advisory.

The same channel covers the verifier SDKs under `sdks/`. Report a vulnerability in the
TypeScript verifier through the Security tab of its own repository,
[`baselabs/bounded_authority_protocol_typescript`](https://github.com/baselabs/bounded_authority_protocol_typescript/security).

For a vulnerability whose fix would change a verification verdict, see the
[governance policy § Security policy](documentation/topics/project/governance.md#security-policy) for the verdict-change
handling rule: a soundness repair (an erratum, with an advisory when governance requires one,
shipped by every implementation in the same release) when every condition of
[§ Soundness repairs](documentation/topics/project/governance.md#soundness-repairs) holds, and otherwise an accelerated,
published, deployment-decided contract-major overlap. A verdict never changes silently.

## Supply-chain verification

The CI package job qualifies the package and HTML docs archives, records the package checksum
and produces release and tooling CycloneDX SBOM documents. In that same `kci/<sha>` qualification run, after every
quality stage job has passed, CI calls the supply-chain workflow, which signs separate
build-provenance and SBOM attestations for that archive. Verify the exact source commit,
which must be on `main` before release; the attestation's source ref is the qualification branch.

Download both archives, `SHA256SUMS`, `release.cdx.json` and `tooling.cdx.json` from the
GitHub release `baselabs_bounded_authority_protocol-v<version>` in this repository.
Publication verifies the qualified package attestation before upload. Read-back compares both
served archives with the qualified bytes and checks the source commit in the docs. After that read-back, the release operator tags the exact commit and
attaches these files to the GitHub release. Verify the downloaded archive with:

```bash
gh release download baselabs_bounded_authority_protocol-v<version> --repo baselabs/bounded_authority_protocol \
  --pattern '*.tar' --pattern '*-docs.tar.gz' --pattern SHA256SUMS --pattern '*.cdx.json'
sha256sum --check SHA256SUMS
gh attestation verify bounded_authority_protocol-<version>.tar \
  --repo baselabs/bounded_authority_protocol \
  --signer-workflow baselabs/bounded_authority_protocol/.github/workflows/supply-chain.yml \
  --source-digest <commit> \
  --deny-self-hosted-runners
```
