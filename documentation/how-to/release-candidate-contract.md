# Release-candidate contract

This guide describes qualification, publication, and archive reproduction for maintainers responsible
for a release candidate. [Contributing](../../CONTRIBUTING.md#build-and-test) describes the
qualification run. The [security policy](../../SECURITY.md#supply-chain-verification) gives the
commands for checking release archive bytes and provenance.

## Candidate verification

The candidate is the package and HTML docs archives produced during qualification. Its
attestations identify the qualified source commit and the qualification branch. To verify the
archives attached to a GitHub release, follow the [security policy](../../SECURITY.md#supply-chain-verification).

The maintainers' release operator dispatches [publish.yml](../../.github/workflows/publish.yml)
from `main` with `release_commit` set to the full qualified SHA. Publication verifies the
qualified package attestation before upload. In the `publish` environment, the shared
Hex action verifies the qualification artifact, package identity, source bytes and stamped
changelog. It refuses an unknown package, a tagged or retired version, or differing served
bytes. It uses a short-lived, package-scoped workload token to upload missing archives.

Public read-back compares both served archives byte for byte and checks that the docs'
`release.json` names the exact release commit.

A held upload is incomplete. After approval on Hex, dispatch the same commit again with
`qualification_run` set to the original CI run ID. Matching uploads are preserved. The
`release-assets` bundle contains the verified archives, checksums and SBOMs. The operator
tags the published commit and attaches these files to its GitHub release.
No workflow creates a GitHub release or runs on a tag.

[pages.yml](../../.github/workflows/pages.yml) is also dispatch-only from `main`, limited to the
same maintainer accounts, and retains its `github-pages` environment.

An attested candidate is not a registry release. See the [security policy](../../SECURITY.md)
for vulnerability reporting and the supported release line.

## Reproducibility

Install the version in `.github/actions/hex-publish/hex-version` in
[`baselabs/.github`](https://github.com/baselabs/.github) at the commit pinned by the
`package` job in [CI](../../.github/workflows/ci.yml). Run `mix local.hex VERSION --force`
from a directory without `mix.exs`, substituting the version from that file.

```bash
mix release.candidate
```

The [reproducibility gate](../../scripts/check_release_candidate.exs) builds the archive twice
from fresh source-tree copies with separate dependency and build directories, then compares
their SHA-256 digests. It fetches the action's pin with `curl` at the commit specified in
the checkout's CI workflow and checks the running Hex version, which is stored in archive
metadata. The gate removes both copies when it finishes.

This is regression detection for nondeterministic packaged inputs, not proof that every
environment produces the same archive. Compare a local candidate and a CI candidate built
from the same source and pinned toolchain using their archive checksums.
