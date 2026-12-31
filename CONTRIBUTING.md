# Contributing

Use this guide to prepare a change, understand how CI qualifies it, and follow the
maintainers' publication procedure.

Contributions must preserve the pure deterministic verifier boundary, closed versioned formats,
fixed value-free errors, and independent conformance requirements in the
[protocol scope](documentation/topics/project/protocol-charter.md) and [governance policy](documentation/topics/project/governance.md).

Report security vulnerabilities privately, never in an issue or pull request: see
[SECURITY.md](SECURITY.md).

A pull request, including one from a fork, gets no CI run of its own. A maintainer qualifies
it with the `kci/<sha>` run when landing it: `ci.yml` runs only on pushes to `kci/**`, and
`main` moves to that exact commit only when the final `qualified` job is green.

Before submitting a change:

1. open a design discussion before protocol, cryptography, canonicalization, or conformance changes.
2. add allow, deny, malformed-input, and mutation-red tests.
3. update normative vectors and obtain independent exact-byte verification when wire bytes change.
4. check source paths and links before submitting, then use qualification for builds and tests.
5. update the changelog and every affected contract document.

## Build and test

Run the covering command `mix quality [BASE_REF]` in the GitHub qualification environment.
It runs the edit checks through the [covering declaration], then selects proofs from changed
paths. Use Python 3.11 or later with PyYAML for the parity check. The `gate` job runs the same
edit checks before qualification starts the full proof jobs.

[covering declaration]:
  https://github.com/baselabs/bounded_authority_protocol/blob/main/.github/covering.toml

Application-profile changes also update their normative specification, certified corpus and digest,
every implementation (Elixir, the three SDKs here, and the TypeScript verifier in its own
repository), README/guides/Livebook, and the cross-profile rejection proofs. Run
`mix local_loopback_http.verify` to exercise real IPv4 and IPv6 listeners with ephemeral keys; a
self-round-trip or canned HTTP response is not interoperability or transport evidence.

See [Compatibility](documentation/topics/reference/compatibility.md) for the supported toolchains.
The Mix requirement, source config, `.tool-versions`, and CI lanes move together.

CI reads exact toolchains from `.tool-versions` through `scripts/toolchain.sh`. The first
version on each line is the asdf default. Later versions are compatibility lanes.
The reader checks installed tools with `--installed`. The Linux qualification runs every
supported Erlang/OTP major and all quality stages.

The Go lane follows `sdks/go/go.mod` and the Rust default follows `sdks/rust/rust-toolchain.toml`.
Windows contributors use WSL2 and clone inside its Linux filesystem. The full quality stages
rely on POSIX tooling.

The boundary checks are `mix architecture`, `mix audit`, `mix package.check`, and
`mix sbom.generate`. Expand architecture and archive allowlists only with a reviewed public
protocol requirement and a test that fails when the requirement is violated.

The local quality gate requires Gitleaks 8.30.1. `gitleaks version` must print `8.30.1` exactly.
On Linux x86_64, install the checksum-verified official binary with
`scripts/install_gitleaks.sh "$HOME/.local/bin"` and ensure that directory is on `PATH`. On other
platforms, install version 8.30.1 from the official Gitleaks release. Run `mix secrets` for the
merge-aware history, staged-index, and tracked-working-tree scans; `mix quality` runs the same gate.

## SDK publish topology

Author cross-language verifier SDKs under `sdks/`. On first publication, each SDK moves to
its own repository (`bounded_authority_protocol_<lang>`) with its own release cadence and
credentials.

Install the contributor hooks with `bash scripts/install-hooks.sh`, and rerun the command after
a hook update. The pre-commit hook and CI both reject registry publish steps, package
`prepublishOnly` or `prepack` scripts, and `publishConfig` in this repository.

The pre-commit hook runs `scripts/hooks/pre-commit.d/sdk-publish-infra` after the identifier
guard. It runs readable, executable extension files in byte-sorted order and stops at the first
failure. CI qualification repeats the check.

This gate covers committed configuration. Maintainers use the shared Hex action for the Elixir
package in `ci.yml` and `publish.yml`.

## Package publication and site deployment

Contributors and agents leave publication, tagging, deployment, and workflow dispatch to
maintainers. Only a commit whose `qualified` job passes can move to `main`.

A maintainer dispatches [publish.yml](https://github.com/baselabs/bounded_authority_protocol/blob/main/.github/workflows/publish.yml)
from `main` with `release_commit` set to the full qualified SHA. Publication:

1. verifies the attestation of the package that qualification built;
2. checks the package identity, source bytes, and changelog entry, and refuses an unknown package or
   a version that is tagged, retired, or already served with different bytes;
3. uploads the missing archives with a short-lived token limited to this package;
4. reads both archives back and compares them byte for byte.

If an upload is held for approval on Hex, approve it, then dispatch the same commit again with
`qualification_run` set to the original CI run ID. After publication, the maintainer tags the commit
and creates the GitHub release with the archives, checksums, and SBOMs.
[SECURITY.md](SECURITY.md#supply-chain-verification) shows how to verify them.
[pages.yml](https://github.com/baselabs/bounded_authority_protocol/blob/main/.github/workflows/pages.yml)
deploys the static site and is also dispatched from `main`.

To check that the archive is reproducible, install the Hex client version that CI pins and run
`mix release.candidate`. It builds the archive twice from separate copies of the source and compares
the SHA-256 digests.

## Local hooks

`bash scripts/install-hooks.sh` installs the hooks. A maintainer can add a local list of terms that
must not enter the repository; without one, that check prints an inactive notice.

Do not submit secrets, production credentials, private key fixtures, customer data, or proprietary
consumer code. Runtime code, public APIs, wire formats, and conformance artifacts must remain
provider-neutral.

Contributions are licensed under Apache-2.0, as section 5 of the license describes, and
every commit carries a Developer Certificate of Origin sign-off (`git commit -s`). See
[IPR.md](IPR.md).

## Code of Conduct

By participating in this project you agree to uphold the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md) (v2.1).
