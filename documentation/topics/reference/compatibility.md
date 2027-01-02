# Compatibility

Use this page to choose a Hex release and an Elixir and Erlang/OTP toolchain for an application
that embeds the verifier. For changes to existing integrations, see [Upgrading](../../how-to/upgrading.md).

| Dependency | Supported range | Floor | Reason |
|---|---|---|---|
| `bounded_authority_protocol` | `2.3.x` source release line | `2.3.0` | This line includes the current stable Elixir API and all supported wire profiles. |
| Elixir | `~> 1.18`; tested on 1.18, 1.19, and 1.20 | 1.18 | Mix enforces the requirement declared by the package. |
| Erlang/OTP | 27, 28, and 29 | 27 | The verifier uses the standard library `:json` module. The source checkout checks these majors at config load. That check is outside the Hex archive, so set the floor in your application. |

The Hex package has no runtime package dependencies. The Elixir and Erlang/OTP requirements still
apply. Use the [Hex archive](https://hex.pm/packages/bounded_authority_protocol) for installations.

## Optional signer

The [Elixir signer](https://hex.pm/packages/bounded_authority_report_adapter) 2.x requires the 2.x
line of this package, so both resolve in one Mix project. Signer 2.2 requires `~> 2.3`. Signer 1.x
requires the 1.x line and does not resolve with it. See [Choosing a profile](../profiles/choosing-a-profile.md) for the contract-major to sign.

## Security floors

| Dependency | Affected releases | First release with the repair | Reason |
|---|---|---|---|
| `bounded_authority_protocol` | `0.1.0` through `0.7.0` | `0.8.0` | Strict Ed25519 verification. Hex retires the affected releases. [GHSA-jwvm-w9r9-qqf8](https://github.com/baselabs/bounded_authority_protocol/security/advisories/GHSA-jwvm-w9r9-qqf8) |
| `bounded_authority_protocol` | `0.9.1` and earlier | `1.0.0` | Refusal of float-tagged zero in `equals` and `one_of` selectors. Releases that Hex has not retired remain installable. [Erratum 6](../project/errata.md) |

Upgrade to the supported release line. See the [changelog](../../../CHANGELOG.md) for release
history and the [security policy](../../../SECURITY.md) to report a vulnerability.
