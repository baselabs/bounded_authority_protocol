# Governance policy

This page states how the protocol and its package change: the change classes, the version rules, and
the conditions for a soundness repair or a new sibling profile. Changes are published here, in the
normative specifications, and in the [errata registry](errata.md).

## Change classes

- **Editorial:** an erratum that changes no verdict.
- **Clarifying:** added documentation or conformance cases only.
- **Soundness repair:** an erratum that changes verdicts only from accept to reject, on inputs no
  conforming producer emits, under every condition of [Soundness repairs](#soundness-repairs).
- **Sibling proof profile:** a separate profile with its own specification, corpus, and API. See
  [Byte-distinct sibling proof profiles](#byte-distinct-sibling-proof-profiles).
- **Sibling attestation profile:** the same, for standalone attestations. See
  [Byte-distinct sibling attestation profiles](#byte-distinct-sibling-attestation-profiles).
- **Application document revision:** a new integer `v` under the same profile identifier. See
  [Application document revisions](#application-document-revisions).
- **Package-major API revision:** see [Package-major API revisions](#package-major-api-revisions).
- **Wire or verification change to an existing profile:** a new contract-major only.

[Package versions](#package-versions) states the version each class requires.

## Package versions

The Hex package follows Semantic Versioning. Package versions and contract-majors are separate
numbers: "package 1.x" names a release line of this package, and "contract-major N" (suite
`BAPN-…`) names a wire profile. One package release carries several contract-majors, and a new
package major changes no wire profile.

From package 1.0.0:

- **Minor:** a new contract-major, a new sibling profile, a new application document revision, a new
  public function, a new optional
  argument, or a new struct field with a default; a soundness repair that meets every condition of
  § [Soundness repairs](#soundness-repairs); a clarifying change; a raised toolchain floor
  (Elixir or Erlang/OTP), announced in the CHANGELOG.
- **Patch:** an editorial erratum, or a fix that changes no documented behavior or verdict.
- **Major:** a package-major API revision, removing a namespace, or changing a struct field,
  a function arity, a return shape, an enforced key, or a documented error.

## Package-major API revisions

A package-major API revision can require authenticated inputs for an existing operation. It
preserves the wire format, verification verdicts on the same issuer-signed bytes and expected
context, and the underlying relation. Legacy corpora retain their certified bytes and
identities. The revision maps legacy value-contract cases that the new inputs cannot express
and uses separately identified additive corpora for new obligations. Every maintained SDK and
runner ships the revision in the same release window.

## Soundness repairs

A soundness repair corrects an existing profile's verdicts on inputs that no conforming producer
emits, where keeping the old verdict would leave a forgery or an equivalent soundness failure
conforming. It is allowed only when all of the following hold:

1. every changed verdict goes from accept to reject;
2. the newly rejected inputs are proven producer-impossible;
3. no verdict of any existing certified corpus changes, proven by running the reference and the
   independent runners over every existing corpus;
4. the new cases land in a new additive corpus with its own certified identity;
5. every maintained SDK and the independent runners ship the repair in the same release window;
6. disclosure follows the order private advisory, then publication of the fixed releases, then
   public advisory, when a party without the signing key can make a release before the repair
   accept a newly rejected input; otherwise the errata entry, published with the fixed releases,
   is the disclosure and names every affected release of every implementation.

Verifiers that each conform to the published profile yet return different verdicts for the same
issuer-signed bytes are an equivalent soundness failure: a constraint the issuer signed is enforced
by some conforming hosts and not by others, which defeats the certified corpus. Erratum 6 (selector
float zero) is a soundness repair on that ground.

A soundness repair is not a sunset: the major continues, and it keeps no overlap window during
which the vulnerable verdict remains conforming. Releases before a repair that needs an advisory
under condition 6 are retired on the package registry; other earlier releases stay installable and
return the pre-repair verdict, which the errata entry records. A change that fails any condition
remains contract-major work. The first soundness repair was erratum 2 (strict Ed25519
verification).

Condition 6 separates two cases. Erratum 2 (strict Ed25519) is keyless: anyone can produce the
affected signatures, so it shipped with advisories and the earlier releases were retired. Erratum 6
(selector float zero) is signer-bound: every affected value sits inside issuer-signed bytes, so its
errata entry is the disclosure.

## Byte-distinct sibling proof profiles

A sibling proof profile is permitted only when a new signed protected `typ` gives its artifacts a machine-visible
identity, every existing profile rejects those bytes, and no byte accepted by an existing profile changes meaning or
verdict. It has its own public namespace, normative specification, stable requirement namespace, conformance corpus
identity, registry entry, and independent implementations. A shipped SDK that implements the profile
passes its whole corpus first, and [Other languages](../sdks/other-languages.md) lists which SDKs do. Its first publication is a package minor release (§ [Package versions](#package-versions))
with immutable source, package, corpus, and real-substrate evidence.

This class does not create an open extension mechanism: there is no runtime profile registry,
negotiation, inference, fallback, or best-effort parsing. Every future sibling is another published
specification and closed corpus. Any change to an existing profile's accepted bytes, claims,
algorithms, bounds, suite, or verdicts remains contract-major work.

## Byte-distinct sibling attestation profiles

A sibling attestation profile is the second sibling class, permitted only when its artifact carries a new signed protected `typ`, is standalone (parsed by no existing profile's
verification path, verified only through its own named API; it can name the digest of a grant it refers to), cross-rejects every existing profile by corpus leg in both directions, and changes no byte, bound, or verdict anywhere. It has its own
public namespace, normative specification, profile-scoped requirement range, conformance corpus identity, and registry entry; it single-sources the shared primitives of the contract-major it binds;
a shipped SDK that implements the profile passes its whole corpus first, and [Other languages](../sdks/other-languages.md) lists which SDKs do; its first publication is a package minor release (§ [Package versions](#package-versions)) with immutable source,
package, corpus, and real-substrate release evidence. No runtime registry, negotiation, inference, fallback, or plugin mechanism exists.

## Application document revisions

An application document, such as an [approval document](../../../spec/bap-approval-document.md),
names its profile and its revision in its own bytes. It has no contract-major and no signed `typ`. A
new revision is a new integer `v` under the same profile identifier. It is permitted only when all of
the following hold:

1. every earlier revision's functions refuse it;
2. it has its own named functions and its own additive corpus;
3. no certified verdict changes;
4. the earlier revision keeps its bytes, functions and verdicts.

Accepting a new revision is an explicit choice by the deployment. It ships in a package minor
release (§ [Package versions](#package-versions)).

## Change control

Contract-major and sibling-profile changes are published in a normative specification with its
conformance corpus. Open a design discussion in the repository before proposing one; see
[CONTRIBUTING](https://github.com/baselabs/bounded_authority_protocol/blob/main/CONTRIBUTING.md).

## Errata channel

The [errata registry](errata.md) numbers every erratum and names the affected versions and the
corpus impact. **No erratum may flip a verdict of an existing certified corpus.** A change that
would alter such an outcome is a contract-major change. The one exception is a
[soundness repair](#soundness-repairs), which adds its cases in a new corpus and flips no existing
corpus verdict. A sibling profile is not an erratum and cannot reclassify an existing case. The
[evolution contract](protocol-versions.md#the-evolution-contract) states this rule as
`REQ1-EVO-no-verdict-flip`.

## Deprecation policy

[Parallel-version support and deprecation](protocol-versions.md#parallel-version-support-and-deprecation)
states when a contract-major can be deprecated, how long the window lasts, and who decides its
sunset.

## Security policy

[SECURITY.md](../../../SECURITY.md) governs how to report a vulnerability. A fix that would change a
verdict takes one of two routes:

- It meets every [soundness-repair](#soundness-repairs) condition and lands as an erratum, disclosed
  as condition 6 requires, in the same release of every implementation.
- Otherwise it is a contract-major security release. Its overlap window is published at
  announcement, is proportional to the severity, and is exempt from the twelve-month minimum in the
  [evolution contract](protocol-versions.md#the-evolution-contract). Sunset remains a deployment
  decision.

A verdict never changes silently.
