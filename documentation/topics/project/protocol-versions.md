# Protocol versions and evolution

This page states how the wire profiles change over time: what never changes, how a new
contract-major or sibling profile is added, and how an old one is retired. Read it if you
implement a verifier or plan an upgrade.

The normative specifications ([contract-major 1](../../../spec/bap-v1.md),
[2](../../../spec/bap-v2.md), and [3](../../../spec/bap-v3.md)) fix the bytes of each
contract-major. The [governance policy](governance.md) states the change classes and package
version rules.

Normative keywords (MUST, MUST NOT, MAY) carry the meanings defined in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals. The `REQ1-EVO-*` identifiers are traced in the
[requirement map](../implementers/requirement-map.md).

## The evolution contract

Each wire profile is closed: a conforming verifier rejects every unlisted member, value, encoding,
or extension. That is permanent (`REQ1-EVO-closed-format-permanent`). It rules out
algorithm-confusion and permissive-parsing attacks.

The protocol grows only by adding complete parallel contract-majors, or byte-distinct sibling
profiles as [governance](governance.md#byte-distinct-sibling-proof-profiles) defines them. An
existing profile is never widened in place (`REQ1-EVO-evolution-above-wire`). A sibling profile has
its own signed `typ`, specification, corpus, and API, and every existing profile rejects it.

An application document has neither a contract-major nor a signed `typ`. It changes only by an
[application document revision](governance.md#application-document-revisions): a new integer `v`
under the same profile identifier, with its own named functions and its own additive corpus. Every
earlier revision's functions refuse it, no certified verdict changes, and the earlier revision keeps
its bytes, functions, and verdicts.

### Self-declaration

Every artifact declares its contract-major and profile: the `v` claim, the protected `typ` header,
and version-bound domain separators such as `BAP1-REQUEST\0`. A verifier detects the profile of an
artifact from its bytes.

- A verifying deployment decides which contract-majors it accepts and tells its issuers.
- An issuer chooses the contract-major for each audience. A proof's contract-major MUST equal its
  grant's contract-major (`REQ1-EVO-proof-major-equals-grant`). Mixed-major envelopes are invalid
  by construction (`REQ1-EVO-mixed-major-invalid`).
- Each accepted major is verified under its own complete closed profile. There is no cross-major
  fallback, no downgrade path, and no best-effort parsing (`REQ1-EVO-no-downgrade`).
- Accepting a sibling profile is an explicit deployment choice through its separately named API. A
  deployment never infers it from a URI or request metadata, and never retries another profile
  after a failure.
- Accepting a new application document revision is an explicit deployment choice through its
  separately named functions.

### Parallel-version support and deprecation

Successor contract-majors overlap with the ones they replace:

- A contract-major enters deprecation only after its successor has a published normative profile, a
  published conformance corpus, and at least two independent implementations passing that corpus
  (`REQ1-EVO-deprecation-prerequisites`).
- The deprecation window is published at announcement and is never shorter than twelve months
  (`REQ1-EVO-deprecation-window-minimum`), except for a security contract-major, whose window
  follows the [security policy](governance.md#security-policy). During the window, conforming
  verifier deployments support both majors in parallel (`REQ1-EVO-parallel-support-during-window`).
- Sunset of a major is a deployment decision after the published window, never a silent library
  change (`REQ1-EVO-sunset-is-deployment-decision`).
- Errata never change verification behavior, with one exception: a soundness repair. An erratum may
  clarify prose, correct non-normative text, or add conformance cases. No erratum may flip a verdict
  of an existing certified corpus (`REQ1-EVO-no-verdict-flip`). Any other change to an accept or
  reject outcome is a contract-major change. A
  [soundness repair](governance.md#soundness-repairs) changes verdicts only from accept to reject,
  only on inputs that no conforming producer emits, and adds its cases in a new corpus. The
  [errata registry](errata.md) records every erratum.

## Cryptographic suites

Each contract-major has one named suite, `BAP<contract-major>-<signature>-<digest>`:

- `BAP1-Ed25519-SHA256`: EdDSA over Ed25519, SHA-256, RFC 8785 JCS, and `BAP1-*` domain separators.
- `BAP2-Ed25519-SHA256`: the same algorithms with `BAP2-*` separators and the range selectors.
- `BAP3-ES256-SHA256`: ECDSA over P-256 with SHA-256, RFC 8785 JCS, and `BAP3-*` separators.

A new suite arrives only with a new contract-major, which binds its own domain separators, `alg`
value, and fixed widths. The [registries](../implementers/registries.md#cryptographic-suites) list
every suite. Sibling profiles have their own type and profile identities.

## Reserved names

The [registries](../implementers/registries.md) reserve some claim and `typ` names for later
profiles. A conforming verifier rejects a reserved name exactly as it rejects any other unlisted
member. Reserved claims, selector kinds, and suites become active only with a published
specification and corpus.
