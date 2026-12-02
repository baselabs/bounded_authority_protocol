# Standards track charter

This charter sets the scope and evidence requirements for maintainers preparing the protocol
for standards review.

## Objective

The Bounded Authority Protocol aims to become the industry standard for cryptographically bounded,
argument-level agent capability verification and attestation. A standard is more than a correct
library: it is consistent, persistent, and survives upgrades and enhancements. This charter defines
the evolution, cryptographic-agility, conformance, registration, governance, and delegation
posture for the published protocol. Each closed profile keeps its own identity as new
contract-majors and sibling profiles are added.

This document is the standing authority for standards-track decisions. The
[protocol charter](../project/protocol-charter.md) defines what the verifier does; the normative
specifications ([contract-major 1](../../../spec/bap-v1.md), [2](../../../spec/bap-v2.md), and
[3](../../../spec/bap-v3.md)) freeze each contract-major's bytes; the
[conformance contract](conformance-contract.md) defines how conformance is proven. This charter
defines how all three survive time.

Normative keywords in this charter (MUST, MUST NOT, MAY) carry the meanings defined in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as carried by the
[contract-major 1 specification](../../../spec/bap-v1.md). Evolution-contract requirements use the
specification's stable requirement-identifier scheme under the `REQ1-EVO-*` prefix and are traced
to conformance cells in the [requirement map](requirement-map.md).

## The evolution contract

Each wire profile is closed: a conforming verifier rejects every unlisted member, value, encoding,
or extension. That posture is permanent (`REQ1-EVO-closed-format-permanent`). It is what
structurally kills the `alg:"none"`, `crit`-confusion, and permissive-compatibility class that
destroyed the security reputation of prior token formats, and no evolution need weakens it.

Evolution therefore happens through complete parallel contract-majors or the byte-distinct sibling
proof-profile class defined in
[governance § Byte-distinct sibling proof profiles](../project/governance.md#byte-distinct-sibling-proof-profiles),
never by widening an existing profile in place (`REQ1-EVO-evolution-above-wire`). A sibling profile
has a new signed `typ`, separate normative/corpus/API identity, and is rejected by every existing
profile; it is not an erratum or alternate interpretation of existing bytes.

### Self-declaration and negotiation

Every artifact declares its contract-major and exact profile mechanically: the `v` claim, protected
`typ` header, and version-bound domain separators (`BAP1-REQUEST\0` and siblings). A verifier detects
the profile of any artifact from its bytes alone. Negotiation is therefore discovery, not handshake:

- A verifying deployment publishes the set of contract-majors it accepts (the discovery-document
  shape is defined at first external submission; its name is reserved in the
  [registries](registries.md)).
- An issuer chooses the emission major per audience capability. A holder presents artifacts of one
  major end-to-end: a proof's contract-major MUST equal its grant's contract-major
  (`REQ1-EVO-proof-major-equals-grant`). Mixed-major envelopes are invalid by construction
  (`REQ1-EVO-mixed-major-invalid`).
- Acceptance of an older major never weakens a newer one: each accepted major is verified under its
  own complete closed profile. There is no cross-major fallback, no downgrade path, and no
  best-effort parsing (`REQ1-EVO-no-downgrade`).
- Acceptance of a byte-distinct sibling proof profile is an explicit deployment choice through its
  separately named API. A deployment never infers it from URI or request metadata and never retries another profile after
  failure. The same posture governs byte-distinct sibling attestation profiles ([governance § Byte-distinct sibling
  attestation profiles](../project/governance.md#byte-distinct-sibling-attestation-profiles)): standalone, grant-unbound
  artifacts parsed by no major's verification path, verified only through their own named API, following the
  consumer-gated branch of the evolution contract rather than the verifier-integration-bound attestation shapes that
  activate inside a successor contract-major.

### Parallel-version support and deprecation

Successor contract-majors overlap rather than flag-day:

- A contract-major enters deprecation only after its successor has a published normative profile, a
  published conformance corpus, and at least two independent implementations passing that corpus
  (`REQ1-EVO-deprecation-prerequisites`).
- The deprecation window is published at announcement and is never shorter than twelve months
  (`REQ1-EVO-deprecation-window-minimum`), except for a security contract-major, whose accelerated
  overlap window is governed by the security-policy rule under § Governance. During the window,
  conforming verifier deployments support both majors in parallel
  (`REQ1-EVO-parallel-support-during-window`).
- Sunset of a major is a deployment decision after the published window, never a silent library
  change (`REQ1-EVO-sunset-is-deployment-decision`).
- Errata never change verification behavior, with one exception: a soundness repair. An erratum may
  clarify prose, correct non-normative text, or add conformance cases; no erratum may flip a verdict of an existing certified
  corpus (`REQ1-EVO-no-verdict-flip`). Any other change that would alter an accept/reject outcome is by definition a
  contract-major change. A soundness repair ([governance § Soundness repairs](../project/governance.md#soundness-repairs))
  changes verdicts only from accept to reject, only on inputs proven producer-impossible, with its cases in a new additive corpus
  and every existing corpus verdict unchanged; it is not a sunset, so it keeps no overlap window for the vulnerable verdict. The
  errata registry lives at [documentation/topics/project/errata.md](../project/errata.md).

### Registries

Operation-name conventions and selector kinds genuinely vary within the protocol's lifetime and are
governed by [registries](registries.md) rather than by code. The registries also carry reserved
claim names, `typ` values, application-proof profiles, and cryptographic suite identifiers.

Reservation is cheap and immediate. Reserved shared claims, selector kinds, and suite semantics
activate only with a contract-major. A byte-distinct sibling proof `typ` may activate under the sibling proof-profile class
because it creates a new closed profile and every existing profile continues to reject it; a
byte-distinct sibling attestation `typ` may activate under the sibling attestation-profile class
on the same rejection basis (both classes are defined in [governance](../project/governance.md)). Names are
coordinated so independent implementers never collide while no accepted byte changes meaning.

## Cryptographic suite identity

Each contract-major has a **named suite**:

- `BAP1-Ed25519-SHA256`: EdDSA over Ed25519, SHA-256, RFC 8785 JCS, and `BAP1-*` domain separators;
- `BAP2-Ed25519-SHA256`: the same algorithms with `BAP2-*` separators and contract-major 2's range selectors;
- `BAP3-ES256-SHA256`: ECDSA over P-256 with SHA-256, RFC 8785 JCS, and `BAP3-*` separators.

An artifact's contract-major, `alg`, domain separators, and fixed widths identify its suite
under the corresponding closed profile. The [suite registry](registries.md#cryptographic-suites)
lists all three active suites; byte-distinct sibling profiles have their own type and profile
identities rather than implicitly belonging to every suite.

Suite succession follows the naming scheme `BAP<contract-major>-<signature>-<digest>`. A successor
suite binds new domain separators, new `alg` values, and new fixed widths under its own
contract-major, retaining the closed posture with different constants. The `kid`/thumbprint indirection at
the key-locator boundary is already key-type independent, so trusted-key resolution survives suite
succession unchanged.

The post-quantum successor candidate is an ML-DSA family (FIPS 204, JOSE mapping per RFC 9964)
under the next free `BAP<contract-major>-*` name (contract-majors 2 and 3 took `BAP2-*` and
`BAP3-*`), with a hybrid Ed25519+ML-DSA composite posture reserved per
draft-ietf-jose-pq-composite-sigs. The candidate parameter sets (ML-DSA-65 baseline, ML-DSA-87
higher tier) are listed in the [registries](registries.md).

Post-quantum migration is a decade-scale industry program already underway; this charter's
commitment is that the migration is a suite succession, not a redesign.

### Evidence longevity and cross-suite attestation

Anchored exports and historical-key rollover exist so evidence verifies years later.
Long-retention evidence under a frozen signature algorithm means the evidence's trustworthiness
would expire before its retention period. This is a design problem. The committed
design direction, specified now and activated in a successor contract-major:

- **Cross-suite content-covering countersignature.** A boundary anchor of a current suite
  countersigns an archive whose rows and anchors were produced under an earlier suite, attesting
  "verified complete under suite A at time T" by signing the archive's CONTENT DIGEST (not merely
  chaining key/suite identity, since a content-covering signature is required so trust survives the
  original suite's cryptanalytic break, since the original signatures are forgeable under break).
- Verification of aged evidence then has two parts: the archive verifies under its original suite's
  complete rules, and an authenticated content-covering countersignature from a currently trusted
  suite re-attests the archive's content. Trust freshness comes from the newest countersignature,
  not from the original signature surviving cryptanalysis.
- The archive's existing SHA-256 content digest (computed over every raw byte) is the
  binding target; suite succession reuses the anchored-export digest mechanism rather than
  inventing a parallel one.

## Conformance language

Each normative specification states its requirements with RFC 2119 / RFC 8174 conformance keywords, and every
requirement carries a stable requirement identifier. The acceptance bar is mechanical and unique to this
project's method: every MUST maps to at least one conformance corpus applicability cell (surface × class) or
to a named, falsifiable gap, establishing requirement-to-corpus traceability, so a standards reviewer can
walk from any normative keyword to the executable cases that prove it both directions. Prose that cannot be
mapped is either not a requirement or a missing corpus case, and the mapping exposes which.

## Registrations

The protocol's JWT claim names (`ba_inv`, `ba_op`, `ba_req`) and corresponding `application/ba-*+jwt`
media types are currently unregistered. The prepared templates target IANA's JWT Claims and Media Types
registries. The media-type names are distinct from the wire `typ` values; registration does not change
the signed bytes. Registration submissions follow the profile's external-submission preconditions.
Until registration, the `ba_` and `ba+` prefixes are the collision-avoidance convention, and the
[registries](registries.md) document is authoritative for every name this protocol uses or reserves.

## Delegation with attenuation

Multi-agent topologies sub-delegate: a planner spawns workers, each needing a narrower capability
than its parent. Every shipped contract-major binds one holder per grant, deliberately. The
delegation design is **specified now** so the successor contract-major implements an
already-decided shape rather than opening a design debate after external adoption:

- **Chained attenuated grants.** A delegation link is itself a signed grant whose issuer is the
  parent grant's holder, bound to the parent by a parent-grant-hash claim (the reserved `ba_dlg`
  registry entry) exactly as `ath` binds a proof to its grant. The chain roots at a trusted issuer.
- **Attenuation is the only direction, and it is mechanically checkable.** A child grant's
  operations are a subset of the parent's by name; a child operation's selectors are the parent's
  selectors PLUS additional conjunctive selectors; the child validity window and audience set lie
  within the parent's. Because the existing selector algebra is conjunctive, adding selectors can
  only narrow, and the subset relation is decidable without any new language.
- **No caveat interpreter.** Macaroons and biscuits demonstrated attenuation's value and its cost:
  an open-ended caveat DSL is exactly the extension surface this protocol's closed posture forbids.
  Here the closed selector algebra IS the attenuation language. Nothing is interpreted; everything
  is compared.
- Verification walks the chain from the trusted root, depth-bounded, verifying each link's
  signature and subset relation under the same closed rules; the holder proof binds the leaf grant.

The names this design needs (`ba_dlg`, a delegated-capability `typ`) are reserved in the
registries now. The full mechanism (the `ba_dlg` claim schema, the `ba+cap-delegated` typ with
its parent-holder key binding, the depth-bounded chain-verification algorithm, and the attenuation
subset rules proven decidable against the existing selector algebra) is charted in the
[successor-major charter](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/successor-major-charter.md).

## Revocation and freshness

The verifier library is pure and stateless by charter, and stays so. But a standard that says
nothing about revocation gets implemented inconsistently, so the standards track ships deployment
guidance with normative force at submission time:

- Baseline freshness comes from bounded validity windows and the nonce challenge already in the
  profile: short-lived grants plus server-issued nonces for high-consequence operations are the
  default posture, not an optional hardening.
- Replay accounting and per-invocation audit come from the consumption chain (`ba_inv` bound into
  the signed proof, chained into append-only evidence).
- For long-lived grants, a status-check profile (issuer-published revocation status, exact shape
  defined once at submission; name reserved in the registries) prevents each deployment from
  improvising its own. The library still never performs I/O; the deployment requirement sits at
  the layer that already owns key resolution and replay state.
- **Offline-eligible floor limits.** For endpoints that must answer during a connectivity window
  (kiosk / EV-charging / vending fleets), an issuer MAY price an offline risk acceptance into a grant via floor-limit claims (the
  reserved `ba_offline` ): maximum value with explicit currency, maximum offline use count, and an offline-window expiry. The
  endpoint honors these at its own risk within the window; a stateful authority runtime reconciles deferred consumption and
  surfaces over-consumption as a first-class event. The closed claim shape, the non-authorizing facts contract, the `ba_dlg`
  attenuation composition, and the successor-major activation are charted in the successor-major charter. Every shipped
  contract-major rejects the reserved name today; activation arrives with a successor contract-major.

## Principal binding

Regulatory direction is converging on binding agent actions to the human or organizational principal
who authorized them. `ba_inv` plus the consumption chain gives invocation-level attribution; what is
missing is an explicit, issuer-asserted on-behalf-of claim. The registry reserves `ba_obo`, an
issuer-asserted principal identifier (StringOrURI) verified as exact expected context like every other
bound claim, with semantics activated in a successor contract-major. Reserving it now means independent
implementations never squat the name and the audit story has a designed home.

## Governance

Published now, while the project is single-maintainer, because publishing the policy is the
credibility step and the policy is what makes single-maintainer tolerable to adopters:

- **Change classes.** The normative classes live in
  [governance § Change classes](../project/governance.md#change-classes), including the byte-distinct
  sibling profile classes; existing-profile wire or verification changes remain contract-major
  only.
- **Change control.** Decisions publish through [governance](../project/governance.md#change-control), the
  specifications, and the errata registry; the comment-window and change-group rules are stated
  there. The hand-off criterion to a formal standards body is adoption, not ceremony: when a venue
  (see below) accepts the work, that venue's process supersedes this one.
- **Errata channel.** [documentation/topics/project/errata.md](../project/errata.md) is the numbered errata registry; each entry
  names affected versions and its corpus impact, and the no-verdict-flip invariant is checked at
  review. A soundness repair is recorded there too, under the conditions of
  [governance § Soundness repairs](../project/governance.md#soundness-repairs).
- **Deprecation policy.** As defined in the evolution contract above; the policy text there is the
  authoritative one.
- **Security policy.** SECURITY.md governs vulnerability intake. The verdict-change handling rule,
  including soundness repairs and their disclosure, is stated in
  [governance § Security policy](../project/governance.md#security-policy) and
  [§ Soundness repairs](../project/governance.md#soundness-repairs).

The governance policy's single normative home is [documentation/topics/project/governance.md](../project/governance.md);
this charter cites it and carries no independent policy statements (the single-home
discipline: a policy sentence lives in exactly one normative document, and every other
document points at it, including this one for the governance paragraph that previously
duplicated content here).

## Venue strategy

- **First:** the MCP `ext-auth` extensions repository, chosen for its targeted scope and
  aimed at exactly the agentic-invocation audience this protocol serves. The extension documents
  the already-normative profile; nothing normative is introduced outside it.
- **Durable home:** IETF (OAuth/GNAP working-group orbit) if and when external traction warrants,
  the registries, RFC 2119 profile, and IANA templates in this charter are built to that
  submission bar from the start.
- **ISO:** treated as a design checklist (consistency, testability, conformity assessment,
  persistence), not a destination. ISO is the wrong venue for a wire protocol; its principles are
  the right lens for auditing one.

## Sequencing

These items were decided and specified before the first public release, because none of them can
be retrofitted once third parties implement the profile:

1. **Evolution contract, registries, and the RFC 2119 normative pass**, the one item that becomes
   impossible after third parties implement.
2. **Cryptographic suite identity and the evidence-longevity design**, covering the domain separators and
   key indirection already carry the bones.
3. **IANA registration templates and published governance.**
4. **The delegation-with-attenuation design**, decided above so a successor contract-major starts
   from a specification.

The venue decision is made (this charter); the extension drafts execute it.
