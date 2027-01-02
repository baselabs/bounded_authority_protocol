# Protocol registries

These tables list every name that the protocol defines or reserves: suites, claims, `typ` values,
profiles, formats, selector kinds and operations. They are for people who write an implementation or
choose a new name.

| Status | Meaning |
|---|---|
| `active` | A published profile uses the name. |
| `reserved` | The name is kept for a stated purpose. Verifiers reject it, and nobody may use it for anything else. |

A verifier rejects every name that is not active in the profile it checks. Entries are added by a
published specification or a governance change. A new shared claim, selector kind or suite needs a new
contract-major. A new profile with its own `typ` does not. [Governance](../project/governance.md)
describes both routes.

## Cryptographic suites

Naming scheme: `BAP<contract-major>-<signature>-<digest>`.

| Suite | Status | Definition |
|---|---|---|
| `BAP1-Ed25519-SHA256` | active | The complete contract-major 1 profile uses EdDSA/Ed25519, SHA-256, RFC 8785 JCS, `BAP1-*` domain separators, fixed 32-byte keys / 64-byte signatures, and strict Ed25519 verification (rule S1, erratum 2); see [`spec/bap-v1.md`](../../../spec/bap-v1.md) |
| `BAP2-Ed25519-SHA256` | active | Contract-major 2 ([`spec/bap-v2.md`](../../../spec/bap-v2.md)): the same EdDSA/Ed25519, SHA-256, RFC 8785 JCS algorithms under the major-bound naming scheme, `BAP2-*` domain separators, payload `v: 2`, and the `lte`/`gte` selector kinds; strict Ed25519 verification as for major 1 |
| `BAP3-ES256-SHA256` | active | Contract-major 3 ([`spec/bap-v3.md`](../../../spec/bap-v3.md)): ECDSA over NIST P-256 with SHA-256 (`alg: "ES256"`, RFC 7518 §3.4 raw `r \|\| s` signatures with the low-S canonicality rule), RFC 8785 JCS, EC JWK holder keys with RFC 7638 thumbprints, uncompressed-SEC1 raw keys, `BAP3-*` domain separators, payload `v: 3`, and the five-kind selector algebra inherited from v2 |

## Claim names

| Claim | Status | Purpose |
|---|---|---|
| `ba_inv` | active | Invocation UUID bound into the holder proof |
| `ba_op` | active | Operation name bound into the holder proof |
| `ba_req` | active | Request digest (`BAP1-REQUEST\0` domain) over `[operation, typed(cast_arguments)]` |
| `ba_dlg` | active | Digest of the exact parent grant that a delegated grant narrows |
| `ba_offline` | active | Issuer-signed limits for offline use of a grant |
| `ba_sut` | reserved | Suite-attestation payload binding |
| `ba_art` | active | Digest of the exact artifact bytes in a detached artifact proof |
| `ba_art_f` | active | Format identifier for the artifact in a detached artifact proof, matched byte for byte |
| `ba_depth` | active | Number of further delegations a delegated grant allows |
| `ba_obo` | reserved | Issuer-asserted on-behalf-of principal identifier (StringOrURI) |

`ba_art` and `ba_art_f` appear only in the detached artifact profile. `ba_dlg` and `ba_depth` appear
only in delegated grants, and `ba_offline` only in offline and delegated grants. Ordinary grants and
proofs reject all five.

Standard JWT claims used by the profile (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `cnf`, `ath`,
`htm`, `htu`, `nonce`) carry their RFC 7519 / RFC 7638 / RFC 9449 registered meanings.

## `typ` values

<!-- facts:typ-values -->
| Value | Status | Media type | Purpose |
|---|---|---|---|
| `ba+cap` | active | `application/ba-cap+jwt` | Capability grant (compact JWS) |
| `dpop+jwt` | active | registered by RFC 9449 | Holder proof (RFC 9449) |
| `ba+loopback-proof` | active | `application/ba-loopback-proof+jwt` | Literal-loopback HTTP holder proof under `bap-application-proof/local-loopback-http/1` (a sibling application proof profile) |
| `ba+chain-anchor` | active | `application/ba-chain-anchor+jwt` | Signed consumption-chain boundary anchor |
| `ba+role-attestation` | active | `application/ba-role-attestation+jwt` | Signed role attestation binding a subject key to a role under `bap-role-attestation/1` (a sibling attestation profile) |
| `ba+role-attestation-es256` | active | `application/ba-role-attestation-es256+jwt` | Signed role binding for a P-256 subject key under `bap-role-attestation-es256/1` |
| `ba+holder-custody-attestation` | active | `application/ba-holder-custody-attestation+jwt` | Signed statement of holder key custody under `bap-holder-custody-attestation/1` |
| `ba+content-assertion` | active | `application/ba-content-assertion+jwt` | Standalone exact-content assertion under `bap-content-assertion/1` (a sibling attestation profile) |
| `ba+content-assertion-es256` | active | `application/ba-content-assertion-es256+jwt` | Standalone ES256 exact-content assertion under `bap-content-assertion-es256/1` (a sibling attestation profile) |
| `ba+key-transition` | active | `application/ba-key-transition+jwt` | Authenticated historical-key transition |
| `ba+cap-offline` | active | `application/ba-cap-offline+jwt` | Grant with issuer-signed offline limits, on contract-major 2 |
| `ba+cap-delegated` | active | `application/ba-cap-delegated+jwt` | Grant that a holder signs to pass on part of its own grant |
| `ba+artifact-proof` | active | `application/ba-artifact-proof+jwt` | Holder proof over exact bytes under `bap-application-proof/detached-artifact` |
| `ba+permission-answer-proof` | active | `application/ba-permission-answer-proof+jwt` | Holder proof of an answer to a permission request under `bap-application-proof/permission-answer` |
| `ba+session-bounds` | active | `application/ba-session-bounds+jwt` | Issuer-signed session and tool policy under `bap-session-bounds` |
| `ba+enforcement-acknowledgment` | active | `application/ba-enforcement-acknowledgment+jwt` | Host-signed acknowledgment of a session policy under `bap-enforcement-acknowledgment` |
| `ba+signed-response` | active | `application/ba-signed-response+jwt` | Signed HTTP response statement under `bap-signed-response/http/1` |
| `ba+budget-window` | active | `application/ba-budget-window+jwt` | Signed amount for one service and one time window under `bap-budget-window/1` |
| `ba+budget-assertion` | active | `application/ba-budget-assertion+jwt` | Issuer-signed budget ceiling and total spent for one grant and audience |
| `ba+cap-offline-es256` | reserved | `application/ba-cap-offline-es256+jwt` | ES256 form of the offline grant |
| `ba+cap-delegated-es256` | reserved | `application/ba-cap-delegated-es256+jwt` | ES256 form of the delegated grant |
| `ba+artifact-proof-es256` | reserved | `application/ba-artifact-proof-es256+jwt` | ES256 form of the detached artifact proof |
| `ba+permission-answer-proof-es256` | reserved | `application/ba-permission-answer-proof-es256+jwt` | ES256 form of the permission answer proof |
| `ba+session-bounds-es256` | reserved | `application/ba-session-bounds-es256+jwt` | ES256 form of the session policy |
| `ba+enforcement-acknowledgment-es256` | reserved | `application/ba-enforcement-acknowledgment-es256+jwt` | ES256 form of the enforcement acknowledgment |
| `ba+signed-response-es256` | reserved | `application/ba-signed-response-es256+jwt` | ES256 form of the signed HTTP response statement |
| `ba+budget-assertion-es256` | reserved | `application/ba-budget-assertion-es256+jwt` | ES256 form of the budget assertion |
| `ba+suite-attestation` | reserved | `application/ba-suite-attestation+jwt` | Countersignature over an archive's content digest under a later suite |

## Application proof profiles

Each of these profiles has its own proof `typ` and its own verification function. Select one in your
configuration, and never retry a refused proof with another profile.

| Identity | Status | Protected `typ` | Definition |
|---|---|---|---|
| `bap-application-proof/local-loopback-http/1` | active | `ba+loopback-proof` | HTTP requests to a literal loopback address: [specification](../../../spec/bap-local-loopback-http-v1.md) |
| `bap-application-proof/detached-artifact` | active | `ba+artifact-proof` | Files, messages and other exact bytes: [specification](../../../spec/bap-detached-artifact.md) |
| `bap-application-proof/permission-answer` | active | `ba+permission-answer-proof` | Answers to agent permission requests: [specification](../../../spec/bap-permission-answer.md) |
| `bap-application-proof/detached-artifact-es256` | reserved | `ba+artifact-proof-es256` | ES256 form with no accepted bytes |
| `bap-application-proof/permission-answer-es256` | reserved | `ba+permission-answer-proof-es256` | ES256 form with no accepted bytes |

## Artifact formats

These names say how the bytes in a detached artifact are built. The host chooses the format before it
reads the credentials. A published name never changes meaning.

| Identifier | Status | Construction |
|---|---|---|
| `io.bounded-authority/mcp-tool-call` | active | Canonical Model Context Protocol tool-call parameters without the top-level `_meta`: [specification](../../../spec/bap-tool-call-artifact.md) |
| `io.bounded-authority/query-projection` | active | A seven-field query with normalized collection policies: [projection table](query-reprojection.md) |
| `io.bounded-authority/consumption-record` | active | An eight-field record of what a request used: [specification](../../../spec/bap-consumption-record.md) |

## Attestation profiles

These are signed statements with their own `typ` and their own verification function. They are not
grants. [Governance](../project/governance.md#byte-distinct-sibling-attestation-profiles) defines the
class.

| Identity | Status | Protected `typ` | Definition |
|---|---|---|---|
| `bap-role-attestation/1` | active | `ba+role-attestation` | A subject key's `issuer` or `holder` role during a time window: [specification](../../../spec/bap-role-attestation-v1.md) |
| `bap-role-attestation-es256/1` | active | `ba+role-attestation-es256` | A P-256 subject key's `issuer` or `holder` role during a time window: [specification](../../../spec/bap-role-attestation-es256-v1.md) |
| `bap-holder-custody-attestation/1` | active | `ba+holder-custody-attestation` | A holder key's `standard` or `hosted` custody class during a time window: [specification](../../../spec/bap-holder-custody-attestation-v1.md) |
| `bap-content-assertion/1` | active | `ba+content-assertion` | A statement about exact content and its successors: [specification](../../../spec/bap-content-assertion-v1.md) |
| `bap-content-assertion-es256/1` | active | `ba+content-assertion-es256` | The P-256 form of the content assertion: [specification](../../../spec/bap-content-assertion-es256-v1.md) |
| `bap-signed-response/http/1` | active | `ba+signed-response` | The status and content digest of an HTTP response: [specification](../../../spec/bap-signed-response-http-v1.md) |
| `bap-session-bounds` | active | `ba+session-bounds` | An issuer's limits for an agent session: [specification](../../../spec/bap-session-bounds.md) |
| `bap-enforcement-acknowledgment` | active | `ba+enforcement-acknowledgment` | A host's acknowledgment of those limits: [specification](../../../spec/bap-session-bounds.md) |
| `bap-budget-window/1` | active | `ba+budget-window` | An amount for one service, time window and grant: [specification](../../../spec/bap-budget-window-v1.md) |
| `bap-signed-response-es256/http/1` | reserved | `ba+signed-response-es256` | ES256 form with no accepted bytes |
| `bap-session-bounds-es256` | reserved | `ba+session-bounds-es256` | ES256 form with no accepted bytes |
| `bap-enforcement-acknowledgment-es256` | reserved | `ba+enforcement-acknowledgment-es256` | ES256 form with no accepted bytes |

The `ba+budget-assertion` statement has no separate profile identity. Its
[specification](../../../spec/bap-budget-assertion.md) names it by its `typ`.

## Content profiles

These names identify content that a content assertion covers.

| Identity | Status | Definition |
|---|---|---|
| `bap-action-approval/1` | active | Approval of one exact action: [specification](../../../spec/bap-action-approval-v1.md), with its [record descriptor](../../../spec/bap-action-approval-v1.md#record-profile-identity) |
| `io.bounded-authority/approval-document` | active | A request that a person or device reads before approving, in document revisions 1 and 2: [specification](../../../spec/bap-approval-document.md) |
| `io.bounded-authority/approval-answer` | active | The signed answer to an approval document: [specification](../../../spec/bap-approval-document.md) |
| `io.bounded-authority/effect-statement` | active | What happened after an approval: [specification](../../../spec/bap-effect-statement.md) |
| `io.bounded-authority/evidence-archive` | active | A file that holds an approval and its evidence: [specification](../../../spec/bap-evidence-archive.md) |
| `io.bounded-authority/withdrawal-list` | active | The root grant's digest and the sorted digests of withdrawn grants: [specification](../../../spec/bap-delegated-grant.md) |

## Selector kinds

| Kind | Status | Semantics |
|---|---|---|
| `all` | active | Matches any argument root |
| `equals` | active | Non-empty object path must exist; tagged semantic identity with the given value |
| `one_of` | active | Non-empty object path must exist; tagged semantic identity with any listed value |
| `lte` | active | Inclusive upper bound requiring the value at the path to be same-tag numeric and numerically ≤ the bound (comparison on the closed decoder-bounded numeric domain; cross-tag does not match); full mechanism specified in [`spec/bap-v2.md` § 4](../../../spec/bap-v2.md#selectors), active in the contract-major 2 closed profile and inherited unchanged by the contract-major 3 closed profile (the contract-major 1 profile rejects the kind) |
| `gte` | active | Inclusive lower bound requiring the value at the path to be same-tag numeric and numerically ≥ the bound (comparison on the closed decoder-bounded numeric domain; cross-tag does not match); full mechanism specified in [`spec/bap-v2.md` § 4](../../../spec/bap-v2.md#selectors), active in the contract-major 2 closed profile and inherited unchanged by the contract-major 3 closed profile (the contract-major 1 profile rejects the kind) |

Delegation adds no selector kind. A delegated grant narrows its parent by adding existing selectors.

## Operation names

Operation names are issuer-defined, not centrally enumerated. The registry governs the namespace,
not the names: bare names (`read`, `write_record`) are deployment-scoped with no cross-deployment
meaning. Operation names that several organizations share use reverse-DNS prefixes
(`com.example.billing/refund`). The `ba.` prefix is reserved for protocol-defined operations and
MUST NOT be used by deployments.

| Protocol operation | Status | Arguments |
|---|---|---|
| `ba.acp.permission.approve` | active | The exact request and selected option: [specification](../../../spec/bap-permission-answer.md) |
| `ba.acp.session.create` | active | The complete session: [specification](../../../spec/bap-session-bounds.md) |

A protocol operation name grants no authority by itself.

## Message extension keys

These keys carry credentials in the `_meta` field of another protocol's messages.

| Key | Protocol | Value |
|---|---|---|
| `io.bounded-authority/capability-authorization` | Model Context Protocol | Exactly `{grant, proof}` |
| `io.bounded-authority/agent-client-binding` | Agent Client Protocol | Exactly one of `permission_request`, `permission_answer`, `session` or `enforcement_acknowledgment` |

The [permission answer](../../../spec/bap-permission-answer.md#req-pa-carriage-acp-carriage) and
[session bounds](../../../spec/bap-session-bounds.md) specifications define the second key.

## Chain rows

A major-1 chain row can have an `offline` member whose only value is `true`. Only the
[offline chain](../../../spec/bap-offline-chain.md) functions accept such a row.

## IANA

The `ba_*` claims and `application/ba-*+jwt` media types are not registered with IANA. Until they
are, this document is the authoritative namespace and the `ba_` and `ba+` prefixes avoid collisions.

The media-type column names the media type for each value. It is a different namespace from the wire
`typ`, and wire values do not change when a media type is registered. The
[JWT claims](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/iana/jwt-claims.md) and
[media types](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/implementers/iana/media-types.md)
pages give the fields for each name.
