# Choosing a profile

Use this guide to select the wire profile and Elixir namespace for a host verification boundary.

The package carries several closed wire profiles side by side. Each has its own namespace,
specification, and certified corpus, and each rejects every other profile's bytes. A service
picks one per boundary, explicitly, and never infers a profile from the input or retries another
after a rejection.

## The short answer

| You need | Use | Suite |
|---|---|---|
| Grants and proofs with Ed25519 keys and exact-value selectors | Contract-major 1, `BoundedAuthorityProtocol.V1` | `BAP1-Ed25519-SHA256` |
| The same, plus numeric ranges (`lte`, `gte`) in selectors | Contract-major 2, `BoundedAuthorityProtocol.V2` | `BAP2-Ed25519-SHA256` |
| P-256 keys (ES256), for example keys that live in a cloud KMS or an HSM without Ed25519 | Contract-major 3, `BoundedAuthorityProtocol.V3` | `BAP3-ES256-SHA256` |
| Proofs to a development listener on `127.0.0.1` or `[::1]` over plain HTTP | Local-loopback HTTP, `BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1` | Ed25519 |
| A signed statement that a key holds the `issuer` or `holder` role | Role attestation, `BoundedAuthorityProtocol.RoleAttestation.V1` | Ed25519 |
| A signed statement that a P-256 key holds the `issuer` or `holder` role | ES256 role attestation, `BoundedAuthorityProtocol.RoleAttestation.ES256.V1` | ES256 |
| A signed statement about how a holder key is held | Holder custody attestation, `BoundedAuthorityProtocol.HolderCustodyAttestation.V1` | Ed25519 |
| A signed statement binding the digest of exact content bytes to a context and lineage | Content assertion, `BoundedAuthorityProtocol.ContentAssertion.V1` | Ed25519 |
| A standalone assertion binding exact content to a P-256 attestor | ES256 content assertion, `BoundedAuthorityProtocol.ContentAssertion.ES256.V1` | ES256 |
| Approval of one action for a specific request revision and resource set | Action approval, `BoundedAuthorityProtocol.ActionApproval.V1` | EdDSA or ES256, chosen by the host |
| Authority over an exact file, message or local payload | Detached artifact, `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact` | Ed25519, contract-major 2 grant |
| Authority over one MCP `tools/call` | `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall`, then detached verification | Ed25519, contract-major 2 grant |
| Authority over the effective query a client sent | Query projection, `BoundedAuthorityProtocol.QueryProjection`, then detached verification | Ed25519, contract-major 2 grant |
| A person's answer to an Agent Client Protocol permission request | Permission answer, `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer` | Ed25519, contract-major 2 grant |
| Signed limits on an agent session and the host's signed acknowledgment | Session bounds, `BoundedAuthorityProtocol.SessionBounds` | Ed25519 |
| A holder passing on part of a grant to another holder | Delegated grant, `BoundedAuthorityProtocol.Delegation` | Ed25519, contract-major 2 grant |
| A grant that a device can accept while it cannot reach the issuer | Offline grant, `BoundedAuthorityProtocol.OfflineGrant` | Ed25519, contract-major 2 |
| A chain that shows which requests were accepted offline | Offline chain, the `offline` functions in `BoundedAuthorityProtocol.V1` | Ed25519 anchors, contract-major 1 |
| A ceiling on the total use of one grant | Budget assertion, `BoundedAuthorityProtocol.BudgetAssertion` | Ed25519, contract-major 2 grant |
| An amount for one service and one time window | Budget window, `BoundedAuthorityProtocol.BudgetWindow.V1` | Ed25519 |
| A holder's signed record of what a request used | Consumption record, `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord` | Ed25519, contract-major 2 grant |
| A signed HTTP response bound to its request | Signed response, `BoundedAuthorityProtocol.SignedResponse.V1` | Ed25519 |
| A person's approval of a grant with a passkey | Approval document, `BoundedAuthorityProtocol.ApprovalDocument` | ES256 or RS256 passkeys |
| The same approval, covering conditions your service enforces outside the grant | Approval document revision 2, `BoundedAuthorityProtocol.ApprovalDocument.V2` | ES256 or RS256 passkeys |
| A signed statement of what an action changed | Effect statement, `BoundedAuthorityProtocol.EffectStatement` | Ed25519 |
| Signed captures of records that a recipient can check for completeness | Evidence archive, `BoundedAuthorityProtocol.EvidenceArchive` | Ed25519 |

If none of the special cases apply, start with contract-major 1. Move to contract-major 2 when a
grant must cap a number, and to contract-major 3 when your keys must be P-256.

## Contract-majors

A contract-major is a complete, closed wire profile. Contract-majors 1, 2, and 3 share the same
model (a grant, a proof per request, the evidence formats, the bounds, and the facts) and the
same function names; they differ in the suite and the selector kinds.

| | Contract-major 1 | Contract-major 2 | Contract-major 3 |
|---|---|---|---|
| Signature | EdDSA over Ed25519 | EdDSA over Ed25519 | ECDSA over P-256 (ES256), raw `r \|\| s`, low S |
| Public key | 32 bytes | 32 bytes | 65-byte uncompressed point |
| Holder thumbprint | `V1.Jwk.public_key_thumbprint_raw/2` | `V1.Jwk.public_key_thumbprint_raw/2` | `V3.EcJwk.public_key_thumbprint_raw/2` |
| Selector kinds | `equals`, `one_of`, `all` | adds `lte`, `gte` | adds `lte`, `gte` |
| `v` claim | `1` | `2` | `3` |
| Specification | [`bap-v1.md`](../../../spec/bap-v1.md) | [`bap-v2.md`](../../../spec/bap-v2.md) | [`bap-v3.md`](../../../spec/bap-v3.md) |
| Certified corpus | 283 cases | 268 cases | 292 cases |

Every artifact names its contract-major in its signed bytes (the payload `v` claim, and the
domain separators of every digest), so a verifier can tell them apart without guessing. A
grant and its proofs always come from the same contract-major: a contract-major 1 proof never
pairs with a contract-major 3 grant.

Each contract-major is frozen: its accepted bytes and verdicts never change, except through a
soundness repair recorded in the [errata registry](../project/errata.md). New capabilities arrive as a
new contract-major or a new sibling profile, side by side with the existing ones. A deployment
can accept several contract-majors at once by routing each boundary to one of them, for example
by the route or the client's registration, never by trying each in turn.

## Sibling profiles

A sibling profile reuses the shared building blocks but has its own protected `typ`, its own
API, and its own corpus.

- **Local-loopback HTTP** (`typ: "ba+loopback-proof"`) replaces the standard proof for a
  listener on a literal loopback address. It requires a server nonce, admits only
  `http://127.0.0.1` and `http://[::1]` targets, and pairs with a contract-major 1 grant.
  Loopback HTTP is not TLS and does not isolate one local process from another
  ([spec](../../../spec/bap-local-loopback-http-v1.md)).
- **Role attestation** (`typ: "ba+role-attestation"`) is a standalone artifact in which an
  attestor key binds a subject key to the `issuer` or `holder` role for a window inside the
  attestor key's own validity ([spec](../../../spec/bap-role-attestation-v1.md)).
- **ES256 role attestation** (`typ: "ba+role-attestation-es256"`) binds a P-256 subject key
  to a role using a P-256 attestor ([spec](../../../spec/bap-role-attestation-es256-v1.md)).
- **Holder custody attestation** (`typ: "ba+holder-custody-attestation"`) describes a
  holder key's custody class during a bounded window. The verifier returns custody facts with
  `trust: :not_evaluated` ([spec](../../../spec/bap-holder-custody-attestation-v1.md)).
- **Content assertion** (`typ: "ba+content-assertion"`) is a standalone artifact that binds the
  SHA-256 digest of exact content bytes to an issuer, audience, lineage subject, semantic
  profile, window, and predecessor ([spec](../../../spec/bap-content-assertion-v1.md)).
- **Detached artifact** (`typ: "ba+artifact-proof"`) binds a holder proof to the exact bytes of a
  file, message or local payload instead of an HTTP target
  ([guide](../../how-to/detached-artifact.md), [spec](../../../spec/bap-detached-artifact.md)).
  [Tool calls](../../how-to/tool-call-artifact.md) and
  [query projections](../../how-to/query-projection.md) define the artifact bytes for those two uses.
- **Permission answer** (`typ: "ba+permission-answer-proof"`) binds one selected option to the
  pending request, session and invocation ([guide](../../how-to/permission-answer.md)).
- **Session bounds** (`typ: "ba+session-bounds"`) binds a proposed agent session to an issuer's
  signed policy and an expected build ([guide](../../how-to/session-bounds.md)).
- **Delegated grant** (`typ: "ba+cap-delegated"`) lets a holder sign a narrower grant for another
  holder, checked with signed withdrawal evidence ([guide](../../how-to/delegation.md)).
- **Offline grant** (`typ: "ba+cap-offline"`) carries the issuer's limits for use without a connection
  ([guide](../../how-to/offline-grant.md)). An [offline chain](../../how-to/offline-chain.md) records
  that use.
- **Budget assertion** (`typ: "ba+budget-assertion"`) and **budget window**
  (`typ: "ba+budget-window"`) limit the total use of a grant
  ([guide](../../how-to/budget-assertion.md)).
- **Signed response** (`typ: "ba+signed-response"`) binds an HTTP status and content to the request
  it answers ([spec](../../../spec/bap-signed-response-http-v1.md)).
- **Approval documents and effect statements** record what a person approved with a passkey and what
  an action then changed ([guide](../../how-to/approve-a-grant-with-a-passkey.md)). Document revision 2
  also covers your service's own terms ([guide](../../how-to/approve-a-grant-with-host-terms.md)).
- **Evidence archives** let a recipient check that signed captures are complete and unchanged
  ([guide](../../how-to/verify-an-evidence-archive.md)).

The attestation profiles are not credentials: a verified attestation or assertion is evidence of
a binding, with `trust: :not_evaluated`. Which attestor to trust and what a role or an assertion
permits stay with you.

## Signature suites

`BoundedAuthorityProtocol.Ed25519` and `BoundedAuthorityProtocol.Es256` own the signature rules
every profile applies. You call them directly at two points: when you admit a key (key
acceptance, and for Ed25519 the torsion-free check at enrollment), and, for ES256, when you turn a
KMS or HSM signature into the wire form (`Es256.der_to_raw/1`, then `Es256.normalize_low_s/1`).
[Recipes](../../how-to/recipes.md#es256-from-a-kms-or-hsm) shows the second.

## Other languages

Verifiers exist for TypeScript, Python, Rust, and Go. Each one's coverage of the sibling profiles
differs; see [Other languages](../sdks/other-languages.md).

## Select the evidence profile independently of the grant suite

Use [ES256 content assertions](../../../spec/bap-content-assertion-es256-v1.md) for
standalone signed content. Contract-major 3 defines P-256 grants, holder proofs,
and associated archive artifacts. Its compacts have their own wire contract.

Use [action approval](../../../spec/bap-action-approval-v1.md) when the signed
content must bind an exact host request. The host selects the attestation suite
before verification and supplies the expected action, revision and resources.
