defmodule BoundedAuthorityProtocol do
  @moduledoc """
  Deterministic protocol verification for cryptographically bounded
  proof-of-possession authority.

  This module holds no functions. Every protocol behavior lives in an explicitly named
  namespace; there is no implicit latest profile and no unversioned entry point:

    * `BoundedAuthorityProtocol.V1`, `BoundedAuthorityProtocol.V2`, and
      `BoundedAuthorityProtocol.V3`: contract-majors 1, 2, and 3 (grants, holder proofs,
      consumption chains, boundary anchors, key transitions, and anchored exports), with
      public submodules such as `BoundedAuthorityProtocol.V1.Json` and
      `BoundedAuthorityProtocol.V1.Base64Url`.
    * `BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1`: the byte-distinct
      literal-loopback HTTP proof profile.
    * `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact`: proofs over an exact file,
      message or local payload, with `ToolCall` and `ConsumptionRecord` for two fixed uses.
      `BoundedAuthorityProtocol.QueryProjection` prepares the arguments of a client query.
    * `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer` and
      `BoundedAuthorityProtocol.SessionBounds`: a person's answer to an agent permission request,
      and signed limits on an agent session.
    * `BoundedAuthorityProtocol.Delegation`, `BoundedAuthorityProtocol.OfflineGrant` and
      `BoundedAuthorityProtocol.BudgetAssertion`: passing on part of a grant, use without a
      connection, and a ceiling on total use.
    * `BoundedAuthorityProtocol.RoleAttestation.V1`,
      `BoundedAuthorityProtocol.ContentAssertion.V1`,
      `BoundedAuthorityProtocol.SignedResponse.V1`, and
      `BoundedAuthorityProtocol.BudgetWindow.V1`: signed statements about a key's role, exact
      content, an HTTP response and an amount for one time window.
    * `BoundedAuthorityProtocol.HolderCustodyAttestation.V1`: the standalone profile for verifying
      a signed description of how a holder key is held.
    * `BoundedAuthorityProtocol.ContentAssertion.ES256.V1`: standalone ES256 content assertions.
    * `BoundedAuthorityProtocol.RoleAttestation.ES256.V1`: role bindings for P-256 keys.
    * `BoundedAuthorityProtocol.ActionApproval.V1`: approval verification for one exact request.
    * `BoundedAuthorityProtocol.ApprovalDocument`, `BoundedAuthorityProtocol.EffectStatement` and
      `BoundedAuthorityProtocol.EvidenceArchive`: a passkey approval of a grant, a statement of
      what an action changed, and signed captures a recipient can check for completeness.
      `BoundedAuthorityProtocol.ApprovalDocument.V2` also covers the host's own terms.
    * `BoundedAuthorityProtocol.Ed25519` and `BoundedAuthorityProtocol.Es256`: the signature
      rules each suite's verification and producer surfaces share.

  Credential and evidence verifiers return `{:ok, facts}` or `{:error, :invalid}`; facts have
  redacted inspection. Offline-chain checks in `BoundedAuthorityProtocol.V1` return `{:ok, facts, offline_count}`.
  `BoundedAuthorityProtocol.BudgetAssertion.headroom/3` returns `{:ok, remaining}` or
  `{:error, :exceeded}`. Detached-artifact consumption-record checks also refuse delegated
  records with `{:error, :delegated_record_unsupported}`.
  `BoundedAuthorityProtocol.ContentAssertion.V1.verify_successor/4` and its ES256 counterpart
  verify both compacts before checking lineage. They return `{:ok, %Succession{}}` or
  `{:error, :invalid}`. Public signature and key predicates return booleans. No result
  is an authorization decision. Already-trusted public keys and time are explicit inputs; this
  package has no private-key access or custody. `BoundedAuthorityProtocol.V1.Bounds.maximum/0`
  returns its struct directly; the conformance CLI returns an integer exit status, `0`, `1` or
  `2`. See the API result matrix and start with the getting-started guide.
  """
end
