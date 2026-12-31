defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts do
  @moduledoc """
  Closed redacted facts of a verified detached-artifact request that its grant does not cover.

  `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.classify_request/2` returns them in
  `{:outside, facts}`, with the fields of
  `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts`. They do not say
  which part of the grant refused the request.
  """
  @enforce_keys [
    :version,
    :issuer,
    :grant_id,
    :issuer_key_fingerprint,
    :holder_thumbprint,
    :matched_audience,
    :issued_at,
    :not_before,
    :expires_at,
    :authorization,
    :proof_id,
    :invocation_id,
    :operation,
    :grant_hash,
    :request_hash,
    :proof_issued_at,
    :artifact_digest,
    :artifact_format
  ]
  defstruct @enforce_keys

  @typedoc "Verified grant, request and artifact bindings whose request the grant does not cover."

  @type t :: %__MODULE__{
          version: 2,
          issuer: binary(),
          grant_id: binary(),
          issuer_key_fingerprint: binary(),
          holder_thumbprint: binary(),
          matched_audience: binary(),
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          authorization: :not_evaluated,
          proof_id: binary(),
          invocation_id: binary(),
          operation: binary(),
          grant_hash: binary(),
          request_hash: binary(),
          proof_issued_at: integer(),
          artifact_digest: binary(),
          artifact_format: binary()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts<redacted>"
      )
end
