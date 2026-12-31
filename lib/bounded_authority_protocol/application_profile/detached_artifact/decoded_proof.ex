defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof do
  @moduledoc "Decoded fields of a detached-artifact proof whose signature is not checked."
  @enforce_keys [
    :version,
    :proof_id,
    :issued_at,
    :nonce,
    :invocation_id,
    :operation,
    :grant_hash,
    :request_hash,
    :holder_public_key,
    :holder_thumbprint,
    :artifact_digest,
    :artifact_format,
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Parsed detached-artifact proof claims whose signature and trust remain unevaluated."

  @type t :: %__MODULE__{
          version: 2,
          proof_id: binary(),
          issued_at: integer(),
          nonce: nil | binary(),
          invocation_id: binary(),
          operation: binary(),
          grant_hash: binary(),
          request_hash: binary(),
          holder_public_key: binary(),
          holder_thumbprint: binary(),
          artifact_digest: binary(),
          artifact_format: binary(),
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof<redacted>"
      )
end
