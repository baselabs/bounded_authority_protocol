defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof do
  @moduledoc "The fields a holder signs to submit one artifact."
  @enforce_keys [
    :holder_public_key,
    :proof_id,
    :issued_at,
    :nonce,
    :invocation_id,
    :operation,
    :grant_compact,
    :cast_arguments,
    :artifact_digest,
    :artifact_format
  ]
  defstruct @enforce_keys

  @typedoc "Holder proof input binding a major-2 grant to an artifact and typed request."

  @type t :: %__MODULE__{
          holder_public_key: binary(),
          proof_id: binary(),
          issued_at: integer(),
          nonce: nil | binary(),
          invocation_id: binary(),
          operation: binary(),
          grant_compact: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value(),
          artifact_digest: binary(),
          artifact_format: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof<redacted>"
      )
end
