defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof do
  @moduledoc "Decoded fields of a permission-answer proof whose signature is not checked."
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
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Parsed permission-answer proof claims whose signature and trust remain unevaluated."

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
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof<redacted>"
      )
end
