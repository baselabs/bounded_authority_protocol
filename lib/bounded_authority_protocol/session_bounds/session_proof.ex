defmodule BoundedAuthorityProtocol.SessionBounds.SessionProof do
  @moduledoc "Challenged major-2 holder proof producer input for session creation."

  @enforce_keys [
    :holder_public_key,
    :grant_compact,
    :proof_id,
    :invocation_id,
    :issued_at,
    :nonce,
    :target_uri,
    :intent
  ]
  defstruct @enforce_keys

  @typedoc "Holder proof input for the major-2 session-creation request."

  @type t :: %__MODULE__{
          holder_public_key: binary(),
          grant_compact: binary(),
          proof_id: binary(),
          invocation_id: binary(),
          issued_at: integer(),
          nonce: binary(),
          target_uri: binary(),
          intent: BoundedAuthorityProtocol.SessionBounds.SessionIntent.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.SessionProof do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.SessionProof<redacted>")
end
