defmodule BoundedAuthorityProtocol.Delegation.Grant do
  @moduledoc "The fields a holder signs to delegate part of its grant to another holder."
  @enforce_keys [
    :parent_compact,
    :signer_public_key,
    :issuer,
    :grant_id,
    :audiences,
    :issued_at,
    :not_before,
    :expires_at,
    :holder_thumbprint,
    :operations,
    :depth,
    :offline
  ]
  defstruct @enforce_keys

  @typedoc "Producer input for a delegated grant with optional offline ceilings."
  @type t :: %__MODULE__{
          parent_compact: binary(),
          signer_public_key: binary(),
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V2.Operation.t()],
          depth: 0..16,
          offline: BoundedAuthorityProtocol.OfflineGrant.Limits.t() | nil
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.Grant do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.Grant<redacted>")
end
