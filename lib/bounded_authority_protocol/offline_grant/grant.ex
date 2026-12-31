defmodule BoundedAuthorityProtocol.OfflineGrant.Grant do
  @moduledoc "The fields an issuer signs for an offline grant."
  @enforce_keys [
    :key_id,
    :issuer,
    :grant_id,
    :audiences,
    :issued_at,
    :not_before,
    :expires_at,
    :holder_thumbprint,
    :operations,
    :limits
  ]
  defstruct @enforce_keys
  @typedoc "Major-2 grant producer input with the closed offline limit extension."
  @type t :: %__MODULE__{
          key_id: binary(),
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V2.Operation.t()],
          limits: BoundedAuthorityProtocol.OfflineGrant.Limits.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.OfflineGrant.Grant do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.OfflineGrant.Grant<redacted>")
end
