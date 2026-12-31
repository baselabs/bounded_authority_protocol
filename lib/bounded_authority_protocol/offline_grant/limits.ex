defmodule BoundedAuthorityProtocol.OfflineGrant.Limits do
  @moduledoc "The offline limits an issuer signs into a grant. The host enforces them."
  @enforce_keys [:count, :currency, :value, :window_end, :freshness]
  defstruct @enforce_keys
  @typedoc "Signed count, currency, value, window and freshness ceilings for an offline grant."
  @type t :: %__MODULE__{
          count: pos_integer(),
          currency: binary(),
          value: pos_integer(),
          window_end: integer(),
          freshness: pos_integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.OfflineGrant.Limits do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.OfflineGrant.Limits<redacted>")
end
