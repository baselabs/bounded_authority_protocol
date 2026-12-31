defmodule BoundedAuthorityProtocol.Delegation.Expected do
  @moduledoc "The trusted issuer and context that a caller expects for a delegation chain."
  @enforce_keys [
    :root_keys,
    :issuer,
    :audience,
    :max_depth,
    :max_withdrawal_age,
    :evaluation_time,
    :clock_skew,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Trusted roots, chain limits and explicit evaluation context."
  @type t :: %__MODULE__{
          root_keys: [BoundedAuthorityProtocol.V1.HistoricalPublicKey.t()],
          issuer: binary(),
          audience: binary(),
          max_depth: 1..16,
          max_withdrawal_age: pos_integer(),
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.Expected do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.Expected<redacted>")
end
