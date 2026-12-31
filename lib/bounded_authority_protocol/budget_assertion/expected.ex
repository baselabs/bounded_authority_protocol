defmodule BoundedAuthorityProtocol.BudgetAssertion.Expected do
  @moduledoc "The trusted issuer keys, identities, lowest sequence and time that a caller expects."
  @enforce_keys [:root_keys, :issuer, :audience, :min_seq, :now, :bounds]
  defstruct @enforce_keys
  @typedoc "Caller-selected trusted root keys, identities, sequence floor and evaluation time."
  @type t :: %__MODULE__{
          root_keys: [BoundedAuthorityProtocol.V1.HistoricalPublicKey.t()],
          issuer: binary(),
          audience: binary(),
          min_seq: non_neg_integer(),
          now: integer(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.Expected do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.Expected<redacted>")
end
