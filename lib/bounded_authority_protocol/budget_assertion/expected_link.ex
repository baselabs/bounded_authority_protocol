defmodule BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink do
  @moduledoc "The trusted issuer keys, identities, lowest sequences and time that a caller expects for one link."
  @enforce_keys [:root_keys, :issuer, :audience, :parent_min_seq, :child_min_seq, :now, :bounds]
  defstruct @enforce_keys

  @typedoc "Trusted roots and independent accounting sequence floors."
  @type t :: %__MODULE__{
          root_keys: [BoundedAuthorityProtocol.V1.HistoricalPublicKey.t()],
          issuer: binary(),
          audience: binary(),
          parent_min_seq: non_neg_integer(),
          child_min_seq: non_neg_integer(),
          now: integer(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink<redacted>")
end
