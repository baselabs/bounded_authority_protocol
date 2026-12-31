defmodule BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow do
  @moduledoc """
  The trusted key, issuer, budget, unit, audience, grant, lowest sequence, oldest age and time that
  a caller expects.

  Take the issuer, budget and unit from your own configuration. Pass the amount drawn to
  `BoundedAuthorityProtocol.BudgetWindow.V1.allotment_headroom/2`, not here.
  """

  @enforce_keys [
    :attestor,
    :issuer,
    :audience,
    :budget,
    :unit,
    :grant_digest,
    :min_seq,
    :max_age,
    :now,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Already-trusted attestor and explicit identity, freshness and grant bindings."

  @type t :: %__MODULE__{
          attestor: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(),
          issuer: binary(),
          audience: binary(),
          budget: binary(),
          unit: binary(),
          grant_digest: binary(),
          min_seq: non_neg_integer(),
          max_age: non_neg_integer(),
          now: non_neg_integer(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow<redacted>"
      )
end
