defmodule BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow do
  @moduledoc """
  Decoded budget-window fields whose signature, window and trust are not checked. Functions that
  need verified facts refuse this value.
  """

  @enforce_keys [
    :version,
    :attestor_key_id,
    :jti,
    :iss,
    :aud,
    :budget,
    :grant_digest,
    :unit,
    :allot,
    :seq,
    :window_start,
    :window_end,
    :iat,
    :nbf,
    :exp,
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Parsed budget-window claims whose signature and trust remain unevaluated."

  @type t :: %__MODULE__{
          version: 1,
          attestor_key_id: binary(),
          jti: binary(),
          iss: binary(),
          aud: binary(),
          budget: binary(),
          grant_digest: binary(),
          unit: binary(),
          allot: non_neg_integer(),
          seq: pos_integer(),
          window_start: non_neg_integer(),
          window_end: non_neg_integer(),
          iat: non_neg_integer(),
          nbf: non_neg_integer(),
          exp: non_neg_integer(),
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow<redacted>"
      )
end
