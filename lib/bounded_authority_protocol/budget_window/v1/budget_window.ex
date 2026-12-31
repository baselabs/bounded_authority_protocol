defmodule BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow do
  @moduledoc """
  The fields an issuer signs to allot an amount to one service for one time window and one grant.
  """

  @enforce_keys [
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
    :exp
  ]
  defstruct @enforce_keys

  @typedoc "Producer claims for a canonical signed budget-window attestation."

  @type t :: %__MODULE__{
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
          exp: non_neg_integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow<redacted>")
end
