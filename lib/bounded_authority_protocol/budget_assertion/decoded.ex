defmodule BoundedAuthorityProtocol.BudgetAssertion.Decoded do
  @moduledoc "Decoded budget assertion fields whose signature is not checked."
  @enforce_keys [
    :key_id,
    :jti,
    :iss,
    :aud,
    :grant_digest,
    :currency,
    :cap,
    :spent,
    :seq,
    :window_start,
    :window_end,
    :iat,
    :verification
  ]
  defstruct @enforce_keys
  @typedoc "Parsed budget assertion claims whose signature and trust remain unevaluated."
  @type t :: %__MODULE__{
          key_id: binary(),
          jti: binary(),
          iss: binary(),
          aud: binary(),
          grant_digest: binary(),
          currency: binary(),
          cap: non_neg_integer(),
          spent: non_neg_integer(),
          seq: pos_integer(),
          window_start: integer(),
          window_end: integer(),
          iat: integer(),
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.Decoded do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.Decoded<redacted>")
end
