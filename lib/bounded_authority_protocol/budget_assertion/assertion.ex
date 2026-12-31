defmodule BoundedAuthorityProtocol.BudgetAssertion.Assertion do
  @moduledoc "The fields an issuer signs to state a budget ceiling and the total spent."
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
    :iat
  ]
  defstruct @enforce_keys
  @typedoc "Root-signed budget ceiling and cumulative spending claims for one grant."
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
          iat: integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.Assertion do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.Assertion<redacted>")
end
