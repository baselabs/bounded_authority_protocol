defmodule BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts do
  @moduledoc """
  Verified budget-window facts: the issuer, amount, unit, service, grant and window.

  They do not say how much of the amount is left, and they grant no authority to act. The caller
  keeps the total drawn and makes the decision.
  """

  @enforce_keys [
    :version,
    :attestor_key_id,
    :attestor_key_fingerprint,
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
    :digest,
    :verification,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Verified budget-window claims and digests with trust left unevaluated."

  @type t :: %__MODULE__{
          version: 1,
          attestor_key_id: binary(),
          attestor_key_fingerprint: binary(),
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
          digest: binary(),
          verification: :signature_and_window,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts<redacted>"
      )
end
