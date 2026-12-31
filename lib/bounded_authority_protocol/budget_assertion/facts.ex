defmodule BoundedAuthorityProtocol.BudgetAssertion.Facts do
  @moduledoc "Verified budget assertion bindings, without the ceiling, total or currency. They grant no authority to act."
  @enforce_keys [
    :version,
    :key_id,
    :key_fingerprint,
    :jti,
    :iss,
    :aud,
    :grant_digest,
    :seq,
    :window_start,
    :window_end,
    :iat,
    :digest,
    :verification,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Verified assertion identifiers, sequence, times and digests; never spending authority."
  @type t :: %__MODULE__{
          version: 2,
          key_id: binary(),
          key_fingerprint: binary(),
          jti: binary(),
          iss: binary(),
          aud: binary(),
          grant_digest: binary(),
          seq: pos_integer(),
          window_start: integer(),
          window_end: integer(),
          iat: integer(),
          digest: binary(),
          verification: :signature_and_window,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.Facts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.Facts<redacted>")
end
