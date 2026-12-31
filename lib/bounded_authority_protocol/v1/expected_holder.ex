defmodule BoundedAuthorityProtocol.V1.ExpectedHolder do
  @moduledoc """
  Host-derived trust, timing, and normalized HTTP target for holder verification.
  """

  alias BoundedAuthorityProtocol.V1.{Bounds, TrustedIssuer}

  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :method,
    :target_uri,
    :evaluation_time,
    :clock_skew,
    :proof_max_age,
    :nonce,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Host-derived context for authenticating a grant and an HTTP holder proof."
  @type t :: %__MODULE__{
          trusted_issuer: TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          method: binary(),
          target_uri: binary(),
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()},
          bounds: Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.V1.ExpectedHolder do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.V1.ExpectedHolder<redacted>")
end
