defmodule BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement do
  @moduledoc "Caller-pinned issuer, build, challenge, evaluation time, and replay snapshot."

  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :build_identity,
    :nonce,
    :decision_id,
    :evaluation_time,
    :clock_skew,
    :seen_nonces,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Trusted issuer and explicit statement identities, time and nonce observations."

  @type t :: %__MODULE__{
          trusted_issuer: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(),
          issuer: binary(),
          audience: binary(),
          build_identity: binary(),
          nonce: binary(),
          decision_id: binary(),
          evaluation_time: integer(),
          clock_skew: integer(),
          seen_nonces: [binary()],
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement<redacted>"
      )
end
