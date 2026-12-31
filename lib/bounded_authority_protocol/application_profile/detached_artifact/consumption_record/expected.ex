defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected do
  @moduledoc "The journal record, trusted issuer and request context that a caller expects."
  @enforce_keys [
    :record,
    :trusted_issuer,
    :issuer,
    :audience,
    :cast_arguments,
    :evaluation_time,
    :clock_skew,
    :proof_max_age,
    :nonce,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Independent journal, request and trusted issuer context."
  @type t :: %__MODULE__{
          record:
            BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.t(),
          trusted_issuer: BoundedAuthorityProtocol.V1.TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value(),
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()},
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected<redacted>"
      )
end
