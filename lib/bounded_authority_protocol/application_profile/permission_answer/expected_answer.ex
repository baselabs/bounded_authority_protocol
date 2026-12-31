defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer do
  @moduledoc "The trusted issuer, pending request and allowed options that a caller expects."
  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :invocation_id,
    :request,
    :allowed_options,
    :evaluation_time,
    :clock_skew,
    :proof_max_age,
    :nonce,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Trusted issuer, expected permission request, allowed options and explicit time context."

  @type t :: %__MODULE__{
          trusted_issuer: BoundedAuthorityProtocol.V1.TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          invocation_id: binary(),
          request: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.t(),
          allowed_options: [binary()],
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()},
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer<redacted>"
      )
end
