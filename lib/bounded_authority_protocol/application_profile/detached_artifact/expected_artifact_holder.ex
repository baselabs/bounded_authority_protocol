defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder do
  @moduledoc """
  Host-derived trust, timing, and independently computed artifact target for holder verification.
  """

  alias BoundedAuthorityProtocol.V1.{Bounds, TrustedIssuer}

  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :artifact_digest,
    :artifact_format,
    :evaluation_time,
    :clock_skew,
    :proof_max_age,
    :nonce,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Host-derived context for authenticating a detached-artifact holder."
  @type t :: %__MODULE__{
          trusted_issuer: TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          artifact_digest: <<_::256>>,
          artifact_format: binary(),
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()},
          bounds: Bounds.t() | map()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder<redacted>"
      )
end
