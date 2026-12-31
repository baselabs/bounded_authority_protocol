defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact do
  @moduledoc "The trusted issuer, request context and artifact digest that a caller expects."
  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :invocation_id,
    :operation,
    :cast_arguments,
    :artifact_digest,
    :artifact_format,
    :evaluation_time,
    :clock_skew,
    :proof_max_age,
    :nonce,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Already-trusted issuer and explicit artifact, request and evaluation context."

  @type t :: %__MODULE__{
          trusted_issuer: BoundedAuthorityProtocol.V1.TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          invocation_id: binary(),
          operation: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value(),
          artifact_digest: binary(),
          artifact_format: binary(),
          evaluation_time: integer(),
          clock_skew: non_neg_integer(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()},
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact<redacted>"
      )
end
