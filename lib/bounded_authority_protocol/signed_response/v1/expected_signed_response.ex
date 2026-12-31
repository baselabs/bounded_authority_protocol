defmodule BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse do
  @moduledoc """
  Explicit responder key, exact identities, request and host bindings, the received content, and
  bounds. No `now`: the profile consults no clock.
  """

  @enforce_keys [
    :responder,
    :issuer,
    :audience,
    :request_digest,
    :status,
    :content,
    :context_digest,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Already-trusted responder and explicit expected response bindings."

  @type t :: %__MODULE__{
          responder: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(),
          issuer: binary(),
          audience: binary(),
          request_digest: binary(),
          status: 200..599,
          content: binary(),
          context_digest: binary(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse<redacted>"
      )
end
