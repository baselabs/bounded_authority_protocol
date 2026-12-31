defmodule BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse do
  @moduledoc """
  Producer inputs for a signed HTTP response.

  `content` is the HTTP message content with no content coding applied; the signing input
  computes `body_digest` from it, so producer and verifier share one digest path.
  """

  @enforce_keys [
    :responder_key_id,
    :iss,
    :aud,
    :iat,
    :status,
    :request_digest,
    :content,
    :context_digest,
    :provenance
  ]
  defstruct @enforce_keys

  @typedoc "Responder claims binding an HTTP status, body, request and context digest."

  @type t :: %__MODULE__{
          responder_key_id: binary(),
          iss: binary(),
          aud: binary(),
          iat: integer(),
          status: 200..599,
          request_digest: binary(),
          content: binary(),
          context_digest: binary(),
          provenance: [binary()]
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse<redacted>"
      )
end
