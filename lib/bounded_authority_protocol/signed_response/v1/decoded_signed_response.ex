defmodule BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse do
  @moduledoc """
  Untrusted bounded signed-response fields; decoding establishes
  no signature, binding, or trust.
  """

  @enforce_keys [
    :version,
    :responder_key_id,
    :iss,
    :aud,
    :iat,
    :status,
    :request_digest,
    :body_digest,
    :context_digest,
    :provenance,
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Parsed response claims whose signature and trust remain unevaluated."

  @type t :: %__MODULE__{
          version: 1,
          responder_key_id: binary(),
          iss: binary(),
          aud: binary(),
          iat: integer(),
          status: 200..599,
          request_digest: binary(),
          body_digest: binary(),
          context_digest: binary(),
          provenance: [binary()],
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse<redacted>"
      )
end
