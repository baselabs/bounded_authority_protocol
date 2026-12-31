defmodule BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts do
  @moduledoc """
  Non-authorizing verified signed-response facts; the caller owns
  trust, request freshness, and the outcome.
  """

  @enforce_keys [
    :version,
    :responder_key_id,
    :responder_key_fingerprint,
    :iss,
    :aud,
    :iat,
    :status,
    :request_digest,
    :body_digest,
    :context_digest,
    :provenance,
    :digest,
    :verification,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Verified response bindings and digests with trust left unevaluated."

  @type t :: %__MODULE__{
          version: 1,
          responder_key_id: binary(),
          responder_key_fingerprint: binary(),
          iss: binary(),
          aud: binary(),
          iat: integer(),
          status: 200..599,
          request_digest: binary(),
          body_digest: binary(),
          context_digest: binary(),
          provenance: [binary()],
          digest: binary(),
          verification: :signature_and_binding,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts<redacted>"
      )
end
