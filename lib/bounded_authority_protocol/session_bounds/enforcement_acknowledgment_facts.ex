defmodule BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts do
  @moduledoc "Verified host claim; neither sandbox measurement nor session authorization."

  @enforce_keys [
    :version,
    :host_key_id,
    :host_key_fingerprint,
    :bounds_digest,
    :statement_digest,
    :invocation_id,
    :session_id,
    :issued_at,
    :mechanisms,
    :verification,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Verified host acknowledgment bindings; enforcement remains the host responsibility."

  @type t :: %__MODULE__{
          version: 1,
          host_key_id: binary(),
          host_key_fingerprint: binary(),
          bounds_digest: binary(),
          statement_digest: binary(),
          invocation_id: binary(),
          session_id: binary(),
          issued_at: integer(),
          mechanisms: [map()],
          verification: :signature_and_binding,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts<redacted>"
      )
end
