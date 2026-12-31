defmodule BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment do
  @moduledoc "Host acknowledgment producer input; declares enforcement without measuring it."

  @enforce_keys [
    :host_key_id,
    :bounds_digest,
    :statement_digest,
    :invocation_id,
    :session_id,
    :issued_at,
    :mechanisms
  ]
  defstruct @enforce_keys

  @typedoc "Host acknowledgment claims binding a session to stated enforcement mechanisms."

  @type t :: %__MODULE__{
          host_key_id: binary(),
          bounds_digest: binary(),
          statement_digest: binary(),
          invocation_id: binary(),
          session_id: binary(),
          issued_at: integer(),
          mechanisms: [map()]
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment<redacted>"
      )
end
