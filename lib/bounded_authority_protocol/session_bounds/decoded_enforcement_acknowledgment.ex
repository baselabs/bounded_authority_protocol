defmodule BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment do
  @moduledoc "Untrusted host acknowledgment fields; decoding evaluates neither signature nor trust."

  @enforce_keys [
    :version,
    :host_key_id,
    :bounds_digest,
    :statement_digest,
    :invocation_id,
    :session_id,
    :issued_at,
    :mechanisms,
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Unverified parsed host acknowledgment claims."

  @type t :: %__MODULE__{
          version: 1,
          host_key_id: binary(),
          bounds_digest: binary(),
          statement_digest: binary(),
          invocation_id: binary(),
          session_id: binary(),
          issued_at: integer(),
          mechanisms: [map()],
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment<redacted>"
      )
end
