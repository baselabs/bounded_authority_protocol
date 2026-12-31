defmodule BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment do
  @moduledoc "Caller-pinned host key, raw statement, and complete expected session context."

  @enforce_keys [
    :trusted_host,
    :invocation_id,
    :session_id,
    :bounds_statement,
    :statement_context,
    :session_context
  ]
  defstruct @enforce_keys

  @typedoc "Trusted host and explicit session, statement and configuration bindings."

  @type t :: %__MODULE__{
          trusted_host: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(),
          invocation_id: binary(),
          session_id: binary(),
          bounds_statement: binary(),
          statement_context: BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.t(),
          session_context: BoundedAuthorityProtocol.SessionBounds.SessionContext.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment<redacted>"
      )
end
