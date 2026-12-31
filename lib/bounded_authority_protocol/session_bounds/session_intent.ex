defmodule BoundedAuthorityProtocol.SessionBounds.SessionIntent do
  @moduledoc "Session creation arguments bound to both policy and exact signed statement."

  @enforce_keys [:working_directory, :roots, :tool_servers, :bounds_digest, :statement_digest]
  defstruct @enforce_keys

  @typedoc "Session configuration bound to the declared bounds and statement digests."

  @type t :: %__MODULE__{
          working_directory: binary(),
          roots: [map()],
          tool_servers: [map()],
          bounds_digest: binary(),
          statement_digest: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.SessionIntent do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.SessionIntent<redacted>")
end
