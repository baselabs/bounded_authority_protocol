defmodule BoundedAuthorityProtocol.SessionBounds.SessionContext do
  @moduledoc "Complete effective roots and tool-server configuration for lexical containment."

  @enforce_keys [:working_directory, :roots, :tool_servers, :bounds]
  defstruct @enforce_keys

  @typedoc "Host-selected working directory, roots and tool servers compared with declared bounds."

  @type t :: %__MODULE__{
          working_directory: binary(),
          roots: [map()],
          tool_servers: [map()],
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.SessionContext do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.SessionContext<redacted>")
end
