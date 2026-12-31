defmodule BoundedAuthorityProtocol.SessionBounds.SandboxBounds do
  @moduledoc "Closed lexical sandbox policy. Empty categories deny that capability."

  @enforce_keys [:file_system_roots, :command_patterns, :network_destinations, :publication]
  defstruct @enforce_keys

  @typedoc "Declared filesystem, process, network and optional publication restrictions."

  @type t :: %__MODULE__{
          file_system_roots: [map()],
          command_patterns: [map()],
          network_destinations: [binary()],
          publication: nil | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.SandboxBounds do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.SandboxBounds<redacted>")
end
