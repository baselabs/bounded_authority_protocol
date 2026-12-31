defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext do
  @moduledoc "Host-configured immutable binding context; never derived from presented metadata."
  @enforce_keys [:artifact_format, :operation, :required_capabilities, :transit_metadata_keys]
  defstruct @enforce_keys

  @typedoc "Host-selected operation, projection format and permitted capability and metadata paths."

  @type t :: %__MODULE__{
          artifact_format: binary(),
          operation: binary(),
          required_capabilities: [[binary()]],
          transit_metadata_keys: [binary()]
        }
end
