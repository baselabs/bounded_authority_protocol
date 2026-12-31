defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall do
  @moduledoc "Canonical tool-call preparation output. This is not verified evidence or execution authority."
  alias BoundedAuthorityProtocol.V1.{Credentials, Json}

  @enforce_keys [
    :artifact,
    :artifact_digest,
    :artifact_format,
    :operation,
    :cast_arguments,
    :credentials,
    :dispatch_parameters
  ]
  defstruct @enforce_keys ++ [verification: :not_evaluated]

  @typedoc "Canonical dispatch parameters, raw carried credentials and artifact digest; no authority."

  @type t :: %__MODULE__{
          artifact: binary(),
          artifact_digest: binary(),
          artifact_format: binary(),
          operation: binary(),
          cast_arguments: Json.value(),
          credentials: Credentials.t(),
          dispatch_parameters: Json.value(),
          verification: :not_evaluated
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall<redacted>"
      )
end
