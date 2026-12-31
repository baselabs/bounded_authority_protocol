defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request do
  @moduledoc "The pending permission request that an answer must match."
  @enforce_keys [
    :operation,
    :cast_arguments,
    :session_id
  ]
  defstruct @enforce_keys

  @typedoc "Permission operation, typed arguments and opaque session identifier."

  @type t :: %__MODULE__{
          operation: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value(),
          session_id: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request<redacted>"
      )
end
