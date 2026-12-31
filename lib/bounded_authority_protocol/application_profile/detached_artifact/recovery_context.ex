defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext do
  @moduledoc """
  Closed authenticated scope, stable caller identity, and normalized argument values supplied
  beside verified artifact facts. This context is not an operational credential.
  """
  @enforce_keys [:authority_scope, :caller_identity, :cast_arguments]
  defstruct @enforce_keys

  @typedoc "Host-selected authority scope, caller identity and typed recovery arguments."

  @type t :: %__MODULE__{
          authority_scope: binary(),
          caller_identity: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext<redacted>"
      )
end
