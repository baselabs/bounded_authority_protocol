defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer do
  @moduledoc "Opaque immutable object location and generation supplied by the host. No storage lookup occurs."
  @enforce_keys [:location, :generation]
  defstruct @enforce_keys

  @typedoc "Exact opaque retention location and immutable generation supplied by the host."

  @type t :: %__MODULE__{location: binary(), generation: binary()}
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer<redacted>"
      )
end
