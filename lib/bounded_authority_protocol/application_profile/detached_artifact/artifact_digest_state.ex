defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState do
  @moduledoc "Opaque incremental artifact digest state; updates return a new value."
  @enforce_keys [:limit, :count, :context]
  defstruct @enforce_keys
  @typedoc "Opaque bounded incremental artifact hashing state; updates return a new state."
  @opaque t :: %__MODULE__{limit: pos_integer(), count: non_neg_integer(), context: reference()}
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState do
  def inspect(value, _options),
    do:
      Inspect.Algebra.string(
        "#ArtifactDigestState<count=" <>
          Integer.to_string(value.count) <> " limit=" <> Integer.to_string(value.limit) <> ">"
      )
end
