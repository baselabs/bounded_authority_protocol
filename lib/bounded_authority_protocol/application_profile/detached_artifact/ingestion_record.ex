defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord do
  @moduledoc "Closed host ingestion record. Its digest establishes no operational authority."
  @enforce_keys [:record_id, :evaluation_time, :retention]
  defstruct @enforce_keys

  @typedoc "Retained artifact bytes digest or an opaque immutable pointer supplied by the host."

  @type retention ::
          {:bytes_digest, <<_::256>>}
          | {:immutable_pointer,
             BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer.t()}
  @typedoc "Host-selected ingestion record identity, evaluation time and retention context."
  @type t :: %__MODULE__{record_id: binary(), evaluation_time: integer(), retention: retention()}
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord<redacted>"
      )
end
