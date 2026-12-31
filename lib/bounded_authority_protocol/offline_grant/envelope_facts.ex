defmodule BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts do
  @moduledoc "Verified request facts, the end of offline use and the count entry to reserve. They grant no authority to act."
  @enforce_keys [:envelope, :window_end, :offline_path]
  defstruct @enforce_keys
  @typedoc "Verified envelope bindings, offline window and path limits; no replay reservation."
  @type t :: %__MODULE__{
          envelope: BoundedAuthorityProtocol.V2.EnvelopeFacts.t(),
          window_end: integer(),
          offline_path: [%{digest: binary(), count: pos_integer(), value: pos_integer()}]
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts<redacted>")
end
