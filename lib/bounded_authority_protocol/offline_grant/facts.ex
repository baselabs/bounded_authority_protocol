defmodule BoundedAuthorityProtocol.OfflineGrant.Facts do
  @moduledoc "Verified grant facts and the end of offline use. They grant no authority to act."
  @enforce_keys [:grant, :window_end]
  defstruct @enforce_keys
  @typedoc "Verified grant facts and an offline window end; no operational authorization."
  @type t :: %__MODULE__{
          grant: BoundedAuthorityProtocol.V2.GrantFacts.t(),
          window_end: integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.OfflineGrant.Facts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.OfflineGrant.Facts<redacted>")
end
