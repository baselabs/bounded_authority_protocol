defmodule BoundedAuthorityProtocol.OfflineGrant.DecodedGrant do
  @moduledoc "Decoded offline grant fields and limits whose signature is not checked."
  @enforce_keys [:grant, :limits]
  defstruct @enforce_keys
  @typedoc "Unverified major-2 grant claims and their signed offline limits."
  @type t :: %__MODULE__{
          grant: BoundedAuthorityProtocol.V2.DecodedGrant.t(),
          limits: BoundedAuthorityProtocol.OfflineGrant.Limits.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.OfflineGrant.DecodedGrant do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.OfflineGrant.DecodedGrant<redacted>")
end
