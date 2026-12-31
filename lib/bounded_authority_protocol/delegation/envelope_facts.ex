defmodule BoundedAuthorityProtocol.Delegation.EnvelopeFacts do
  @moduledoc """
  Redacted facts about a verified request made under a delegated grant.

  Verification grants no authority to act.
  """
  @enforce_keys [:chain, :envelope]
  defstruct @enforce_keys

  @typedoc "Verified chain and holder-proof bindings; no replay reservation."
  @type t :: %__MODULE__{
          chain: BoundedAuthorityProtocol.Delegation.ChainFacts.t(),
          envelope: BoundedAuthorityProtocol.V2.EnvelopeFacts.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.EnvelopeFacts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.EnvelopeFacts<redacted>")
end
