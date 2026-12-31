defmodule BoundedAuthorityProtocol.Delegation.Chain do
  @moduledoc "The raw signed grants of one delegation, from the issuer's grant to the last holder's."
  @enforce_keys [:grants, :withdrawal_assertion, :withdrawal_content]
  defstruct @enforce_keys

  @typedoc "Raw root-first grants and signed withdrawal evidence."
  @type t :: %__MODULE__{
          grants: [binary()],
          withdrawal_assertion: binary(),
          withdrawal_content: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.Chain do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.Chain<redacted>")
end
