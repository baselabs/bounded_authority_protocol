defmodule BoundedAuthorityProtocol.ContentAssertion.V1.Succession do
  @moduledoc "The independently verified assertions in a consistent succession."

  alias BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts

  @enforce_keys [:predecessor, :successor]
  defstruct @enforce_keys

  @typedoc "Verified predecessor and successor facts."
  @type t :: %__MODULE__{
          predecessor: ContentAssertionFacts.t(),
          successor: ContentAssertionFacts.t()
        }
end
