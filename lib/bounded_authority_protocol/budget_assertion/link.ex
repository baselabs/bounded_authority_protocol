defmodule BoundedAuthorityProtocol.BudgetAssertion.Link do
  @moduledoc "The parent and child assertions and grants to compare for one link of a verified delegation chain."
  @enforce_keys [:parent_assertion, :parent_grant, :child_assertion, :child_grant]
  defstruct @enforce_keys

  @typedoc "Raw assertions and exact grant bytes for an accounting link."
  @type t :: %__MODULE__{
          parent_assertion: binary(),
          parent_grant: binary(),
          child_assertion: binary(),
          child_grant: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.BudgetAssertion.Link do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.BudgetAssertion.Link<redacted>")
end
