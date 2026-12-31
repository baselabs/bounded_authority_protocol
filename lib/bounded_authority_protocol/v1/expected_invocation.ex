defmodule BoundedAuthorityProtocol.V1.ExpectedInvocation do
  @moduledoc """
  Invocation and operation with the tagged arguments produced by the host's typed cast.
  """

  alias BoundedAuthorityProtocol.V1.Json

  @enforce_keys [
    :invocation_id,
    :operation,
    :cast_arguments
  ]
  defstruct @enforce_keys

  @typedoc "Expected invocation, operation and typed arguments for request binding."
  @type t :: %__MODULE__{
          invocation_id: binary(),
          operation: binary(),
          cast_arguments: Json.value()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.V1.ExpectedInvocation do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.V1.ExpectedInvocation<redacted>")
end
