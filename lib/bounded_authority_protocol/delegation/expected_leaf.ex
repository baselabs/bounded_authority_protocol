defmodule BoundedAuthorityProtocol.Delegation.ExpectedLeaf do
  @moduledoc "The context that a caller expects for the last grant in a delegation chain."
  @enforce_keys [
    :method,
    :target_uri,
    :invocation_id,
    :operation,
    :cast_arguments,
    :proof_max_age,
    :nonce
  ]
  defstruct @enforce_keys

  @typedoc "Independent request context for a delegated holder proof."
  @type t :: %__MODULE__{
          method: binary(),
          target_uri: binary(),
          invocation_id: binary(),
          operation: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value(),
          proof_max_age: pos_integer(),
          nonce: :not_required | {:required, binary()}
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.ExpectedLeaf do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.ExpectedLeaf<redacted>")
end
