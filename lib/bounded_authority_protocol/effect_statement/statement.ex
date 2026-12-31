# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EffectStatement.Statement do
  @moduledoc "Canonical content for an application's signed effect statement."

  @enforce_keys [:application, :operation, :request, :target, :preconditions, :purpose, :effect]
  defstruct @enforce_keys

  @typedoc "One application statement of what an invocation will do."
  @type t :: %__MODULE__{
          application: binary(),
          operation: binary(),
          request: {:invocation | :grant, <<_::256>>},
          target: {binary(), binary()},
          preconditions: <<_::256>> | nil,
          purpose: binary(),
          effect: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EffectStatement.Statement do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EffectStatement.Statement<redacted>")
end
