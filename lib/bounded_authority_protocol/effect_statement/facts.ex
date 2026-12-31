# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EffectStatement.Facts do
  @moduledoc "Verified effect statement facts for the caller to evaluate."

  @enforce_keys [
    :version,
    :assertion_digest,
    :document_digest,
    :attestor_key_id,
    :application,
    :operation,
    :request,
    :target,
    :preconditions,
    :purpose,
    :effect,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Facts one verified effect statement proves; `trust` stays `:not_evaluated`."
  @type t :: %__MODULE__{
          version: 1,
          assertion_digest: <<_::256>>,
          document_digest: <<_::256>>,
          attestor_key_id: binary(),
          application: binary(),
          operation: binary(),
          request: {:invocation | :grant, <<_::256>>},
          target: {binary(), binary()},
          preconditions: <<_::256>> | nil,
          purpose: binary(),
          effect: binary(),
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EffectStatement.Facts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EffectStatement.Facts<redacted>")
end
