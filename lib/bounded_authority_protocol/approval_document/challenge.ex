# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Challenge do
  @moduledoc "The expected inputs to a single WebAuthn challenge."

  @enforce_keys [:document_digest, :case_id, :revision, :slot, :role, :action, :nonce]
  defstruct @enforce_keys

  @typedoc "The values bound into one WebAuthn challenge."
  @type t :: %__MODULE__{
          document_digest: <<_::256>>,
          case_id: binary(),
          revision: pos_integer(),
          slot: binary(),
          role: binary(),
          action: :approve | :refuse,
          nonce: <<_::256>>
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Challenge do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Challenge<redacted>")
end
