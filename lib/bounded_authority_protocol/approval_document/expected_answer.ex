# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer do
  @moduledoc "Caller-supplied context, ceremony inputs and trusted credential."

  @enforce_keys [
    :context,
    :case_id,
    :revision,
    :slot,
    :role,
    :action,
    :person,
    :nonce,
    :rp_id,
    :origin,
    :time,
    :separation,
    :credential,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "The values the caller requires one answer to match."
  @type t :: %__MODULE__{
          context: BoundedAuthorityProtocol.ApprovalDocument.Context.t(),
          case_id: binary(),
          revision: pos_integer(),
          slot: binary(),
          role: binary(),
          action: :approve | :refuse,
          person: binary(),
          nonce: <<_::256>>,
          rp_id: binary(),
          origin: binary(),
          time: integer(),
          separation: :required | :not_required,
          credential: BoundedAuthorityProtocol.ApprovalDocument.Credential.t(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer<redacted>"
      )
end
