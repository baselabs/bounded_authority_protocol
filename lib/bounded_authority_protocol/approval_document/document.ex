# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Document do
  @moduledoc "An approval document containing the exact canonical grant payload bytes."

  @enforce_keys [
    :context,
    :requester,
    :initiator,
    :basis,
    :profile_revision,
    :grant,
    :effects,
    :form,
    :expires_at
  ]
  defstruct @enforce_keys

  @typedoc "One proposed grant with its context, effects, form and expiry."
  @type t :: %__MODULE__{
          context: BoundedAuthorityProtocol.ApprovalDocument.Context.t(),
          requester: binary(),
          initiator: binary() | nil,
          basis: {:parent_grant | :authority_profile, binary()},
          profile_revision: binary(),
          grant: binary(),
          effects: [{binary(), :absent | {:statement, <<_::256>>}}],
          form:
            {:one_operation, <<_::256>>}
            | {:standing, BoundedAuthorityProtocol.ApprovalDocument.Cap.t() | nil},
          expires_at: integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Document do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Document<redacted>")
end
