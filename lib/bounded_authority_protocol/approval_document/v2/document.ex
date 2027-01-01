# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.V2.Document do
  @moduledoc "A revision 2 approval document: an exact grant payload and a host terms digest."

  @enforce_keys [
    :context,
    :requester,
    :initiator,
    :basis,
    :profile_revision,
    :grant,
    :effects,
    :form,
    :expires_at,
    :terms_digest
  ]
  defstruct @enforce_keys

  @typedoc "One proposed grant with its context, effects, form, expiry and host terms digest."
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
          expires_at: integer(),
          terms_digest: <<_::256>>
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.V2.Document do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.V2.Document<redacted>")
end
