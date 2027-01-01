# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer do
  @moduledoc "Caller-supplied context, ceremony inputs, trusted credential and host terms digest."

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
    :bounds,
    :terms_digest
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
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map(),
          terms_digest: <<_::256>>
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer<redacted>"
      )
end
