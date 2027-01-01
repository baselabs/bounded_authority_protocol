# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts do
  @moduledoc "Verified passkey answer facts, with the host terms digest the answer covers."

  @enforce_keys [
    :version,
    :document_digest,
    :context,
    :case_id,
    :revision,
    :slot,
    :role,
    :action,
    :nonce,
    :person,
    :credential_id,
    :rp_id,
    :origin,
    :sign_count,
    :backup_eligible,
    :backed_up,
    :grant_id,
    :trust,
    :terms_digest
  ]
  defstruct @enforce_keys

  @typedoc "Facts one verified passkey answer proves; `trust` stays `:not_evaluated`."
  @type t :: %__MODULE__{
          version: 2,
          document_digest: <<_::256>>,
          context: BoundedAuthorityProtocol.ApprovalDocument.Context.t(),
          case_id: binary(),
          revision: pos_integer(),
          slot: binary(),
          role: binary(),
          action: :approve | :refuse,
          nonce: <<_::256>>,
          person: binary(),
          credential_id: binary(),
          rp_id: binary(),
          origin: binary(),
          sign_count: 0..4_294_967_295,
          backup_eligible: boolean(),
          backed_up: boolean(),
          grant_id: binary(),
          trust: :not_evaluated,
          terms_digest: <<_::256>>
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts<redacted>"
      )
end
