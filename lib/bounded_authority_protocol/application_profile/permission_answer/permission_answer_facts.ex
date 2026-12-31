defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts do
  @moduledoc """
  Redacted facts about a verified answer to one permission request.

  Verification grants no authority to act.
  """
  @enforce_keys [
    :version,
    :issuer,
    :grant_id,
    :issuer_key_fingerprint,
    :holder_thumbprint,
    :matched_audience,
    :issued_at,
    :not_before,
    :expires_at,
    :authorization,
    :proof_id,
    :proof_issued_at,
    :invocation_id,
    :operation,
    :grant_hash,
    :request_hash,
    :request_digest,
    :request_operation,
    :session_id,
    :selected_option
  ]
  defstruct @enforce_keys

  @typedoc "Verified permission-answer bindings with authorization left unevaluated."

  @type t :: %__MODULE__{
          version: 2,
          issuer: binary(),
          grant_id: binary(),
          issuer_key_fingerprint: binary(),
          holder_thumbprint: binary(),
          matched_audience: binary(),
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          authorization: :not_evaluated,
          proof_id: binary(),
          proof_issued_at: integer(),
          invocation_id: binary(),
          operation: binary(),
          grant_hash: binary(),
          request_hash: binary(),
          request_digest: binary(),
          request_operation: binary(),
          session_id: binary(),
          selected_option: binary()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts<redacted>"
      )
end
