defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers do
  @moduledoc """
  Closed expected-context values for a pure recovery fingerprint. A fingerprint authorizes
  nothing; scope and stable caller identity come from authenticated host context.
  """
  @enforce_keys [
    :authority_scope,
    :caller_identity,
    :invocation_id,
    :grant_hash,
    :artifact_digest,
    :artifact_format,
    :operation,
    :cast_arguments
  ]
  defstruct @enforce_keys

  @typedoc "Closed expected-context members encoded by the recovery fingerprint construction."

  @type t :: %__MODULE__{
          authority_scope: binary(),
          caller_identity: binary(),
          invocation_id: binary(),
          grant_hash: binary(),
          artifact_digest: binary(),
          artifact_format: binary(),
          operation: binary(),
          cast_arguments: BoundedAuthorityProtocol.V1.Json.value()
        }
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers<redacted>"
      )
end
