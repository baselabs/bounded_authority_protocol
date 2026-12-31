defmodule BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts do
  @moduledoc "Verified statement facts; derivation, replay reservation, and authority remain external."

  @enforce_keys [
    :version,
    :issuer_key_id,
    :issuer_key_fingerprint,
    :issuer,
    :audience,
    :build_identity,
    :nonce,
    :issued_at,
    :not_before,
    :expires_at,
    :decision_id,
    :sandbox_bounds,
    :bounds_digest,
    :statement_digest,
    :verification,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Verified statement bindings; no live enforcement or authorization claim."

  @type t :: %__MODULE__{
          version: 1,
          issuer_key_id: binary(),
          issuer_key_fingerprint: binary(),
          issuer: binary(),
          audience: binary(),
          build_identity: binary(),
          nonce: binary(),
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          decision_id: binary(),
          sandbox_bounds: BoundedAuthorityProtocol.SessionBounds.SandboxBounds.t(),
          bounds_digest: binary(),
          statement_digest: binary(),
          verification: :signature_and_binding,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts<redacted>"
      )
end
