defmodule BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement do
  @moduledoc "Untrusted statement fields; decoding evaluates neither signature nor trust."

  @enforce_keys [
    :version,
    :issuer_key_id,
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
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "Unverified parsed bounds statement and its bound digest."

  @type t :: %__MODULE__{
          version: 1,
          issuer_key_id: binary(),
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
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement<redacted>"
      )
end
