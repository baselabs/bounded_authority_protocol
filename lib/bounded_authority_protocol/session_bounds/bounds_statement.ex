defmodule BoundedAuthorityProtocol.SessionBounds.BoundsStatement do
  @moduledoc "Issuer statement producer input; the producer computes the policy digest."

  @enforce_keys [
    :issuer_key_id,
    :issuer,
    :audience,
    :build_identity,
    :nonce,
    :issued_at,
    :not_before,
    :expires_at,
    :decision_id,
    :sandbox_bounds
  ]
  defstruct @enforce_keys

  @typedoc "Issuer statement input binding declared sandbox bounds to a build and validity window."

  @type t :: %__MODULE__{
          issuer_key_id: binary(),
          issuer: binary(),
          audience: binary(),
          build_identity: binary(),
          nonce: binary(),
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          decision_id: binary(),
          sandbox_bounds: BoundedAuthorityProtocol.SessionBounds.SandboxBounds.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.BoundsStatement do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.BoundsStatement<redacted>")
end
