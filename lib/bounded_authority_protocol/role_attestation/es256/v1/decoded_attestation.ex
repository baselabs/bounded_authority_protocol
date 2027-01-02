defmodule BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation do
  @moduledoc """
  Unverified claims from a decoded ES256 role attestation.

  Use `BoundedAuthorityProtocol.RoleAttestation.ES256.V1.verify_attestation/2` to check
  the signature and time window against an explicit context.

  ## Fields

  * `version`: always `1`.
  * `attestor_key_id`: the header `kid`.
  * `jti`: the attestation identifier.
  * `key_id`: the subject key identifier.
  * `public_key`: the subject's raw 65-byte uncompressed SEC1 P-256 public key.
  * `role`: `"issuer"` or `"holder"`.
  * `nbf`: the start of the window, integer Unix time in seconds.
  * `exp`: the exclusive end of the window, integer Unix time in seconds.
  * `verification`: always `:not_evaluated`.
  """

  @enforce_keys [
    :version,
    :attestor_key_id,
    :jti,
    :key_id,
    :public_key,
    :role,
    :nbf,
    :exp,
    :verification
  ]
  defstruct @enforce_keys

  @typedoc "An unverified decoded role attestation."
  @type t :: %__MODULE__{
          version: 1,
          attestor_key_id: binary(),
          jti: binary(),
          key_id: binary(),
          public_key: binary(),
          role: binary(),
          nbf: integer(),
          exp: integer(),
          verification: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"
      )
end
