defmodule BoundedAuthorityProtocol.SessionBounds.ExpectedSession do
  @moduledoc "Raw statement and independently configured grant context for session verification."

  @enforce_keys [
    :trusted_issuer,
    :issuer,
    :audience,
    :target_uri,
    :invocation_id,
    :proof_max_age,
    :intent,
    :bounds_statement,
    :statement_context
  ]
  defstruct @enforce_keys

  @typedoc "Trusted grant issuer and expected session intent and bounds-statement context."

  @type t :: %__MODULE__{
          trusted_issuer: BoundedAuthorityProtocol.V1.TrustedIssuer.t(),
          issuer: binary(),
          audience: binary(),
          target_uri: binary(),
          invocation_id: binary(),
          proof_max_age: integer(),
          intent: BoundedAuthorityProtocol.SessionBounds.SessionIntent.t(),
          bounds_statement: binary(),
          statement_context: BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.t()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.SessionBounds.ExpectedSession do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string("#BoundedAuthorityProtocol.SessionBounds.ExpectedSession<redacted>")
end
