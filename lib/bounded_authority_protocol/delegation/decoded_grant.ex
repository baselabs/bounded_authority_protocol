defmodule BoundedAuthorityProtocol.Delegation.DecodedGrant do
  @moduledoc "Decoded fields of a delegated grant whose signature is not checked."
  @enforce_keys [:grant, :parent_digest, :signer_public_key, :depth, :limits]
  defstruct @enforce_keys

  @typedoc "Parsed delegated grant claims; trust remains unevaluated."
  @type t :: %__MODULE__{
          grant: BoundedAuthorityProtocol.V2.DecodedGrant.t(),
          parent_digest: binary(),
          signer_public_key: binary(),
          depth: 0..16,
          limits: BoundedAuthorityProtocol.OfflineGrant.Limits.t() | nil
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.Delegation.DecodedGrant do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.Delegation.DecodedGrant<redacted>")
end
