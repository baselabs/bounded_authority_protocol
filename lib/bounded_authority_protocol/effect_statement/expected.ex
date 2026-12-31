# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EffectStatement.Expected do
  @moduledoc "The expected bindings and trusted attestor for one effect statement."

  @enforce_keys [:document_digest, :attestor, :issuer, :audience, :purpose, :time, :bounds]
  defstruct @enforce_keys

  @typedoc "The values the caller requires one effect statement to match."
  @type t :: %__MODULE__{
          document_digest: <<_::256>>,
          attestor: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(),
          issuer: binary(),
          audience: binary(),
          purpose: binary(),
          time: integer(),
          bounds: BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EffectStatement.Expected do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EffectStatement.Expected<redacted>")
end
