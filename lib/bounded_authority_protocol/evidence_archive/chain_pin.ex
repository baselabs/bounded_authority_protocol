# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.ChainPin do
  @moduledoc """
  One chain-signing key the caller trusts independently of the archive.

  `chain` is the identifier of the key chain that signs transitions, which differs from the
  consumption chain. `unit` is the unit of the key's window, `:seconds` or `:microseconds`.
  """

  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey

  @enforce_keys [
    :key,
    :major,
    :unit,
    :chain
  ]
  defstruct @enforce_keys

  @typedoc "A caller-trusted chain key."
  @type t :: %__MODULE__{
          key: HistoricalPublicKey.t(),
          major: 1 | 2 | 3,
          unit: :seconds | :microseconds,
          chain: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.ChainPin do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EvidenceArchive.ChainPin<redacted>")
end
