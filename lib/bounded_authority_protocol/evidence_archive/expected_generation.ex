# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration do
  @moduledoc """
  Caller context for `BoundedAuthorityProtocol.EvidenceArchive.verify_generation/3`.

  Obtain `signer` outside the archive. Its window and `time` are in seconds. Use `{:at, seconds}` for
  a time you trust. `:asserted` accepts the signer's own time, for an archive read after its
  assertion window closed; it cannot expose a retired key used to backdate an inventory.
  """

  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey

  @enforce_keys [
    :signer,
    :issuer,
    :audience,
    :subject,
    :schedule,
    :time,
    :bounds
  ]
  defstruct @enforce_keys

  @typedoc "Expected signer, identities and time."
  @type t :: %__MODULE__{
          signer: HistoricalPublicKey.t(),
          issuer: binary(),
          audience: binary(),
          subject: binary(),
          schedule: binary(),
          time: {:at, integer()} | :asserted,
          bounds: Bounds.t() | map()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration<redacted>"
      )
end
