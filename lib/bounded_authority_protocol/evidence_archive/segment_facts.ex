# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts do
  @moduledoc """
  Facts from one verified segment.

  `start_key` says how the segment's first key relates to the caller's pins: `:pinned`,
  `:succeeded` through verified key transitions, or `:vouched` when only the inventory signer names it.
  """

  alias BoundedAuthorityProtocol.V1.AnchoredExportFacts

  @enforce_keys [
    :export,
    :start_key,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Non-authorizing facts for one segment."
  @type t :: %__MODULE__{
          export:
            AnchoredExportFacts.t()
            | BoundedAuthorityProtocol.V2.AnchoredExportFacts.t()
            | BoundedAuthorityProtocol.V3.AnchoredExportFacts.t(),
          start_key: :pinned | :succeeded | :vouched,
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts<redacted>")
end
