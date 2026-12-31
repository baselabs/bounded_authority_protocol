# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts do
  @moduledoc """
  Facts from one verified generation. Retain them as the checkpoint for the next one.

  * `inventory`: the signed `BoundedAuthorityProtocol.EvidenceArchive.Inventory`.
  * `assertion`: the content assertion facts, including the generation number and digest.
  * `time`: `:at` or `:asserted`, as in the expected context.
  * `history_from`: the earliest generation in the checked sequence; only `1` covers the whole lineage.
  * `run_state`: whether the latest capture's run continues; `:unknown` when the first checkpoint is an
    amendment.
  * `last_captured_at_us`: the latest capture boundary seen.
  * `trust`: always `:not_evaluated`.
  """

  alias BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts

  @enforce_keys [
    :version,
    :inventory,
    :assertion,
    :time,
    :history_from,
    :run_state,
    :last_captured_at_us,
    :trust
  ]
  defstruct @enforce_keys

  @typedoc "Non-authorizing facts for one generation."
  @type t :: %__MODULE__{
          version: 1,
          inventory: BoundedAuthorityProtocol.EvidenceArchive.Inventory.t(),
          assertion: ContentAssertionFacts.t(),
          time: :at | :asserted,
          history_from: pos_integer(),
          run_state: {:open | :closed, binary()} | :unknown,
          last_captured_at_us: integer(),
          trust: :not_evaluated
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts<redacted>"
      )
end
