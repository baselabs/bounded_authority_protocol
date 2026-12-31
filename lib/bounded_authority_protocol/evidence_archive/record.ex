# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.Record do
  @moduledoc """
  One typed evidence record.

  `values` has exactly the members the evidence archive specification lists for `kind`, as atom keys. Digests
  and public keys are raw bytes, and closed words are atoms. A `:segment_context` holds
  `V1.ExpectedChain`, `V1.ExpectedAnchor`, `V1.ExpectedKeyTransition` and
  `V1.HistoricalPublicKey` structs with `bounds: %{}`.
  """

  @enforce_keys [
    :kind,
    :ref,
    :values
  ]
  defstruct @enforce_keys

  @typedoc "A record kind."
  @type kind ::
          :decision
          | :outcome
          | :revocation
          | :consumption
          | :segment_context
          | :anchor
          | :key_transition
          | :key_epoch
          | :removal
          | :witness
          | :witness_obligation

  @typedoc "One record from a verified page."
  @type t :: %__MODULE__{
          kind: kind(),
          ref: binary(),
          values: %{required(atom()) => term()}
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.Record do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EvidenceArchive.Record<redacted>")
end
