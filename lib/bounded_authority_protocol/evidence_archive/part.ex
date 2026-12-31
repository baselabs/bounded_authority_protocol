# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.Part do
  @moduledoc """
  One inventory entry: a part's reference, kind, plain SHA-256 digest, byte length and record count.

  `kind` is `:segment` for an anchored export, `:statement` for bytes under another contract, or a
  record kind of `BoundedAuthorityProtocol.EvidenceArchive.Record`.
  """

  @enforce_keys [
    :ref,
    :kind,
    :digest,
    :length,
    :records
  ]
  defstruct @enforce_keys

  @typedoc "One declared archive part."
  @type t :: %__MODULE__{
          ref: binary(),
          kind: atom(),
          digest: <<_::256>>,
          length: pos_integer(),
          records: pos_integer()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.Part do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EvidenceArchive.Part<redacted>")
end
