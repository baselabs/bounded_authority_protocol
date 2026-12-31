# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.Inventory do
  @moduledoc """
  The content of one signed generation.

  `amends` is `nil` for a capture and the capture's raw assertion digest for an amendment. `parts` is
  strictly ascending by the bytes of `ref`. `captured_at_us` is Unix time in microseconds.
  """

  @enforce_keys [
    :subject,
    :schedule,
    :run,
    :captured_at_us,
    :more,
    :amends,
    :parts
  ]
  defstruct @enforce_keys

  @typedoc "One generation's declared content."
  @type t :: %__MODULE__{
          subject: binary(),
          schedule: binary(),
          run: binary(),
          captured_at_us: integer(),
          more: boolean(),
          amends: <<_::256>> | nil,
          parts: [BoundedAuthorityProtocol.EvidenceArchive.Part.t()]
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.EvidenceArchive.Inventory do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.EvidenceArchive.Inventory<redacted>")
end
