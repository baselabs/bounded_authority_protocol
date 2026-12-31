# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Cap do
  @moduledoc "A standing grant cap to be enforced by the caller."

  @enforce_keys [
    :window_seconds,
    :max_count,
    :sum_path,
    :max_sum,
    :distinct_path,
    :max_distinct,
    :release_on_final_result
  ]
  defstruct @enforce_keys

  @typedoc "Count, sum and distinct limits over a window of seconds."
  @type t :: %__MODULE__{
          window_seconds: pos_integer(),
          max_count: pos_integer() | nil,
          sum_path: [binary()] | nil,
          max_sum: non_neg_integer() | nil,
          distinct_path: [binary()] | nil,
          max_distinct: pos_integer() | nil,
          release_on_final_result: boolean()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Cap do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Cap<redacted>")
end
