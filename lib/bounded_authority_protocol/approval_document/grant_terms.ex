# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.GrantTerms do
  @moduledoc "Decoded terms of the proposed grant."

  @enforce_keys [
    :version,
    :issuer,
    :grant_id,
    :audiences,
    :issued_at,
    :not_before,
    :expires_at,
    :holder_thumbprint,
    :operations
  ]
  defstruct @enforce_keys

  @typedoc "The terms read from the proposed grant payload."
  @type t :: %__MODULE__{
          version: 1 | 2 | 3,
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: <<_::256>>,
          operations: [
            BoundedAuthorityProtocol.V1.Operation.t()
            | BoundedAuthorityProtocol.V2.Operation.t()
            | BoundedAuthorityProtocol.V3.Operation.t()
          ]
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.GrantTerms do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.GrantTerms<redacted>")
end
