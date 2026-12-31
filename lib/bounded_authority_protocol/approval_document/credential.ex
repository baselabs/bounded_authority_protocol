# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Credential do
  @moduledoc "A credential selected from the caller's trusted store."

  @enforce_keys [:credential_id, :person, :public_key, :valid_from, :valid_before]
  defstruct @enforce_keys

  @typedoc "One trusted passkey credential and its validity window."
  @type t :: %__MODULE__{
          credential_id: binary(),
          person: binary(),
          public_key: {:es256, <<_::520>>} | {:rs256, binary(), 65_537},
          valid_from: integer(),
          valid_before: integer() | :unbounded
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Credential do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Credential<redacted>")
end
