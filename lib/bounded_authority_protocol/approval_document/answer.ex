# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Answer do
  @moduledoc "The nonce and original WebAuthn assertion values, as raw bytes."

  @enforce_keys [:nonce, :credential_id, :authenticator_data, :client_data_json, :signature]
  defstruct @enforce_keys

  @typedoc "One passkey answer, with every value as raw bytes."
  @type t :: %__MODULE__{
          nonce: <<_::256>>,
          credential_id: binary(),
          authenticator_data: binary(),
          client_data_json: binary(),
          signature: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Answer do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Answer<redacted>")
end
