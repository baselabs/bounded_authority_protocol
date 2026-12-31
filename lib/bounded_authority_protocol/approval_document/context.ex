# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Context do
  @moduledoc "The isolation, environment, realm and application of an approval."

  @enforce_keys [:domain, :environment, :realm, :application]
  defstruct @enforce_keys

  @typedoc "Where an approval applies."
  @type t :: %__MODULE__{
          domain: binary(),
          environment: binary(),
          realm: binary(),
          application: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApprovalDocument.Context do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.ApprovalDocument.Context<redacted>")
end
