defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof do
  @moduledoc "The fields a holder signs to answer one permission request."
  @enforce_keys [
    :holder_public_key,
    :grant_compact,
    :proof_id,
    :invocation_id,
    :issued_at,
    :nonce,
    :request,
    :selected_option
  ]
  defstruct @enforce_keys

  @typedoc "Holder proof input binding a permission request and selected option."

  @type t :: %__MODULE__{
          holder_public_key: binary(),
          grant_compact: binary(),
          proof_id: binary(),
          invocation_id: binary(),
          issued_at: integer(),
          nonce: nil | binary(),
          request: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.t(),
          selected_option: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof<redacted>"
      )
end
