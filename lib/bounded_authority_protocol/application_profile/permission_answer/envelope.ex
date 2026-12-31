defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope do
  @moduledoc "The raw grant and proof carried by one permission answer."
  @enforce_keys [
    :grant,
    :proof,
    :selected_option
  ]
  defstruct @enforce_keys

  @typedoc "Raw grant and permission proof bytes with the selected answer option."

  @type t :: %__MODULE__{
          grant: binary(),
          proof: binary(),
          selected_option: binary()
        }
end

defimpl Inspect, for: BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope<redacted>"
      )
end
