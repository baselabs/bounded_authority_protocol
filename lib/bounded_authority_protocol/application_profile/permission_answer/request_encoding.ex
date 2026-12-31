defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding do
  @moduledoc false
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request
  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @domain <<"BAP-PERMISSION-ANSWER", 0, "REQUEST", 0>>
  @fields Map.keys(Request.__struct__())

  def digest(%Request{} = request, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- Enum.sort(Map.keys(request)) == Enum.sort(@fields),
         true <- opaque_identifier?(request.session_id, bounds),
         {:ok, canonical} <-
           RequestDigest.canonical_bytes(request.operation, request.cast_arguments, bounds) do
      {:ok, :crypto.hash(:sha256, [@domain, frame(request.session_id), frame(canonical)])}
    else
      _ -> {:error, :invalid}
    end
  end

  def digest(_, _), do: {:error, :invalid}

  def projection(request, selected_option, bounds) do
    with true <- opaque_identifier?(selected_option, bounds),
         {:ok, digest} <- digest(request, bounds) do
      arguments =
        {:object,
         [
           {"operation", {:string, request.operation}},
           {"arguments", request.cast_arguments},
           {"session_id", {:string, request.session_id}},
           {"request_digest", {:string, Base.url_encode64(digest, padding: false)}},
           {"selected_option", {:string, selected_option}}
         ]}

      with {:ok, _} <-
             RequestDigest.canonical_bytes("ba.acp.permission.approve", arguments, bounds),
           do: {:ok, digest, arguments}
    else
      _ -> {:error, :invalid}
    end
  end

  def opaque_identifier?(value, bounds) when is_binary(value) do
    byte_size(value) in 1..bounds.identifier_bytes and String.valid?(value) and
      Enum.all?(String.to_charlist(value), &(&1 not in 0..31 and &1 not in 127..159))
  end

  def opaque_identifier?(_, _), do: false

  def allowed_option?(options, selected, bounds) when is_list(options) do
    length(options) in 1..bounds.array_items and Enum.uniq(options) == options and
      Enum.all?(options, &opaque_identifier?(&1, bounds)) and selected in options
  end

  def allowed_option?(_, _, _), do: false

  defp frame(value), do: [<<byte_size(value)::unsigned-big-64>>, value]
end
