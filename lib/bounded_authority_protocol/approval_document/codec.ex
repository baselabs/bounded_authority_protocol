# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Codec do
  @moduledoc false

  alias BoundedAuthorityProtocol.V1.{Base64Url, Bounds, Jcs, Json}

  @invalid {:error, :invalid}

  def canonical_object(bytes, %Bounds{} = bounds) do
    with {:ok, {:object, members} = object} <- Json.decode(bytes, bounds),
         {:ok, ^bytes} <- Jcs.encode(object, bounds) do
      {:ok, Map.new(members)}
    else
      _ -> @invalid
    end
  end

  def encode_object(fields, bounds), do: Jcs.encode({:object, Map.to_list(fields)}, bounds)

  def shape?(%module{} = value, %module{} = template), do: closed?(value, Map.keys(template))
  def shape?(_, _), do: false

  def closed?(value, keys),
    do: map_size(value) == length(keys) and Enum.all?(keys, &Map.has_key?(value, &1))

  def object({:object, fields}, keys) do
    map = Map.new(fields)
    if closed?(map, keys), do: {:ok, map}, else: @invalid
  end

  def object(_, _), do: @invalid

  def identifier?(value, %Bounds{identifier_bytes: max}),
    do: text?(value, max) and no_controls?(value)

  def text?(value, max),
    do: is_binary(value) and byte_size(value) in 1..max and String.valid?(value)

  defp no_controls?(<<>>), do: true
  defp no_controls?(<<byte, _::binary>>) when byte < 32 or byte == 127, do: false
  defp no_controls?(<<_, rest::binary>>), do: no_controls?(rest)

  def integer?(value, bounds),
    do: is_integer(value) and abs(value) <= bounds.integer_magnitude

  def operation?(value, bounds),
    do:
      text?(value, bounds.operation_bytes) and
        Enum.all?(:binary.bin_to_list(value), &(&1 in 32..126))

  def path?([_ | _] = path, bounds),
    do: length(path) <= bounds.path_segments and Enum.all?(path, &text?(&1, bounds.key_bytes))

  def path?(_, _bounds), do: false

  def digest?(value), do: is_binary(value) and byte_size(value) == 32 and value != <<0::256>>

  def decode_digest(value) do
    with {:ok, bytes} <- decode_bytes(value, 32, 32),
         true <- digest?(bytes) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  end

  def decode_bytes({:string, encoded}, min, max) do
    limits = %{encoded_segment_bytes: div(max * 4 + 2, 3), decoded_segment_bytes: max}

    with {:ok, bytes} <- Base64Url.decode(encoded, limits),
         true <- byte_size(bytes) >= min do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  end

  def decode_bytes(_, _, _), do: @invalid

  def encoded(value), do: {:string, Base.url_encode64(value, padding: false)}
end
