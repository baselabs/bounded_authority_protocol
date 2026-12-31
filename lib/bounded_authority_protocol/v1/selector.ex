defmodule BoundedAuthorityProtocol.V1.Selector do
  @moduledoc """
  Closed selector type used by `BoundedAuthorityProtocol.V1.Operation`.

  The verifier and signer preflight share `match_all/3`.
  """

  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.Jcs

  @typedoc """
  One contract-major 1 selector in a `BoundedAuthorityProtocol.V1.Operation`.

  `:all` matches any tagged JSON root. `{:equals, path, value}` requires equality at the path;
  `{:one_of, path, values}` requires equality to one member of a nonempty list. An operation's
  selectors are conjunctive. Values use `t:BoundedAuthorityProtocol.V1.Json.value/0`; integer and
  float tags remain distinct, with no string or numeric coercion. Producers refuse integral
  float-tagged selector values that canonical JSON would re-tag as integers.

  Paths contain 1 to 32 nonempty object-member names, each at most 128 UTF-8 bytes. Traversal
  never indexes arrays, and a missing member fails the selector. Caller bounds may tighten
  these maxima. Numeric ranges are not part of this profile; use contract-major 2 or 3 for them.
  See the [normative selector rules](../spec/bap-v1.md#selectors) and the grant producer
  `BoundedAuthorityProtocol.V1.grant_signing_input/2`.
  """
  @type t ::
          :all
          | {:equals, [binary()], BoundedAuthorityProtocol.V1.Json.value()}
          | {:one_of, [binary()], [BoundedAuthorityProtocol.V1.Json.value()]}

  @doc """
  Checks a selected operation's complete selector list against tagged arguments under the
  supplied contract bounds. Returns `:ok` only when every selector matches. Use the operation
  and selectors from the grant being used. This check evaluates arguments only.

  ## Examples

      iex> alias BoundedAuthorityProtocol.V1.Selector
      iex> selectors = [{:equals, ["count"], {:integer, 2}}]
      iex> Selector.match_all(selectors, {:object, [{"count", {:integer, 2}}]}, %{})
      :ok
      iex> Selector.match_all(selectors, {:object, []}, %{})
      {:error, :invalid}
  """
  @spec match_all([t()], BoundedAuthorityProtocol.V1.Json.value(), Bounds.t() | map()) ::
          :ok | {:error, :invalid}
  def match_all(selectors, arguments, limits) do
    case classify(selectors, arguments, limits) do
      :match -> :ok
      _refused -> {:error, :invalid}
    end
  end

  @doc false
  # Every selector's form is checked before any is compared, so a mismatch never hides a
  # malformed selector.
  @spec classify([t()], BoundedAuthorityProtocol.V1.Json.value(), Bounds.t() | map()) ::
          :match | :outside | {:error, :invalid}
  def classify(selectors, arguments, limits) when is_list(selectors) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- nonempty_bounded?(selectors, bounds.selectors),
         {:ok, _encoded} <- Jcs.encode(arguments, bounds),
         true <- Enum.all?(selectors, &well_formed?(&1, bounds)) do
      if Enum.all?(selectors, &matches?(&1, arguments)), do: :match, else: :outside
    else
      _failure -> {:error, :invalid}
    end
  end

  def classify(_selectors, _arguments, _limits), do: {:error, :invalid}

  @doc false
  @spec semantic_equal?(
          BoundedAuthorityProtocol.V1.Json.value(),
          BoundedAuthorityProtocol.V1.Json.value()
        ) :: boolean()
  def semantic_equal?(:null, :null), do: true
  def semantic_equal?({:boolean, left}, {:boolean, right}), do: left === right
  def semantic_equal?({:integer, left}, {:integer, right}), do: left === right
  def semantic_equal?({:float, left}, {:float, right}), do: left === right
  def semantic_equal?({:string, left}, {:string, right}), do: left === right

  def semantic_equal?({:array, left}, {:array, right})
      when is_list(left) and is_list(right) do
    length(left) == length(right) and
      Enum.zip(left, right) |> Enum.all?(fn {a, b} -> semantic_equal?(a, b) end)
  end

  def semantic_equal?({:object, left}, {:object, right})
      when is_list(left) and is_list(right) do
    unique_object?(left) and unique_object?(right) and length(left) == length(right) and
      Enum.all?(left, fn {key, value} ->
        case List.keyfind(right, key, 0) do
          {^key, other} -> semantic_equal?(value, other)
          nil -> false
        end
      end)
  end

  def semantic_equal?(_left, _right), do: false

  @doc false
  # Erratum 6, verification: an `equals` value or `one_of` member is admissible only when it holds
  # no float-tagged zero at any depth. Keyed on the decoded value, so every spelling of zero
  # (`0.0`, `-0e0`, `1e-400`, ...) is covered. Callers apply it after the bounded JCS check.
  @spec float_zero_free?(BoundedAuthorityProtocol.V1.Json.value()) :: boolean()
  def float_zero_free?({:float, value}) when is_float(value) and value == 0.0, do: false

  def float_zero_free?({:array, values}) when is_list(values),
    do: Enum.all?(values, &float_zero_free?/1)

  def float_zero_free?({:object, members}) when is_list(members),
    do: Enum.all?(members, fn {_key, value} -> float_zero_free?(value) end)

  def float_zero_free?(_value), do: true

  @doc false
  # Erratum 6, producers: RFC 8785 writes an integral float as integer text, which decodes
  # integer-tagged, so a producer refuses any float-tagged integral selector value rather than
  # sign a value whose tag the wire changes.
  @spec integral_float_free?(BoundedAuthorityProtocol.V1.Json.value()) :: boolean()
  def integral_float_free?({:float, value}) when is_float(value) and value == trunc(value),
    do: false

  def integral_float_free?({:array, values}) when is_list(values),
    do: Enum.all?(values, &integral_float_free?/1)

  def integral_float_free?({:object, members}) when is_list(members),
    do: Enum.all?(members, fn {_key, value} -> integral_float_free?(value) end)

  def integral_float_free?(_value), do: true

  defp well_formed?(:all, _bounds), do: true

  defp well_formed?({:equals, path, expected}, bounds),
    do: valid_path?(path, bounds) and valid_json?(expected, bounds)

  defp well_formed?({:one_of, path, values}, bounds) do
    valid_path?(path, bounds) and nonempty_bounded?(values, bounds.one_of_values) and
      Enum.all?(values, &valid_json?(&1, bounds))
  end

  defp well_formed?(_selector, _bounds), do: false

  defp matches?(:all, _arguments), do: true

  defp matches?({:equals, path, expected}, arguments) do
    case traverse(arguments, path) do
      {:ok, actual} -> semantic_equal?(actual, expected)
      :error -> false
    end
  end

  defp matches?({:one_of, path, values}, arguments) do
    case traverse(arguments, path) do
      {:ok, actual} -> Enum.any?(values, &semantic_equal?(actual, &1))
      :error -> false
    end
  end

  defp traverse(value, []), do: {:ok, value}

  defp traverse({:object, members}, [key | rest]) when is_list(members) and is_binary(key) do
    case List.keyfind(members, key, 0) do
      {^key, value} -> traverse(value, rest)
      nil -> :error
    end
  end

  defp traverse(_value, _path), do: :error

  defp valid_path?(path, bounds) when is_list(path) do
    nonempty_bounded?(path, bounds.path_segments) and
      Enum.all?(path, fn member ->
        is_binary(member) and byte_size(member) in 1..bounds.key_bytes and String.valid?(member)
      end)
  end

  defp valid_path?(_path, _bounds), do: false

  defp valid_json?(value, bounds), do: match?({:ok, _encoded}, Jcs.encode(value, bounds))

  defp unique_object?(members) do
    keys =
      Enum.map(members, fn
        {key, _value} when is_binary(key) -> key
        _invalid -> nil
      end)

    nil not in keys and MapSet.size(MapSet.new(keys)) == length(keys)
  end

  defp nonempty_bounded?([_value | _rest] = values, maximum),
    do: bounded_count?(values, maximum, 0)

  defp nonempty_bounded?(_values, _maximum), do: false

  defp bounded_count?([], _maximum, _count), do: true
  defp bounded_count?(_values, maximum, count) when count >= maximum, do: false

  defp bounded_count?([_value | rest], maximum, count),
    do: bounded_count?(rest, maximum, count + 1)
end
