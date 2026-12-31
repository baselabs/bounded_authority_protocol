defmodule BoundedAuthorityProtocol.V2.Selector do
  @moduledoc """
  Closed selector type used by `BoundedAuthorityProtocol.V2.Operation`.

  The v2 profile admits the two inclusive range kinds `lte` and `gte`
  (`spec/bap-v2.md` § 4) alongside the v1
  kinds. Both operands of a range comparison must carry the same numeric tag;
  comparison is by numeric value on the decoder-bounded finite binary64 domain.
  The verifier and signer preflight share `match_all/3`.
  """

  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.Jcs
  alias BoundedAuthorityProtocol.V1.Selector, as: SharedSelector

  @typedoc """
  A contract-major 2 selector, used by `BoundedAuthorityProtocol.V2.Operation`.

  Includes every `t:BoundedAuthorityProtocol.V1.Selector.t/0` form and adds `{:lte, path, bound}`
  and `{:gte, path, bound}`. These ranges are inclusive and require a numeric tagged JSON bound
  and an argument with the same tag: integers compare only with integers, floats only with
  floats. Values use `t:BoundedAuthorityProtocol.V1.Json.value/0`, never native maps or numbers.
  Producers refuse integral float-tagged selector operands that JCS would re-tag as integers;
  verification of non-JCS payloads still follows the normative same-tag rules.

  All selectors on an operation must match. `:all` accepts any root; other forms require an
  existing path of 1 to 32 nonempty object-member names, each at most 128 UTF-8 bytes. Paths
  never index arrays. Caller bounds may tighten the maxima. See the
  [range rules](../spec/bap-v2.md#4-selector-algebra) and
  [base selector rules](../spec/bap-v1.md#selectors), plus
  `BoundedAuthorityProtocol.V2.grant_signing_input/2` for producer validation.
  """
  @type t ::
          :all
          | {:equals, [binary()], BoundedAuthorityProtocol.V1.Json.value()}
          | {:one_of, [binary()], [BoundedAuthorityProtocol.V1.Json.value()]}
          | {:lte, [binary()], BoundedAuthorityProtocol.V1.Json.value()}
          | {:gte, [binary()], BoundedAuthorityProtocol.V1.Json.value()}

  @doc """
  Checks a selected operation's complete selector list against tagged arguments under the
  supplied contract bounds. Returns `:ok` only when every selector matches. Use the operation
  and selectors from the grant being used. This check evaluates arguments only.

  ## Examples

      iex> alias BoundedAuthorityProtocol.V2.Selector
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
  defdelegate semantic_equal?(left, right), to: SharedSelector

  @doc false
  defdelegate float_zero_free?(value), to: SharedSelector

  @doc false
  defdelegate integral_float_free?(value), to: SharedSelector

  defp well_formed?(:all, _bounds), do: true

  defp well_formed?({:equals, path, expected}, bounds),
    do: valid_path?(path, bounds) and valid_json?(expected, bounds)

  defp well_formed?({:one_of, path, values}, bounds) do
    valid_path?(path, bounds) and nonempty_bounded?(values, bounds.one_of_values) and
      Enum.all?(values, &valid_json?(&1, bounds))
  end

  defp well_formed?({kind, path, bound}, bounds) when kind in [:lte, :gte],
    do: valid_path?(path, bounds) and numeric_bound?(bound)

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

  defp matches?({:lte, path, bound}, arguments) do
    case traverse(arguments, path) do
      {:ok, actual} -> lte?(actual, bound)
      :error -> false
    end
  end

  defp matches?({:gte, path, bound}, arguments) do
    case traverse(arguments, path) do
      {:ok, actual} -> gte?(actual, bound)
      :error -> false
    end
  end

  defp numeric_bound?({:integer, value}), do: is_integer(value)
  defp numeric_bound?({:float, value}), do: is_float(value)
  defp numeric_bound?(_bound), do: false

  # Each arm's tag pattern is the same-tag domain: an {:integer, _} operand
  # never satisfies an {:float, _} bound and vice versa (the same-tag rule), so a
  # cross-tag pair falls through to false rather than comparing numerically.
  defp lte?({:integer, left}, {:integer, right}), do: left <= right
  defp lte?({:float, left}, {:float, right}), do: left <= right
  defp lte?(_left, _right), do: false

  defp gte?({:integer, left}, {:integer, right}), do: left >= right
  defp gte?({:float, left}, {:float, right}), do: left >= right
  defp gte?(_left, _right), do: false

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

  defp nonempty_bounded?([_value | _rest] = values, maximum),
    do: bounded_count?(values, maximum, 0)

  defp nonempty_bounded?(_values, _maximum), do: false

  defp bounded_count?([], _maximum, _count), do: true
  defp bounded_count?(_values, maximum, count) when count >= maximum, do: false

  defp bounded_count?([_value | rest], maximum, count),
    do: bounded_count?(rest, maximum, count + 1)
end
