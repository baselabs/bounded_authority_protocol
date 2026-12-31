defmodule BoundedAuthorityProtocol.QueryProjection do
  @moduledoc """
  Turns the effective query a client sent into typed request arguments and canonical bytes that a
  grant can limit and a holder can sign.

  Give `project/2` the query after your query engine has applied its schema types and defaults, and
  before your server applies its own policy. The bytes use the fixed format
  `io.bounded-authority/query-projection`. A query that projects can still be refused by
  `artifact/2`, because the artifact has its own size limit.

  Projection and decoding authorize nothing. The [query projection guide](query-projection.html)
  shows the full flow.
  """
  alias BoundedAuthorityProtocol.V1.{Bounds, Jcs, Json}
  alias BoundedAuthorityProtocol.V2.RequestDigest

  defmodule NormalizedQuery do
    @moduledoc "The effective client query, with schema types and defaults already applied by the host."
    @enforce_keys [:resource, :field, :arguments, :filter, :selections, :sort, :page]
    defstruct @enforce_keys

    @typedoc "Coerced client-query descriptors before server policy or execution."
    @type t :: %__MODULE__{
            resource: binary(),
            field: binary(),
            arguments: BoundedAuthorityProtocol.QueryProjection.source_value(),
            filter: BoundedAuthorityProtocol.QueryProjection.source_value(),
            selections: BoundedAuthorityProtocol.V1.Json.value(),
            sort: BoundedAuthorityProtocol.V1.Json.value(),
            page: BoundedAuthorityProtocol.V1.Json.value()
          }
  end

  @typedoc "Closed source-value algebra retaining integer, float and enumeration distinctions."
  @type source_value ::
          :null
          | {:boolean, boolean()}
          | {:integer, integer()}
          | {:float, float()}
          | {:string, binary()}
          | {:enumeration, binary()}
          | {:array, [source_value()]}
          | {:object, [{binary(), source_value()}]}
  @query_keys ~w(resource field arguments filter selections sort page)
  @struct_keys [:__struct__, :resource, :field, :arguments, :filter, :selections, :sort, :page]
  @comparisons ~w(eq ne lt lte gt gte)

  @doc """
  Projects a closed normalized query before host policy.

  ## Examples

      iex> query = %BoundedAuthorityProtocol.QueryProjection.NormalizedQuery{resource: "records", field: "search", arguments: {:object, []}, filter: {:array, [{:string, "true"}]}, selections: {:array, [{:array, [{:string, "id"}]}]}, sort: {:array, []}, page: {:object, []}}; :ok
      :ok
      iex> {:ok, projected} = BoundedAuthorityProtocol.QueryProjection.project(query, %{}); :ok
      :ok
      iex> match?({:object, _members}, projected)
      true
  """
  @spec project(NormalizedQuery.t(), Bounds.t() | map()) ::
          {:ok, Json.value()} | {:error, :invalid}
  def project(%NormalizedQuery{} = query, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- map_size(query) == 8,
         true <- Enum.sort(Map.keys(query)) == Enum.sort(@struct_keys),
         raw =
           {:object,
            [
              {"resource", {:string, query.resource}},
              {"field", {:string, query.field}},
              {"arguments", query.arguments},
              {"filter", query.filter},
              {"selections", query.selections},
              {"sort", query.sort},
              {"page", query.page}
            ]},
         {:ok, _nodes} <- source_shape(raw, bounds, 0, 0),
         {:ok, value} <- query(raw, bounds, :source),
         :ok <- Jcs.validate_value(value, bounds),
         :ok <- minimum_request(value, bounds) do
      {:ok, value}
    else
      _failure -> {:error, :invalid}
    end
  end

  def project(_query, _limits), do: {:error, :invalid}

  @doc """
  Encodes an exact typed query artifact.

  ## Examples

      iex> query = %BoundedAuthorityProtocol.QueryProjection.NormalizedQuery{resource: "records", field: "search", arguments: {:object, []}, filter: {:array, [{:string, "true"}]}, selections: {:array, [{:array, [{:string, "id"}]}]}, sort: {:array, []}, page: {:object, []}}; :ok
      :ok
      iex> {:ok, projected} = BoundedAuthorityProtocol.QueryProjection.project(query, %{}); :ok
      :ok
      iex> {:ok, bytes} = BoundedAuthorityProtocol.QueryProjection.artifact(projected, %{}); :ok
      :ok
      iex> is_binary(bytes)
      true
  """
  @spec artifact(Json.value(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  def artifact(value, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         :ok <- Jcs.validate_value(value, bounds),
         {:ok, checked} <- query(value, bounds, :strict) do
      checked_artifact(checked, bounds)
    else
      _failure -> {:error, :invalid}
    end
  end

  @doc """
  Decodes canonical typed query bytes without granting authority.

  ## Examples

      iex> query = %BoundedAuthorityProtocol.QueryProjection.NormalizedQuery{resource: "records", field: "search", arguments: {:object, []}, filter: {:array, [{:string, "true"}]}, selections: {:array, [{:array, [{:string, "id"}]}]}, sort: {:array, []}, page: {:object, []}}; :ok
      :ok
      iex> {:ok, projected} = BoundedAuthorityProtocol.QueryProjection.project(query, %{}); :ok
      :ok
      iex> {:ok, bytes} = BoundedAuthorityProtocol.QueryProjection.artifact(projected, %{}); :ok
      :ok
      iex> BoundedAuthorityProtocol.QueryProjection.decode(bytes, %{}) == {:ok, projected}
      true
  """
  @spec decode(binary(), Bounds.t() | map()) :: {:ok, Json.value()} | {:error, :invalid}
  def decode(bytes, limits) when is_binary(bytes) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- byte_size(bytes) <= bounds.artifact_bytes,
         {:ok, encoded} <- Json.decode(bytes, bounds),
         {:ok, ^bytes} <- Jcs.encode(encoded, bounds),
         {:ok, value} <- invert(encoded, bounds),
         :ok <- Jcs.validate_value(value, bounds),
         {:ok, checked} <- query(value, bounds, :strict),
         {:ok, ^bytes} <- render(checked, bounds) do
      {:ok, checked}
    else
      _failure -> {:error, :invalid}
    end
  end

  def decode(_bytes, _limits), do: {:error, :invalid}

  defp checked_artifact(value, bounds) do
    with {:ok, bytes} <- render(value, bounds),
         {:ok, _encoded} <- Json.decode(bytes, bounds) do
      {:ok, bytes}
    end
  end

  # Pure projection does not promise artifact success. This is only the
  # necessary transformed-request capacity, without artifact byte/readback gates,
  # hashing, or approval of the host's actual operation.
  defp minimum_request(value, bounds) do
    case RequestDigest.canonical_bytes("q", value, bounds) do
      {:ok, _necessary_request} -> :ok
      _failure -> {:error, :invalid}
    end
  end

  defp render(value, bounds) do
    with :ok <- minimum_request(value, bounds),
         {:ok, _typed, bytes} <- RequestDigest.typed_projection(value, bounds),
         true <-
           byte_size(bytes) <= bounds.json_bytes and byte_size(bytes) <= bounds.artifact_bytes do
      {:ok, bytes}
    else
      _failure -> {:error, :invalid}
    end
  end

  # Walk the complete source before descriptor copies or sorting. Count logical
  # JSON nodes, not VM tuple/list implementation cells. Scalars reuse JCS rules;
  # enumeration is the sole source extension, validated as its target string.
  defp source_shape(value, bounds, level, nodes) do
    next = nodes + 1

    if next <= bounds.total_nodes and level <= bounds.depth do
      source_node(value, bounds, level, next)
    else
      {:error, :invalid}
    end
  end

  defp source_node({:array, values}, bounds, level, nodes) do
    if level < bounds.depth and bounded_list?(values, bounds.array_items) do
      source_array(values, bounds, level, nodes)
    else
      {:error, :invalid}
    end
  end

  defp source_node({:object, members}, bounds, level, nodes) do
    if level < bounds.depth and bounded_list?(members, bounds.object_members) do
      source_members(members, bounds, level, nodes)
    else
      {:error, :invalid}
    end
  end

  defp source_node({:enumeration, name}, bounds, _level, nodes)
       when is_binary(name) and name != "",
       do: scalar_source({:string, name}, bounds, nodes)

  defp source_node(value, bounds, _level, nodes), do: scalar_source(value, bounds, nodes)

  defp source_array(values, bounds, level, nodes) do
    Enum.reduce_while(values, {:ok, nodes}, fn value, {:ok, count} ->
      case source_shape(value, bounds, level + 1, count) do
        {:ok, next} -> {:cont, {:ok, next}}
        failure -> {:halt, failure}
      end
    end)
  end

  defp source_members(members, bounds, level, nodes) do
    members
    |> Enum.reduce_while({:ok, nodes, MapSet.new()}, fn
      {key, value}, {:ok, count, seen} when is_binary(key) ->
        with true <- byte_size(key) <= bounds.key_bytes and String.valid?(key),
             false <- MapSet.member?(seen, key),
             {:ok, next} <- source_shape(value, bounds, level + 1, count) do
          {:cont, {:ok, next, MapSet.put(seen, key)}}
        else
          _failure -> {:halt, {:error, :invalid}}
        end

      _member, _state ->
        {:halt, {:error, :invalid}}
    end)
    |> case do
      {:ok, next, _seen} -> {:ok, next}
      failure -> failure
    end
  end

  defp scalar_source(:null, bounds, nodes), do: validated_scalar(:null, bounds, nodes)

  defp scalar_source({:boolean, value} = scalar, bounds, nodes) when is_boolean(value),
    do: validated_scalar(scalar, bounds, nodes)

  defp scalar_source({:integer, value} = scalar, bounds, nodes) when is_integer(value),
    do: validated_scalar(scalar, bounds, nodes)

  defp scalar_source({:float, value} = scalar, bounds, nodes) when is_float(value),
    do: validated_scalar(scalar, bounds, nodes)

  defp scalar_source({:string, value} = scalar, bounds, nodes) when is_binary(value),
    do: validated_scalar(scalar, bounds, nodes)

  defp scalar_source(_value, _bounds, _nodes), do: {:error, :invalid}

  defp validated_scalar(scalar, bounds, nodes) do
    case Jcs.validate_value(scalar, bounds) do
      :ok -> {:ok, nodes}
      failure -> failure
    end
  end

  defp bounded_list?([], _remaining), do: true

  defp bounded_list?([_ | tail], remaining) when remaining > 0,
    do: bounded_list?(tail, remaining - 1)

  defp bounded_list?(_value, _remaining), do: false

  defp query({:object, members}, bounds, mode) do
    fields = Map.new(members)

    with true <- Enum.sort(Map.keys(fields)) == Enum.sort(@query_keys),
         {:string, resource} when byte_size(resource) > 0 <- Map.get(fields, "resource"),
         {:string, field} when byte_size(field) > 0 <- Map.get(fields, "field"),
         {:object, _} = arguments <- Map.get(fields, "arguments"),
         {:ok, arguments} <- literal(arguments, mode),
         {:ok, filter} <- filter(Map.get(fields, "filter"), bounds, mode),
         {:array, selections} <- Map.get(fields, "selections"),
         true <- Enum.all?(selections, &path?(&1, bounds)),
         {:ok, selections} <- ordered(selections, bounds, true, mode == :strict),
         {:ok, sorting} <- sorting(Map.get(fields, "sort"), bounds),
         true <- page?(Map.get(fields, "page")) do
      {:ok,
       {:object,
        [
          {"resource", fields["resource"]},
          {"field", fields["field"]},
          {"arguments", arguments},
          {"filter", filter},
          {"selections", {:array, selections}},
          {"sort", sorting},
          {"page", fields["page"]}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp query(_value, _bounds, _mode), do: {:error, :invalid}

  defp literal(value, :strict), do: {:ok, value}
  defp literal(value, :source), do: descriptor(value)
  defp descriptor({:enumeration, name}), do: {:ok, {:string, name}}

  defp descriptor({:array, values}) do
    with {:ok, items} <- map_ok(values, &descriptor/1), do: {:ok, {:array, items}}
  end

  defp descriptor({:object, members}) do
    with {:ok, out} <-
           map_ok(members, &descriptor_member/1),
         do: {:ok, {:object, out}}
  end

  defp descriptor(value), do: {:ok, value}

  defp descriptor_member({key, value}) do
    with {:ok, converted} <- descriptor(value), do: {:ok, {key, converted}}
  end

  defp path?({:array, [_ | _] = segments}, bounds) do
    bounded_list?(segments, bounds.path_segments) and
      Enum.all?(segments, fn
        {:string, value} ->
          value != "" and byte_size(value) <= bounds.string_bytes and String.valid?(value)

        _value ->
          false
      end)
  end

  defp path?(_value, _bounds), do: false

  defp sorting({:array, pairs} = value, bounds) do
    result =
      Enum.reduce_while(pairs, {:ok, MapSet.new()}, fn
        {:array, [path, {:string, direction}]}, {:ok, seen} when direction in ["asc", "desc"] ->
          with true <- path?(path, bounds),
               {:ok, _typed, key} <- RequestDigest.typed_projection(path, bounds),
               false <- MapSet.member?(seen, key) do
            {:cont, {:ok, MapSet.put(seen, key)}}
          else
            _failure -> {:halt, {:error, :invalid}}
          end

        _pair, _state ->
          {:halt, {:error, :invalid}}
      end)

    case result do
      {:ok, _seen} -> {:ok, value}
      failure -> failure
    end
  end

  defp sorting(_value, _bounds), do: {:error, :invalid}

  defp page?({:object, members}) do
    Enum.all?(members, fn
      {key, {:integer, value}} when key in ["limit", "offset"] and value >= 0 -> true
      _member -> false
    end)
  end

  defp page?(_value), do: false

  defp filter({:array, [{:string, operator}]}, _bounds, _mode) when operator in ["true", "false"],
    do: {:ok, {:array, [{:string, operator}]}}

  defp filter({:array, [{:string, operator}, {:array, [_ | _] = children}]}, bounds, mode)
       when operator in ["and", "or"] do
    with {:ok, converted} <- map_ok(children, &filter(&1, bounds, mode)),
         {:ok, sorted} <- ordered(converted, bounds, false, mode == :strict) do
      {:ok, {:array, [{:string, operator}, {:array, sorted}]}}
    end
  end

  defp filter({:array, [{:string, "not"}, child]}, bounds, mode) do
    with {:ok, value} <- filter(child, bounds, mode),
         do: {:ok, {:array, [{:string, "not"}, value]}}
  end

  defp filter({:array, [{:string, "is_null"}, path]} = node, bounds, _mode) do
    if path?(path, bounds), do: {:ok, node}, else: {:error, :invalid}
  end

  defp filter({:array, [{:string, operator}, path, operand]}, bounds, mode)
       when operator in @comparisons do
    with true <- path?(path, bounds),
         {:ok, converted} <- literal(operand, mode),
         false <- converted == :null and operator in ["eq", "ne"] do
      {:ok, {:array, [{:string, operator}, path, converted]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp filter({:array, [{:string, "in"}, path, {:array, [_ | _] = members}]}, bounds, mode) do
    with true <- path?(path, bounds),
         {:ok, converted} <- map_ok(members, &literal(&1, mode)),
         false <- :null in converted,
         {:ok, sorted} <- ordered(converted, bounds, true, mode == :strict) do
      {:ok, {:array, [{:string, "in"}, path, {:array, sorted}]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp filter(_value, _bounds, _mode), do: {:error, :invalid}

  defp ordered(values, bounds, unique, strict) do
    with {:ok, keyed} <-
           map_ok(values, &typed_key(&1, bounds)) do
      sorted = Enum.sort_by(keyed, &elem(&1, 0))
      normalized = if unique, do: Enum.uniq_by(sorted, &elem(&1, 0)), else: sorted

      if not strict or Enum.map(keyed, &elem(&1, 0)) == Enum.map(normalized, &elem(&1, 0)),
        do: {:ok, Enum.map(normalized, &elem(&1, 1))},
        else: {:error, :invalid}
    end
  end

  defp typed_key(value, bounds) do
    with {:ok, _typed, bytes} <- RequestDigest.typed_projection(value, bounds),
         do: {:ok, {bytes, value}}
  end

  defp invert({:array, [{:string, "null"}]}, _bounds), do: {:ok, :null}

  defp invert({:array, [{:string, "boolean"}, {:boolean, value}]}, _bounds),
    do: {:ok, {:boolean, value}}

  defp invert({:array, [{:string, "integer"}, {:integer, value}]}, _bounds),
    do: {:ok, {:integer, value}}

  defp invert({:array, [{:string, "float"}, {kind, value}]}, bounds)
       when kind in [:integer, :float] do
    if value >= -bounds.float_magnitude and value <= bounds.float_magnitude,
      do: {:ok, {:float, value / 1}},
      else: {:error, :invalid}
  end

  defp invert({:array, [{:string, "string"}, {:string, value}]}, _bounds),
    do: {:ok, {:string, value}}

  defp invert({:array, [{:string, "array"}, {:array, values}]}, bounds) do
    with {:ok, projected} <- map_ok(values, &invert(&1, bounds)),
         do: {:ok, {:array, projected}}
  end

  defp invert({:array, [{:string, "object"}, {:object, members}]}, bounds) do
    with {:ok, projected} <-
           map_ok(members, &invert_member(&1, bounds)),
         do: {:ok, {:object, projected}}
  end

  defp invert(_value, _bounds), do: {:error, :invalid}

  defp invert_member({key, value}, bounds) do
    with {:ok, converted} <- invert(value, bounds), do: {:ok, {key, converted}}
  end

  defp map_ok(values, mapper) do
    values
    |> Enum.reduce_while({:ok, []}, fn value, {:ok, accumulator} ->
      case mapper.(value) do
        {:ok, converted} -> {:cont, {:ok, [converted | accumulator]}}
        failure -> {:halt, failure}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      failure -> failure
    end
  end
end
