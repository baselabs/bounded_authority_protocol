defmodule QueryProjectionEngine.ReferenceAdapter do
  @moduledoc false
  alias Absinthe.{Resolution, Schema, Type}
  alias BoundedAuthorityProtocol.QueryProjection
  alias BoundedAuthorityProtocol.V2
  alias QueryProjectionEngine.Dataset

  def resolve(_parent, arguments, info) do
    try do
      capture = prepare(arguments, info, :engine)
      send(info.context.capture, {:query_projection_capture, info.context.reference, capture})
      require_expected!(capture.artifact, Map.get(info.context, :expected_artifact))

      # This is an actual server-side rewrite stage, not an engine-result fixture.
      # Its candidate is labeled separately and must match before the handler executes.
      executed_arguments =
        case Map.get(info.context, :rewrite) do
          nil -> arguments
          replacement ->
            changed = Map.merge(arguments, replacement)
            candidate = prepare(changed, info, :server_rewrite)
            send(info.context.capture,
              {:query_projection_rewrite, info.context.reference, candidate})
            require_expected!(candidate.artifact, capture.artifact)
            changed
        end

      client_rows = Dataset.client_query(executed_arguments)
      effective_rows = Dataset.narrow(client_rows, info.context.policy)
      execution = %{
        client_ids: Enum.map(client_rows, & &1.id),
        effective_ids: Enum.map(effective_rows, & &1.id),
        artifact: capture.artifact
      }
      send(info.context.capture,
        {:query_projection_executed, info.context.reference, execution})
      {:ok, effective_rows}
    catch
      {:query_projection_reference, reason} ->
        send(info.context.capture,
          {:query_projection_refusal, info.context.reference, reason})
        {:error, "query projection refused"}
    end
  end

  defp require_expected!(_artifact, nil), do: :ok
  defp require_expected!(artifact, artifact), do: :ok
  defp require_expected!(_artifact, _expected), do: refuse!(:artifact_mismatch)
  defp refuse!(reason \\ :unsupported), do: throw({:query_projection_reference, reason})

  defp prepare(arguments, info, origin) do
    definition = info.definition.schema_node
    projected_fields = Resolution.project(info)
    arguments_source = members(info.schema, definition.args, arguments)
    filter_source = filter(arguments, info.schema)
    selected_paths = selections(projected_fields, info.schema)
    sort_pairs = Enum.map(Dataset.sort_plan(arguments), fn {field, direction} ->
      {Map.fetch!(%{score: ["score"], title: ["title"]}, field), direction}
    end)
    page_members = page(arguments)

    fields = [
      resource: "engine-documents",
      field: definition.name,
      arguments: {:object, arguments_source},
      filter: runtime_filter(filter_source),
      selections: {:array, Enum.map(selected_paths, &runtime_path/1)},
      sort: {:array, Enum.map(sort_pairs, fn {path, direction} ->
        {:array, [runtime_path(path), {:string, direction}]}
      end)},
      page: {:object, Enum.map(page_members, fn {name, number} ->
        {name, {:integer, number}}
      end)}
    ]

    # The neutral reference metadata has a different schema from the Elixir DTO.
    # Translate direct engine-derived values; never JSON-encode/decode them to infer types.
    neutral_query = %{
      "resource" => "engine-documents", "field" => definition.name,
      "arguments" => Enum.map(arguments_source, fn {name, value} -> [name, neutral(value)] end),
      "filter" => neutral_filter(filter_source), "selections" => selected_paths,
      "sort" => Enum.map(sort_pairs, fn {path, direction} -> [path, direction] end),
      "page" => page_members
    }

    # Runtime construction lets genuine interface RED occur before the new public module lands.
    normalized = struct!(QueryProjection.NormalizedQuery, fields)

    with {:ok, projected} <- QueryProjection.project(normalized, %{}),
         {:ok, artifact} <- QueryProjection.artifact(projected, %{}),
         {:ok, decoded} <- QueryProjection.decode(artifact, %{}),
         {:ok, ^artifact} <- QueryProjection.artifact(decoded, %{}),
         {:ok, request_digest} <- V2.request_digest("query", projected, %{}),
         {:ok, ^request_digest} <- V2.request_digest("query", decoded, %{}) do
      %{
        normalized: normalized, neutral_query: neutral_query,
        projected: projected, decoded: decoded, artifact: artifact,
        request_digest: request_digest, coerced_arguments: arguments,
        source: %{
          engine: "absinthe", version: to_string(Application.spec(:absinthe, :vsn)), origin: origin,
          document: info.context.source_document,
          variables: info.context.source_variables,
          schema_field: definition.name
        }
      }
    else
      _ -> refuse!()
    end
  end

  defp members(schema, definitions, values) when is_map(values) do
    Enum.map(values, fn {identifier, value} ->
      definition = Map.fetch!(definitions, identifier)
      {definition.name, descriptor(schema, definition.type, value)}
    end)
  end

  defp descriptor(schema, reference, value) do
    type = Schema.lookup_type(schema, reference, unwrap: false)

    case type do
      %Type.NonNull{of_type: inner} ->
        if is_nil(value), do: refuse!(), else: descriptor(schema, inner, value)

      %Type.List{of_type: inner} ->
        cond do
          is_nil(value) -> :null
          is_list(value) -> {:array, Enum.map(value, &descriptor(schema, inner, &1))}
          true -> refuse!()
        end

      %Type.InputObject{fields: fields} ->
        if is_nil(value), do: :null, else: {:object, members(schema, fields, value)}

      %Type.Enum{} = enum ->
        if is_nil(value), do: :null, else: {:enumeration, Type.Enum.serialize(enum, value)}

      %Type.Scalar{identifier: :integer} ->
        scalar(value, :integer)

      %Type.Scalar{identifier: :float} ->
        if is_nil(value), do: :null, else: {:float, materialize_float(value)}

      %Type.Scalar{identifier: :boolean} ->
        scalar(value, :boolean)

      %Type.Scalar{identifier: :descriptor_token} ->
        scalar(value, :string)

      %Type.Scalar{identifier: id} when id in [:string, :id] ->
        scalar(value, :string)

      _ ->
        # Even an opaque scalar that happens to return a string needs its own agreed mapping.
        refuse!()
    end
  end

  defp scalar(nil, _kind), do: :null
  defp scalar(value, :integer) when is_integer(value), do: {:integer, value}
  defp scalar(value, :boolean) when is_boolean(value), do: {:boolean, value}
  defp scalar(value, :string) when is_binary(value), do: {:string, value}
  defp scalar(_value, _kind), do: refuse!()

  # Invoked only by the declared Float arm or known Float filter fields.
  # Integer appearance alone never selects Float elsewhere.
  defp materialize_float(value) when is_float(value), do: value
  defp materialize_float(value) when is_integer(value) and abs(value) <= 9_007_199_254_740_991,
    do: value / 1.0
  defp materialize_float(_value), do: refuse!()

  defp selections(fields, schema) do
    Enum.map(fields, fn field ->
      # Refuse arguments, including engine-applied nested defaults, before dropping any input.
      if map_size(field.schema_node.args) > 0 or field.arguments != [] or
           field.argument_data != %{}, do: refuse!()

      case Schema.lookup_type(schema, field.schema_node.type) do
        %Type.Scalar{identifier: id} when id in [:integer, :float, :boolean, :string, :id] ->
          [field.schema_node.name]
        %Type.Enum{} ->
          [field.schema_node.name]
        _ ->
          # Relationship queries, abstract types and opaque computed representations are unsupported.
          refuse!()
      end
    end)
  end

  defp page(arguments) do
    arguments
    |> Map.get(:page)
    |> case do
      nil -> %{}
      values ->
        Map.new(values, fn
          {:limit, value} -> {"limit", value}
          {:offset, value} -> {"offset", value}
          _ -> refuse!()
        end)
    end
  end

  defp enum(schema, type, value),
    do: {:enumeration, Type.Enum.serialize(Schema.lookup_type(schema, type), value)}

  defp runtime_path(segments), do: {:array, Enum.map(segments, &{:string, &1})}
  defp runtime_filter(value) when is_boolean(value),
    do: {:array, [{:string, if(value, do: "true", else: "false")}]}
  defp runtime_filter({operator, children}) when operator in [:and, :or],
    do: {:array, [{:string, Atom.to_string(operator)}, {:array, Enum.map(children, &runtime_filter/1)}]}
  defp runtime_filter({:is_null, path}),
    do: {:array, [{:string, "is_null"}, runtime_path(path)]}
  defp runtime_filter({:in, path, values}),
    do: {:array, [{:string, "in"}, runtime_path(path), {:array, values}]}
  defp runtime_filter({operator, path, value}) when operator in [:eq, :gte],
    do: {:array, [{:string, Atom.to_string(operator)}, runtime_path(path), value]}

  defp neutral(:null), do: %{"kind" => "null"}
  defp neutral({kind, value}) when kind in [:boolean, :integer, :float, :string, :enumeration],
    do: %{"kind" => Atom.to_string(kind), "value" => value}
  defp neutral({:array, values}),
    do: %{"kind" => "list", "items" => Enum.map(values, &neutral/1)}
  defp neutral({:object, members}),
    do: %{"kind" => "object", "members" => Enum.map(members, fn {name, value} ->
      [name, neutral(value)]
    end)}

  defp neutral_filter(value) when is_boolean(value), do: [if(value, do: "true", else: "false")]
  defp neutral_filter({operator, children}) when operator in [:and, :or],
    do: [Atom.to_string(operator), Enum.map(children, &neutral_filter/1)]
  defp neutral_filter({:is_null, path}), do: ["is_null", path]
  defp neutral_filter({:in, path, values}), do: ["in", path, Enum.map(values, &neutral/1)]
  defp neutral_filter({operator, path, value}) when operator in [:eq, :gte],
    do: [Atom.to_string(operator), path, neutral(value)]

  defp filter(arguments, schema) do
    input = Map.get(arguments, :input) || %{}
    nested = Map.get(input, :nested) || %{}
    children = [
      {:gte, ["score"], {:float, materialize_float(arguments.threshold)}},
      {:gte, ["rank"], {:integer, arguments.minimum}}
    ]
    children = if is_nil(arguments.status), do: children,
      else: children ++ [{:eq, ["status"], enum(schema, :status, arguments.status)}]
    children = optional_ids(children, arguments, :ids)
    children = optional_ids(children, nested, :ids)
    children = if Map.has_key?(input, :enabled),
      do: children ++ [{:eq, ["enabled"], {:boolean, input.enabled}}], else: children
    children = if Map.has_key?(input, :note) do
      node = if is_nil(input.note), do: {:is_null, ["note"]},
        else: {:eq, ["note"], {:string, input.note}}
      children ++ [node]
    else
      children
    end
    children = if Map.has_key?(input, :labels) and not is_nil(input.labels) do
      # No array-containment operator exists in the ruled table. Do not invent a virtual
      # field or silently omit a nonempty label-membership query.
      if input.labels != [], do: refuse!()
      children ++ [true]
    else
      children
    end
    children = case Map.get(nested, :values) do
      values when is_list(values) and values != [] ->
        children ++ [{:gte, ["score"], {:float, values |> Enum.max() |> materialize_float()}}]
      _ -> children
    end
    children = if Map.has_key?(nested, :mode) and not is_nil(nested.mode),
      do: children ++ [{:eq, ["status"], enum(schema, :status, nested.mode)}], else: children
    {:and, children}
  end

  defp optional_ids(children, source, name) do
    case Map.get(source, name) do
      nil -> children
      [] -> children ++ [false]
      ids -> children ++ [{:in, ["id"], Enum.map(ids, &{:string, &1})}]
    end
  end
end

