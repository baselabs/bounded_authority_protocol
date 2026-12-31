defmodule QueryProjectionEngine.Dataset do
  @moduledoc false

  # This list is the real test query's data source. Absinthe resolves returned records.
  def rows do
    [
      %{id: "1", title: "zeta", score: 3.0, rank: 1, status: :private_approved,
        enabled: true, labels: ["base"], note: nil, related: ["2"]},
      %{id: "2", title: "beta", score: 7.0, rank: 2, status: :private_approved,
        enabled: true, labels: ["base", "other"], note: "kept", related: ["1"]},
      %{id: "3", title: "gamma", score: 5.0, rank: 3, status: :private_review,
        enabled: false, labels: [], note: nil, related: []},
      %{id: "4", title: "alpha", score: 10.0, rank: 4, status: :private_approved,
        enabled: true, labels: ["other"], note: nil, related: ["1"]}
    ]
  end

  def sort_plan(arguments) do
    Enum.map(Map.get(arguments, :sort) || [], fn item ->
      field = case item.field do
        :score_key -> :score
        :title_key -> :title
      end
      direction = case item.direction do
        :up -> "asc"
        :down -> "desc"
      end
      {field, direction}
    end)
  end

  def client_query(arguments) do
    input = Map.get(arguments, :input) || %{}
    nested = Map.get(input, :nested) || %{}
    page = Map.get(arguments, :page) || %{}

    rows()
    |> Enum.filter(fn row ->
      row.score >= arguments.threshold and row.rank >= arguments.minimum and
        (is_nil(arguments.status) or row.status == arguments.status) and
        ids_match?(Map.get(arguments, :ids), row.id) and
        ids_match?(Map.get(nested, :ids), row.id) and
        (not Map.has_key?(input, :enabled) or row.enabled == input.enabled) and
        labels_match?(Map.get(input, :labels), row.labels) and
        (not Map.has_key?(input, :note) or row.note == input.note) and
        values_match?(Map.get(nested, :values), row.score) and
        (not Map.has_key?(nested, :mode) or is_nil(nested.mode) or row.status == nested.mode)
    end)
    |> Enum.sort(&before?(&1, &2, sort_plan(arguments)))
    |> Enum.drop(Map.get(page, :offset, 0))
    |> take_optional(Map.get(page, :limit))
  end

  def narrow(client_rows, policy) do
    # Apply after the complete client query, including its page. This establishes an actual subset.
    client_rows
    |> Enum.filter(fn row ->
      not Map.has_key?(policy, :allowed_ids) or row.id in policy.allowed_ids
    end)
    |> take_optional(Map.get(policy, :default_limit))
  end

  defp ids_match?(nil, _id), do: true
  defp ids_match?(ids, id), do: id in ids
  defp labels_match?(nil, _labels), do: true
  defp labels_match?(wanted, labels), do: Enum.all?(wanted, &(&1 in labels))
  defp values_match?(nil, _score), do: true
  defp values_match?([], _score), do: true
  defp values_match?(values, score), do: score >= Enum.max(values)
  defp take_optional(rows, nil), do: rows
  defp take_optional(rows, limit) when is_integer(limit) and limit >= 0, do: Enum.take(rows, limit)

  defp before?(_a, _b, []), do: true
  defp before?(a, b, [{field, direction} | rest]) do
    cond do
      a[field] == b[field] -> before?(a, b, rest)
      direction == "asc" -> a[field] < b[field]
      direction == "desc" -> a[field] > b[field]
    end
  end

  def computed(record, arguments, info) do
    send(info.context.capture,
      {:query_projection_child_executed, info.context.reference, :computed})
    {:ok, arguments.prefix <> record.title}
  end

  def related(record, _arguments, info) do
    send(info.context.capture,
      {:query_projection_child_executed, info.context.reference, :related})
    {:ok, Enum.filter(rows(), &(&1.id in record.related))}
  end
end

