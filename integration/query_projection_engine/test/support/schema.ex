defmodule QueryProjectionEngine.Schema do
  use Absinthe.Schema

  enum :status do
    value :approved, as: :private_approved
    value :review, as: :private_review
  end

  enum :sort_field do
    value :score, as: :score_key
    value :title, as: :title_key
  end

  enum :direction do
    value :ascending, as: :up
    value :descending, as: :down
  end

  scalar :opaque do
    parse fn
      %{value: value} when is_binary(value) -> {:ok, value}
      _ -> :error
    end
    serialize fn value -> value end
  end

  scalar :descriptor_token do
    parse fn
      %{value: value} when is_binary(value) -> {:ok, "descriptor:" <> String.upcase(value)}
      _ -> :error
    end
    serialize fn value -> value end
  end

  input_object :nested_input do
    field :ids, list_of(non_null(:id))
    field :values, list_of(non_null(:float))
    field :mode, :status, default_value: :private_approved
  end

  input_object :details do
    field :enabled, :boolean, default_value: true
    field :labels, list_of(non_null(:string)), default_value: []
    field :note, :string
    field :nested, :nested_input
  end

  input_object :sort_input do
    field :field, non_null(:sort_field)
    field :direction, :direction, default_value: :up
  end

  input_object :page_input do
    field :limit, :integer, default_value: 2
    field :offset, :integer, default_value: 0
  end

  object :record do
    field :id, :id
    field :title, :string
    field :score, :float
    field :rank, :integer
    field :status, :status

    field :computed, :string do
      arg :prefix, :string, default_value: "default"
      resolve &QueryProjectionEngine.Dataset.computed/3
    end

    field :related, list_of(:record) do
      resolve &QueryProjectionEngine.Dataset.related/3
    end
  end

  query do
    field :records, list_of(:record) do
      arg :threshold, non_null(:float), default_value: 0.0
      arg :minimum, non_null(:integer), default_value: 0
      arg :status, :status, default_value: :private_approved
      arg :ids, list_of(non_null(:id))
      arg :input, :details
      arg :sort, list_of(:sort_input)
      arg :page, :page_input
      arg :opaque, :opaque
      arg :token, :descriptor_token
      resolve &QueryProjectionEngine.ReferenceAdapter.resolve/3
    end
  end
end

