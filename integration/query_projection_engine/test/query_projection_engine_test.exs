defmodule QueryProjectionEngineTest do
  use ExUnit.Case, async: false

  alias Absinthe.{Schema, Type}
  alias BoundedAuthorityProtocol.QueryProjection
  alias BoundedAuthorityProtocol.V2
  alias QueryProjectionEngine.Schema, as: EngineSchema

  defp enum_name(type, internal) do
    EngineSchema |> Schema.lookup_type(type) |> Type.Enum.serialize(internal)
  end

  defp run_engine(document, variables \\ %{}, options \\ %{}) do
    reference = make_ref()

    context =
      Map.merge(%{
        capture: self(), reference: reference,
        source_document: document, source_variables: variables, policy: %{}
      }, options)

    result = Absinthe.run(document, EngineSchema, variables: variables, context: context)
    {result, reference}
  end

  defp accepted(document, variables \\ %{}, options \\ %{}) do
    {{:ok, result}, reference} = run_engine(document, variables, options)
    refute Map.has_key?(result, :errors)
    assert_received {:query_projection_capture, ^reference, capture}
    assert_received {:query_projection_executed, ^reference, execution}
    {result, capture, execution}
  end

  defp argument(capture, name), do: capture.normalized.arguments |> elem(1) |> List.keyfind(name, 0) |> elem(1)
  defp member({:object, members}, name), do: members |> List.keyfind(name, 0) |> elem(1)

  test "exact engine version and real Float/Integer coercion enter distinct descriptors" do
    assert to_string(Application.spec(:absinthe, :vsn)) == "1.12.0"
    {_result, capture, execution} = accepted("{ records(threshold: 3, minimum: 1) { id score } }")
    assert argument(capture, "threshold") === {:float, 3.0}
    ["threshold", neutral_float] = Enum.find(capture.neutral_query["arguments"], fn [name, _] ->
      name == "threshold"
    end)
    assert neutral_float == %{"kind" => "float", "value" => 3.0}
    assert is_float(neutral_float["value"])
    assert argument(capture, "minimum") === {:integer, 1}
    assert capture.coerced_arguments.threshold === 3.0
    assert execution.effective_ids == ["1", "2", "4"]
    assert {:ok, decoded} = QueryProjection.decode(capture.artifact, %{})
    assert {:ok, capture.artifact} == QueryProjection.artifact(decoded, %{})
    assert {:ok, capture.request_digest} == V2.request_digest("query", decoded, %{})
  end

  test "enum name comes from actual schema serialization despite a different internal value" do
    name = enum_name(:status, :private_approved)
    refute name == Atom.to_string(:private_approved)
    document = "{ records(status: #{name}) { id status } }"
    {_result, capture, _execution} = accepted(document)
    assert capture.coerced_arguments.status == :private_approved
    assert argument(capture, "status") == {:enumeration, name}
    assert Enum.find(capture.neutral_query["arguments"], fn [key, _] -> key == "status" end) ==
      ["status", %{"kind" => "enumeration", "value" => name}]
    assert capture.source.document == document
    assert capture.source.variables == %{}
    assert capture.source.engine == "absinthe"
    assert capture.source.version == "1.12.0"
  end

  test "actual nested input defaults, omitted/null members, list coercion and ID strings survive" do
    {_result, omitted, _} = accepted("{ records(ids: 1, input: {}) { id } }")
    assert omitted.coerced_arguments.ids == ["1"]
    assert argument(omitted, "ids") == {:array, [{:string, "1"}]}
    input = argument(omitted, "input")
    assert omitted.coerced_arguments.input.enabled == true
    assert omitted.coerced_arguments.input.labels == []
    refute Map.has_key?(omitted.coerced_arguments.input, :note)
    assert member(input, "enabled") == {:boolean, true}
    assert member(input, "labels") == {:array, []}
    refute List.keymember?(elem(input, 1), "note", 0)

    {_result, explicit_null, _} = accepted("{ records(input: {note: null}) { id } }")
    assert Map.has_key?(explicit_null.coerced_arguments.input, :note)
    assert explicit_null.coerced_arguments.input.note == nil
    assert member(argument(explicit_null, "input"), "note") == :null
    refute omitted.artifact == explicit_null.artifact

    {_result, nested, _} =
      accepted("{ records(input: {nested: {ids: [1], values: [3, 4.5]}}) { id } }")

    inner = nested |> argument("input") |> member("nested")
    assert member(inner, "ids") == {:array, [{:string, "1"}]}
    assert member(inner, "values") == {:array, [{:float, 3.0}, {:float, 4.5}]}
    assert member(inner, "mode") == {:enumeration, enum_name(:status, :private_approved)}
  end

  test "real variables, aliases, fragments and directives resolve before projection" do
    {_result, plain, _} = accepted("{ records(threshold: 3) { id title } }")
    type_name = Schema.lookup_type(EngineSchema, :record).name
    document = """
    query Visible($threshold: Float!, $extra: Boolean!) {
      visible: records(threshold: $threshold) {
        publicId: id
        ...Names
        score @include(if: $extra)
        computed(prefix: "unused") @include(if: false)
      }
    }
    fragment Names on #{type_name} { title }
    """

    {result, equivalent, _} = accepted(document, %{"threshold" => 3, "extra" => false})
    assert Map.has_key?(result.data, "visible")
    assert equivalent.normalized.field == "records"
    assert equivalent.artifact == plain.artifact
    assert equivalent.request_digest == plain.request_digest
    assert Enum.sort(equivalent.neutral_query["selections"]) == [["id"], ["title"]]

    {_result, widened_selection, _} = accepted(document, %{"threshold" => 3, "extra" => true})
    refute widened_selection.artifact == plain.artifact
    assert ["score"] in widened_selection.neutral_query["selections"]
  end

  test "client schema page defaults and sort precedence affect actual rows and projection" do
    score = enum_name(:sort_field, :score_key)
    title = enum_name(:sort_field, :title_key)
    ascending = enum_name(:direction, :up)

    first = "{ records(sort: [{field: #{score}, direction: #{ascending}}, {field: #{title}}], page: {}) { id } }"
    second = "{ records(sort: [{field: #{title}}, {field: #{score}, direction: #{ascending}}], page: {}) { id } }"
    {_a, a, execution_a} = accepted(first)
    {_b, b, execution_b} = accepted(second)
    assert a.neutral_query["page"] == %{"limit" => 2, "offset" => 0}
    assert a.neutral_query["sort"] == [[["score"], "asc"], [["title"], "asc"]]
    assert b.neutral_query["sort"] == [[["title"], "asc"], [["score"], "asc"]]
    assert execution_a.effective_ids == ["1", "2"]
    assert execution_b.effective_ids == ["4", "2"]
    refute a.artifact == b.artifact
    refute a.request_digest == b.request_digest
  end

  test "server policy narrows after capture without changing client bytes" do
    document = "{ records { id title } }"
    {_result, unrestricted, before} = accepted(document)
    {_result, restricted, after_policy} =
      accepted(document, %{}, %{policy: %{allowed_ids: ["2", "4"], default_limit: 1}})

    assert unrestricted.artifact == restricted.artifact
    assert unrestricted.request_digest == restricted.request_digest
    assert before.client_ids == ["1", "2", "4"]
    assert after_policy.client_ids == before.client_ids
    assert after_policy.effective_ids == ["2"]
    assert MapSet.subset?(MapSet.new(after_policy.effective_ids), MapSet.new(before.client_ids))
  end

  test "changed real query and a widening server rewrite refuse before handler execution" do
    {_result, original, _} = accepted("{ records(threshold: 7) { id } }")

    for {document, options} <- [
      {"{ records(threshold: 3) { id } }", %{expected_artifact: original.artifact}},
      {"{ records(threshold: 7) { id } }",
       %{expected_artifact: original.artifact, rewrite: %{threshold: 0}}}
    ] do
      {{:ok, result}, reference} = run_engine(document, %{}, options)
      assert is_list(result.errors) and result.errors != []
      assert_received {:query_projection_refusal, ^reference, :artifact_mismatch}
      if Map.has_key?(options, :rewrite) do
        assert_received {:query_projection_rewrite, ^reference, rewritten}
        assert rewritten.source.origin == :server_rewrite
        assert rewritten.coerced_arguments.threshold === 0
        assert argument(rewritten, "threshold") === {:float, 0.0}
      end
      refute_received {:query_projection_executed, ^reference, _}
    end
  end

  test "real unsupported scalar, nested field arguments and relationships refuse without drops" do
    for document <- [
      ~s|{ records(opaque: "plain text") { id } }|,
      ~s|{ records(input: {labels: ["base"]}) { id } }|,
      ~s|{ records { computed(prefix: "x") } }|,
      ~s|{ records { computed } }|,
      ~s|{ records { related { id } } }|
    ] do
      {{:ok, result}, reference} = run_engine(document)
      assert is_list(result.errors) and result.errors != []
      assert_received {:query_projection_refusal, ^reference, :unsupported}
      refute_received {:query_projection_executed, ^reference, _}
    end
  end
end

