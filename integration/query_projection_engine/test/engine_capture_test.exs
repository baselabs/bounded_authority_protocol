defmodule QueryProjectionEngineCaptureTest do
  use ExUnit.Case, async: false

  alias Absinthe.{Schema, Type}
  alias QueryProjectionEngine.Schema, as: EngineSchema

  test "actual engine observations preserve native descriptors for the independent corpus" do
    status = Type.Enum.serialize(Schema.lookup_type(EngineSchema, :status), :private_approved)
    record = Schema.lookup_type(EngineSchema, :record).name
    documents = [
      {"integral-float", "{ records(threshold: 3, minimum: 1) { id score } }", %{}},
      {"enum-name", "{ records(status: #{status}) { id status } }", %{}},
      {"omitted-defaults", "{ records(ids: 1, input: {}) { id } }", %{}},
      {"explicit-null", "{ records(input: {note: null}) { id } }", %{}},
      {"nested-input", "{ records(input: {nested: {ids: [1], values: [3, 4.5]}}) { id } }", %{}},
      {"plain-selection", "{ records(threshold: 3) { id title } }", %{}},
      {"resolved-selection", "query Capture($amount: Float!, $extra: Boolean!) { visible: records(threshold: $amount) { publicId: id ...Names score @include(if: $extra) } } fragment Names on #{record} { title }", %{"amount" => 3, "extra" => false}},
      {"schema-page-defaults", "{ records(page: {}) { id } }", %{}}
    ]

    captures = Enum.map(documents, fn {id, document, variables} ->
      reference = make_ref()
      context = %{capture: self(), reference: reference, source_document: document,
                  source_variables: variables, policy: %{}}
      assert {:ok, result} = Absinthe.run(document, EngineSchema, variables: variables, context: context)
      refute Map.has_key?(result, :errors)
      assert_received {:query_projection_capture, ^reference, capture}
      assert_received {:query_projection_executed, ^reference, execution}
      assert capture.source.origin == :engine
      assert capture.source.engine == "absinthe" and capture.source.version == "1.12.0"
      %{
        "id" => id, "query" => capture.neutral_query,
        "source" => %{"engine" => "absinthe", "version" => "1.12.0", "origin" => "engine",
                       "document" => document, "variables" => variables,
                       "schema_field" => capture.source.schema_field},
        "observed_artifact_hex" => Base.encode16(capture.artifact, case: :lower),
        "observed_request_digest" => capture.request_digest,
        "observed_effective_ids" => execution.effective_ids
      }
    end)

    assert length(captures) == 8
    if output = System.get_env("BAP_QUERY_CAPTURE") do
      File.write!(output, [:json.encode(%{"captures" => captures}), "\n"])
    end
  end
end
