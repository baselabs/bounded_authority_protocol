defmodule QueryProjectionCrossSurfaceCaptureTest do
  use ExUnit.Case, async: false
  alias QueryProjectionEngine.Schema

  test "real coercion supplies canonical cross-surface source descriptors" do
    documents = [
      {"integer", "{ records(minimum: 1) { id } }", %{}, "minimum"},
      {"float", "query Q($amount: Float!) { records(threshold: $amount) { id } }",
       %{"amount" => 1.5}, "threshold"},
      {"enumeration", "{ records(status: REVIEW) { id } }", %{}, "status"},
      {"filled-default", "{ records { id } }", %{}, "minimum"},
      {"custom-scalar", "{ records(token: \"doc7\") { id } }", %{}, "token"},
      {"changed-variable", "query Q($amount: Float!) { records(threshold: $amount) { id } }",
       %{"amount" => 2.5}, "threshold"}
    ]

    captures =
      Enum.map(documents, fn {id, document, variables, argument} ->
        reference = make_ref()

        context = %{
          capture: self(),
          reference: reference,
          source_document: document,
          source_variables: variables,
          policy: %{}
        }

        assert {:ok, result} =
                 Absinthe.run(document, Schema, variables: variables, context: context)

        refute Map.has_key?(result, :errors), id
        assert_received {:query_projection_capture, ^reference, capture}
        assert_received {:query_projection_executed, ^reference, _}
        if id == "custom-scalar", do: assert(capture.coerced_arguments.token == "descriptor:DOC7")

        %{
          "id" => id,
          "argument" => argument,
          "query" => capture.neutral_query,
          "document" => document,
          "variables" => variables,
          "engine" => capture.source.engine,
          "engine_version" => capture.source.version
        }
      end)

    if output = System.get_env("BAP_CROSS_SURFACE_CAPTURE"),
      do: File.write!(output, [:json.encode(%{"captures" => captures}), "\n"])
  end
end
