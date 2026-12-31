defmodule BoundedAuthorityProtocol.Conformance.ToolCallArtifactCorpusTest do
  use ExUnit.Case, async: false
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
  alias BoundedAuthorityProtocol.V1.Credentials
  @root Path.expand("../../priv/conformance/application-profiles/tool-call-artifact", __DIR__)
  @index_sha "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5"

  @source_hashes %{
    "scripts/tool_call_artifact_reference.py" =>
      "ca3733fb7de0d2d8d13f8ff2efeb99fd98cf496c1d6c0a0d54a3f9885176c0f7",
    "scripts/build_tool_call_artifact_corpus.py" =>
      "0baf451706ff6bd7af5226a63e083cb13b0246ed140f0e5e28715d9413b9d4f6",
    "conformance/generators/tool-call-artifact-inputs.json" =>
      "fc25d41f186d2cfdc2658328aed4cf15db880a1a0fb92c2fc7cb082d901e3ae3",
    "conformance/generators/mcp-tool-call-schema.json" =>
      "ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203"
  }

  test "all independent raw inputs agree with exact canonical bytes and typed projections" do
    for {path, expected} <- @source_hashes, do: assert(sha(File.read!(path)) == expected)
    assert Code.ensure_loaded?(ToolCall), "tool-call preparation is not implemented"
    index_bytes = File.read!(Path.join(@root, "index.json"))
    assert sha(index_bytes) == @index_sha
    index = :json.decode(index_bytes)
    assert Enum.sort(File.ls!(@root)) == ["cases.json", "index.json", "raw-frames.bin"]
    assert index["format"] == "bap-tool-call-artifact/1"
    assert index["profile"] == "io.bounded-authority/mcp-tool-call"
    assert index["revision"] == "2026-07-28"
    assert index["case_count"] == 745
    assert index["valid_count"] == 111
    assert Enum.sort(Enum.map(index["files"], & &1["path"])) == ["cases.json", "raw-frames.bin"]

    files =
      Map.new(index["files"], fn row ->
        raw = File.read!(Path.join(@root, row["path"]))
        assert byte_size(raw) == row["bytes"]
        assert sha(raw) == row["sha256"]
        {row["path"], raw}
      end)

    cases = :json.decode(files["cases.json"])["cases"]
    assert length(cases) == index["case_count"]
    assert length(Enum.uniq_by(cases, & &1["id"])) == length(cases)
    assert Enum.count(cases, &(&1["expected"]["verdict"] == "valid")) == 111
    assert Enum.count(cases, &(&1["expected"]["verdict"] == "invalid")) == 634
    assert Enum.any?(cases, &(&1["id"] == "CallToolRequestParams-positive"))

    total =
      Enum.reduce(cases, 0, fn row, next_offset ->
        assert row["raw_offset"] == next_offset
        raw = binary_part(files["raw-frames.bin"], row["raw_offset"], row["raw_bytes"])

        context =
          struct!(Module.concat(ToolCall, ToolCallContext),
            artifact_format: row["context"]["artifact_format"],
            operation: row["context"]["operation"],
            required_capabilities: row["context"]["required_capabilities"],
            transit_metadata_keys: row["context"]["transit_metadata_keys"]
          )

        # Only trusted hash-pinned corpus metadata is decoded by OTP's ordinary decoder.
        # Actual received bytes reach the public bounded decoder unchanged.
        limits =
          Map.new(row["bounds"], fn {key, value} -> {String.to_existing_atom(key), value} end)

        actual = ToolCall.prepare(raw, context, limits)
        expected = row["expected"]

        if expected["verdict"] == "valid" do
          assert {:ok, prepared} = actual, row["id"]
          assert prepared.artifact == un64(expected["artifact_base64url"]), row["id"]

          assert prepared.artifact_digest == un64(expected["artifact_digest_base64url"]),
                 row["id"]

          assert tagged(prepared.cast_arguments) == expected["cast_arguments_typed"], row["id"]

          assert tagged(prepared.dispatch_parameters) == expected["dispatch_parameters_typed"],
                 row["id"]

          assert prepared.credentials == %Credentials{
                   grant: expected["grant"],
                   proof: expected["proof"]
                 },
                 row["id"]

          assert prepared.artifact_format == context.artifact_format
          assert prepared.operation == context.operation
          assert prepared.verification == :not_evaluated
        else
          assert actual == {:error, :invalid}, row["id"]
        end

        next_offset + byte_size(raw)
      end)

    assert total == byte_size(files["raw-frames.bin"])
    IO.puts("TOOL_CALL_CORPUS cases=745 valid=111 invalid=634 exact_bytes_and_tags=111")
  end

  defp tagged(:null), do: ["null"]

  defp tagged({:object, members}),
    do: ["object", Map.new(members, fn {key, value} -> {key, tagged(value)} end)]

  defp tagged({:array, values}), do: ["array", Enum.map(values, &tagged/1)]

  defp tagged({kind, value}) when kind in [:boolean, :integer, :float, :string],
    do: [Atom.to_string(kind), value]

  defp un64(value), do: Base.url_decode64!(value, padding: false)
  defp sha(value), do: :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)
end
