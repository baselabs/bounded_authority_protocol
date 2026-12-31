defmodule BoundedAuthorityProtocol.CrossSurfaceCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
  alias BoundedAuthorityProtocol.QueryProjection, as: QP
  alias BoundedAuthorityProtocol.V1.{Json, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2
  @root "priv/conformance/application-profiles/cross-surface"
  test "real engine descriptors agree with route bodies and actual tool preparation" do
    index = File.read!(Path.join(@root, "index.json"))
    assert sha(index) == "baa6781e998df339b4cdec5dee302e1719a7d6c5f2560254ccaced3e12783a57"

    for entry <- :json.decode(index)["files"],
        do: assert(sha(File.read!(Path.join(@root, entry["path"]))) == entry["sha256"])

    for {path, digest} <- :json.decode(File.read!("test_support/frozen_corpus_indexes.json")),
        do: assert(sha(File.read!(path)) == digest)

    assert sha(File.read!("conformance/generators/query-projection-engine-observations.json")) ==
             "ed3d1a7b6f5e009750d39ea60e1a2884fd2d1de5460ddfb40746b99ff5550659"

    profile = :json.decode(File.read!(Path.join(@root, "profile.json")))

    assert sha(File.read!("conformance/generators/cross-surface-engine-observations.json")) ==
             profile["engine_observations_sha256"]

    assert sha(File.read!("priv/conformance/application-profiles/query-projection/index.json")) ==
             profile["query_index_sha256"]

    rows = :json.decode(File.read!(Path.join(@root, "cases.json")))

    for row <- rows do
      expected = typed(row["canonical_typed"])
      {:ok, {:object, body}} = Json.decode(row["route"]["body_json"], %{})
      body = Map.new(body)
      {:object, input} = body["input"]
      route = {:object, [{"document", body["document"]}, {"selections", body["fields"]} | input]}
      assert sort(route) == sort(expected), row["id"]

      context =
        struct!(ToolCall.ToolCallContext,
          artifact_format: "io.bounded-authority/mcp-tool-call",
          operation: row["operation"],
          required_capabilities: [],
          transit_metadata_keys: []
        )

      assert {:ok, prepared} = ToolCall.prepare(row["tool_call"]["raw"], context, %{}), row["id"]
      assert sort(prepared.cast_arguments) == sort(expected), row["id"]
      q = row["registered_document"]["query"]

      normalized = %QP.NormalizedQuery{
        resource: q["resource"],
        field: q["field"],
        arguments: {:object, Enum.map(q["arguments"], fn [k, v] -> {k, typed(v)} end)},
        filter: filter(q["filter"]),
        selections: paths(q["selections"]),
        sort: {:array, []},
        page: {:object, []}
      }

      assert {:ok, {:object, projected}} = QP.project(normalized, %{}), row["id"]
      projected = Map.new(projected)
      {:object, args} = projected["arguments"]
      name = row["registered_document"]["argument"]

      query =
        {:object,
         [
           {name, Map.new(args)[name]},
           {"document", {:string, row["registered_document"]["identity"]}},
           {"selections", projected["selections"]}
         ]}

      assert sort(query) == sort(expected), row["id"]

      for arguments <- [route, prepared.cast_arguments, query] do
        assert {:ok, digest} = V2.request_digest(row["operation"], arguments, %{})
        assert digest == row["request_digest"], row["id"]
      end

      envelope =
        struct!(Artifact.ExpectedArtifact,
          trusted_issuer: %TrustedIssuer{
            key_id: "root",
            public_key: Base.url_decode64!(profile["issuer_public_key"], padding: false)
          },
          issuer: "issuer",
          audience: "A",
          invocation_id: "123e4567-e89b-42d3-a456-426614174000",
          operation: row["operation"],
          cast_arguments: prepared.cast_arguments,
          artifact_digest: prepared.artifact_digest,
          artifact_format: prepared.artifact_format,
          evaluation_time: 150,
          clock_skew: 0,
          proof_max_age: 60,
          nonce: :not_required,
          bounds: %{}
        )

      assert {:ok, _} = Artifact.check_envelope(prepared.credentials, envelope), row["id"]
    end

    [left, right] =
      Enum.map(["float", "changed-variable"], fn id -> Enum.find(rows, &(&1["id"] == id)) end)

    assert left["registered_document"]["identity"] == right["registered_document"]["identity"]
    refute left["request_digest"] == right["request_digest"]
  end

  defp filter([operator, children]) when operator in ["and", "or"],
    do: {:array, [{:string, operator}, {:array, Enum.map(children, &filter/1)}]}

  defp filter([operator, path, value]),
    do: {:array, [{:string, operator}, paths_one(path), typed(value)]}

  defp filter([operator]), do: {:array, [{:string, operator}]}
  defp paths_one(path), do: {:array, Enum.map(path, &{:string, &1})}
  defp typed(%{"kind" => kind, "value" => v}), do: typed([kind, v])

  defp typed(["object", v]) when is_map(v),
    do: {:object, Enum.map(v, fn {k, v} -> {k, typed(v)} end)}

  defp typed(["array", v]), do: {:array, Enum.map(v, &typed/1)}
  defp typed(["list", v]), do: {:array, Enum.map(v, &typed/1)}
  defp typed(["object", v]), do: {:object, Enum.map(v, fn [k, v] -> {k, typed(v)} end)}
  defp typed(["integer", v]), do: {:integer, v}
  defp typed(["float", v]), do: {:float, v}
  defp typed(["string", v]), do: {:string, v}
  defp typed(["enumeration", v]), do: {:enumeration, v}
  defp typed(["boolean", v]), do: {:boolean, v}
  defp typed(["null"]), do: :null

  defp paths(v),
    do: {:array, Enum.map(v, fn path -> {:array, Enum.map(path, &{:string, &1})} end)}

  defp sort({:object, m}), do: {:object, Enum.sort(Enum.map(m, fn {k, v} -> {k, sort(v)} end))}
  defp sort({:array, v}), do: {:array, Enum.map(v, &sort/1)}
  defp sort(v), do: v
  defp sha(raw), do: Base.encode16(:crypto.hash(:sha256, raw), case: :lower)
end
