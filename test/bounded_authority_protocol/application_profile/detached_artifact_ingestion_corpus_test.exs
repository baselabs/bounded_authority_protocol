defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactIngestionCorpusTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{
    ArtifactFacts,
    ExpectedArtifact
  }

  alias BoundedAuthorityProtocol.V1.{Bounds, Credentials, Json, TrustedIssuer}

  @root "priv/conformance/application-profiles/detached-artifact-digests"
  @pin "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"
  @order ~w(version issuer grant_id matched_audience issuer_key_fingerprint holder_thumbprint issued_at not_before expires_at proof_id invocation_id operation proof_issued_at grant_hash request_hash artifact_digest artifact_format)
  @integers ~w(version issued_at not_before expires_at proof_issued_at)
  @hashes ~w(issuer_key_fingerprint holder_thumbprint grant_hash request_hash artifact_digest)
  @fields Map.new(
            (Map.keys(ArtifactFacts.__struct__()) -- [:__struct__]) ++
              [:record_id, :evaluation_time, :retention, :location, :generation],
            &{Atom.to_string(&1), &1}
          )
  @bounds Map.new(Map.keys(Bounds.maximum()), &{Atom.to_string(&1), &1})

  test "independent ingestion index preserves recovery and binds all saved metadata" do
    index = load("index.json")
    assert hex(File.read!(Path.join(@root, "index.json"))) == @pin
    assert index["case_count"] == 134
    assert index["relation_count"] == 26

    assert index["builder_sha256"] ==
             hex(File.read!("scripts/detached_artifact_digest_reference.py"))

    assert index["ingestion"]["saved_reference_sha256"] ==
             hex(File.read!("scripts/detached_artifact_ingestion_reference.py"))

    assert length(index["files"]) == 29

    assert Enum.sort(File.ls!(@root)) ==
             Enum.sort(["index.json" | Enum.map(index["files"], & &1["path"])])

    for row <- index["files"] do
      bytes = File.read!(Path.join(@root, row["path"]))
      assert byte_size(bytes) == row["bytes"]
      assert hex(bytes) == row["sha256"]
      assert {:ok, _} = Json.decode(bytes, %{})
    end

    baseline =
      "conformance/generators/detached-artifact-ingestion-inputs.json" |> File.read!() |> decode()

    for row <- baseline["preserve"], do: assert(row in index["files"])
    # This unreleased extension preserves every saved file and stable metadata.
    # Its seven added Recovery cases and recertified builder are asserted above.
    preserved_metadata = Map.drop(baseline["recovery_metadata"], ["case_count", "builder_sha256"])
    for {key, value} <- preserved_metadata, do: assert(index[key] == value)

    # This denial must isolate version 2, rather than a second out-of-bound time.
    fixed =
      index["ingestion"]["case_files"]
      |> Enum.flat_map(&load/1)
      |> Enum.find(&(&1["id"] == "fixed-version-tight-bound"))

    input = fixed["input"]
    assert input["bounds"] == %{"integer_magnitude" => 1}
    assert input["facts"]["version"] == 2
    for field <- @integers -- ["version"], do: assert(abs(input["facts"][field]) <= 1)
    assert abs(input["record"]["evaluation_time"]) <= 1
    facts = record(input["facts"], ArtifactFacts)
    host_record = ingestion_record(input["record"])

    assert {:ok, <<_::256>>} =
             Artifact.ingestion_reference_digest(facts, host_record, %{integer_magnitude: 2})

    assert {:error, :invalid} =
             Artifact.ingestion_reference_digest(facts, host_record, %{integer_magnitude: 1})
  end

  test "all independent ingestion values reach the actual API and exact nested frames" do
    Code.ensure_loaded!(Artifact)

    assert function_exported?(Artifact, :ingestion_reference_digest, 3),
           "ingestion interface is not implemented"

    index = load("index.json")

    arrivals =
      for file <- ["arrivals-1.json", "arrivals-2.json"],
          row <- load(file),
          into: %{},
          do: {row["id"], row}

    verified = Map.new(arrivals, fn {id, row} -> {{id, []}, verify(row, %{})} end)
    assert map_size(verified) == 31
    cases = Enum.flat_map(index["ingestion"]["case_files"], &load/1)
    assert length(cases) == 278

    {counts, outputs, verified} =
      Enum.reduce(cases, {%{valid: 0, invalid: 0, raw: 0}, %{}, verified}, fn entry,
                                                                              {counts, outputs,
                                                                               verified} ->
        if entry["surface"] == "json_boundary_before_ingestion" do
          assert {:error, :invalid} = Json.decode(un64(entry["raw_json_base64url"]), %{})
          {%{counts | raw: counts.raw + 1}, outputs, verified}
        else
          input = restore(entry)
          facts = record(input["facts"], ArtifactFacts)
          provenance = entry["facts_provenance"]

          verified =
            if provenance["kind"] == "verified_arrival" do
              overrides = Map.get(provenance, "expected_overrides", %{})
              key = {provenance["arrival_id"], Enum.sort(overrides)}

              checked =
                Map.get_lazy(verified, key, fn ->
                  verify(Map.fetch!(arrivals, provenance["arrival_id"]), overrides)
                end)

              assert checked == facts, "independent verified facts disagree: " <> entry["id"]
              Map.put(verified, key, checked)
            else
              assert provenance["kind"] == "constructed_value_contract"
              verified
            end

          host_record = ingestion_record(input["record"])

          limits =
            if is_map(input["bounds"]),
              do: Map.new(input["bounds"], fn {k, v} -> {Map.get(@bounds, k, k), v} end),
              else: input["bounds"]

          result = Artifact.ingestion_reference_digest(facts, host_record, limits)

          case entry["expected"]["verdict"] do
            "valid" ->
              assert {:ok, digest} = result
              material = entry["expected"]["material"]
              preimage = chunk_bytes(material["preimage_hex_chunks"])
              assert digest == :crypto.hash(:sha256, preimage), entry["id"]
              assert digest == Base.decode16!(material["digest_hex"], case: :lower), entry["id"]
              assert digest == un64(material["digest_base64url"])
              assert digest == :erlang.list_to_binary(material["digest_raw"])
              assert byte_size(digest) == 32
              assert_material(preimage, facts, host_record, material)

              {%{counts | valid: counts.valid + 1}, Map.put(outputs, entry["id"], digest),
               verified}

            "invalid" ->
              assert result == {:error, :invalid}, entry["id"]
              {%{counts | invalid: counts.invalid + 1}, outputs, verified}
          end
        end
      end)

    assert counts == %{valid: 108, invalid: 168, raw: 2}
    assert map_size(verified) == 32
    relations = load(index["ingestion"]["relations_file"])
    assert length(relations) == 37

    for row <- relations,
        do:
          assert(
            Map.fetch!(outputs, row["left"]) == Map.fetch!(outputs, row["right"]) ==
              (row["relation"] == "equal")
          )

    controls = Enum.flat_map(index["ingestion"]["encoder_control_files"], &load/1)
    assert length(controls) == 17
    assert Enum.sort(Enum.map(controls, & &1["field"])) == Enum.sort(@order)

    for row <- controls do
      mutated = chunk_bytes(row["mutated_preimage_hex_chunks"])
      digest = :crypto.hash(:sha256, mutated)
      assert Base.encode16(digest, case: :lower) == row["mutated_digest_hex"]
      refute digest == Map.fetch!(outputs, row["case_id"])
    end

    IO.puts(
      "INGESTION_CORPUS arrivals=31 contexts=32 api_calls=276 valid=108 invalid=168 raw_json_refusals=2 relations=37 omission_controls=17"
    )
  end

  defp assert_material(
         <<"BAP-ARTIFACT-PROOF", 0, "INGESTION", 0, rest::binary>>,
         facts,
         record,
         material
       ) do
    {facts_bytes, rest} = take_frame(rest)
    {record_bytes, rest} = take_frame(rest)
    assert facts_bytes == chunk_bytes(material["facts_bytes_hex_chunks"])
    assert record_bytes == chunk_bytes(material["record_bytes_hex_chunks"])
    assert Enum.map(material["fact_fields"], & &1["name"]) == @order

    assert <<>> ==
             Enum.reduce(Enum.zip(@order, material["fact_fields"]), facts_bytes, fn {name, saved},
                                                                                    bytes ->
               {value, remaining} = take_frame(bytes)
               expected = Map.fetch!(facts, Map.fetch!(@fields, name))
               expected = if name in @integers, do: <<expected::signed-big-64>>, else: expected
               assert value == expected
               assert value == chunk_bytes(saved["bytes_hex_chunks"])

               assert <<byte_size(value)::unsigned-big-64>> ==
                        Base.decode16!(saved["length_prefix_hex"], case: :lower)

               remaining
             end)

    {id, time_frame} = take_frame(record_bytes)
    {time, <<>>} = take_frame(time_frame)
    assert id == record.record_id
    assert time == <<record.evaluation_time::signed-big-64>>

    case record.retention do
      {:bytes_digest, digest} ->
        assert <<0, data::binary>> = rest
        assert {^digest, <<>>} = take_frame(data)

      {:immutable_pointer, pointer} ->
        assert <<1, data::binary>> = rest
        {location, data} = take_frame(data)
        {generation, <<>>} = take_frame(data)
        assert location == pointer.location
        assert generation == pointer.generation
    end
  end

  defp take_frame(<<length::unsigned-big-64, bytes::binary-size(length), rest::binary>>),
    do: {bytes, rest}

  defp verify(row, overrides) do
    e = Map.merge(row["expected"], overrides)

    expected = %ExpectedArtifact{
      trusted_issuer: %TrustedIssuer{
        key_id: e["trusted_issuer"]["key_id"],
        public_key: un64(e["trusted_issuer"]["public_key"])
      },
      issuer: e["issuer"],
      audience: e["audience"],
      invocation_id: e["invocation_id"],
      operation: e["operation"],
      cast_arguments: tagged(e["cast_arguments"]),
      artifact_digest: un64(e["artifact_digest"]),
      artifact_format: e["artifact_format"],
      evaluation_time: e["evaluation_time"],
      clock_skew: e["clock_skew"],
      proof_max_age: e["proof_max_age"],
      nonce: if(is_nil(e["nonce"]), do: :not_required, else: {:required, e["nonce"]}),
      bounds: %{}
    }

    assert {:ok, facts} =
             Artifact.check_envelope(
               %Credentials{grant: row["grant_compact"], proof: row["proof_compact"]},
               expected
             )

    assert map_size(Map.from_struct(facts)) == 18

    assert facts == record(row["facts"], ArtifactFacts),
           "independent facts disagreement: " <> row["id"]

    facts
  end

  defp ingestion_record(value) when is_map(value) do
    value =
      if Map.has_key?(value, "retention"),
        do: Map.update!(value, "retention", &retention/1),
        else: value

    record(value, Module.concat(Artifact, IngestionRecord))
  end

  defp ingestion_record(value), do: value

  defp retention(%{"tag" => "bytes_digest", "digest" => digest} = value)
       when map_size(value) == 2, do: {:bytes_digest, hash_value(digest)}

  defp retention(%{"tag" => "immutable_pointer"} = value),
    do:
      {:immutable_pointer,
       record(Map.delete(value, "tag"), Module.concat(Artifact, RetainedPointer))}

  defp retention(value), do: value

  defp record(values, module) when is_map(values),
    do:
      values
      |> Map.new(fn {k, v} -> {Map.get(@fields, k, k), fact_value(k, v)} end)
      |> Map.put(:__struct__, module)

  defp record(value, _module), do: value
  defp fact_value("authorization", "not_evaluated"), do: :not_evaluated
  defp fact_value(name, value) when name in @hashes, do: hash_value(value)
  defp fact_value(_name, value), do: native(value)
  defp hash_value({:native_bytes, value}), do: value
  defp hash_value(value) when is_binary(value), do: un64(value)
  defp hash_value(value), do: value
  defp native({:native_bytes, value}), do: value
  defp native(value), do: value

  defp restore(entry) do
    Enum.reduce(Map.get(entry, "runtime_recipes", []), entry["input"], fn recipe, input ->
      value =
        case recipe["kind"] do
          "integer_decimal" -> String.to_integer(recipe["value"])
          "invalid_utf8_text" -> {:native_bytes, chunk_bytes(recipe["hex_chunks"])}
          "text_repeat" -> String.duplicate(recipe["unit"], recipe["count"])
          "raw_bytes" -> {:native_bytes, un64(recipe["base64url"])}
        end

      put_path(input, recipe["path"], value)
    end)
  end

  defp put_path(map, [key], value), do: Map.put(map, key, value)
  defp put_path(map, [key | rest], value), do: Map.update!(map, key, &put_path(&1, rest, value))
  defp load(name), do: @root |> Path.join(name) |> File.read!() |> decode()

  defp decode(bytes) do
    assert {:ok, value} = Json.decode(bytes, %{})
    plain(value)
  end

  defp plain({:object, members}), do: Map.new(members, fn {k, v} -> {k, plain(v)} end)
  defp plain({:array, values}), do: Enum.map(values, &plain/1)
  defp plain({kind, value}) when kind in [:string, :integer, :float, :boolean], do: value
  defp plain(:null), do: nil
  defp tagged(nil), do: :null
  defp tagged(value) when is_boolean(value), do: {:boolean, value}
  defp tagged(value) when is_integer(value), do: {:integer, value}
  defp tagged(value) when is_float(value), do: {:float, value}
  defp tagged(value) when is_binary(value), do: {:string, value}
  defp tagged(value) when is_list(value), do: {:array, Enum.map(value, &tagged/1)}

  defp tagged(value) when is_map(value),
    do: {:object, Enum.map(value, fn {k, v} -> {k, tagged(v)} end)}

  defp chunk_bytes(values), do: values |> Enum.join() |> Base.decode16!(case: :lower)
  defp un64(value), do: Base.url_decode64!(value, padding: false)
  defp hex(value), do: :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)
end
