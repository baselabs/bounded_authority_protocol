# Independent constructed cases plus eight actual Absinthe observations.
# Expected bytes come from the separate reference model.
defmodule BoundedAuthorityProtocol.QueryProjectionCorpusTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.QueryProjection, as: QP
  alias BoundedAuthorityProtocol.QueryProjection.NormalizedQuery
  alias BoundedAuthorityProtocol.V1.{Bounds, Jcs}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @root "priv/conformance/application-profiles/query-projection"
  @index_sha "c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec"
  @files ~w(projection-cases-a.json projection-cases-b.json projection-cases-c.json projection-cases-d.json projection-cases-e.json projection-cases-f.json relations.json)
  @query_fields ~w(resource field arguments filter selections sort page)
  @invalid {:error, :invalid}

  @source_hashes %{
    "scripts/build_query_projection_corpus.py" =>
      "69c4d5ac958c0b7cb8b6dbbba01f7ee3536ce1c13859a4bea46f39b5752f4efb",
    "scripts/detached_artifact_digest_reference.py" =>
      "8579ff9815b7703ab7e9bf501354afeb17a8871b065f259bd73f1c18c5532de8",
    "conformance/generators/query-projection-inputs.json" =>
      "2c8d389e67d2ccf18fdd545ac3c2c578bfdce69cc7dbd27a59ee6d7fc4711195",
    "conformance/generators/query-projection-schema.json" =>
      "d3b115a332de11065afe1c181e120c2857c91bc2370d27045958af99574a97ce",
    "conformance/generators/query-projection-engine-observations.json" =>
      "ed3d1a7b6f5e009750d39ea60e1a2884fd2d1de5460ddfb40746b99ff5550659"
  }

  test "cold corpus has exact hash-bound metadata, file census, identities and relations" do
    for {path, expected} <- @source_hashes, do: assert(sha(File.read!(path)) == expected)
    {index, rows, relations} = load_corpus()
    assert index["case_count"] == 152
    assert index["counts"] == %{"valid" => 69, "invalid" => 80, "construction_refusal" => 3}
    assert Enum.frequencies_by(rows, & &1["expected"]["verdict"]) == index["counts"]
    assert index["relation_count"] == 31

    assert index["engine_capture_receipt_sha256"] ==
             "ed3d1a7b6f5e009750d39ea60e1a2884fd2d1de5460ddfb40746b99ff5550659"

    assert index["engine_origin_count"] == 8

    assert Enum.frequencies_by(rows, & &1["origin"]["kind"]) == %{
             "constructed_table" => 144,
             "engine_capture" => 8
           }

    ids = Enum.map(rows, & &1["id"])
    assert length(ids) == 152
    assert length(Enum.uniq(ids)) == 152
    assert Enum.all?(ids, &(is_binary(&1) and byte_size(&1) in 1..128))
    assert length(relations) == 31

    Enum.each(relations, fn relation ->
      assert Enum.sort(Map.keys(relation)) == ~w(kind left right)
      assert relation["kind"] in ~w(equal unequal projection_equal)
      assert relation["left"] in ids and relation["right"] in ids
    end)
  end

  test "all cold rows execute their actual API or demonstrated native constructor boundary" do
    {_index, rows, relations} = load_corpus()
    assert Code.ensure_loaded?(QP)

    for {name, arity} <- [project: 2, artifact: 2, decode: 2],
        do: assert(function_exported?(QP, name, arity))

    outcomes =
      Map.new(rows, fn row ->
        IO.puts("QP_COLD_BEGIN id=#{row["id"]} surface=#{row["surface"]}")
        outcome = execute(row)

        IO.puts(
          "QP_COLD_ROW " <>
            encode_log(
              Map.merge(outcome, %{id: row["id"], obligation_class: row["obligation_class"]})
              |> Map.delete(:material)
            )
        )

        {row["id"], outcome}
      end)

    assert map_size(outcomes) == 152

    Enum.each(relations, fn relation ->
      left = Map.fetch!(outcomes, relation["left"]).material
      right = Map.fetch!(outcomes, relation["right"]).material
      assert is_map(left) and is_map(right)

      case relation["kind"] do
        "projection_equal" -> assert left.projection === right.projection, inspect(relation)
        "equal" -> assert left.artifact === right.artifact, inspect(relation)
        "unequal" -> refute left.artifact === right.artifact, inspect(relation)
      end
    end)

    values = Map.values(outcomes)
    partition = Enum.frequencies_by(values, & &1.phase)
    primary_api = Enum.filter(values, &(&1.phase == "api"))
    assert Enum.sum(Map.values(partition)) == 152
    assert Map.get(partition, "bounds_constructor", 0) == 3
    assert Map.get(partition, "scalar_constructor", 0) == 3
    assert Enum.all?(values, &(&1.phase in ~w(api bounds_constructor scalar_constructor)))
    assert Enum.all?(Enum.reject(values, &(&1.phase == "api")), &(&1.calls == %{}))

    calls =
      Enum.reduce(values, %{}, fn outcome, sum ->
        Map.merge(sum, outcome.calls, fn _key, left, right -> left + right end)
      end)

    IO.puts(
      "QP_COLD_SUMMARY " <>
        encode_log(%{
          rows: map_size(outcomes),
          primary_partition: partition,
          primary_api_by_surface: Enum.frequencies_by(primary_api, & &1.surface),
          primary_api_verdicts: Enum.frequencies_by(primary_api, & &1.verdict),
          actual_call_counts: calls,
          relations: length(relations),
          compiler_controls: 0,
          engine_origin: 8,
          production_source_promoted: true
        })
    )
  end

  defp load_corpus do
    index_bytes = File.read!(Path.join(@root, "index.json"))
    assert sha(index_bytes) == @index_sha
    # OTP metadata decoding is confined to trusted, hash-pinned test metadata.
    # It never pre-parses the original Decode input or widens V1.Json limits.
    index = :json.decode(index_bytes)
    assert index["artifact_format"] == "io.bounded-authority/query-projection"
    assert Enum.sort(File.ls!(@root)) == Enum.sort(["index.json" | @files])
    assert Enum.sort(Enum.map(index["files"], & &1["path"])) == Enum.sort(@files)
    assert length(index["files"]) == 7

    decoded =
      Map.new(index["files"], fn entry ->
        assert Enum.sort(Map.keys(entry)) == ~w(bytes path sha256)
        assert entry["path"] in @files
        bytes = File.read!(Path.join(@root, entry["path"]))
        assert byte_size(bytes) == entry["bytes"] and byte_size(bytes) <= 65_536
        assert sha(bytes) == entry["sha256"]
        {entry["path"], :json.decode(bytes)}
      end)

    rows =
      @files
      |> Enum.reject(&(&1 == "relations.json"))
      |> Enum.flat_map(fn name ->
        assert Enum.sort(Map.keys(decoded[name])) == ["cases"]
        decoded[name]["cases"]
      end)

    Enum.each(rows, fn row ->
      assert Enum.sort(Map.keys(row)) ==
               ~w(bounds configured_operation expected id input_json_hex_chunks obligation_class origin runtime_recipes surface)

      assert row["surface"] in ~w(project artifact decode)
      assert row["obligation_class"] in ~w(native_runtime runtime_or_static raw_bytes)
    end)

    {index, rows, decoded["relations.json"]}
  end

  defp execute(row) do
    expected = row["expected"]
    limits = bounds_keys(row["bounds"])

    case Bounds.coerce(limits) do
      @invalid ->
        assert expected["verdict"] == "construction_refusal"
        assert row["obligation_class"] == "native_runtime"
        assert @invalid == Bounds.new(limits)

        %{
          phase: "bounds_constructor",
          surface: row["surface"],
          verdict: "refused",
          calls: %{},
          material: nil
        }

      {:ok, bounds} ->
        refute expected["verdict"] == "construction_refusal"
        input = row["input_json_hex_chunks"] |> unhex_chunks() |> :json.decode()

        case restore(input, row["runtime_recipes"]) do
          {:constructor_refused, kind, detail} ->
            assert row["obligation_class"] == "runtime_or_static"
            assert expected["verdict"] == "invalid"

            %{
              phase: "scalar_constructor",
              surface: row["surface"],
              verdict: "refused",
              constructor: kind,
              detail: detail,
              calls: %{},
              material: nil
            }

          {:ok, restored} ->
            execute_api(row, restored, bounds)
        end
    end
  end

  defp execute_api(row, input, bounds) do
    {result, input_value} =
      case row["surface"] do
        "project" ->
          query = source_query(input)
          {QP.project(query, bounds), nil}

        "artifact" ->
          assert Enum.sort(Map.keys(input)) == ["runtime_algebra"]
          value = runtime_value(input["runtime_algebra"])
          {QP.artifact(value, bounds), value}

        "decode" ->
          assert Enum.sort(Map.keys(input)) == ["raw_hex"]
          # Original bytes go directly to the public decoder, never the metadata decoder.
          {QP.decode(Base.decode16!(input["raw_hex"], case: :mixed), bounds), nil}
      end

    calls = %{row["surface"] => 1}

    case row["expected"]["verdict"] do
      "invalid" ->
        assert result == @invalid, row["id"]
        %{phase: "api", surface: row["surface"], verdict: "invalid", calls: calls, material: nil}

      "valid" ->
        assert {:ok, admitted} = result
        value = if row["surface"] == "artifact", do: input_value, else: admitted
        {material, additional} = compare_material(row, value, bounds)
        if row["surface"] == "artifact", do: assert(admitted === material.artifact)

        %{
          phase: "api",
          surface: row["surface"],
          verdict: "valid",
          calls: Map.merge(calls, additional, fn _key, a, b -> a + b end),
          material: material
        }
    end
  end

  defp compare_material(row, value, bounds) do
    expected = row["expected"]
    assert {:ok, typed, body} = RequestDigest.typed_projection(value, bounds)

    assert plain(typed) ===
             :json.decode(unhex_chunks(expected["projected_typed_json_hex_chunks"]))

    assert body === unhex_chunks(expected["projection_jcs_hex_chunks"])
    assert {:ok, ^body} = Jcs.encode(typed, bounds)
    calls = %{"typed_projection" => 1, "jcs" => 1, "artifact" => 1}

    {artifact, calls} =
      case expected["artifact"]["verdict"] do
        "invalid" ->
          assert @invalid == QP.artifact(value, bounds)
          assert expected["decode_artifact"]["verdict"] == "not_invoked"
          refute Map.has_key?(expected, "artifact_hex_chunks")
          {nil, calls}

        "valid" ->
          bytes = unhex_chunks(expected["artifact_hex_chunks"])
          assert {:ok, ^bytes} = QP.artifact(value, bounds)

          assert Base.url_encode64(bytes, padding: false) ===
                   Enum.join(expected["artifact_base64url_chunks"])

          assert {:ok, raw_digest} = DetachedArtifact.artifact_digest(bytes, bounds)
          assert byte_size(raw_digest) == 32

          assert Base.url_encode64(raw_digest, padding: false) ===
                   expected["artifact_digest_base64url"]

          assert raw_digest === Base.decode16!(expected["artifact_digest_hex"], case: :mixed)
          assert expected["decode_artifact"]["verdict"] == "valid"
          assert {:ok, decoded} = QP.decode(bytes, bounds)
          assert {:ok, _decoded_typed, ^body} = RequestDigest.typed_projection(decoded, bounds)

          {bytes,
           Map.merge(calls, %{"artifact_digest" => 1, "decode" => 1, "typed_projection" => 2})}
      end

    configured = expected["configured_request"]
    calls = Map.merge(calls, %{"request_preimage" => 1, "request_digest" => 1})

    case configured["verdict"] do
      "valid" ->
        request = unhex_chunks(configured["preimage_hex_chunks"])

        assert {:ok, ^request} =
                 RequestDigest.canonical_bytes(row["configured_operation"], value, bounds)

        assert {:ok, digest} = V2.request_digest(row["configured_operation"], value, bounds)
        assert digest === configured["digest_base64url"]

        assert Base.url_decode64!(digest, padding: false) ===
                 Base.decode16!(configured["digest_hex"], case: :mixed)

      "invalid" ->
        assert @invalid ==
                 RequestDigest.canonical_bytes(row["configured_operation"], value, bounds)

        assert @invalid == V2.request_digest(row["configured_operation"], value, bounds)
    end

    {%{projection: body, artifact: artifact}, calls}
  end

  # Preserve all original fields: missing fields are removed from the real struct;
  # additional fields retain their original names and values instead of being dropped.
  defp source_query(input) do
    assert is_map(input)

    query =
      Enum.reduce(@query_fields, struct(NormalizedQuery), fn name, query ->
        key = String.to_existing_atom(name)

        case Map.fetch(input, name) do
          :error -> Map.delete(query, key)
          {:ok, value} -> Map.put(query, key, source_field(name, value))
        end
      end)

    query =
      Enum.reduce(Map.drop(input, @query_fields), query, fn {name, value}, out ->
        Map.put(out, name, value)
      end)

    assert map_size(query) == map_size(input) + 1
    query
  end

  defp source_field(name, value) when name in ["resource", "field"], do: value

  defp source_field("arguments", members),
    do: {:object, Enum.map(members, fn [key, value] -> {key, descriptor(value)} end)}

  defp source_field("filter", value), do: source_term(value)
  defp source_field(_name, value), do: native_value(value)

  defp descriptor(%{"kind" => "null"} = value) when map_size(value) == 1, do: :null

  defp descriptor(%{"kind" => kind, "value" => payload} = value)
       when map_size(value) == 2 and
              kind in ["boolean", "integer", "float", "string", "enumeration"],
       do: {String.to_existing_atom(kind), payload}

  defp descriptor(%{"kind" => "list", "items" => items} = value) when map_size(value) == 2,
    do: {:array, Enum.map(items, &descriptor/1)}

  defp descriptor(%{"kind" => "object", "members" => members} = value) when map_size(value) == 2,
    do: {:object, Enum.map(members, fn [key, item] -> {key, descriptor(item)} end)}

  # An unknown/missing/extra descriptor stays the exact malformed map. No field,
  # wrong scalar kind, or extra payload is discarded or guessed into a valid tag.
  defp descriptor(malformed), do: malformed

  defp source_term(value) when is_list(value), do: {:array, Enum.map(value, &source_term/1)}
  defp source_term(value) when is_map(value), do: descriptor(value)
  defp source_term(value), do: native_value(value)

  defp native_value(:null), do: :null
  defp native_value(value) when is_boolean(value), do: {:boolean, value}
  defp native_value(value) when is_integer(value), do: {:integer, value}
  defp native_value(value) when is_float(value), do: {:float, value}
  defp native_value(value) when is_binary(value), do: {:string, value}
  defp native_value(value) when is_list(value), do: {:array, Enum.map(value, &native_value/1)}

  defp native_value(value) when is_map(value),
    do: {:object, Enum.map(value, fn {key, item} -> {key, native_value(item)} end)}

  defp runtime_value(["null"]), do: :null
  defp runtime_value(["array", values]), do: {:array, Enum.map(values, &runtime_value/1)}

  defp runtime_value(["object", members]),
    do: {:object, Enum.map(members, fn [key, value] -> {key, runtime_value(value)} end)}

  defp runtime_value([kind, value]) when kind in ["boolean", "integer", "float", "string"],
    do: {String.to_existing_atom(kind), value}

  defp plain(:null), do: :null
  defp plain({:array, values}), do: Enum.map(values, &plain/1)
  defp plain({:object, members}), do: Map.new(members, fn {key, value} -> {key, plain(value)} end)
  defp plain({kind, value}) when kind in [:boolean, :integer, :float, :string], do: value

  defp bounds_keys(overrides) do
    known =
      Map.new(Map.keys(Map.from_struct(Bounds.maximum())), fn atom ->
        {Atom.to_string(atom), atom}
      end)

    Map.new(overrides, fn {key, value} -> {Map.get(known, key, key), value} end)
  end

  defp restore(input, recipes) do
    assert is_list(recipes) and length(recipes) <= 32
    paths = Enum.map(recipes, & &1["path"])
    assert length(paths) == length(Enum.uniq(paths))

    Enum.each(paths, fn path ->
      assert is_list(path) and length(path) in 1..64
      Enum.each(paths -- [path], fn other -> refute List.starts_with?(path, other) end)
    end)

    Enum.reduce_while(recipes, {:ok, input}, fn recipe, {:ok, current} ->
      assert Enum.sort(Map.keys(recipe)) == ~w(kind path value)

      case recipe_value(recipe) do
        {:ok, replacement} -> {:cont, {:ok, replace_path(current, recipe["path"], replacement)}}
        {:constructor_refused, _, _} = refusal -> {:halt, refusal}
      end
    end)
  end

  defp recipe_value(%{"kind" => "integer_decimal", "value" => decimal}),
    do: {:ok, String.to_integer(decimal)}

  defp recipe_value(%{"kind" => "string_code_points", "value" => points}) do
    assert {:ok, "A"} == utf8_from_points([65])

    case utf8_from_points(points) do
      {:ok, binary} -> {:ok, binary}
      {:error, exception} -> {:constructor_refused, "utf8_code_points", exception}
    end
  end

  defp recipe_value(%{"kind" => "float_lexeme", "value" => lexeme}) do
    assert {:ok, finite} = float_from_bits(0x4008000000000000)
    assert finite === 3.0

    bits =
      Map.fetch!(
        %{"nan" => 0x7FF8000000000000, "inf" => 0x7FF0000000000000, "-inf" => 0xFFF0000000000000},
        lexeme
      )

    case float_from_bits(bits) do
      {:ok, original} -> {:ok, original}
      {:error, exception} -> {:constructor_refused, "float_#{lexeme}", exception}
    end
  end

  defp float_from_bits(bits) do
    <<value::float-big-size(64)>> = <<bits::unsigned-big-size(64)>>
    {:ok, value}
  rescue
    error in MatchError -> {:error, inspect(error.__struct__)}
  end

  defp utf8_from_points(points) do
    {:ok, List.to_string(points)}
  rescue
    error in [ArgumentError, UnicodeConversionError] -> {:error, inspect(error.__struct__)}
  end

  defp replace_path(owner, [key], value) when is_map(owner) do
    assert Map.has_key?(owner, key)
    Map.put(owner, key, value)
  end

  defp replace_path(owner, [index], value) when is_list(owner) do
    assert is_integer(index) and index >= 0 and index < length(owner)
    List.replace_at(owner, index, value)
  end

  defp replace_path(owner, [key | tail], value) when is_map(owner) do
    Map.put(owner, key, replace_path(Map.fetch!(owner, key), tail, value))
  end

  defp replace_path(owner, [index | tail], value) when is_list(owner) do
    assert is_integer(index) and index >= 0 and index < length(owner)
    List.replace_at(owner, index, replace_path(Enum.fetch!(owner, index), tail, value))
  end

  defp unhex_chunks(chunks) do
    assert is_list(chunks) and Enum.all?(chunks, &is_binary/1)
    chunks |> Enum.join() |> Base.decode16!(case: :mixed)
  end

  defp sha(bytes), do: :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  defp encode_log(value), do: value |> :json.encode() |> IO.iodata_to_binary()
end
