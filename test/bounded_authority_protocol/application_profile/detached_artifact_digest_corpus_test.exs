defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactDigestCorpusTest do
  use ExUnit.Case, async: false
  import Bitwise

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{
    ArtifactFacts,
    ExpectedArtifact,
    RecoveryContext,
    RecoveryMembers
  }

  alias BoundedAuthorityProtocol.V1.{Bounds, Credentials, Json, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @root "priv/conformance/application-profiles/detached-artifact-digests"
  @index "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"
  @hashes ~w(issuer_key_fingerprint holder_thumbprint grant_hash request_hash artifact_digest)
  @fields Map.new(
            Map.keys(ArtifactFacts.__struct__()) ++
              Map.keys(RecoveryMembers.__struct__()) ++ Map.keys(RecoveryContext.__struct__()),
            &{Atom.to_string(&1), &1}
          )
  @bounds Map.new(Map.keys(Bounds.maximum()), &{Atom.to_string(&1), &1})

  test "independent recovery index pins every bounded metadata byte and complete inventory" do
    index = load("index.json")
    assert hex(File.read!(Path.join(@root, "index.json"))) == @index
    assert index["arrival_count"] == 31
    assert index["case_count"] == 134
    assert index["relation_count"] == 26

    assert index["builder_sha256"] ==
             hex(File.read!("scripts/detached_artifact_digest_reference.py"))

    assert Enum.sort(File.ls!(@root)) ==
             Enum.sort(["index.json" | Enum.map(index["files"], & &1["path"])])

    for entry <- index["files"] do
      raw = File.read!(Path.join(@root, entry["path"]))
      assert byte_size(raw) == entry["bytes"]
      assert hex(raw) == entry["sha256"]
      assert {:ok, _} = Json.decode(raw, %{})
    end
  end

  test "real verified arrivals match both recovery APIs and every representable independent outcome" do
    arrivals =
      for file <- ["arrivals-1.json", "arrivals-2.json"],
          row <- load(file),
          into: %{},
          do: {row["id"], verify_arrival(row)}

    assert map_size(arrivals) == 31
    cases = Enum.flat_map(1..6, &load("recovery-cases-#{&1}.json"))
    assert length(cases) == 134

    initial = %{
      members_valid: 0,
      members_invalid: 0,
      facts_valid: 0,
      facts_invalid: 0,
      constructor_cases: 0,
      raw_cases: 0
    }

    {counts, results} =
      Enum.reduce(cases, {initial, %{}}, fn entry, {counts, results} ->
        case entry["surface"] do
          "json_boundary_before_recovery" ->
            assert {:error, :invalid} = Json.decode(un64(entry["raw_json_base64url"]), %{})
            {%{counts | raw_cases: counts.raw_cases + 1}, results}

          "both" ->
            if Map.has_key?(entry, "runtime_argument") do
              # The BEAM cannot materialize these IEEE-754 values. This is a constructor
              # refusal; no recovery API was called for these six surface obligations.
              assert_nonfinite_constructor(entry["runtime_argument"]["float_lexeme"])
              {%{counts | constructor_cases: counts.constructor_cases + 1}, results}
            else
              restored = restore(entry)
              bounds = Map.new(restored["bounds"], fn {k, v} -> {Map.get(@bounds, k, k), v} end)
              members = record(restored["members"], RecoveryMembers)
              context = record(restored["context"], RecoveryContext)
              facts = Map.fetch!(arrivals, restored["arrival_id"])

              facts =
                Enum.reduce(Map.get(restored, "facts_overrides", %{}), facts, fn {k, v}, acc ->
                  Map.put(acc, field(k), fact_value(k, v))
                end)

              facts =
                if Map.has_key?(restored, "remove_fact"),
                  do: Map.delete(facts, field(restored["remove_fact"])),
                  else: facts

              actual = %{
                members: Artifact.recovery_fingerprint(members, bounds),
                facts: Artifact.recovery_fingerprint_for_facts(facts, context, bounds)
              }

              counts =
                Enum.reduce([:members, :facts], counts, fn surface, acc ->
                  name = Atom.to_string(surface)
                  expected = restored["expected"][name]

                  {verdict, material} =
                    if is_binary(expected),
                      do: {expected, restored["expected"]},
                      else: {expected["verdict"], Map.get(expected, "material")}

                  case verdict do
                    "valid" ->
                      assert {:ok, digest} = actual[surface]
                      assert byte_size(digest) == 32

                      assert digest == Base.decode16!(material["fingerprint_hex"], case: :lower),
                             restored["id"] <> " " <> name

                      assert digest == un64(material["fingerprint_base64url"])
                      assert digest == :erlang.list_to_binary(material["fingerprint_raw"])

                      {operation, arguments} =
                        if surface == :members,
                          do: {members.operation, members.cast_arguments},
                          else: {facts.operation, context.cast_arguments}

                      assert {:ok, canonical} =
                               RequestDigest.canonical_bytes(operation, arguments, bounds)

                      assert canonical ==
                               Base.decode16!(material["request_jcs_hex"], case: :lower)

                      Map.update!(
                        acc,
                        if(surface == :members, do: :members_valid, else: :facts_valid),
                        &(&1 + 1)
                      )

                    "invalid" ->
                      assert actual[surface] == {:error, :invalid}, restored["id"] <> " " <> name

                      Map.update!(
                        acc,
                        if(surface == :members, do: :members_invalid, else: :facts_invalid),
                        &(&1 + 1)
                      )
                  end
                end)

              {counts, Map.put(results, restored["id"], actual)}
            end
        end
      end)

    assert counts == %{
             members_valid: 72,
             members_invalid: 57,
             facts_valid: 74,
             facts_invalid: 55,
             constructor_cases: 3,
             raw_cases: 2
           }

    relations = load("relations.json")
    assert length(relations) == 26

    for row <- relations, surface <- [:members, :facts] do
      assert {:ok, left} = results[row["left"]][surface]
      assert {:ok, right} = results[row["right"]][surface]
      assert left == right == (row["relation"] == "equal"), row["left"] <> " " <> row["right"]
    end

    IO.puts(
      "RECOVERY_CORPUS arrivals=31 api_calls=258 valid=146 invalid=112 raw_json_refusals=2 constructor_cases=3 constructor_surface_obligations=6 relations=52"
    )
  end

  test "nonfinite constructor observer accepts a real finite IEEE-754 value" do
    assert decode_float(0x3FF0000000000000) == 1.0
    for value <- ["nan", "inf", "-inf"], do: assert_nonfinite_constructor(value)
  end

  defp verify_arrival(row) do
    e = row["expected"]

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

    assert {:ok, digest} = Artifact.artifact_digest(un64(row["artifact_base64url"]), %{})
    assert digest == expected.artifact_digest

    assert {:ok, facts} =
             Artifact.check_envelope(
               %Credentials{grant: row["grant_compact"], proof: row["proof_compact"]},
               expected
             )

    assert map_size(Map.from_struct(facts)) == 18
    # Boolean comparison keeps key material and credentials out of failure output.
    assert facts == record(row["facts"], ArtifactFacts),
           "independent facts disagree for " <> row["id"]

    facts
  end

  defp record(values, module) do
    values
    |> Map.new(fn {k, v} -> {field(k), fact_value(k, v)} end)
    |> Map.put(:__struct__, module)
  end

  defp field(name), do: Map.get(@fields, name, name)
  defp fact_value("cast_arguments", value), do: tagged(value)
  defp fact_value("authorization", "not_evaluated"), do: :not_evaluated
  defp fact_value(name, value) when name in @hashes and is_binary(value), do: un64(value)
  defp fact_value(_, value), do: value
  defp tagged(nil), do: :null
  defp tagged(v) when is_boolean(v), do: {:boolean, v}
  defp tagged(v) when is_integer(v), do: {:integer, v}
  defp tagged(v) when is_float(v), do: {:float, v}
  defp tagged(v) when is_binary(v), do: {:string, v}
  defp tagged(v) when is_list(v), do: {:array, Enum.map(v, &tagged/1)}

  defp tagged(v) when is_map(v),
    do: {:object, Enum.map(v, fn {k, value} -> {k, tagged(value)} end)}

  defp load(name) do
    {:ok, tree} = Json.decode(File.read!(Path.join(@root, name)), %{})
    plain(tree)
  end

  defp plain(:null), do: nil
  defp plain({kind, v}) when kind in [:integer, :float, :boolean, :string], do: v
  defp plain({:array, v}), do: Enum.map(v, &plain/1)
  defp plain({:object, v}), do: Map.new(v, fn {k, value} -> {k, plain(value)} end)

  defp restore(entry) do
    Enum.reduce(Map.get(entry, "programmatic_mutations", []), entry, fn change, result ->
      value =
        case change["kind"] do
          "integer_decimal" ->
            String.to_integer(change["value"])

          "float_lexeme" ->
            String.to_float(change["value"])

          "string_code_points" ->
            change["value"] |> Enum.map(&codepoint_bytes/1) |> IO.iodata_to_binary()

          "utf8_hex_chunks" ->
            change["value"]
            |> Enum.map(&Base.decode16!(&1, case: :lower))
            |> IO.iodata_to_binary()
        end

      put_in(result, change["path"], value)
    end)
  end

  defp codepoint_bytes(value) when value in 0xD800..0xDFFF,
    do: <<0xE0 ||| value >>> 12, 0x80 ||| (value >>> 6 &&& 0x3F), 0x80 ||| (value &&& 0x3F)>>

  defp codepoint_bytes(value), do: <<value::utf8>>

  defp assert_nonfinite_constructor(value) do
    bits =
      case value do
        "nan" -> 0x7FF8000000000000
        "inf" -> 0x7FF0000000000000
        "-inf" -> 0xFFF0000000000000
      end

    assert_raise MatchError, fn -> decode_float(bits) end
  end

  defp decode_float(bits) do
    <<value::float-64>> = <<bits::unsigned-64>>
    value
  end

  defp un64(value), do: Base.url_decode64!(value, padding: false)
  defp hex(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
end
