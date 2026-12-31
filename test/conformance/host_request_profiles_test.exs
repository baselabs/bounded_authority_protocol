defmodule BoundedAuthorityProtocol.Conformance.HostRequestProfilesTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.{HolderAdmission, HostProjection, V1, V2, V3}
  alias BoundedAuthorityProtocol.HostProjection.Declaration

  alias BoundedAuthorityProtocol.V1.{
    Credentials,
    ExpectedHolder,
    ExpectedInvocation,
    ExpectedRequest,
    TrustedIssuer
  }

  @root "priv/conformance/application-profiles"
  @holder_index "491294460c7e9b8f9b2d3ed93460e2175e2d430d3fa8ed4dc64e7e07dc22bfb6"
  @projection_index "bcb89a75b9defb4337290ddffff7c9fe7624b4c1aa7bc2a3d9e5ad960afc07c0"
  @http %{1 => V1, 2 => V2, 3 => V3}
  @fact_digests [:grant_hash, :request_hash, :artifact_digest]
  @fingerprints [:issuer_key_fingerprint, :holder_thumbprint]

  test "two-stage holder verification matches the independent outcomes and combined calls" do
    cases = load("holder-admission", @holder_index, "bap-holder-admission/1", 133)

    actual =
      Enum.map(cases, fn row ->
        id = identity(row)
        expected = row["expected"]
        facade = facade(row)
        {credentials, holder, invocation, combined_context} = contexts(row)
        holder_result = facade.verify_holder(credentials, holder)
        combined = facade.check_envelope(credentials, combined_context)

        {holder_verdict, request_verdict, classified} =
          case holder_result do
            {:ok, admission} ->
              assert expected["holder"] == "valid", id
              assert_admission(admission, expected, id)
              result = facade.check_request(admission, invocation)
              assert result === combined, id

              if expected["request"] == "valid" do
                assert {:ok, facts} = result, id
                assert canonical_facts(facts) == expected["facts"], id
              end

              {"valid", verdict(result), classified(facade, admission, invocation, expected, id)}

            {:error, :invalid} ->
              {"invalid", "skipped", "skipped"}
          end

        assert holder_verdict == expected["holder"], id
        assert request_verdict == expected["request"], id
        assert classified == expected["classified"], id
        assert verdict(combined) == expected["combined"], id
        Enum.join([holder_verdict, request_verdict, classified], "/")
      end)

    assert Enum.frequencies(actual) == %{
             "invalid/skipped/skipped" => 48,
             "valid/invalid/invalid" => 21,
             "valid/invalid/outside" => 41,
             "valid/valid/valid" => 23
           }
  end

  test "admissions refuse other majors and bindings, and inputs are closed" do
    cases = load("holder-admission", @holder_index, "bap-holder-admission/1", 133)

    for row <- Enum.filter(cases, &(&1["id"] == "audience-a")) do
      source = facade(row)
      {credentials, holder, invocation, _combined_context} = contexts(row)
      assert {:ok, admission} = source.verify_holder(credentials, holder)

      assert inspect(holder) =~ "<redacted>"
      assert inspect(invocation) =~ "<redacted>"
      assert {:error, :invalid} = source.verify_holder(%{credentials | proof: nil}, holder)

      for target <- [V1, V2, V3, Artifact], target != source do
        assert {:error, :invalid} = target.check_request(admission, invocation)
        assert {:error, :invalid} = target.classify_request(admission, invocation)
      end

      assert {:error, :invalid} = source.verify_holder(credentials, Map.from_struct(holder))
      assert {:error, :invalid} = source.verify_holder(credentials, Map.put(holder, :extra, true))
      assert {:error, :invalid} = source.check_request(admission, Map.from_struct(invocation))

      assert {:error, :invalid} =
               source.check_request(admission, Map.put(invocation, :extra, true))
    end
  end

  test "a request outside the grant is classified only after every binding and form check" do
    cases = load("holder-admission", @holder_index, "bap-holder-admission/1", 133)

    for row <- Enum.filter(cases, &(&1["id"] == "second-selector-mismatch")) do
      facade = facade(row)
      {credentials, holder, invocation, _combined_context} = contexts(row)
      assert {:ok, admission} = facade.verify_holder(credentials, holder)
      assert {:outside, _facts} = facade.classify_request(admission, invocation)

      over_limit = {:object, [{"quantity", {:string, String.duplicate("a", 70_000)}}]}

      for refused <- [
            nil,
            Map.from_struct(invocation),
            Map.put(invocation, :extra, true),
            %{invocation | invocation_id: "not-a-uuid"},
            %{invocation | operation: ""},
            %{invocation | cast_arguments: %{"quantity" => 3}},
            %{invocation | cast_arguments: over_limit}
          ] do
        assert {:error, :invalid} = facade.classify_request(admission, refused)
        assert {:error, :invalid} = facade.check_request(admission, refused)
      end

      assert {:error, :invalid} = facade.classify_request(nil, invocation)

      # The mismatch comes first, so a verdict that stopped there would call these outside.
      mismatch = {:equals, ["quantity"], {:integer, 4}}

      for malformed <- [
            {:unknown, ["quantity"], {:integer, 3}},
            {:equals, [], {:integer, 3}},
            {:equals, ["quantity"], 3},
            {:one_of, ["quantity"], []}
          ] do
        assert {:error, :invalid} =
                 facade.classify_request(selecting(admission, [mismatch, malformed]), invocation)
      end

      assert {:outside, _facts} =
               facade.classify_request(selecting(admission, [mismatch]), invocation)

      assert {:ok, _facts} = facade.classify_request(selecting(admission, [:all]), invocation)
    end
  end

  test "host projections and ciphertext digests match independent canonical bytes and verdicts" do
    cases = load("host-projection", @projection_index, "bap-host-projection/1", 28)

    results =
      Map.new(cases, fn
        %{"id" => id, "surface" => "ciphertext", "expected" => expected} = row ->
          result =
            HostProjection.ciphertext_digest(Base.decode16!(row["hex"], case: :lower), %{
              artifact_bytes: row["limit"]
            })

          assert verdict(result) == expected["verdict"], id
          if result != {:error, :invalid}, do: assert(result == {:ok, expected["digest"]}, id)
          {id, result}

        %{"id" => id, "expected" => expected} = row ->
          declaration = declaration(row["declaration"])
          result = HostProjection.project(declaration, tagged(row["members"]), %{})
          assert verdict(result) == expected["verdict"], id

          if expected["verdict"] == "valid" do
            assert {:ok, projected} = result, id
            assert :ok = HostProjection.validate_declaration(declaration, %{})

            assert HostProjection.canonical_bytes(projected, %{}) ==
                     {:ok, un64(expected["bytes"])},
                   id

            operation = declaration.resource_type <> "." <> declaration.action

            for {major, facade} <- @http do
              assert facade.request_digest(operation, projected, %{}) ==
                       {:ok, expected["request_digests"][Integer.to_string(major)]},
                     id
            end
          end

          {id, result}
      end)

    assert results["base"] == results["explicit-null"]

    for id <-
          ~w(different-path different-group different-parent different-environment different-version different-derived empty-string) do
      assert {:ok, _} = results[id]
      refute results[id] == results["base"], id
    end
  end

  test "projection refuses invalid declarations and bounds while filling optional members" do
    row =
      Enum.find(
        load("host-projection", @projection_index, "bap-host-projection/1", 28),
        &(&1["id"] == "base")
      )

    declaration = declaration(row["declaration"])
    members = row["members"]

    for descriptor <- [
          {:enum, []},
          {:enum, ["ready" | :improper]},
          {:enum, ["ready", "ready"]},
          {:timestamp, 7},
          {:object, %{<<255>> => {:required, :string}}},
          {:object, %{"" => {:required, :string}}}
        ] do
      invalid =
        put_in(
          declaration.members["attributes"],
          {:required, {:object, %{"status" => {:required, descriptor}}}}
        )

      assert {:error, :invalid} = HostProjection.validate_declaration(invalid, %{})
    end

    assert {:error, :invalid} = HostProjection.validate_declaration(declaration, %{depth: 1})
    assert {:error, :invalid} = HostProjection.ciphertext_digest([], %{})

    wrong_items = put_in(members["arguments"]["tags"], ["one", 2])
    assert {:error, :invalid} = HostProjection.project(declaration, tagged(wrong_items), %{})

    fields = Map.new(~w(a b c d), &{&1, {:optional, :string}})
    arguments = %{"items" => {:required, {:array, {:object, fields}}}}

    schema =
      Map.new(~w(path relationships attributes derived), &{&1, {:required, {:object, %{}}}})
      |> Map.merge(%{
        "environment" => {:required, :string},
        "arguments" => {:required, {:object, arguments}}
      })

    bounded = %{declaration | members: schema}

    call = %{
      "environment" => "live",
      "path" => %{},
      "relationships" => %{},
      "attributes" => %{},
      "derived" => %{},
      "arguments" => %{"items" => [%{}, %{}, %{}, %{}]}
    }

    assert :ok = HostProjection.validate_declaration(bounded, %{total_nodes: 16})
    assert {:error, :invalid} = HostProjection.project(bounded, tagged(call), %{total_nodes: 16})
    assert {:ok, _projection} = HostProjection.project(bounded, tagged(call), %{})
  end

  defp load(profile, hash, format, count) do
    root = Path.join(@root, profile)
    index_bytes = File.read!(Path.join(root, "index.json"))
    assert sha(index_bytes) == hash
    index = :json.decode(index_bytes)
    assert index["format"] == format
    assert index["case_count"] == count
    assert [%{"path" => "cases.json"} = file] = index["files"]
    assert Enum.sort(File.ls!(root)) == ~w(cases.json index.json)

    for {path, expected} <- index["sources"], do: assert(sha(File.read!(path)) == expected)

    bytes = File.read!(Path.join(root, "cases.json"))
    assert byte_size(bytes) == file["bytes"]
    assert sha(bytes) == file["sha256"]

    rows = :json.decode(bytes)
    assert length(rows) == count
    assert length(Enum.uniq_by(rows, &identity/1)) == count
    rows
  end

  defp identity(row), do: Enum.join([row["major"], row["binding"], row["id"]], "/")

  defp facade(%{"binding" => "artifact"}), do: Artifact
  defp facade(%{"major" => major}), do: Map.fetch!(@http, major)

  defp contexts(row) do
    input = row["holder"]

    credentials = %Credentials{
      grant: Enum.join(row["grant"], "."),
      proof: Enum.join(row["proof"], ".")
    }

    context = [
      trusted_issuer: %TrustedIssuer{
        key_id: input["kid"],
        public_key: :erlang.list_to_binary(row["keys"]["issuer_raw"])
      },
      issuer: input["issuer"],
      audience: input["audience"],
      evaluation_time: input["evaluation_time"],
      clock_skew: input["clock_skew"],
      proof_max_age: input["proof_max_age"],
      nonce: nonce_expectation(input["nonce"]),
      bounds: input["bounds"]
    ]

    {credentials, target, args} = transport(row, credentials)

    invocation = %ExpectedInvocation{
      invocation_id: row["invocation"]["invocation_id"],
      operation: row["invocation"]["operation"],
      cast_arguments: args
    }

    {holder_type, combined_type} =
      if row["binding"] == "artifact",
        do: {Artifact.ExpectedArtifactHolder, Artifact.ExpectedArtifact},
        else: {ExpectedHolder, ExpectedRequest}

    holder = struct!(holder_type, context ++ target)

    combined =
      struct!(combined_type, Map.merge(Map.new(context ++ target), Map.from_struct(invocation)))

    {credentials, holder, invocation, combined}
  end

  defp transport(%{"frame" => frame} = row, credentials) do
    frame =
      frame
      |> String.replace("GRANT_COMPACT", credentials.grant)
      |> String.replace("PROOF_COMPACT", credentials.proof)

    context = %Artifact.ToolCall.ToolCallContext{
      artifact_format: row["holder"]["artifact_format"],
      operation: row["invocation"]["operation"],
      required_capabilities: [],
      transit_metadata_keys: []
    }

    assert {:ok, prepared} = Artifact.ToolCall.prepare(frame, context, %{})
    assert prepared.cast_arguments == {:object, [{"quantity", {:integer, 3}}]}
    assert prepared.artifact_digest == un64(row["holder"]["artifact_digest"])

    args =
      if row["id"] == "mcp-tool-call",
        do: prepared.cast_arguments,
        else: tagged(row["invocation"]["cast_arguments"])

    {prepared.credentials,
     [artifact_digest: prepared.artifact_digest, artifact_format: prepared.artifact_format], args}
  end

  defp transport(row, credentials) do
    input = row["holder"]
    args = tagged(row["invocation"]["cast_arguments"])

    target =
      case row["binding"] do
        "artifact" ->
          [
            artifact_digest: un64(input["artifact_digest"]),
            artifact_format: input["artifact_format"]
          ]

        "http" ->
          [method: input["method"], target_uri: input["target_uri"]]
      end

    {credentials, target, args}
  end

  defp classified(facade, admission, invocation, expected, id) do
    case facade.classify_request(admission, invocation) do
      {:ok, _facts} = result ->
        assert result === facade.check_request(admission, invocation), id
        "valid"

      {:outside, facts} ->
        # `check_request/2` keeps its single value-free refusal.
        assert facade.check_request(admission, invocation) === {:error, :invalid}, id
        assert facts.__struct__ == Module.concat(facade, OutsideFacts), id
        assert facts.authorization == :not_evaluated, id
        assert canonical_facts(facts) == expected["facts"], id
        assert inspect(facts) == "##{inspect(facts.__struct__)}<redacted>", id
        "outside"

      {:error, :invalid} ->
        "invalid"
    end
  end

  # Only a hand-built admission can hold a selector the grant decoder refuses.
  defp selecting(admission, selectors) do
    update_in(admission.grant.operations, fn [operation] ->
      [%{operation | selectors: selectors}]
    end)
  end

  defp assert_admission(admission, expected, id) do
    facts = expected["facts"]

    assert HolderAdmission.holder_public_key(admission) ==
             :erlang.list_to_binary(expected["holder_key_bytes"]),
           id

    assert HolderAdmission.holder_thumbprint(admission) ==
             :erlang.list_to_binary(facts["holder_thumbprint"]),
           id

    assert HolderAdmission.invocation_id(admission) == facts["invocation_id"], id
    assert HolderAdmission.operation(admission) == facts["operation"], id
    assert HolderAdmission.grant_id(admission) == facts["grant_id"], id
    assert HolderAdmission.issuer(admission) == facts["issuer"], id
    assert HolderAdmission.audience(admission) == facts["matched_audience"], id
    assert inspect(admission) == "#BoundedAuthorityProtocol.HolderAdmission<redacted>", id
  end

  defp canonical_facts(facts) do
    Map.new(Map.from_struct(facts), fn {key, value} ->
      encoded =
        cond do
          key in @fingerprints -> :binary.bin_to_list(value)
          key in @fact_digests -> Base.url_encode64(value, padding: false)
          is_atom(value) -> Atom.to_string(value)
          true -> value
        end

      {Atom.to_string(key), encoded}
    end)
  end

  defp declaration(d) do
    %Declaration{
      resource_type: d["resource_type"],
      action: d["action"],
      version: d["version"],
      members: descriptors(d["members"])
    }
  end

  defp descriptors(members) do
    Map.new(members, fn {name, %{"optional" => optional, "type" => type}} ->
      {name, {if(optional, do: :optional, else: :required), descriptor(type)}}
    end)
  end

  defp descriptor(%{"object" => members}), do: {:object, descriptors(members)}
  defp descriptor(%{"array" => item}), do: {:array, descriptor(item)}
  defp descriptor(%{"timestamp" => precision}), do: {:timestamp, precision}
  defp descriptor(%{"enum" => values}), do: {:enum, values}
  defp descriptor("unrecognized"), do: :unrecognized_projection_type
  defp descriptor(kind), do: String.to_existing_atom(kind)
  defp un64(value), do: Base.url_decode64!(value, padding: false)
  defp sha(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
  defp verdict({:ok, _}), do: "valid"
  defp verdict({:error, :invalid}), do: "invalid"
  defp nonce_expectation(:null), do: :not_required
  defp nonce_expectation(value) when is_binary(value), do: {:required, value}
  defp tagged(:null), do: :null
  defp tagged(value) when is_integer(value), do: {:integer, value}
  defp tagged(value) when is_float(value), do: {:float, value}
  defp tagged(value) when is_binary(value), do: {:string, value}
  defp tagged(value) when is_boolean(value), do: {:boolean, value}
  defp tagged(value) when is_list(value), do: {:array, Enum.map(value, &tagged/1)}

  defp tagged(value) when is_map(value),
    do: {:object, Enum.map(value, fn {key, child} -> {key, tagged(child)} end)}
end
