defmodule BoundedAuthorityProtocol.Conformance.SessionBounds do
  @moduledoc false
  alias BoundedAuthorityProtocol.Conformance.Corpus
  alias BoundedAuthorityProtocol.SessionBounds, as: SB

  alias BoundedAuthorityProtocol.V1.{
    Base64Url,
    Credentials,
    HistoricalPublicKey,
    Jcs,
    Json,
    TrustedIssuer
  }

  alias BoundedAuthorityProtocol.V2

  @profile "bap-attestation/session-bounds"
  @case_files Enum.map(1..11, &("cases-" <> Integer.to_string(&1) <> ".json"))
  @files ["profile.json" | @case_files]
  @families %{
    "acknowledgment-refused" => 91,
    "acknowledgment-valid" => 6,
    "bounds-controls" => 9,
    "canonical-bounds" => 59,
    "containment" => 16,
    "crypto-controls" => 20,
    "relations" => 4,
    "session-proof" => 23,
    "statement-refused" => 39,
    "statement-valid" => 20
  }
  @profile_keys ~w(acknowledgment_expected bounds_statement enforcement_acknowledgment grant_compact holder_public_key policy profile proof_compact session_context session_expected statement_expected verification_keys)

  def load(files) when is_map(files) do
    with true <- exact?(files, ["index.json" | @files]),
         {:ok, index} <- decode(files["index.json"]),
         true <-
           exact?(
             index,
             ~w(case_count family_counts files private_material_tracked profile public_key_fingerprints revision)
           ),
         true <-
           index["profile"] == @profile and index["revision"] === 1 and
             index["private_material_tracked"] === false,
         true <- index["case_count"] === 287 and index["family_counts"] == @families,
         true <- valid_files?(index["files"], files),
         {:ok, profile} <- decode(files["profile.json"]),
         true <- exact?(profile, @profile_keys) and profile["profile"] == @profile,
         true <- valid_keys?(profile, index),
         {:ok, cases} <- load_cases(files),
         rows = Enum.flat_map(cases, &elem(&1, 1)),
         true <- length(rows) == 287 and Enum.frequencies_by(rows, & &1["family"]) == @families,
         ids = Enum.map(rows, & &1["id"]),
         true <- ids == Enum.uniq(ids) do
      {:ok,
       %Corpus{
         major: :session_bounds,
         index: index,
         index_bytes: files["index.json"],
         cases: cases,
         total_cases:
           Enum.reduce(cases, 0, fn {_path, entries}, count -> count + length(entries) end),
         raws: %{"profile.json" => files["profile.json"]},
         case_ids: MapSet.new(ids)
       }}
    else
      _ -> {:error, :invalid}
    end
  rescue
    _ -> {:error, :invalid}
  end

  def load(_), do: {:error, :invalid}

  def run(%Corpus{} = corpus) do
    {:ok, profile} = decode(corpus.raws["profile.json"])

    Enum.map(corpus.cases, fn {path, rows} ->
      {path, Enum.map(rows, &%{case_id: &1["id"], agree: agrees?(&1, profile)})}
    end)
  end

  defp valid_files?(entries, files) when is_list(entries) do
    Enum.sort(Enum.map(entries, & &1["path"])) == Enum.sort(@files) and
      Enum.all?(entries, fn e ->
        exact?(e, ~w(path sha256)) and e["sha256"] == hex(files[e["path"]])
      end)
  end

  defp valid_files?(_, _), do: false

  defp valid_keys?(profile, index) do
    keys = profile["verification_keys"]

    is_list(keys) and length(keys) == 5 and
      Enum.all?(keys, &public_key?/1) and
      keys |> Enum.map(&fingerprint/1) |> Enum.uniq() |> Enum.sort() ==
        index["public_key_fingerprints"]
  end

  defp public_key?(%{"crv" => "Ed25519", "kty" => "OKP"} = k),
    do: exact?(k, ~w(crv kty x)) and byte_size(raw(k["x"])) == 32

  defp public_key?(%{"crv" => "P-256", "kty" => "EC"} = k),
    do:
      exact?(k, ~w(crv kty x y)) and byte_size(raw(k["x"])) == 32 and byte_size(raw(k["y"])) == 32

  defp public_key?(_), do: false

  defp load_cases(files) do
    Enum.reduce_while(@case_files, {:ok, []}, fn path, {:ok, acc} ->
      case case_rows(files[path]) do
        {:ok, rows} -> {:cont, {:ok, acc ++ [{path, rows}]}}
        _ -> {:halt, {:error, :invalid}}
      end
    end)
  end

  defp case_rows(bytes) do
    with {:ok, rows} when is_list(rows) and rows != [] <- decode(bytes),
         true <- Enum.all?(rows, &valid_case?/1) do
      {:ok, rows}
    else
      _ -> {:error, :invalid}
    end
  end

  defp valid_case?(row) when is_map(row) do
    base =
      is_binary(row["id"]) and byte_size(row["id"]) > 0 and Map.has_key?(@families, row["family"])

    base and case_shape?(row["kind"], row)
  end

  defp valid_case?(_), do: false

  defp case_shape?("canonical", row),
    do:
      (exact?(row, ~w(id family kind policy bounds expected canonical digest)) or
         exact?(row, ~w(id family kind recipe bounds expected canonical digest)) or
         exact?(row, ~w(id family kind recipe bounds expected))) and
        is_map(row["bounds"]) and row["expected"] in ["valid", "invalid"]

  defp case_shape?("containment", row),
    do:
      exact?(row, ~w(id family kind policy context bounds expected)) and
        is_map(row["context"]) and is_map(row["bounds"]) and
        row["expected"] in ["valid", "invalid"]

  defp case_shape?(kind, row) when kind in ["statement", "acknowledgment", "session"] do
    keys = ~w(id family kind compact context expected producer)
    keys = if kind == "session", do: ["grant_compact" | keys], else: keys
    expected_keys = if kind == "session", do: ["verify"], else: ~w(decode verify)

    exact?(row, keys) and is_binary(row["compact"]) and is_map(row["context"]) and
      is_boolean(row["producer"]) and exact?(row["expected"], expected_keys) and
      Enum.all?(Map.values(row["expected"]), &(&1 in ["valid", "invalid"]))
  end

  defp case_shape?(_, _), do: false

  @doc false
  def computed(%Corpus{cases: cases}) do
    for {path, entries} <- cases, row <- entries, do: {row["id"], path, computed_case(row)}
  end

  defp computed_case(%{"kind" => "canonical"} = row) do
    {policy, limits} = policy_inputs(row)

    case {SB.canonical_bounds(policy, limits), SB.bounds_digest(policy, limits)} do
      {{:ok, canonical}, {:ok, digest}} ->
        %{
          "verdict" => "valid",
          "canonical" => Base.url_encode64(canonical, padding: false),
          "digest" => Base.url_encode64(digest, padding: false)
        }

      {{:error, :invalid}, {:error, :invalid}} ->
        %{"verdict" => "invalid"}
    end
  end

  defp computed_case(%{"kind" => "containment"} = row) do
    {policy, limits} = policy_inputs(row)

    %{
      "verdict" =>
        if(SB.within_bounds?(policy, context(row["context"], limits)),
          do: "valid",
          else: "invalid"
        )
    }
  end

  defp computed_case(row) do
    {decoded, verified, _limits} = proof_results(row)

    if row["kind"] == "session",
      do: %{"verify" => verdict(verified)},
      else: %{"decode" => verdict(decoded), "verify" => verdict(verified)}
  end

  defp verdict({:ok, _}), do: "valid"
  defp verdict({:error, :invalid}), do: "invalid"

  defp agrees?(row, profile) do
    execute(row, profile)
  rescue
    _ -> false
  end

  defp policy_inputs(row) do
    p =
      if Map.has_key?(row, "recipe") do
        %{"name" => "roots-count", "count" => count} = row["recipe"]

        %{
          "file_system_roots" =>
            Enum.map(
              0..(count - 1),
              &%{"path" => "/root/" <> Integer.to_string(&1), "mode" => "read"}
            ),
          "command_patterns" => [],
          "network_destinations" => []
        }
      else
        row["policy"]
      end

    policy = policy(p)
    limits = limits(row["bounds"])

    {policy, limits}
  end

  defp proof_results(row) do
    e = row["context"]

    {decoded, verified, limits} =
      case row["kind"] do
        "statement" ->
          expected = statement_context(e)

          {SB.decode_bounds_statement(row["compact"], expected.bounds),
           SB.check_bounds_statement(row["compact"], expected), expected.bounds}

        "acknowledgment" ->
          statement = statement_context(e["statement_context"])

          expected = %SB.ExpectedAcknowledgment{
            trusted_host: historical(e["trusted_host"]),
            invocation_id: e["invocation_id"],
            session_id: e["session_id"],
            bounds_statement: e["bounds_statement"],
            statement_context: statement,
            session_context: context(e["session_context"], statement.bounds)
          }

          {SB.decode_enforcement_acknowledgment(row["compact"], statement.bounds),
           SB.check_enforcement_acknowledgment(row["compact"], expected), statement.bounds}

        "session" ->
          statement = statement_context(e["statement_context"])

          expected = %SB.ExpectedSession{
            trusted_issuer: %TrustedIssuer{
              key_id: e["trusted_issuer"]["key_id"],
              public_key: raw(e["trusted_issuer"]["public_key"])
            },
            issuer: e["issuer"],
            audience: e["audience"],
            target_uri: e["target_uri"],
            invocation_id: e["invocation_id"],
            proof_max_age: e["proof_max_age"],
            intent: intent(e["intent"]),
            bounds_statement: e["bounds_statement"],
            statement_context: statement
          }

          {nil,
           SB.check_session_proof(
             %Credentials{grant: row["grant_compact"], proof: row["compact"]},
             expected
           ), statement.bounds}
      end

    {decoded, verified, limits}
  end

  defp execute(%{"kind" => kind} = row, _) when kind in ["canonical", "containment"] do
    {policy, limits} = policy_inputs(row)

    if kind == "canonical" do
      result = SB.canonical_bounds(policy, limits)
      digest = SB.bounds_digest(policy, limits)

      case row["expected"] do
        "valid" -> result == {:ok, raw(row["canonical"])} and digest == {:ok, raw(row["digest"])}
        "invalid" -> result == {:error, :invalid} and digest == {:error, :invalid}
      end
    else
      SB.within_bounds?(policy, context(row["context"], limits)) == (row["expected"] == "valid")
    end
  end

  defp execute(row, profile) do
    {decoded, verified, limits} = proof_results(row)

    decode_agrees =
      not Map.has_key?(row["expected"], "decode") or verdict?(decoded, row["expected"]["decode"])

    decode_agrees and verdict?(verified, row["expected"]["verify"]) and
      (not row["producer"] or producer_agrees?(row, profile, limits))
  end

  defp producer_agrees?(row, profile, limits) do
    [h, p, s] = String.split(row["compact"], ".")
    {:ok, header} = decode(raw(h))
    {:ok, claims} = decode(raw(p))

    {result, assembler} =
      case row["kind"] do
        "statement" ->
          v = %SB.BoundsStatement{
            issuer_key_id: header["kid"],
            issuer: claims["iss"],
            audience: claims["aud"],
            build_identity: claims["build_identity"],
            nonce: claims["nonce"],
            issued_at: claims["iat"],
            not_before: claims["nbf"],
            expires_at: claims["exp"],
            decision_id: claims["decision_id"],
            sandbox_bounds: policy(claims["bounds"])
          }

          {SB.bounds_statement_signing_input(v, limits), &SB.assemble_bounds_statement/3}

        "acknowledgment" ->
          v = %SB.EnforcementAcknowledgment{
            host_key_id: header["kid"],
            bounds_digest: raw(claims["bounds_digest"]),
            statement_digest: raw(claims["statement_digest"]),
            invocation_id: claims["ba_inv"],
            session_id: claims["session_id"],
            issued_at: claims["iat"],
            mechanisms: claims["mechanisms"]
          }

          {SB.enforcement_acknowledgment_signing_input(v, limits),
           &SB.assemble_enforcement_acknowledgment/3}

        "session" ->
          v = %SB.SessionProof{
            holder_public_key: raw(profile["holder_public_key"]),
            grant_compact: row["grant_compact"],
            proof_id: claims["jti"],
            invocation_id: claims["ba_inv"],
            issued_at: claims["iat"],
            nonce: claims["nonce"],
            target_uri: claims["htu"],
            intent: intent(row["context"]["intent"])
          }

          {SB.session_proof_signing_input(v, limits), &V2.assemble_compact/3}
      end

    case result do
      {:ok, input} ->
        input.protected_segment == h and input.payload_segment == p and
          input.message == h <> "." <> p and
          assembler.(input, raw(s), limits) == {:ok, row["compact"]}

      _ ->
        false
    end
  end

  defp policy(p),
    do: %SB.SandboxBounds{
      file_system_roots: p["file_system_roots"],
      command_patterns: p["command_patterns"],
      network_destinations: p["network_destinations"],
      publication: p["publication"]
    }

  defp context(c, limits),
    do: %SB.SessionContext{
      working_directory: c["working_directory"],
      roots: c["roots"],
      tool_servers: c["tool_servers"],
      bounds: limits
    }

  defp intent(i),
    do: %SB.SessionIntent{
      working_directory: i["working_directory"],
      roots: i["roots"],
      tool_servers: i["tool_servers"],
      bounds_digest: optional_raw(i["bounds_digest"]),
      statement_digest: optional_raw(i["statement_digest"])
    }

  defp statement_context(e),
    do: %SB.ExpectedBoundsStatement{
      trusted_issuer: historical(e["trusted_issuer"]),
      issuer: e["issuer"],
      audience: e["audience"],
      build_identity: e["build_identity"],
      nonce: e["nonce"],
      decision_id: e["decision_id"],
      evaluation_time: e["evaluation_time"],
      clock_skew: e["clock_skew"],
      seen_nonces: e["seen_nonces"],
      bounds: limits(e["bounds"])
    }

  defp historical(k),
    do: %HistoricalPublicKey{
      key_id: k["key_id"],
      public_key: raw(k["public_key"]),
      valid_from: k["valid_from"],
      valid_before: if(k["valid_before"] == nil, do: :unbounded, else: k["valid_before"])
    }

  defp limits(value),
    do:
      Map.new(value, fn {k, v} ->
        {Map.fetch!(
           %{
             "anchor_bytes" => :anchor_bytes,
             "archive_bytes" => :archive_bytes,
             "archive_chunks" => :archive_chunks,
             "archive_header_bytes" => :archive_header_bytes,
             "array_items" => :array_items,
             "artifact_bytes" => :artifact_bytes,
             "audiences" => :audiences,
             "chain_row_bytes" => :chain_row_bytes,
             "chain_rows" => :chain_rows,
             "clock_skew" => :clock_skew,
             "compact_bytes" => :compact_bytes,
             "content_bytes" => :content_bytes,
             "decoded_segment_bytes" => :decoded_segment_bytes,
             "depth" => :depth,
             "digest_bytes" => :digest_bytes,
             "encoded_segment_bytes" => :encoded_segment_bytes,
             "float_magnitude" => :float_magnitude,
             "identifier_bytes" => :identifier_bytes,
             "integer_magnitude" => :integer_magnitude,
             "jcs_bytes" => :jcs_bytes,
             "json_bytes" => :json_bytes,
             "key_bytes" => :key_bytes,
             "key_transitions" => :key_transitions,
             "kid_bytes" => :kid_bytes,
             "method_bytes" => :method_bytes,
             "nonce_bytes" => :nonce_bytes,
             "number_lexeme_bytes" => :number_lexeme_bytes,
             "object_members" => :object_members,
             "object_version_bytes" => :object_version_bytes,
             "one_of_values" => :one_of_values,
             "operation_bytes" => :operation_bytes,
             "operations" => :operations,
             "path_segments" => :path_segments,
             "proof_max_age" => :proof_max_age,
             "public_key_bytes" => :public_key_bytes,
             "response_body_bytes" => :response_body_bytes,
             "retention_location_bytes" => :retention_location_bytes,
             "selectors" => :selectors,
             "signature_bytes" => :signature_bytes,
             "string_bytes" => :string_bytes,
             "total_nodes" => :total_nodes,
             "uri_bytes" => :uri_bytes
           },
           k
         ), v}
      end)

  defp optional_raw(nil), do: nil
  defp optional_raw(value), do: raw(value)

  defp raw(value) do
    {:ok, bytes} = Base64Url.decode(value, %{})
    bytes
  end

  defp verdict?({:ok, _}, "valid"), do: true
  defp verdict?({:error, :invalid}, "invalid"), do: true
  defp verdict?(_, _), do: false

  defp fingerprint(value) do
    {:ok, bytes} = Jcs.encode(tagged(value), %{})
    Base.url_encode64(:crypto.hash(:sha256, bytes), padding: false)
  end

  defp hex(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
  defp exact?(value, keys), do: is_map(value) and Enum.sort(Map.keys(value)) == Enum.sort(keys)

  defp decode(bytes) do
    with {:ok, value} <- Json.decode(bytes, %{}), do: {:ok, native(value)}
  end

  defp native({:object, members}), do: Map.new(members, fn {k, v} -> {k, native(v)} end)
  defp native({:array, values}), do: Enum.map(values, &native/1)
  defp native(:null), do: nil
  defp native({_kind, value}), do: value

  defp tagged(value) when is_map(value),
    do: {:object, Enum.map(value, fn {k, v} -> {k, tagged(v)} end)}

  defp tagged(value) when is_binary(value), do: {:string, value}
end
