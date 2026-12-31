defmodule BoundedAuthorityProtocol.Conformance.DetachedArtifact do
  @moduledoc false
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: ArtifactProfile
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, Proof}
  alias BoundedAuthorityProtocol.Conformance.Corpus

  alias BoundedAuthorityProtocol.V1.{
    Base64Url,
    Bounds,
    Credentials,
    ExpectedGrant,
    Json,
    Jwk,
    TrustedIssuer
  }

  @profile "bap-application-proof/detached-artifact"
  @case_files ["proof-cases.json", "proof-edge-cases.json", "digest-cases.json"]
  @indexed_files ["profile.json" | @case_files]
  @expected_fields ~w(issuer audience invocation_id operation cast_arguments artifact_digest artifact_format evaluation_time clock_skew proof_max_age nonce)
  @bound_keys Map.new(Map.keys(Bounds.maximum()), fn key -> {Atom.to_string(key), key} end)

  @doc false
  def load(files) when is_map(files) do
    with true <- exact_keys?(files, ["index.json" | @indexed_files]),
         {:ok, index} <- decode(files["index.json"]),
         true <- valid_index?(index),
         true <- valid_files?(index["files"], files),
         {:ok, profile} <- decode(files["profile.json"]),
         true <- valid_profile?(profile),
         {:ok, cases} <- load_cases(files),
         true <- counts_match?(index, cases),
         true <- unique_ids?(cases),
         true <- key_census_matches?(index, profile, cases) do
      ids = cases |> Enum.flat_map(&elem(&1, 1)) |> Enum.map(& &1["id"]) |> MapSet.new()

      {:ok,
       %Corpus{
         major: :detached_artifact,
         index: index,
         index_bytes: files["index.json"],
         cases: cases,
         total_cases:
           Enum.reduce(cases, 0, fn {_path, entries}, count -> count + length(entries) end),
         raws: %{"profile.json" => files["profile.json"]},
         case_ids: ids
       }}
    else
      _invalid -> {:error, :invalid}
    end
  end

  def load(_files), do: {:error, :invalid}

  defp valid_index?(index) do
    exact_keys?(
      index,
      ~w(profile revision private_material_tracked proof_cases digest_cases public_key_fingerprints files)
    ) and
      index["profile"] == @profile and index["revision"] == 1 and
      index["private_material_tracked"] == false and positive?(index["proof_cases"]) and
      positive?(index["digest_cases"]) and is_list(index["files"]) and
      is_list(index["public_key_fingerprints"])
  end

  defp valid_files?(entries, files) do
    length(entries) == length(@indexed_files) and
      Enum.all?(entries, &is_map/1) and
      Enum.sort(Enum.map(entries, &Map.get(&1, "path"))) == Enum.sort(@indexed_files) and
      Enum.all?(entries, fn entry ->
        exact_keys?(entry, ["path", "sha256"]) and is_binary(entry["sha256"]) and
          is_binary(files[entry["path"]]) and
          entry["sha256"] ==
            Base.encode16(:crypto.hash(:sha256, files[entry["path"]]), case: :lower)
      end)
  end

  defp valid_profile?(profile) do
    exact_keys?(
      profile,
      ~w(profile issuer expected grant_compact holder_public_key artifact_base64)
    ) and
      profile["profile"] == @profile and exact_keys?(profile["issuer"], ~w(key_id public_key)) and
      exact_keys?(profile["expected"], @expected_fields) and
      is_binary(profile["issuer"]["key_id"]) and is_binary(profile["grant_compact"]) and
      is_binary(profile["artifact_base64"]) and valid_public_key?(profile["issuer"]["public_key"]) and
      valid_public_key?(profile["holder_public_key"])
  end

  defp load_cases(files) do
    Enum.reduce_while(@case_files, {:ok, []}, fn path, {:ok, acc} ->
      with {:ok, cases} <- decode(files[path]),
           true <- is_list(cases) and cases != [],
           true <- Enum.all?(cases, &valid_case?(&1, path)) do
        {:cont, {:ok, acc ++ [{path, cases}]}}
      else
        _invalid -> {:halt, {:error, :invalid}}
      end
    end)
  end

  defp valid_case?(entry, "digest-cases.json") do
    exact_keys?(entry, ~w(id input expected)) and valid_id?(entry["id"]) and
      exact_keys?(entry["input"], ~w(artifact_base64 bounds)) and
      is_binary(entry["input"]["artifact_base64"]) and
      is_map(entry["input"]["bounds"]) and valid_digest_expectation?(entry["expected"])
  end

  defp valid_case?(entry, _proof_path) do
    is_map(entry) and
      keys_subset?(entry, ~w(id compact expected bounds expected_overrides grant_compact)) and
      valid_id?(entry["id"]) and is_binary(entry["compact"]) and
      valid_proof_expectation?(entry["expected"]) and
      is_map(Map.get(entry, "bounds", %{})) and
      keys_subset?(Map.get(entry, "expected_overrides", %{}), @expected_fields) and
      is_binary(Map.get(entry, "grant_compact", ""))
  end

  defp valid_proof_expectation?(expected) do
    exact_keys?(expected, ~w(decode verify)) and
      verdict?(expected["decode"]) and verdict?(expected["verify"])
  end

  defp valid_digest_expectation?(%{"verdict" => "valid", "digest" => digest} = expected),
    do: exact_keys?(expected, ~w(verdict digest)) and canonical_digest?(digest)

  defp valid_digest_expectation?(expected),
    do: exact_keys?(expected, ["verdict"]) and expected["verdict"] == "invalid"

  defp counts_match?(index, cases) do
    counts = Map.new(cases, fn {path, entries} -> {path, length(entries)} end)

    index["proof_cases"] == counts["proof-cases.json"] + counts["proof-edge-cases.json"] and
      index["digest_cases"] == counts["digest-cases.json"]
  end

  defp unique_ids?(cases) do
    ids = cases |> Enum.flat_map(&elem(&1, 1)) |> Enum.map(& &1["id"])
    MapSet.size(MapSet.new(ids)) == length(ids)
  end

  defp key_census_matches?(index, profile, cases) do
    keys =
      [profile["issuer"]["public_key"], profile["holder_public_key"]] ++
        Enum.flat_map(cases, fn {_path, entries} -> Enum.map(entries, &proof_key/1) end)

    fingerprints =
      keys |> Enum.reject(&is_nil/1) |> Enum.map(&fingerprint/1) |> Enum.uniq() |> Enum.sort()

    fingerprints == index["public_key_fingerprints"] and not Enum.member?(fingerprints, nil)
  end

  defp proof_key(%{"compact" => compact}) do
    with [header, _payload, _signature] <- String.split(compact, "."),
         {:ok, bytes} <- Base64Url.decode(header, Bounds.maximum()),
         {:ok, %{"jwk" => %{"x" => key, "crv" => "Ed25519", "kty" => "OKP"}}} <- decode(bytes),
         true <- valid_public_key?(key) do
      key
    else
      _invalid -> nil
    end
  end

  defp proof_key(_entry), do: nil

  defp fingerprint(encoded) do
    with {:ok, key} <- Base64Url.decode(encoded, Bounds.maximum()),
         {:ok, digest} <- Jwk.public_key_thumbprint_raw(key, Bounds.maximum()) do
      Base.url_encode64(digest, padding: false)
    else
      _invalid -> nil
    end
  end

  defp valid_public_key?(encoded), do: is_binary(encoded) and fingerprint(encoded) != nil

  defp canonical_digest?(encoded) do
    case Base64Url.decode(encoded, Bounds.maximum()) do
      {:ok, bytes} -> byte_size(bytes) == 32
      _invalid -> false
    end
  end

  @doc false
  def run(%Corpus{major: :detached_artifact, cases: cases, raws: raws}) do
    {:ok, profile} = decode(raws["profile.json"])

    Enum.map(cases, fn {path, entries} ->
      {path,
       Enum.map(entries, fn entry ->
         %{case_id: entry["id"], agree: case_agrees?(entry, path, profile)}
       end)}
    end)
  end

  @doc false
  def computed(%Corpus{cases: cases, raws: raws}) do
    {:ok, profile} = decode(raws["profile.json"])

    for {path, entries} <- cases,
        entry <- entries,
        do: {entry["id"], path, computed_case(entry, path, profile)}
  end

  defp computed_case(entry, "digest-cases.json", _profile) do
    with {:ok, bounds} <- limits(entry["input"]["bounds"]),
         {:ok, artifact} <- Base64Url.decode(entry["input"]["artifact_base64"], Bounds.maximum()),
         {:ok, digest} <- ArtifactProfile.artifact_digest(artifact, bounds) do
      %{"verdict" => "valid", "digest" => Base.url_encode64(digest, padding: false)}
    else
      _ -> %{"verdict" => "invalid"}
    end
  end

  defp computed_case(entry, _path, profile) do
    case limits(Map.get(entry, "bounds", %{})) do
      {:ok, bounds} ->
        compact = entry["compact"]
        grant = Map.get(entry, "grant_compact", profile["grant_compact"])

        verified =
          with {:ok, context} <- expected(profile, entry, bounds),
               do:
                 ArtifactProfile.check_envelope(
                   %Credentials{grant: grant, proof: compact},
                   context
                 )

        %{
          "decode" => verdict(ArtifactProfile.decode_proof(compact, bounds)),
          "verify" => verdict(verified)
        }

      {:error, :invalid} ->
        %{"decode" => "invalid", "verify" => "invalid"}
    end
  end

  defp verdict({:ok, _}), do: "valid"
  defp verdict({:error, :invalid}), do: "invalid"

  defp case_agrees?(entry, "digest-cases.json", _profile) do
    with {:ok, bounds} <- limits(entry["input"]["bounds"]),
         {:ok, artifact} <- Base64Url.decode(entry["input"]["artifact_base64"], Bounds.maximum()) do
      actual = ArtifactProfile.artifact_digest(artifact, bounds)

      digest_agrees?(actual, entry["expected"]) and
        Enum.all?([1, 7, max(byte_size(artifact), 1)], fn size ->
          digest_agrees?(stream_digest(artifact, bounds, size), entry["expected"])
        end)
    else
      _invalid -> entry["expected"] == %{"verdict" => "invalid"}
    end
  end

  defp case_agrees?(entry, _proof_path, profile) do
    case limits(Map.get(entry, "bounds", %{})) do
      {:ok, bounds} -> proof_agrees?(entry, profile, bounds)
      {:error, :invalid} -> entry["expected"] == %{"decode" => "invalid", "verify" => "invalid"}
    end
  end

  defp proof_agrees?(entry, profile, bounds) do
    compact = entry["compact"]
    grant = Map.get(entry, "grant_compact", profile["grant_compact"])
    decoded = ArtifactProfile.decode_proof(compact, bounds)

    verified =
      case expected(profile, entry, bounds) do
        {:ok, context} ->
          ArtifactProfile.check_envelope(%Credentials{grant: grant, proof: compact}, context)

        {:error, :invalid} ->
          {:error, :invalid}
      end

    verdict_agrees?(decoded, entry["expected"]["decode"]) and
      verdict_agrees?(verified, entry["expected"]["verify"]) and
      valid_control_agrees?(decoded, verified, compact, grant, profile, entry, bounds)
  end

  defp valid_control_agrees?({:ok, decoded}, {:ok, facts}, compact, grant, profile, entry, bounds) do
    {:ok, context} = expected(profile, entry, bounds)

    proof = %Proof{
      holder_public_key: decoded.holder_public_key,
      proof_id: decoded.proof_id,
      issued_at: decoded.issued_at,
      nonce: decoded.nonce,
      invocation_id: decoded.invocation_id,
      operation: decoded.operation,
      grant_compact: grant,
      cast_arguments: context.cast_arguments,
      artifact_digest: decoded.artifact_digest,
      artifact_format: decoded.artifact_format
    }

    with [protected, payload, signature] <- String.split(compact, "."),
         {:ok, input} <- ArtifactProfile.proof_signing_input(proof, bounds),
         true <- signing_input_agrees?(input, protected, payload),
         {:ok, raw_signature} <- Base64Url.decode(signature, bounds),
         {:ok, ^compact} <- ArtifactProfile.assemble_compact(input, raw_signature, bounds) do
      context_facts_agree?(facts, context) and proof_facts_agree?(facts, decoded, grant) and
        grant_facts_agree?(facts, grant, context)
    else
      _invalid -> false
    end
  end

  defp valid_control_agrees?(_decoded, _verified, _compact, _grant, _profile, _entry, _bounds),
    do: true

  defp signing_input_agrees?(input, protected, payload) do
    input.protected_segment == protected and input.payload_segment == payload and
      input.message == protected <> "." <> payload
  end

  defp context_facts_agree?(facts, context) do
    Enum.all?([
      facts.version == 2,
      facts.authorization == :not_evaluated,
      facts.artifact_digest == context.artifact_digest,
      facts.artifact_format == context.artifact_format,
      facts.issuer == context.issuer,
      facts.matched_audience == context.audience,
      facts.invocation_id == context.invocation_id,
      facts.operation == context.operation
    ])
  end

  defp proof_facts_agree?(facts, decoded, grant) do
    facts.grant_hash == :crypto.hash(:sha256, grant) and
      facts.request_hash == decoded.request_hash and facts.proof_id == decoded.proof_id and
      facts.proof_issued_at == decoded.issued_at and decoded.verification == :not_evaluated and
      facts.holder_thumbprint == decoded.holder_thumbprint
  end

  defp grant_facts_agree?(facts, grant, context) do
    expected = %ExpectedGrant{
      issuer: context.issuer,
      audience: context.audience,
      evaluation_time: context.evaluation_time,
      clock_skew: context.clock_skew,
      bounds: context.bounds
    }

    # The successful combined verification already checked this grant with identical inputs.
    {:ok, grant_facts} =
      BoundedAuthorityProtocol.V2.verify_grant(grant, context.trusted_issuer, expected)

    facts.grant_id == grant_facts.grant_id and facts.issuer == grant_facts.issuer and
      facts.issuer_key_fingerprint == grant_facts.issuer_key_fingerprint and
      facts.holder_thumbprint == grant_facts.holder_thumbprint and
      facts.matched_audience == grant_facts.matched_audience and
      grant_window_agrees?(facts, grant_facts)
  end

  defp grant_window_agrees?(facts, grant_facts) do
    facts.issued_at == grant_facts.issued_at and facts.not_before == grant_facts.not_before and
      facts.expires_at == grant_facts.expires_at
  end

  defp expected(profile, entry, bounds) do
    value = Map.merge(profile["expected"], Map.get(entry, "expected_overrides", %{}))

    with {:ok, public_key} <- Base64Url.decode(profile["issuer"]["public_key"], Bounds.maximum()),
         {:ok, digest} <- Base64Url.decode(value["artifact_digest"], Bounds.maximum()) do
      {:ok,
       %ExpectedArtifact{
         trusted_issuer: %TrustedIssuer{
           key_id: profile["issuer"]["key_id"],
           public_key: public_key
         },
         issuer: value["issuer"],
         audience: value["audience"],
         invocation_id: value["invocation_id"],
         operation: value["operation"],
         cast_arguments: tagged(value["cast_arguments"]),
         artifact_digest: digest,
         artifact_format: value["artifact_format"],
         evaluation_time: value["evaluation_time"],
         clock_skew: value["clock_skew"],
         proof_max_age: value["proof_max_age"],
         nonce: nonce(value["nonce"]),
         bounds: bounds
       }}
    else
      _invalid -> {:error, :invalid}
    end
  end

  defp nonce(nil), do: :not_required
  defp nonce(value), do: {:required, value}

  defp limits(value) do
    Enum.reduce_while(value, {:ok, %{}}, fn {key, limit}, {:ok, acc} ->
      case Map.fetch(@bound_keys, key) do
        {:ok, name} -> {:cont, {:ok, Map.put(acc, name, limit)}}
        :error -> {:halt, {:error, :invalid}}
      end
    end)
    |> case do
      {:ok, overrides} -> Bounds.new(overrides)
      {:error, :invalid} -> {:error, :invalid}
    end
  end

  defp stream_digest(artifact, bounds, size) do
    with {:ok, state} <- ArtifactProfile.artifact_digest_init(bounds),
         {:ok, state} <- stream_chunks(artifact, state, size) do
      ArtifactProfile.artifact_digest_final(state)
    end
  end

  defp stream_chunks(<<>>, state, _size), do: {:ok, state}

  defp stream_chunks(bytes, state, size) do
    count = min(byte_size(bytes), size)
    <<chunk::binary-size(^count), rest::binary>> = bytes

    with {:ok, next} <- ArtifactProfile.artifact_digest_update(state, chunk),
         do: stream_chunks(rest, next, size)
  end

  defp digest_agrees?({:ok, digest}, %{"verdict" => "valid", "digest" => expected}),
    do: Base.url_encode64(digest, padding: false) == expected

  defp digest_agrees?({:error, :invalid}, %{"verdict" => "invalid"}), do: true
  defp digest_agrees?(_actual, _expected), do: false
  defp verdict_agrees?({:ok, _value}, "valid"), do: true
  defp verdict_agrees?({:error, :invalid}, "invalid"), do: true
  defp verdict_agrees?(_actual, _expected), do: false

  defp decode(bytes) when is_binary(bytes) do
    with {:ok, value} <- Json.decode(bytes, Bounds.maximum()), do: {:ok, plain(value)}
  end

  defp decode(_bytes), do: {:error, :invalid}
  defp plain({:object, members}), do: Map.new(members, fn {key, value} -> {key, plain(value)} end)
  defp plain({:array, values}), do: Enum.map(values, &plain/1)
  defp plain({_tag, value}), do: value
  defp plain(:null), do: nil

  defp tagged(value) when is_map(value),
    do: {:object, Enum.map(value, fn {key, item} -> {key, tagged(item)} end)}

  defp tagged(value) when is_list(value), do: {:array, Enum.map(value, &tagged/1)}
  defp tagged(value) when is_binary(value), do: {:string, value}
  defp tagged(value) when is_integer(value), do: {:integer, value}
  defp tagged(value) when is_float(value), do: {:float, value}
  defp tagged(value) when is_boolean(value), do: {:boolean, value}
  defp tagged(nil), do: :null

  defp exact_keys?(value, keys),
    do:
      is_map(value) and map_size(value) == length(keys) and
        Enum.all?(keys, &Map.has_key?(value, &1))

  defp keys_subset?(value, keys),
    do: is_map(value) and Enum.all?(Map.keys(value), &Enum.member?(keys, &1))

  defp valid_id?(value), do: is_binary(value) and byte_size(value) > 0
  defp positive?(value), do: is_integer(value) and value > 0
  defp verdict?("valid"), do: true
  defp verdict?("invalid"), do: true
  defp verdict?(_value), do: false
end
