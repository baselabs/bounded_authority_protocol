defmodule BoundedAuthorityProtocol.Conformance.PermissionAnswer do
  @moduledoc false
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer
  alias BoundedAuthorityProtocol.Conformance.Corpus
  alias BoundedAuthorityProtocol.V1.{Base64Url, Jcs, Json, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @profile "bap-application-proof/permission-answer"
  @proof_files Enum.map(1..8, &"proof-cases-#{&1}.json")
  @case_files ["digest-cases.json" | @proof_files]
  @files ["profile.json" | @case_files]
  @context_keys ~w(issuer audience invocation_id request allowed_options evaluation_time clock_skew proof_max_age nonce)

  def load(files) when is_map(files) do
    with true <- exact?(files, ["index.json" | @files]),
         {:ok, index} <- decode(files["index.json"]),
         true <- valid_index?(index),
         true <- valid_files?(index["files"], files),
         {:ok, profile} <- decode(files["profile.json"]),
         true <- valid_profile?(profile),
         {:ok, cases} <- load_cases(files),
         true <- valid_counts?(cases),
         true <- valid_census?(index, profile, cases),
         true <- unique_ids?(cases) do
      {:ok,
       %Corpus{
         major: :permission_answer,
         index: index,
         index_bytes: files["index.json"],
         cases: cases,
         total_cases:
           Enum.reduce(cases, 0, fn {_path, entries}, count -> count + length(entries) end),
         raws: %{"profile.json" => files["profile.json"]},
         case_ids:
           MapSet.new(Enum.flat_map(cases, fn {_, rows} -> Enum.map(rows, & &1["id"]) end))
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

    Enum.map(corpus.cases, fn {path, cases} ->
      {path, Enum.map(cases, &%{case_id: &1["id"], agree: agrees?(&1, profile, path)})}
    end)
  end

  defp valid_index?(index) do
    exact?(
      index,
      ~w(profile revision private_material_tracked proof_cases digest_cases public_key_fingerprints family_counts files)
    ) and
      index["profile"] == @profile and index["revision"] === 1 and
      index["private_material_tracked"] === false and index["proof_cases"] === 96 and
      index["digest_cases"] === 19 and is_list(index["public_key_fingerprints"]) and
      length(index["public_key_fingerprints"]) == 4 and
      Enum.all?(index["public_key_fingerprints"], &digest?/1)
  end

  defp valid_census?(index, profile, cases) do
    proofs =
      cases
      |> Enum.reject(fn {name, _} -> name == "digest-cases.json" end)
      |> Enum.flat_map(&elem(&1, 1))

    expected =
      [profile["issuer"]["public_key"], profile["holder_public_key"]]
      |> Enum.map(&fingerprint(%{"crv" => "Ed25519", "kty" => "OKP", "x" => &1}))

    keys =
      Enum.flat_map(proofs, fn entry ->
        [protected | _] = String.split(entry["compact"], ".")
        {:ok, bytes} = Base64Url.decode(protected, %{})
        {:ok, header} = decode(bytes)

        case header do
          %{"jwk" => jwk} -> [fingerprint(jwk)]
          _ -> []
        end
      end)

    Enum.sort(Enum.uniq(expected ++ keys)) == index["public_key_fingerprints"] and
      Enum.frequencies_by(proofs, & &1["family"]) == index["family_counts"]
  end

  defp fingerprint(jwk) do
    {:ok, canonical} = Jcs.encode(tagged(jwk), %{})
    Base.url_encode64(:crypto.hash(:sha256, canonical), padding: false)
  end

  defp valid_files?(entries, files) when is_list(entries) do
    Enum.sort(Enum.map(entries, & &1["path"])) == Enum.sort(@files) and
      Enum.all?(entries, fn entry ->
        exact?(entry, ~w(path sha256)) and
          entry["sha256"] ==
            Base.encode16(:crypto.hash(:sha256, files[entry["path"]]), case: :lower)
      end)
  end

  defp valid_files?(_, _), do: false

  defp valid_profile?(profile) do
    exact?(profile, ~w(profile issuer holder_public_key grant_compact expected)) and
      profile["profile"] == @profile and exact?(profile["issuer"], ~w(key_id public_key)) and
      digest?(profile["issuer"]["public_key"]) and digest?(profile["holder_public_key"]) and
      is_binary(profile["grant_compact"]) and exact?(profile["expected"], @context_keys)
  end

  defp load_cases(files) do
    Enum.reduce_while(@case_files, {:ok, []}, fn path, {:ok, acc} ->
      case case_file(files[path], path) do
        {:ok, rows} -> {:cont, {:ok, acc ++ [{path, rows}]}}
        _ -> {:halt, {:error, :invalid}}
      end
    end)
  end

  defp case_file(bytes, path) do
    with {:ok, rows} when is_list(rows) and rows != [] <- decode(bytes),
         true <- Enum.all?(rows, &valid_case?(&1, path)),
         do: {:ok, rows},
         else: (_ -> {:error, :invalid})
  end

  defp valid_case?(entry, "digest-cases.json") do
    (exact?(entry, ~w(id request canonical_request preimage digest)) or
       (exact?(entry, ~w(id request canonical_request preimage digest projection_limit)) and
          is_integer(entry["projection_limit"]) and entry["projection_limit"] > 0)) and
      is_binary(entry["id"]) and
      exact?(entry["request"], ~w(operation cast_arguments session_id)) and
      digest?(entry["digest"]) and
      is_binary(entry["canonical_request"]) and is_binary(entry["preimage"])
  end

  defp valid_case?(entry, _) do
    subset?(
      entry,
      ~w(id family compact expected producer expected_overrides selected_option grant_compact)
    ) and
      is_binary(entry["id"]) and is_binary(entry["family"]) and is_binary(entry["compact"]) and
      exact?(entry["expected"], ~w(decode verify)) and
      entry["expected"]["decode"] in ["valid", "invalid"] and
      entry["expected"]["verify"] in ["valid", "invalid"] and
      subset?(Map.get(entry, "expected_overrides", %{}), @context_keys)
  end

  defp valid_counts?(cases) do
    rows = Map.new(cases)

    length(rows["digest-cases.json"]) == 19 and
      Enum.sum(Enum.map(@proof_files, &length(rows[&1]))) == 96 and
      Enum.any?(Enum.flat_map(@proof_files, &rows[&1]), &(&1["expected"]["verify"] == "valid"))
  end

  defp unique_ids?(cases) do
    ids = Enum.flat_map(cases, fn {_, rows} -> Enum.map(rows, & &1["id"]) end)
    ids == Enum.uniq(ids) and Enum.all?(ids, &(is_binary(&1) and byte_size(&1) > 0))
  end

  @doc false
  def computed(%Corpus{cases: cases, raws: raws}) do
    {:ok, profile} = decode(raws["profile.json"])

    for {path, entries} <- cases,
        entry <- entries,
        do: {entry["id"], path, computed_case(entry, path, profile)}
  end

  defp computed_case(entry, "digest-cases.json", _profile) do
    request = request(entry["request"])
    {:ok, digest} = Answer.request_digest(request, %{})

    {:ok, canonical} =
      RequestDigest.canonical_bytes(request.operation, request.cast_arguments, %{})

    preimage =
      <<"BAP-PERMISSION-ANSWER", 0, "REQUEST", 0, byte_size(request.session_id)::unsigned-big-64,
        request.session_id::binary, byte_size(canonical)::unsigned-big-64, canonical::binary>>

    Map.new(
      [{"digest", digest}, {"canonical_request", canonical}, {"preimage", preimage}],
      fn {key, bytes} -> {key, Base.url_encode64(bytes, padding: false)} end
    )
  end

  defp computed_case(entry, _path, profile) do
    {envelope, expected} = proof_inputs(entry, profile)

    %{
      "decode" => verdict(Answer.decode_proof(envelope.proof, %{})),
      "verify" => verdict(Answer.check_envelope(envelope, expected))
    }
  end

  defp agrees?(entry, profile, path) do
    execute(entry, profile, path)
  rescue
    _ -> false
  end

  defp proof_inputs(entry, profile) do
    context = Map.merge(profile["expected"], Map.get(entry, "expected_overrides", %{}))
    {:ok, key} = Base64Url.decode(profile["issuer"]["public_key"], %{})

    expected = %Answer.ExpectedAnswer{
      trusted_issuer: %TrustedIssuer{key_id: profile["issuer"]["key_id"], public_key: key},
      issuer: context["issuer"],
      audience: context["audience"],
      invocation_id: context["invocation_id"],
      request: request(context["request"]),
      allowed_options: context["allowed_options"],
      evaluation_time: context["evaluation_time"],
      clock_skew: context["clock_skew"],
      proof_max_age: context["proof_max_age"],
      nonce: if(is_nil(context["nonce"]), do: :not_required, else: {:required, context["nonce"]}),
      bounds: %{}
    }

    envelope = %Answer.Envelope{
      grant: Map.get(entry, "grant_compact", profile["grant_compact"]),
      proof: entry["compact"],
      selected_option: Map.get(entry, "selected_option", "allow")
    }

    {envelope, expected}
  end

  defp execute(entry, profile, "digest-cases.json") do
    request = request(entry["request"])
    {:ok, digest} = Answer.request_digest(request, %{})
    {:ok, expected} = Base64Url.decode(entry["digest"], %{})
    {:ok, preimage} = Base64Url.decode(entry["preimage"], %{})
    {:ok, canonical} = Base64Url.decode(entry["canonical_request"], %{})

    {:ok, actual} =
      RequestDigest.canonical_bytes(
        request.operation,
        request.cast_arguments,
        %{}
      )

    digest == expected and actual == canonical and :crypto.hash(:sha256, preimage) == digest and
      projection_boundary_agrees?(entry, profile, request, digest)
  end

  defp execute(entry, profile, _) do
    {envelope, expected} = proof_inputs(entry, profile)

    decoded = Answer.decode_proof(envelope.proof, %{})

    verdict(decoded) == entry["expected"]["decode"] and
      verdict(Answer.check_envelope(envelope, expected)) == entry["expected"]["verify"] and
      producer_agrees?(entry, profile, expected, envelope, decoded)
  end

  defp projection_boundary_agrees?(%{"projection_limit" => limit}, profile, request, digest) do
    {:ok, holder} = Base64Url.decode(profile["holder_public_key"], %{})
    expected = profile["expected"]

    proof = %Answer.Proof{
      holder_public_key: holder,
      grant_compact: profile["grant_compact"],
      proof_id: "urn:example:projection-boundary",
      invocation_id: expected["invocation_id"],
      issued_at: expected["evaluation_time"],
      nonce: nil,
      request: request,
      selected_option: "allow"
    }

    {:ok, _} = Answer.proof_signing_input(proof, %{})

    Answer.request_digest(request, %{jcs_bytes: limit}) == {:ok, digest} and
      Answer.proof_signing_input(proof, %{jcs_bytes: limit}) == {:error, :invalid}
  end

  defp projection_boundary_agrees?(_, _, _, _), do: true

  defp producer_agrees?(%{"producer" => true}, profile, expected, envelope, {:ok, decoded}) do
    {:ok, holder} = Base64Url.decode(profile["holder_public_key"], %{})

    proof = %Answer.Proof{
      holder_public_key: holder,
      grant_compact: envelope.grant,
      proof_id: decoded.proof_id,
      invocation_id: decoded.invocation_id,
      issued_at: decoded.issued_at,
      nonce: decoded.nonce,
      request: expected.request,
      selected_option: envelope.selected_option
    }

    {:ok, input} = Answer.proof_signing_input(proof, %{})
    [protected, payload, signature] = String.split(envelope.proof, ".")
    {:ok, signature} = Base64Url.decode(signature, %{})

    input.message == protected <> "." <> payload and
      Answer.assemble_compact(input, signature, %{}) == {:ok, envelope.proof}
  end

  defp producer_agrees?(%{"producer" => true}, _, _, _, _), do: false
  defp producer_agrees?(_, _, _, _, _), do: true

  defp request(value),
    do: %Answer.Request{
      operation: value["operation"],
      cast_arguments: tagged(value["cast_arguments"]),
      session_id: value["session_id"]
    }

  defp verdict({:ok, _}), do: "valid"
  defp verdict({:error, :invalid}), do: "invalid"
  defp exact?(value, keys) when is_map(value), do: Enum.sort(Map.keys(value)) == Enum.sort(keys)
  defp exact?(_, _), do: false
  defp subset?(value, keys) when is_map(value), do: Enum.all?(Map.keys(value), &(&1 in keys))
  defp subset?(_, _), do: false
  defp digest?(value), do: match?({:ok, <<_::256>>}, Base64Url.decode(value, %{}))
  defp decode(bytes), do: with({:ok, value} <- Json.decode(bytes, %{}), do: {:ok, native(value)})
  defp native(:null), do: nil
  defp native({:object, pairs}), do: Map.new(pairs, fn {k, v} -> {k, native(v)} end)
  defp native({:array, values}), do: Enum.map(values, &native/1)
  defp native({_, value}), do: value
  defp tagged(nil), do: :null
  defp tagged(value) when is_boolean(value), do: {:boolean, value}
  defp tagged(value) when is_integer(value), do: {:integer, value}
  defp tagged(value) when is_float(value), do: {:float, value}
  defp tagged(value) when is_binary(value), do: {:string, value}
  defp tagged(value) when is_list(value), do: {:array, Enum.map(value, &tagged/1)}

  defp tagged(value) when is_map(value),
    do: {:object, Enum.map(value, fn {k, v} -> {k, tagged(v)} end)}
end
