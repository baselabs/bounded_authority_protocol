defmodule BoundedAuthorityProtocol.SignedResponse.CorpusTest do
  # Not async: the body-hash work pin traces `crypto:hash/2` calls of this process, and the trace
  # pattern is VM-global.
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.SignedResponse.V1
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey

  @root "priv/conformance/attestation-profiles/signed-response-http/v1"
  @index_sha256 "5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc"
  @files ~w(profile.json body-digest-cases.json response-structure-cases.json response-claim-cases.json response-verification-cases.json response-bound-cases.json content-base.raw)
  @case_files ~w(response-structure-cases.json response-claim-cases.json response-verification-cases.json response-bound-cases.json)
  @body_domain <<"BAP1-RESPONSE-BODY", 0>>
  @producer_checks 55

  test "independent signed corpus identity and all indexed bytes are pinned" do
    bytes = File.read!(Path.join(@root, "index.json"))
    assert hash(bytes) == @index_sha256
    index = :json.decode(bytes)
    assert index["profile"] == "bap-signed-response/http/1"
    assert index["revision"] == 1
    assert Enum.map(index["files"], & &1["path"]) == @files
    assert Enum.sort(File.ls!(@root)) == Enum.sort(["index.json" | @files])
    assert index["response_cases"] == length(response_cases())
    assert index["body_digest_cases"] == length(read("body-digest-cases.json"))
    assert index["private_material_tracked"] == false

    for file <- index["files"] do
      assert hash(File.read!(Path.join(@root, file["path"]))) == file["sha256"]
    end
  end

  test "exact content bytes, the generated maximum, and bounds agree with independent digest cases" do
    for c <- read("body-digest-cases.json") do
      input = c["input"]
      content = content(input)
      result = V1.body_digest(content, bounds(input))
      assert verdict(result) == c["expected"]["verdict"], c["id"]

      if match?({:ok, _}, result) do
        {:ok, digest} = result
        assert digest == raw(c["expected"]["digest"]), c["id"]
        assert digest == :crypto.hash(:sha256, [@body_domain, content]), c["id"]
      end

      if plain = c["expected"]["plain_sha256"] do
        assert raw(plain) == :crypto.hash(:sha256, content), c["id"]
        refute raw(plain) == raw(c["expected"]["digest"]), c["id"]
      end

      if decoded = c["expected"]["decoded_digest"] do
        refute raw(decoded) == raw(c["expected"]["digest"]), c["id"]
      end
    end
  end

  test "independent responses agree on decode, verify, body-hash work, exact producer bytes, and cross-rejection" do
    profile = read("profile.json")

    checked =
      for c <- response_cases(), reduce: 0 do
        checked ->
          compact = c["compact"]
          expected = expected(profile, c)
          decoded = V1.decode_response(compact, bounds(c))

          {verified, body_hashes} =
            traced_body_hashes(fn -> V1.verify_response(compact, expected) end)

          assert verdict(decoded) == c["expected"]["decode"], c["id"] <> " decode"
          assert verdict(verified) == c["expected"]["verify"], c["id"] <> " verify"
          assert body_hashes == c["expected"]["body_hashes"], c["id"] <> " body hashes"

          if match?({:ok, _}, verified) do
            {:ok, facts} = verified
            assert facts.verification == :signature_and_binding
            assert facts.trust == :not_evaluated
            refute Map.has_key?(facts, :authorization)
            assert {:ok, facts.digest} == V1.response_digest(compact, bounds(c))
            assert facts.provenance == decoded_provenance(decoded)
          end

          legacy = %{
            "v1_grant" => BoundedAuthorityProtocol.V1.decode_grant(compact, %{}),
            "v2_grant" => BoundedAuthorityProtocol.V2.decode_grant(compact, %{}),
            "v3_grant" => BoundedAuthorityProtocol.V3.decode_grant(compact, %{}),
            "loopback" =>
              BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
                compact,
                %{}
              ),
            "role_attestation" =>
              BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(compact, %{}),
            "content_assertion" =>
              BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(compact, %{})
          }

          for {name, result} <- legacy do
            assert verdict(result) == "valid" == name in Map.get(c, "legacy_accepts", []),
                   c["id"] <> " " <> name
          end

          producer_check(decoded, expected, compact, c, checked)
      end

    assert checked == @producer_checks
  end

  defp producer_check({:ok, value}, expected, compact, c, checked) do
    case V1.body_digest(expected.content, bounds(c)) do
      {:ok, digest} when digest == value.body_digest ->
        values =
          value
          |> Map.from_struct()
          |> Map.drop([:version, :verification, :body_digest])
          |> Map.put(:content, expected.content)

        {:ok, input} = V1.response_signing_input(struct!(V1.SignedResponse, values), bounds(c))
        [header, payload, signature] = String.split(compact, ".")
        assert input.message == header <> "." <> payload, c["id"]
        assert {:ok, ^compact} = V1.assemble_compact(input, raw(signature), bounds(c))
        checked + 1

      _ ->
        checked
    end
  end

  defp producer_check(_decoded, _expected, _compact, _c, checked), do: checked

  defp decoded_provenance({:ok, value}), do: value.provenance

  defp traced_body_hashes(fun) do
    parent = self()

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(parent, {:result, fun.()})
        end
      end)

    :erlang.trace(pid, true, [:call])
    :erlang.trace_pattern({:crypto, :hash, 2}, true, [])
    send(pid, :go)
    result = receive(do: ({:result, result} -> result))
    receive(do: ({:DOWN, ^monitor, :process, ^pid, _reason} -> :ok))
    :erlang.trace_pattern({:crypto, :hash, 2}, false, [])
    {result, drain_body_hashes(0)}
  end

  defp drain_body_hashes(count) do
    receive do
      {:trace, _pid, :call, {:crypto, :hash, [:sha256, [@body_domain, _content]]}} ->
        drain_body_hashes(count + 1)

      {:trace, _pid, :call, {:crypto, :hash, _other}} ->
        drain_body_hashes(count)
    after
      0 -> count
    end
  end

  defp expected(profile, c) do
    overrides = Map.get(c, "expected_overrides", %{})
    values = Map.merge(profile["expected"], overrides)
    key = profile["responders"][Map.get(c, "responder", "primary")]

    content =
      case Map.fetch(overrides, "content_base64url") do
        {:ok, encoded} -> raw(encoded)
        :error -> File.read!(Path.join(@root, profile["content"]["path"]))
      end

    struct!(V1.ExpectedSignedResponse,
      issuer: values["issuer"],
      audience: values["audience"],
      status: values["status"],
      request_digest: raw(values["request_digest"]),
      context_digest: raw(values["context_digest"]),
      content: content,
      bounds: bounds(c),
      responder: %HistoricalPublicKey{
        key_id: Map.get(overrides, "responder_key_id", key["key_id"]),
        public_key: raw(Map.get(overrides, "responder_public_key", key["public_key"])),
        valid_from: Map.get(overrides, "responder_valid_from", key["valid_from"]),
        valid_before: window(Map.get(overrides, "responder_valid_before", key["valid_before"]))
      }
    )
  end

  defp window("unbounded"), do: :unbounded
  defp window(value), do: value

  defp content(%{"content_file" => file}), do: File.read!(Path.join(@root, file))
  defp content(%{"content_base64url" => encoded}), do: raw(encoded)

  defp content(%{"content_generator" => %{"rule" => "byte_i_is_i_mod_251", "length" => length}}) do
    pattern = :binary.list_to_bin(Enum.to_list(0..250))
    pattern |> :binary.copy(div(length, 251) + 1) |> binary_part(0, length)
  end

  defp bounds(c),
    do:
      Map.new(Map.get(c, "bounds", %{}), fn {key, value} ->
        {String.to_atom(key), value}
      end)

  defp response_cases, do: Enum.flat_map(@case_files, &read/1)
  defp read(name), do: @root |> Path.join(name) |> File.read!() |> :json.decode()
  defp raw(value), do: Base.url_decode64!(value, padding: false)
  defp hash(value), do: Base.encode16(:crypto.hash(:sha256, value), case: :lower)
  defp verdict({:ok, _}), do: "valid"
  defp verdict({:error, :invalid}), do: "invalid"
end
