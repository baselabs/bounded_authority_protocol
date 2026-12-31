defmodule BoundedAuthorityProtocol.BudgetWindow.CorpusTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.BudgetWindow.V1
  alias BoundedAuthorityProtocol.V1.{HistoricalPublicKey, Json}

  @root "priv/conformance/attestation-profiles/budget-window/v1"
  @index_sha256 "f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143"
  @files ~w(profile.json attestation-structure-cases.json attestation-claim-cases.json attestation-verification-cases.json headroom-cases.json equivocation-cases.json grant-digest-cases.json successor-cases.json)
  @case_files ~w(attestation-structure-cases.json attestation-claim-cases.json attestation-verification-cases.json)
  @producer_checks 44

  test "independent signed corpus identity and all indexed bytes are pinned" do
    bytes = File.read!(Path.join(@root, "index.json"))
    assert hash(bytes) == @index_sha256
    index = :json.decode(bytes)
    assert index["profile"] == "bap-budget-window/1"
    assert index["revision"] == 1
    assert Enum.map(index["files"], & &1["path"]) == @files
    assert Enum.sort(File.ls!(@root)) == Enum.sort(["index.json" | @files])
    assert index["attestation_cases"] == length(attestation_cases())
    assert index["headroom_cases"] == length(read("headroom-cases.json"))
    assert index["equivocation_cases"] == length(read("equivocation-cases.json"))
    assert index["grant_digest_cases"] == length(read("grant-digest-cases.json"))
    assert index["successor_cases"] == length(read("successor-cases.json"))
    assert index["private_material_tracked"] == false

    for file <- index["files"] do
      assert hash(File.read!(Path.join(@root, file["path"]))) == file["sha256"]
    end
  end

  test "independent attestations agree on decode, verify, exact producer bytes, and cross-rejection" do
    profile = read("profile.json")

    checked =
      for c <- attestation_cases(), reduce: 0 do
        checked ->
          compact = c["compact"]
          decoded = V1.decode_attestation(compact, bounds(c))
          verified = V1.verify_attestation(compact, expected(profile, c))
          assert verdict(decoded) == c["expected"]["decode"], c["id"] <> " decode"
          assert verdict(verified) == c["expected"]["verify"], c["id"] <> " verify"

          if match?({:ok, _}, verified) do
            {:ok, facts} = verified
            assert facts.verification == :signature_and_window
            assert facts.trust == :not_evaluated
            refute Map.has_key?(facts, :authorization)
            assert {:ok, facts.digest} == V1.attestation_digest(compact, bounds(c))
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
              BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(compact, %{}),
            "signed_response" =>
              BoundedAuthorityProtocol.SignedResponse.V1.decode_response(compact, %{})
          }

          for {name, result} <- legacy do
            assert verdict(result) == "valid" == name in Map.get(c, "legacy_accepts", []),
                   c["id"] <> " " <> name
          end

          case decoded do
            {:ok, value} ->
              values = value |> Map.from_struct() |> Map.drop([:version, :verification])

              {:ok, input} =
                V1.attestation_signing_input(struct!(V1.BudgetWindow, values), bounds(c))

              [header, payload, signature] = String.split(compact, ".")
              assert input.message == header <> "." <> payload, c["id"]
              assert {:ok, ^compact} = V1.assemble_compact(input, raw(signature), bounds(c))
              checked + 1

            _ ->
              checked
          end
      end

    assert checked == @producer_checks
  end

  test "the grant digest equals each major's proof ath and refuses non-compact input" do
    profile = read("profile.json")

    for c <- read("grant-digest-cases.json") do
      input = c["input"]

      compact =
        case input do
          %{"grant" => major} -> profile["grants"][major]["grant"]
          %{"compact" => value} -> value
        end

      result = V1.grant_digest(compact, bounds(input))
      assert verdict(result) == c["expected"]["verdict"], c["id"]

      if match?({:ok, _}, result) do
        {:ok, digest} = result
        assert digest == raw(c["expected"]["digest"]), c["id"]
        assert digest == :crypto.hash(:sha256, compact), c["id"]
      end

      if major = c["expected"]["equals_proof_ath_of"] do
        proof = profile["grants"][major]["proof"]
        [_, payload, _] = String.split(proof, ".")
        {:ok, {:object, members}} = Json.decode(raw(payload), %{})
        {:string, ath} = :proplists.get_value("ath", members)
        assert {:ok, raw(ath)} == result, c["id"]
      end
    end
  end

  test "allotment headroom cases are exact and refuse every other input with one value" do
    profile = read("profile.json")

    for c <- read("headroom-cases.json") do
      facts = facts(profile, c["attestation"], c)
      result = V1.allotment_headroom(facts, c["draw"])

      case c["expected"] do
        %{"verdict" => "ok", "headroom" => headroom} -> assert result == {:ok, headroom}, c["id"]
        %{"verdict" => "exceeded"} -> assert result == {:error, :exceeded}, c["id"]
      end
    end
  end

  test "equivocation cases detect only same-lineage same-sequence digest conflicts" do
    profile = read("profile.json")

    for c <- read("equivocation-cases.json") do
      a = facts(profile, c["a"]["compact"], c["a"])
      b = facts(profile, c["b"]["compact"], c["b"])
      assert V1.equivocation?(a, b) == c["expected"]["equivocation"], c["id"]
    end
  end

  test "separately verified predecessor and successor facts obey every relation case" do
    profile = read("profile.json")

    for c <- read("successor-cases.json") do
      previous =
        V1.verify_attestation(c["predecessor"]["compact"], expected(profile, c["predecessor"]))

      successor =
        V1.verify_attestation(c["successor"]["compact"], expected(profile, c["successor"]))

      assert verdict(previous) == c["expected"]["predecessor"], c["id"]
      assert verdict(successor) == c["expected"]["successor"], c["id"]

      relation =
        case {previous, successor} do
          {{:ok, previous_facts}, {:ok, successor_facts}} ->
            V1.verify_successor(
              override_facts(previous_facts, c["predecessor"]),
              override_facts(successor_facts, c["successor"]),
              bounds(c)
            )

          _ ->
            :not_run
        end

      assert verdict(relation) == c["expected"]["relation"], c["id"]
    end
  end

  defp facts(profile, compact, input) do
    if Map.get(input, "use_decoded", false) do
      {:ok, decoded} = V1.decode_attestation(compact, %{})
      decoded
    else
      {:ok, facts} = V1.verify_attestation(compact, expected(profile, input))
      override_facts(facts, input)
    end
  end

  defp override_facts(facts, input) do
    Enum.reduce(Map.get(input, "facts_overrides", %{}), facts, fn {field, value}, acc ->
      key = String.to_existing_atom(field)

      parsed =
        cond do
          key in [:verification, :trust] ->
            Map.fetch!(
              %{
                "not_evaluated" => :not_evaluated,
                "evaluated" => :evaluated,
                "signature_and_window" => :signature_and_window
              },
              value
            )

          key in [:digest, :grant_digest, :attestor_key_fingerprint] ->
            raw(value)

          true ->
            value
        end

      Map.put(acc, key, parsed)
    end)
  end

  defp expected(profile, c) do
    overrides = Map.get(c, "expected_overrides", %{})
    values = Map.merge(profile["expected"], overrides)
    key = profile["attestors"][Map.get(c, "attestor", "primary")]

    struct!(V1.ExpectedBudgetWindow,
      issuer: values["issuer"],
      audience: values["audience"],
      budget: values["budget"],
      unit: values["unit"],
      grant_digest: raw(values["grant_digest"]),
      min_seq: values["min_seq"],
      max_age: values["max_age"],
      now: values["now"],
      bounds: bounds(c),
      attestor: %HistoricalPublicKey{
        key_id: Map.get(overrides, "attestor_key_id", key["key_id"]),
        public_key: raw(Map.get(overrides, "attestor_public_key", key["public_key"])),
        valid_from: Map.get(overrides, "attestor_valid_from", key["valid_from"]),
        valid_before: window(Map.get(overrides, "attestor_valid_before", key["valid_before"]))
      }
    )
  end

  defp window("unbounded"), do: :unbounded
  defp window(value), do: value

  defp bounds(c),
    do: Map.new(Map.get(c, "bounds", %{}), fn {key, value} -> {String.to_atom(key), value} end)

  defp attestation_cases, do: Enum.flat_map(@case_files, &read/1)
  defp read(name), do: @root |> Path.join(name) |> File.read!() |> :json.decode()
  defp raw(value), do: Base.url_decode64!(value, padding: false)
  defp hash(value), do: Base.encode16(:crypto.hash(:sha256, value), case: :lower)
  defp verdict({:ok, _}), do: "valid"
  defp verdict(:ok), do: "valid"
  defp verdict(:not_run), do: "not_run"
  defp verdict({:error, :invalid}), do: "invalid"
end
