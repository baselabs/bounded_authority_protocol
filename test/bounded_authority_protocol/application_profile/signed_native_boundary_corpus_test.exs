defmodule BoundedAuthorityProtocol.ApplicationProfile.SignedNativeBoundaryCorpusTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V1.{Credentials, ExpectedRequest, Json, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V3

  @path "priv/conformance/application-profiles/detached-artifact-boundaries.json"
  @pin "d1a3773c53cd3e4d4ab235c7d2ac77df4f92f37566f3778c9aad88d7daf65577"
  @modules %{1 => V1, 2 => V2, 3 => V3}

  test "independently signed native grammar boundaries exercise all three decoders and verifiers" do
    raw = File.read!(@path)
    assert Base.encode16(:crypto.hash(:sha256, raw), case: :lower) == @pin
    data = :json.decode(raw)

    assert Enum.sort(Map.keys(data)) ==
             ~w(cases private_material_tracked profiles purpose revision)

    assert data["purpose"] == "signed-native-boundary-regressions"
    assert data["revision"] == 1
    assert data["private_material_tracked"] == false
    assert length(data["profiles"]) == 3
    assert length(data["cases"]) == 33
    assert data["profiles"] |> Enum.map(& &1["major"]) |> Enum.sort() == [1, 2, 3]
    assert length(Enum.uniq_by(data["cases"], & &1["id"])) == 33
    profiles = Map.new(data["profiles"], &{&1["major"], &1})

    verdicts =
      Enum.map(data["cases"], fn row ->
        profile = Map.fetch!(profiles, row["major"])
        module = Map.fetch!(@modules, row["major"])
        assert row["surface"] in ~w(grant proof)
        baseline = profile["credentials"]
        credentials = %Credentials{grant: baseline["grant"], proof: baseline["proof"]}

        credentials =
          if row["surface"] == "grant" do
            %{
              credentials
              | grant: row["compact"],
                proof: Map.get(row, "proof_compact", credentials.proof)
            }
          else
            %{credentials | proof: row["compact"]}
          end

        decode_function = if row["surface"] == "grant", do: :decode_grant, else: :decode_proof
        decoded = apply(module, decode_function, [row["compact"], %{}])
        verified = module.check_envelope(credentials, expected(profile))
        assert_verdict(decoded, row["expected"]["decode"], row["id"])
        assert_verdict(verified, row["expected"]["verify"], row["id"])

        if match?({:ok, _}, verified),
          do: assert(elem(verified, 1).authorization == :not_evaluated)

        row["expected"]["verify"]
      end)

    assert Enum.frequencies(verdicts) == %{"valid" => 6, "invalid" => 27}

    IO.puts(
      "SIGNED_NATIVE_BOUNDARIES rows=33 valid=6 invalid=27 majors=3 decode_calls=33 combined_calls=33; independently signed data, no operational authority"
    )
  end

  defp expected(profile) do
    values = profile["expected"]
    issuer = profile["issuer"]

    {:ok, arguments} =
      Json.decode(IO.iodata_to_binary(:json.encode(values["cast_arguments"])), %{})

    %ExpectedRequest{
      trusted_issuer: %TrustedIssuer{
        key_id: issuer["key_id"],
        public_key: un64(issuer["public_key"])
      },
      issuer: values["issuer"],
      audience: values["audience"],
      evaluation_time: values["evaluation_time"],
      clock_skew: values["clock_skew"],
      method: values["method"],
      target_uri: values["target_uri"],
      invocation_id: values["invocation_id"],
      operation: values["operation"],
      cast_arguments: arguments,
      proof_max_age: values["proof_max_age"],
      nonce: :not_required,
      bounds: %{}
    }
  end

  defp assert_verdict(actual, "valid", id), do: assert(match?({:ok, _}, actual), id)
  defp assert_verdict(actual, "invalid", id), do: assert(actual == {:error, :invalid}, id)
  defp un64(value), do: Base.url_decode64!(value, padding: false)
end
