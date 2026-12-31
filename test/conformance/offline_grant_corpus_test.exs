defmodule BoundedAuthorityProtocol.OfflineGrantCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{OfflineGrant, V1, V2, V3}
  @root "priv/conformance/application-profiles/offline-grant"
  @index "112ad16803caed765fb6fc23b357c4af62bc75b35057e84090fce82cc315a057"
  test "existing corpus indexes stay frozen" do
    for {path, digest} <- :json.decode(File.read!("test_support/frozen_corpus_indexes.json")) do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(path)), case: :lower) == digest
    end
  end

  test "independent bytes, signatures and every indexed verdict" do
    index = File.read!(Path.join(@root, "index.json"))
    assert Base.encode16(:crypto.hash(:sha256, index), case: :lower) == @index

    for %{"path" => path, "sha256" => digest} <- :json.decode(index)["files"] do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@root, path))),
               case: :lower
             ) == digest
    end

    profile = :json.decode(File.read!(Path.join(@root, "profile.json")))

    trusted = %V1.TrustedIssuer{
      key_id: "root",
      public_key: Base.url_decode64!(profile["root_public_key"], padding: false)
    }

    expected = %V1.ExpectedGrant{
      issuer: "issuer",
      audience: "endpoint",
      evaluation_time: 150,
      clock_skew: 0,
      bounds: %{}
    }

    for row <- :json.decode(File.read!(Path.join(@root, "cases.json"))) do
      assert match?({:ok, _}, OfflineGrant.decode_grant(row["compact"], %{})) == row["decode"],
             row["id"]

      assert match?({:ok, _}, OfflineGrant.verify_grant(row["compact"], trusted, expected)) ==
               row["verify"],
             row["id"]

      if row["decode"] do
        for module <- [V1, V2, V3],
            do: assert({:error, :invalid} == module.decode_grant(row["compact"], %{}))
      end
    end

    valid = hd(:json.decode(File.read!(Path.join(@root, "cases.json"))))["compact"]
    {:ok, decoded} = OfflineGrant.decode_grant(valid, %{})

    producer =
      struct!(
        OfflineGrant.Grant,
        Map.from_struct(decoded.grant)
        |> Map.drop([:version, :verification])
        |> Map.put(:limits, decoded.limits)
      )

    {:ok, input} = OfflineGrant.grant_signing_input(producer, %{})

    assert Base.url_decode64!(input.protected_segment, padding: false) ==
             profile["canonical_header"]

    assert Base.url_decode64!(input.payload_segment, padding: false) ==
             profile["canonical_payload"]

    context = %V1.ExpectedRequest{
      trusted_issuer: trusted,
      issuer: "issuer",
      audience: "endpoint",
      method: "POST",
      target_uri: "https://endpoint.example/accept",
      invocation_id: "00112233-4455-4677-8899-aabbccddeeff",
      operation: "accept",
      cast_arguments: {:object, []},
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: :not_required,
      bounds: %{}
    }

    assert {:ok, _} =
             OfflineGrant.check_envelope(
               %V1.Credentials{grant: valid, proof: profile["proof"]},
               context
             )
  end
end
