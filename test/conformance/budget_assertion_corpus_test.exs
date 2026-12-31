defmodule BoundedAuthorityProtocol.BudgetAssertionCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{BudgetAssertion, V1}
  @folder "priv/conformance/attestation-profiles/budget-assertion"
  @index "e8d1e8edacfee2ec98b21d842a41392ffa32dee7fa81eac29f45a92c35bd6640"
  test "independent assertions bind root grants and preserve every profile verdict" do
    index = File.read!(Path.join(@folder, "index.json"))
    assert Base.encode16(:crypto.hash(:sha256, index), case: :lower) == @index

    for entry <- :json.decode(index)["files"] do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@folder, entry["path"]))),
               case: :lower
             ) == entry["sha256"]
    end

    profile = :json.decode(File.read!(Path.join(@folder, "profile.json")))

    for row <- :json.decode(File.read!(Path.join(@folder, "cases.json"))) do
      values = Map.merge(profile["expected"], row["expected_overrides"])

      roots =
        Enum.map(row["root_keys"], fn key ->
          %V1.HistoricalPublicKey{
            key_id: key["key_id"],
            public_key: Base.url_decode64!(key["public_key"], padding: false),
            valid_from: key["valid_from"],
            valid_before:
              if(key["valid_before"] == "unbounded", do: :unbounded, else: key["valid_before"])
          }
        end)

      expected = %BudgetAssertion.Expected{
        root_keys: roots,
        issuer: values["issuer"],
        audience: values["audience"],
        min_seq: values["min_seq"],
        now: values["now"],
        bounds: %{}
      }

      decoded = BudgetAssertion.decode(row["compact"], %{})
      assert match?({:ok, _}, decoded) == row["decode"], row["id"]
      result = BudgetAssertion.verify(row["compact"], row["grant"], expected)
      assert match?({:ok, _}, result) == row["verify"], row["id"]

      if row["verify"] do
        {:ok, facts} = result
        {:ok, value} = decoded
        remaining = value.cap - value.spent
        assert {:ok, 0} = BudgetAssertion.headroom(row["compact"], facts, remaining)

        assert {:error, :exceeded} =
                 BudgetAssertion.headroom(row["compact"], facts, remaining + 1)

        assert Enum.sort(Map.keys(Map.from_struct(facts))) ==
                 Enum.sort(
                   ~w(version key_id key_fingerprint jti iss aud grant_digest seq window_start window_end iat digest verification trust)a
                 )

        assert inspect(facts) == "#BoundedAuthorityProtocol.BudgetAssertion.Facts<redacted>"
      end

      assert {:error, :invalid} =
               BoundedAuthorityProtocol.BudgetWindow.V1.decode_attestation(row["compact"], %{})

      if row["id"] == "valid" do
        {:ok, decoded} = decoded

        assertion =
          struct!(
            BudgetAssertion.Assertion,
            Map.from_struct(decoded) |> Map.delete(:verification)
          )

        {:ok, input} = BudgetAssertion.signing_input(assertion, %{})

        assert Base.url_decode64!(input.protected_segment, padding: false) ==
                 profile["canonical_header"]

        assert Base.url_decode64!(input.payload_segment, padding: false) ==
                 profile["canonical_payload"]
      end
    end
  end
end
