defmodule BoundedAuthorityProtocol.DelegatedGrantCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{Delegation, V1, V2, V3}
  @folder "priv/conformance/application-profiles/delegated-grant"
  test "independent chains enforce attenuation, withdrawal and leaf holder proofs" do
    index = File.read!(Path.join(@folder, "index.json"))

    assert Base.encode16(:crypto.hash(:sha256, index), case: :lower) ==
             "6c2d53a00840f362aea7b574ddeb3030b0c52aa8d3b735b7c5e4eb1a719dd7cf"

    for entry <- :json.decode(index)["files"] do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@folder, entry["path"]))),
               case: :lower
             ) == entry["sha256"]
    end

    p = :json.decode(File.read!(Path.join(@folder, "profile.json")))

    roots = [
      %V1.HistoricalPublicKey{
        key_id: "root",
        public_key: Base.url_decode64!(p["root_public_key"], padding: false),
        valid_from: 0,
        valid_before: :unbounded
      }
    ]

    for c <- :json.decode(File.read!(Path.join(@folder, "cases.json"))) do
      values = Map.merge(p["expected"], c["expected_overrides"])

      expected =
        struct!(
          Delegation.Expected,
          attrs(Delegation.Expected, values)
          |> Map.merge(%{root_keys: roots, bounds: %{}})
        )

      chain = %Delegation.Chain{
        grants: c["grants"],
        withdrawal_assertion: c["withdrawal_assertion"],
        withdrawal_content: Base.url_decode64!(c["withdrawal_content"], padding: false)
      }

      assert match?({:ok, _}, Delegation.check_chain(chain, expected)) == c["verify"], c["id"]

      if c["verify"] do
        assert {:error, :invalid} =
                 Delegation.check_chain(chain, %{
                   expected
                   | root_keys: Enum.map(roots, &%{&1 | valid_from: 101})
                 })

        leaf = %Delegation.ExpectedLeaf{
          method: "POST",
          target_uri: "https://endpoint.example/accept",
          invocation_id: "123e4567-e89b-42d3-a456-426614174000",
          operation: "accept",
          cast_arguments: {:object, [{"amount", {:integer, 10}}]},
          proof_max_age: 60,
          nonce: :not_required
        }

        assert {:ok, facts} = Delegation.check_envelope(chain, c["proof"], expected, leaf),
               c["id"]

        assert facts.chain.authorization == :not_evaluated
        assert facts.envelope.authorization == :not_evaluated
      end
    end
  end

  test "root signed budget assertions attenuate one verified link" do
    p = :json.decode(File.read!(Path.join(@folder, "profile.json")))

    roots = [
      %V1.HistoricalPublicKey{
        key_id: "root",
        public_key: Base.url_decode64!(p["root_public_key"], padding: false),
        valid_from: 0,
        valid_before: :unbounded
      }
    ]

    for c <- :json.decode(File.read!(Path.join(@folder, "budget-links.json"))) do
      expected =
        struct!(
          BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink,
          Map.merge(
            %{
              root_keys: roots,
              issuer: "issuer",
              audience: "A",
              parent_min_seq: 3,
              child_min_seq: 3,
              now: 200,
              bounds: %{}
            },
            attrs(BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink, c["expected_overrides"])
          )
        )

      link =
        struct!(
          BoundedAuthorityProtocol.BudgetAssertion.Link,
          attrs(
            BoundedAuthorityProtocol.BudgetAssertion.Link,
            Map.take(c, ~w(parent_assertion parent_grant child_assertion child_grant))
          )
        )

      assert match?(
               {:ok, _},
               BoundedAuthorityProtocol.BudgetAssertion.verify_link(link, expected)
             ) == c["verify"],
             c["id"]
    end
  end

  test "closed canonical producer bytes preserve strict ordinary routes" do
    for c <- :json.decode(File.read!(Path.join(@folder, "decode.json"))) do
      result = Delegation.decode_grant(c["compact"], %{})
      assert match?({:ok, _}, result) == c["decode"], c["id"]
      assert {:error, :invalid} = V1.decode_grant(c["compact"], %{})
      assert {:error, :invalid} = V2.decode_grant(c["compact"], %{})
      assert {:error, :invalid} = V3.decode_grant(c["compact"], %{})

      if c["id"] == "valid" do
        {:ok, decoded} = result
        first = hd(:json.decode(File.read!(Path.join(@folder, "cases.json"))))

        grant =
          struct!(
            Delegation.Grant,
            Map.take(
              Map.from_struct(decoded.grant),
              ~w(issuer grant_id audiences issued_at not_before expires_at holder_thumbprint operations)a
            )
            |> Map.merge(%{
              parent_compact: hd(first["grants"]),
              signer_public_key: decoded.signer_public_key,
              depth: decoded.depth,
              offline: decoded.limits
            })
          )

        assert {:ok, input} = Delegation.grant_signing_input(grant, %{})
        [h, p, s] = String.split(c["compact"], ".")
        assert input.message == h <> "." <> p

        assert {:ok, wire} =
                 Delegation.assemble_compact(input, Base.url_decode64!(s, padding: false))

        assert wire == c["compact"]
      end
    end
  end

  defp attrs(module, values) do
    keys = Map.new(Map.keys(module.__struct__()), &{Atom.to_string(&1), &1})
    Map.new(values, fn {key, value} -> {Map.fetch!(keys, key), value} end)
  end
end
