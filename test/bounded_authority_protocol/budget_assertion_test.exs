defmodule BoundedAuthorityProtocol.BudgetAssertionTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{BudgetAssertion, V1, V2}
  alias BoundedAuthorityProtocol.V1.{Jcs, Json, Jwk}

  test "delegated links cannot restore headroom already spent by their parent" do
    corpus = "test_support/budget_link_edges.json" |> File.read!() |> JSON.decode!()

    expected = %BudgetAssertion.ExpectedLink{
      root_keys: [
        %V1.HistoricalPublicKey{
          key_id: "root",
          public_key: Base.url_decode64!(corpus["root_public_key"], padding: false),
          valid_from: 0,
          valid_before: :unbounded
        }
      ],
      issuer: "issuer",
      audience: "A",
      parent_min_seq: 3,
      child_min_seq: 3,
      now: 200,
      bounds: %{}
    }

    for row <- corpus["cases"] do
      link =
        struct!(
          BudgetAssertion.Link,
          Map.new(
            ~w(parent_assertion parent_grant child_assertion child_grant)a,
            &{&1, row[Atom.to_string(&1)]}
          )
        )

      assert match?({:ok, _}, BudgetAssertion.verify_link(link, expected)) == row["verify"],
             row["id"]
    end
  end

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {holder, _holder_private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder, %{})

    grant = %V2.Grant{
      key_id: "root",
      issuer: "issuer",
      grant_id: "grant",
      audiences: ["A", "B"],
      issued_at: 100,
      not_before: 100,
      expires_at: 300,
      holder_thumbprint: thumbprint,
      operations: [%V2.Operation{name: "accept", selectors: [:all]}]
    }

    {:ok, input} = V2.grant_signing_input(grant, %{})

    {:ok, compact} =
      V2.assemble_compact(input, :crypto.sign(:eddsa, :none, input.message, [private, :ed25519]))

    assertion =
      struct!(BudgetAssertion.Assertion,
        key_id: "root",
        jti: "budget",
        iss: "issuer",
        aud: "A",
        grant_digest: :crypto.hash(:sha256, compact),
        currency: "USD",
        cap: 5000,
        spent: 200,
        seq: 3,
        window_start: 120,
        window_end: 250,
        iat: 130
      )

    expected =
      struct!(BudgetAssertion.Expected,
        root_keys: [
          %V1.HistoricalPublicKey{
            key_id: "root",
            public_key: public,
            valid_from: 0,
            valid_before: :unbounded
          }
        ],
        issuer: "issuer",
        audience: "A",
        min_seq: 3,
        now: 150,
        bounds: %{}
      )

    %{private: private, grant: compact, assertion: assertion, expected: expected}
  end

  defp sign(assertion, private) do
    {:ok, input} = BudgetAssertion.signing_input(assertion, %{})

    {:ok, compact} =
      BudgetAssertion.assemble_compact(
        input,
        :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])
      )

    compact
  end

  test "root signature, grant digest, audience, floor and window all bind", c do
    compact = sign(c.assertion, c.private)
    assert {:ok, facts} = BudgetAssertion.verify(compact, c.grant, c.expected)
    assert facts.verification == :signature_and_window
    assert facts.trust == :not_evaluated
    refute Map.has_key?(facts, :cap)
    refute Map.has_key?(facts, :spent)
    refute Map.has_key?(facts, :currency)
    assert {:ok, _} = BudgetAssertion.verify(compact, c.grant, %{c.expected | now: 120})

    for expected <- [
          %{c.expected | now: 119},
          %{c.expected | now: 250},
          %{c.expected | min_seq: 4},
          %{c.expected | audience: "B"},
          %{c.expected | issuer: "other"},
          %{c.expected | root_keys: []}
        ] do
      assert {:error, :invalid} = BudgetAssertion.verify(compact, c.grant, expected)
    end

    assert {:ok, _} =
             BudgetAssertion.verify(
               sign(%{c.assertion | window_end: 300}, c.private),
               c.grant,
               c.expected
             )

    assert {:error, :invalid} =
             BudgetAssertion.verify(
               sign(%{c.assertion | window_end: 301}, c.private),
               c.grant,
               c.expected
             )

    [root] = c.expected.root_keys
    overfull = [root | Enum.map(1..16, &%{root | key_id: "root-" <> Integer.to_string(&1)})]

    assert {:error, :invalid} =
             BudgetAssertion.verify(compact, c.grant, %{c.expected | root_keys: overfull})

    newer = sign(%{c.assertion | aud: "B", seq: 4}, c.private)
    assert {:ok, floor} = BudgetAssertion.verify(newer, c.grant, %{c.expected | audience: "B"})

    assert {:error, :invalid} =
             BudgetAssertion.verify(compact, c.grant, %{c.expected | min_seq: floor.seq})

    [header, payload, signature] = String.split(compact, ".")

    changed =
      Base.url_decode64!(payload, padding: false)
      |> String.replace(~s("spent":200), ~s("spent":201))

    assert {:error, :invalid} =
             BudgetAssertion.verify(
               header <> "." <> Base.url_encode64(changed, padding: false) <> "." <> signature,
               c.grant,
               c.expected
             )
  end

  test "headroom is exact, integer-only and bound to verified compact bytes", c do
    compact = sign(c.assertion, c.private)
    {:ok, facts} = BudgetAssertion.verify(compact, c.grant, c.expected)
    assert {:ok, 0} = BudgetAssertion.headroom(compact, facts, 4800)
    assert {:ok, 4800} = BudgetAssertion.headroom(compact, facts, 0)

    for amount <- [-1, 4801, 1.0, nil],
        do: assert({:error, :exceeded} == BudgetAssertion.headroom(compact, facts, amount))

    assert {:error, :exceeded} = BudgetAssertion.headroom(compact <> "x", facts, 1)
    assert {:error, :exceeded} = BudgetAssertion.headroom(compact, Map.put(facts, :cap, 5000), 1)
    other = sign(%{c.assertion | jti: "other-budget"}, c.private)
    assert {:error, :exceeded} = BudgetAssertion.headroom(other, facts, 1)
    {:ok, untrusted} = BudgetAssertion.decode(compact, %{})
    assert {:error, :exceeded} = BudgetAssertion.headroom(compact, untrusted, 0)
    edge = sign(%{c.assertion | cap: 9_007_199_254_740_991, spent: 0}, c.private)
    {:ok, edge_facts} = BudgetAssertion.verify(edge, c.grant, c.expected)
    assert {:ok, 0} = BudgetAssertion.headroom(edge, edge_facts, 9_007_199_254_740_991)
  end

  test "every claim is closed and mandatory and value bounds fail closed", c do
    compact = sign(c.assertion, c.private)
    [header, payload, _] = String.split(compact, ".")
    {:ok, {:object, members}} = Json.decode(Base.url_decode64!(payload, padding: false), %{})

    for {field, _} <- members, replacement <- [:missing, :wrong] do
      changed =
        if replacement == :missing,
          do: List.keydelete(members, field, 0),
          else: List.keyreplace(members, field, 0, {field, :null})

      {:ok, bytes} = Jcs.encode({:object, changed}, %{})
      message = header <> "." <> Base.url_encode64(bytes, padding: false)

      wire =
        message <>
          "." <>
          Base.url_encode64(:crypto.sign(:eddsa, :none, message, [c.private, :ed25519]),
            padding: false
          )

      assert {:error, :invalid} = BudgetAssertion.decode(wire, %{})
    end

    for {key, values} <- [
          cap: [-1, 9_007_199_254_740_992, 1.0],
          spent: [-1, 5001],
          seq: [0, -1],
          currency: ["usd", "US", "USDD"],
          window_start: [250],
          iat: [250]
        ] do
      for value <- values,
          do:
            assert(
              {:error, :invalid} ==
                BudgetAssertion.signing_input(Map.put(c.assertion, key, value), %{})
            )
    end

    for {path, digest} <- :json.decode(File.read!("test_support/frozen_corpus_indexes.json")) do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(path)), case: :lower) == digest
    end
  end

  test "producers honor every tightened byte bound before returning signing bytes", c do
    for key <- [
          :compact_bytes,
          :anchor_bytes,
          :json_bytes,
          :decoded_segment_bytes,
          :encoded_segment_bytes
        ] do
      assert {:error, :invalid} = BudgetAssertion.signing_input(c.assertion, %{key => 1}),
             Atom.to_string(key)
    end
  end
end
