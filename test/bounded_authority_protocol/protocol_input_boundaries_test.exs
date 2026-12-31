defmodule BoundedAuthorityProtocol.ProtocolInputBoundariesTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord, as: Record

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected,
    as: RecordExpected

  alias BoundedAuthorityProtocol.{BudgetAssertion, Delegation, OfflineGrant}

  alias BoundedAuthorityProtocol.V1.{
    Bounds,
    CompactJws,
    ConsumptionChain,
    ConsumptionEntry,
    Credentials,
    HistoricalPublicKey,
    Jcs,
    Json,
    Jwk,
    SigningInput
  }

  alias BoundedAuthorityProtocol.V2.Runtime

  @folder "priv/conformance/application-profiles/delegated-grant"

  defp fixture do
    profile = :json.decode(File.read!(Path.join(@folder, "profile.json")))
    row = Enum.find(:json.decode(File.read!(Path.join(@folder, "cases.json"))), & &1["verify"])

    root = %HistoricalPublicKey{
      key_id: "root",
      public_key: Base.url_decode64!(profile["root_public_key"], padding: false),
      valid_from: 0,
      valid_before: :unbounded
    }

    shape = Delegation.Expected.__struct__()

    expected =
      struct!(
        shape,
        attrs(Delegation.Expected, profile["expected"])
        |> Map.merge(%{root_keys: [root], bounds: %{}})
      )

    chain = %Delegation.Chain{
      grants: row["grants"],
      withdrawal_assertion: row["withdrawal_assertion"],
      withdrawal_content: Base.url_decode64!(row["withdrawal_content"], padding: false)
    }

    {chain, expected, root}
  end

  test "unknown caller shapes fail closed on every added entry point" do
    assert {:error, :invalid} = OfflineGrant.grant_signing_input(nil, %{})
    assert {:error, :invalid} = OfflineGrant.assemble_compact(nil, <<>>)
    assert {:error, :invalid} = OfflineGrant.decode_limits(nil, 0, 1, %{})
    assert {:error, :invalid} = OfflineGrant.encode_limits(nil, 0, 1, %{})
    assert {:error, :invalid} = OfflineGrant.verify_grant(nil, nil, nil)
    assert {:error, :invalid} = OfflineGrant.check_envelope(nil, nil)
    assert {:error, :invalid} = Runtime.check_delegated_envelope(nil, nil)
    assert {:error, :invalid} = Delegation.grant_signing_input(nil, %{})
    assert {:error, :invalid} = Delegation.assemble_compact(nil, <<>>)
    assert {:error, :invalid} = Delegation.check_chain(nil, nil)
    assert {:error, :invalid} = Delegation.check_envelope(nil, nil, nil, nil)
    assert {:error, :invalid} = BudgetAssertion.signing_input(nil, %{})
    assert {:error, :invalid} = BudgetAssertion.assemble_compact(nil, <<>>)
    assert {:error, :invalid} = BudgetAssertion.decode(nil, %{})
    assert {:error, :invalid} = BudgetAssertion.verify(nil, nil, nil)
    assert {:error, :invalid} = BudgetAssertion.verify_link(nil, nil)
    assert {:error, :invalid} = Record.encode(nil, %{})
    assert {:error, :invalid} = Record.decode(nil, %{})
    assert {:error, :invalid} = Record.check(nil, nil, nil)
    assert {:error, :invalid} = BoundedAuthorityProtocol.V1.count_offline_entries(nil, nil, nil)
  end

  test "offline limit helpers reject malformed tagged values and host containers" do
    limits =
      struct!(OfflineGrant.Limits,
        count: 1,
        value: 2,
        currency: "USD",
        freshness: 10,
        window_end: 150
      )

    assert {:ok, object} = OfflineGrant.encode_limits(limits, 100, 200, Bounds.maximum())

    for malformed <- [
          {:object, :bad},
          {:object, [1, 2, 3, 4, 5]},
          {:object, [{"cnt", {:integer, 1}} | :bad]}
        ] do
      assert {:error, :invalid} =
               OfflineGrant.decode_limits(malformed, 100, 200, Bounds.maximum())
    end

    {:object, members} = object

    malformed =
      {:object, List.keyreplace(members, "win", 0, {"win", {:integer, "not-an-integer"}})}

    assert {:error, :invalid} = OfflineGrant.decode_limits(malformed, 100, 200, Bounds.maximum())
  end

  test "malformed host lists and missing trust keys cannot yield chain facts" do
    {chain, expected, root} = fixture()
    assert {:ok, _} = Delegation.check_chain(chain, expected)

    assert {:error, :invalid} =
             Delegation.withdrawal_content(<<1::256>>, [<<2::256>> | :bad], %{})

    assert {:error, :invalid} =
             Delegation.check_chain(%{chain | grants: [hd(chain.grants) | :bad]}, expected)

    assert {:error, :invalid} =
             Delegation.check_chain(%{chain | withdrawal_content: nil}, expected)

    assert {:error, :invalid} =
             Delegation.check_chain(chain, %{
               expected
               | root_keys: [%{root | key_id: "unavailable"}]
             })
  end

  test "a delegated signing input retains offline ceilings from exact decoded bytes" do
    row =
      Enum.find(
        :json.decode(File.read!(Path.join(@folder, "cases.json"))),
        &(&1["id"] == "offline-depth-one")
      )

    compact = List.last(row["grants"])
    assert {:ok, decoded} = Delegation.decode_grant(compact, %{})
    assert decoded.limits

    chain = %Delegation.Chain{
      grants: row["grants"],
      withdrawal_assertion: row["withdrawal_assertion"],
      withdrawal_content: Base.url_decode64!(row["withdrawal_content"], padding: false)
    }

    grant =
      struct!(
        Delegation.Grant,
        Map.take(
          Map.from_struct(decoded.grant),
          ~w(issuer grant_id audiences issued_at not_before expires_at holder_thumbprint operations)a
        )
        |> Map.merge(%{
          parent_compact: hd(chain.grants),
          signer_public_key: decoded.signer_public_key,
          depth: decoded.depth,
          offline: decoded.limits
        })
      )

    assert {:ok, input} = Delegation.grant_signing_input(grant, %{})

    assert {:ok, {:object, members}} =
             Json.decode(Base.url_decode64!(input.payload_segment, padding: false), %{})

    assert List.keymember?(members, "ba_offline", 0)
    [header, payload, signature] = String.split(compact, ".")
    assert input.message == header <> "." <> payload

    assert {:ok, ^compact} =
             Delegation.assemble_compact(input, Base.url_decode64!(signature, padding: false))
  end

  test "budget evidence for one edge cannot be reused for a self-parent edge" do
    {_, _, root} = fixture()
    row = hd(:json.decode(File.read!(Path.join(@folder, "budget-links.json"))))

    link =
      struct!(
        BudgetAssertion.Link,
        attrs(
          BudgetAssertion.Link,
          Map.take(row, ~w(parent_assertion parent_grant child_assertion child_grant))
        )
      )

    expected =
      struct!(BudgetAssertion.ExpectedLink,
        root_keys: [root],
        issuer: "issuer",
        audience: "A",
        parent_min_seq: 3,
        child_min_seq: 3,
        now: 200,
        bounds: %{}
      )

    assert {:ok, _} = BudgetAssertion.verify_link(link, expected)

    assert {:error, :invalid} =
             BudgetAssertion.verify_link(%{link | parent_grant: link.child_grant}, expected)

    assert {:error, :invalid} = BudgetAssertion.verify_link(%{link | parent_grant: nil}, expected)
  end

  test "record grammar rejects control bytes and malformed UUID hex and host credentials" do
    row =
      hd(
        :json.decode(
          File.read!("priv/conformance/application-profiles/consumption-record/cases.json")
        )
      )

    record =
      struct!(
        Record,
        attrs(Record, row["record"])
      )

    assert {:ok, bytes} = Record.encode(record, %{})
    assert {:error, :invalid} = Record.encode(%{record | operation: "\n"}, %{})

    assert {:error, :invalid} =
             Record.encode(%{record | invocation_id: "g0000000-0000-4000-8000-000000000000"}, %{})

    expected = struct(RecordExpected, record: record, bounds: %{})
    assert {:error, :invalid} = Record.check(%{__struct__: Credentials}, bytes, expected)
  end

  test "row parsing preserves the ordinary result and refuses unknown modes and key sets" do
    entry = %ConsumptionEntry{
      chain_id: "chain",
      sequence: 1,
      previous_hash: <<0::256>>,
      commitment: <<1::256>>
    }

    assert {:ok, encoded} = BoundedAuthorityProtocol.V1.encode_consumption_entry(entry, %{})
    assert {:ok, ^entry, ^encoded} = ConsumptionChain.parse_row(encoded.bytes, Bounds.maximum())

    assert {:error, :invalid} =
             ConsumptionChain.parse_row(encoded.bytes, Bounds.maximum(), :unknown)

    assert {:ok, {:object, members}} = Json.decode(encoded.bytes, %{})
    assert {:ok, bad} = Jcs.encode({:object, [{"other", {:boolean, true}} | members]}, %{})
    assert {:error, :invalid} = ConsumptionChain.parse_row(bad, Bounds.maximum(), :offline)
  end

  test "signed producer inputs cannot cross sibling header identities" do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, jwk} = Jwk.encode_public(public, %{})
    {:ok, jwk_value} = Json.decode(jwk, %{})

    for {kind, key} <- [
          {:offline_grant, {"kid", {:string, "root"}}},
          {:budget_assertion, {"kid", {:string, "root"}}},
          {:delegated_grant, {"jwk", jwk_value}}
        ] do
      {:ok, header} =
        Jcs.encode(
          {:object, [{"alg", {:string, "EdDSA"}}, key, {"typ", {:string, "ba+cap"}}]},
          %{}
        )

      protected = Base.url_encode64(header, padding: false)
      payload = Base.url_encode64("{}", padding: false)
      message = protected <> "." <> payload

      input = %SigningInput{
        kind: kind,
        protected_segment: protected,
        payload_segment: payload,
        message: message
      }

      signature = :crypto.sign(:eddsa, :none, message, [private, :ed25519])
      assert {:error, :invalid} = CompactJws.assemble(input, signature, %{})
    end
  end

  test "all new diagnostic and producer structs redact every supplied value" do
    modules = [
      Record,
      RecordExpected,
      BudgetAssertion.Assertion,
      BudgetAssertion.Decoded,
      BudgetAssertion.Expected,
      BudgetAssertion.ExpectedLink,
      BudgetAssertion.Link,
      Delegation.Chain,
      Delegation.ChainFacts,
      Delegation.DecodedGrant,
      Delegation.EnvelopeFacts,
      Delegation.Expected,
      Delegation.ExpectedLeaf,
      Delegation.Grant,
      OfflineGrant.DecodedGrant,
      OfflineGrant.EnvelopeFacts,
      OfflineGrant.Facts,
      OfflineGrant.Grant,
      OfflineGrant.Limits
    ]

    for module <- modules do
      values =
        Map.new(Map.keys(module.__struct__()) -- [:__struct__], &{&1, "never-display-this-value"})

      value = struct(module, values)

      assert inspect(value) ==
               "#" <> String.trim_leading(Atom.to_string(module), "Elixir.") <> "<redacted>"
    end
  end

  defp attrs(module, values) do
    keys = Map.new(Map.keys(module.__struct__()), &{Atom.to_string(&1), &1})
    Map.new(values, fn {key, value} -> {Map.fetch!(keys, key), value} end)
  end
end
