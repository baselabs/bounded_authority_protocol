Code.require_file("../../test_support/delegation_fixture.ex", __DIR__)

defmodule BoundedAuthorityProtocol.DelegationTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.Delegation
  alias BoundedAuthorityProtocol.DelegationFixture, as: F

  test "a noncanonical root selector cannot change its numeric tag in a child" do
    world = F.world(offline: false)
    {ordinary, _} = F.child(world)
    assert {:ok, _} = Delegation.check_chain(F.chain(world, ordinary), world.expected)

    root =
      F.resign(world.root, world.root_key, &String.replace(&1, ~s("value":0), ~s("value":0.0)))

    world = %{world | root: root}
    {child, _} = F.child(world)
    assert {:error, :invalid} = Delegation.check_chain(F.chain(world, child), world.expected)
  end

  test "equivalent selector object member order preserves a valid delegation" do
    world = F.world(offline: false)

    root =
      F.resign(world.root, world.root_key, fn bytes ->
        reordered =
          String.replace(
            bytes,
            ~s({"kind":"gte","path":["amount"],"value":0}),
            ~s({"value":0,"path":["amount"],"kind":"gte"})
          )

        assert reordered != bytes
        reordered
      end)

    world = %{world | root: root}
    {child, _} = F.child(world)
    assert {:ok, _} = Delegation.check_chain(F.chain(world, child), world.expected)
  end

  test "root signature encodings cannot change the root counting digest" do
    world = F.world()
    [header, payload, signature] = String.split(world.root, ".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    {position, 1} = :binary.match(alphabet, String.last(signature))
    trailing = String.slice(signature, 0, 85) <> String.at(alphabet, Bitwise.bor(position, 1))

    <<r::binary-size(32), scalar::little-unsigned-integer-size(256)>> =
      Base.url_decode64!(signature, padding: false)

    order = 2 ** 252 + 27_742_317_777_372_353_535_851_937_790_883_648_493

    noncanonical =
      Base.url_encode64(r <> <<scalar + order::little-unsigned-integer-size(256)>>,
        padding: false
      )

    for altered <- [trailing, noncanonical] do
      assert altered != signature
      changed = %{world | root: header <> "." <> payload <> "." <> altered}
      {child, _} = F.child(changed)
      # Even an issuer-signed withdrawal list for the altered exact digest
      # cannot repair the invalid root signature.
      assert {:error, :invalid} =
               Delegation.check_chain(F.chain(changed, child), changed.expected)
    end
  end

  test "malformed offline terms and audience containers return closed producer errors" do
    world = F.world()
    {grant, _} = F.child_input(world)

    for offline <- [
          %{world.limits | value: "x"},
          %{world.limits | count: 1.5},
          %{world.limits | value: nil},
          %{count: 1},
          %{world.limits | count: -1}
        ] do
      assert {:error, :invalid} = Delegation.grant_signing_input(%{grant | offline: offline}, %{})
    end

    for audiences <- [nil, ["A" | "B"], [1]] do
      assert {:error, :invalid} =
               Delegation.grant_signing_input(%{grant | audiences: audiences}, %{})
    end
  end

  test "delegated exposure is refused before any signing input is returned" do
    world = F.world()
    {grant, _} = F.child_input(world)
    limits = %{world.limits | count: 9_007_199_254_740_991, value: 9_007_199_254_740_991}
    assert {:error, :invalid} = Delegation.grant_signing_input(%{grant | offline: limits}, %{})
  end

  test "delegated final signing bytes honor each segment and compact ceiling" do
    alias BoundedAuthorityProtocol.V1.Bounds
    world = F.world()
    {grant, _} = F.child_input(world)
    assert {:ok, input} = Delegation.grant_signing_input(grant, %{})
    payload = Base.url_decode64!(input.payload_segment, padding: false)

    for {name, limit} <- [
          compact_bytes: byte_size(input.message) + 86,
          encoded_segment_bytes: byte_size(input.payload_segment) - 1,
          decoded_segment_bytes: byte_size(payload) - 1
        ] do
      assert {:ok, _} = Bounds.coerce(%{name => limit})

      assert {:error, :invalid} = Delegation.grant_signing_input(grant, %{name => limit}),
             Atom.to_string(name)
    end
  end

  test "leaf issuer audience and ordinary times bind independently" do
    online = F.world(offline: false)

    for changes <- [
          %{issuer: "other"},
          %{audiences: ["B"]},
          %{not_before: 210},
          %{expires_at: 190}
        ] do
      {child, _} = F.child(online, changes: changes)
      assert {:error, :invalid} = Delegation.check_chain(F.chain(online, child), online.expected)
    end
  end

  test "withdrawal issuer is the expected issuer rather than its signed claim" do
    world = F.world()
    {child, _} = F.child(world)

    assert {:error, :invalid} =
             Delegation.check_chain(F.chain(world, child, %{iss: "other"}), world.expected)
  end

  test "withdrawal freshness takes both root and leaf limits including an online leaf" do
    world = F.world()
    {child, _} = F.child(world, changes: %{offline: %{world.limits | freshness: 10}})

    assert {:error, :invalid} =
             Delegation.check_chain(F.chain(world, child, %{iat: 180, nbf: 180}), world.expected)

    root =
      F.resign(world.root, world.root_key, &String.replace(&1, ~s("fresh":60), ~s("fresh":10)))

    world = %{world | root: root, limits: %{world.limits | freshness: 10}}
    {online_leaf, _} = F.child(world, changes: %{offline: nil})

    assert {:error, :invalid} =
             Delegation.check_chain(
               F.chain(world, online_leaf, %{iat: 180, nbf: 180}),
               world.expected
             )
  end

  test "offline siblings share every path counter and a narrowed leaf keeps its own ceiling" do
    world = F.world()

    facts =
      for n <- 1..4 do
        {child, _} =
          F.child(world,
            id: "child-#{n}",
            changes: %{offline: %{world.limits | count: 1, value: 100}}
          )

        assert {:ok, facts} = Delegation.check_chain(F.chain(world, child), world.expected)

        assert facts.offline_path == [
                 %{digest: facts.root_digest, count: 3, value: 5000},
                 %{digest: facts.leaf_digest, count: 1, value: 100}
               ]

        facts
      end

    [first | _] = facts
    assert {:ok, once} = consume(first.offline_path, first.matched_audience, 100, %{})
    assert {:error, :exhausted} = consume(first.offline_path, first.matched_audience, 100, once)
    assert {:error, :exhausted} = consume(first.offline_path, first.matched_audience, 101, %{})

    {results, counters} =
      Enum.map_reduce(facts, %{}, fn f, counters ->
        case consume(f.offline_path, f.matched_audience, 100, counters) do
          {:ok, updated} -> {:accepted, updated}
          {:error, :exhausted} -> {:refused, counters}
        end
      end)

    assert results == [:accepted, :accepted, :accepted, :refused]
    assert counters[{first.root_digest, "A"}] == 3
  end

  test "a middle count of one bounds four otherwise valid leaves" do
    world = F.world()

    {middle, middle_holder} =
      F.child(world,
        id: "middle",
        changes: %{depth: 1, offline: %{world.limits | count: 1, value: 100}}
      )

    leaves =
      for n <- 1..4 do
        {leaf, _} =
          F.child(%{world | root: middle, holder: middle_holder},
            id: "leaf-#{n}",
            changes: %{
              offline: %{world.limits | count: 1, value: 100},
              issued_at: 115,
              not_before: 115,
              expires_at: 270
            }
          )

        chain = %{F.chain(world, middle) | grants: [world.root, middle, leaf]}
        assert {:ok, facts} = Delegation.check_chain(chain, world.expected)

        assert Enum.map(facts.offline_path, & &1.digest) ==
                 Enum.map(chain.grants, &:crypto.hash(:sha256, &1))

        assert Enum.map(facts.offline_path, & &1.count) == [3, 1, 1]
        facts
      end

    {results, _} =
      Enum.map_reduce(leaves, %{}, fn facts, counters ->
        case consume(facts.offline_path, "A", 100, counters) do
          {:ok, updated} -> {:accepted, updated}
          {:error, :exhausted} -> {:refused, counters}
        end
      end)

    assert results == [:accepted, :refused, :refused, :refused]
  end

  test "an online leaf under an offline root has no offline path" do
    world = F.world()
    {leaf, _} = F.child(world, changes: %{offline: nil})
    assert {:ok, facts} = Delegation.check_chain(F.chain(world, leaf), world.expected)
    assert facts.offline_path == nil
  end

  test "endpoints sharing an audience share counters while distinct audiences have their own count" do
    world = F.world()
    {leaf, _} = F.child(world, changes: %{audiences: ["A", "B"]})

    facts =
      for audience <- ["A", "B"] do
        assert {:ok, f} =
                 Delegation.check_chain(F.chain(world, leaf, %{aud: audience}), %{
                   world.expected
                   | audience: audience
                 })

        f
      end

    [a, b] = facts

    counters =
      Enum.reduce(1..3, %{}, fn _, counters ->
        assert {:ok, updated} = consume(a.offline_path, a.matched_audience, 100, counters)
        updated
      end)

    # A second endpoint with the same matched audience sees the same exhausted key.
    assert {:error, :exhausted} = consume(a.offline_path, "A", 100, counters)
    assert {:ok, _} = consume(b.offline_path, b.matched_audience, 100, counters)
  end

  test "direct root and delegated spending reserve the same root audience counter" do
    alias BoundedAuthorityProtocol.{OfflineGrant, V1, V2}
    world = F.world()
    {child, _} = F.child(world)
    assert {:ok, delegated} = Delegation.check_chain(F.chain(world, child), world.expected)

    proof = %V2.Proof{
      holder_public_key: elem(world.holder, 0),
      proof_id: "direct-proof",
      method: "POST",
      target_uri: "https://endpoint.example/accept",
      issued_at: 200,
      nonce: nil,
      invocation_id: "00112233-4455-4677-8899-aabbccddeeff",
      operation: "accept",
      grant_compact: world.root,
      cast_arguments: {:object, [{"amount", {:integer, 10}}]}
    }

    assert {:ok, input} = V2.proof_signing_input(proof, %{})

    assert {:ok, compact} =
             V2.assemble_compact(
               input,
               :crypto.sign(:eddsa, :none, input.message, [elem(world.holder, 1), :ed25519])
             )

    expected = %V1.ExpectedRequest{
      trusted_issuer: %V1.TrustedIssuer{key_id: "root", public_key: elem(world.root_key, 0)},
      issuer: "issuer",
      audience: "A",
      method: proof.method,
      target_uri: proof.target_uri,
      invocation_id: proof.invocation_id,
      operation: proof.operation,
      cast_arguments: proof.cast_arguments,
      evaluation_time: 200,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: :not_required,
      bounds: %{}
    }

    assert {:ok, direct} =
             OfflineGrant.check_envelope(
               %V1.Credentials{grant: world.root, proof: compact},
               expected
             )

    assert direct.offline_path == [hd(delegated.offline_path)]
    assert hd(direct.offline_path).digest == delegated.root_digest

    counters =
      Enum.reduce(1..3, %{}, fn _, counters ->
        assert {:ok, updated} = consume(direct.offline_path, "A", 10, counters)
        updated
      end)

    assert {:error, :exhausted} = consume(delegated.offline_path, "A", 10, counters)
    assert {:ok, counters} = consume(delegated.offline_path, "A", 10, %{})

    counters =
      Enum.reduce(1..2, counters, fn _, counters ->
        assert {:ok, updated} = consume(direct.offline_path, "A", 10, counters)
        updated
      end)

    assert {:error, :exhausted} = consume(direct.offline_path, "A", 10, counters)
  end

  test "two links may each verify forty while the host reserves the parent's forty once" do
    alias BoundedAuthorityProtocol.BudgetAssertion, as: B
    world = F.world()
    parent_assertion = F.budget(world, world.root, 100, 60)

    expected = %B.ExpectedLink{
      root_keys: world.expected.root_keys,
      issuer: "issuer",
      audience: "A",
      parent_min_seq: 1,
      child_min_seq: 1,
      now: 200,
      bounds: %{}
    }

    links =
      for n <- 1..2 do
        {child, _} = F.child(world, id: "budget-child-#{n}")
        assert {:ok, _} = Delegation.check_chain(F.chain(world, child), world.expected)

        link = %B.Link{
          parent_assertion: parent_assertion,
          parent_grant: world.root,
          child_assertion: F.budget(world, child, 40, 0),
          child_grant: child
        }

        assert {:ok, facts} = B.verify_link(link, expected)
        assert {:ok, 0} = B.headroom(parent_assertion, facts.parent, 40)
        {link, facts}
      end

    {results, counters} =
      Enum.map_reduce(links, %{}, fn {_link, facts}, counters ->
        key = {facts.parent.grant_digest, facts.parent.aud}
        used = Map.get(counters, key, 0)

        case B.headroom(parent_assertion, facts.parent, used + 40) do
          {:ok, _} -> {:accepted, Map.put(counters, key, used + 40)}
          {:error, :exceeded} -> {:refused, counters}
        end
      end)

    assert results == [:accepted, :refused]
    assert counters[{:crypto.hash(:sha256, world.root), "A"}] == 40
  end

  defp consume(path, audience, value, counters) do
    if Enum.all?(
         path,
         &(Map.get(counters, {&1.digest, audience}, 0) < &1.count and value <= &1.value)
       ) do
      {:ok,
       Enum.reduce(path, counters, fn entry, acc ->
         Map.update(acc, {entry.digest, audience}, 1, &(&1 + 1))
       end)}
    else
      {:error, :exhausted}
    end
  end

  test "withdrawal content requires sorted unique bounded raw digests" do
    root = :crypto.hash(:sha256, "root")
    first = <<1::256>>
    last = <<2::256>>
    assert {:ok, root} == Delegation.withdrawal_content(root, [], %{})
    assert {:ok, root <> first <> last} == Delegation.withdrawal_content(root, [first, last], %{})
    assert {:error, :invalid} == Delegation.withdrawal_content(root, [last, first], %{})
    assert {:error, :invalid} == Delegation.withdrawal_content(root, [first, first], %{})
    assert {:error, :invalid} == Delegation.withdrawal_content(root, ["x"], %{})
    assert {:error, :invalid} == Delegation.withdrawal_content(root, [], %{content_bytes: 31})
  end
end
