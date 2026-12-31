defmodule BoundedAuthorityProtocol.BudgetWindow.V1Test do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.BudgetWindow.V1
  alias BoundedAuthorityProtocol.V1.{Bounds, CompactJws, HistoricalPublicKey}

  @maximum Bounds.maximum().integer_magnitude

  test "real Ed25519 signature verifies only the complete expected context, with no draw input" do
    c = context()
    assert {:ok, facts} = V1.verify_attestation(c.compact, c.expected)

    for value <- [c.producer, c.expected] do
      assert inspect(value) =~ "<redacted>"
      refute inspect(value) =~ "attestor-key"
    end

    assert {:error, :invalid} = V1.attestation_signing_input(%{}, %{})
    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{})
    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | attestor: nil})
    assert {:error, :invalid} = V1.verify_attestation(:not_a_compact, c.expected)

    assert {:error, :invalid} =
             V1.attestation_signing_input(%{c.producer | attestor_key_id: "bad/key"}, %{})

    assert facts.trust == :not_evaluated
    assert facts.verification == :signature_and_window
    refute Map.has_key?(facts, :authorization)
    refute Map.has_key?(facts, :draw)
    assert facts.digest == :crypto.hash(:sha256, c.compact)
    assert facts.allot == 500 and facts.seq == 7 and facts.unit == "USD"
    assert inspect(facts) =~ "<redacted>"
    assert {:ok, decoded} = V1.decode_attestation(c.compact, %{})
    assert decoded.verification == :not_evaluated
    assert inspect(decoded) =~ "<redacted>"
    assert {:ok, facts.digest} == V1.attestation_digest(c.compact, %{})
    assert {:error, :invalid} = V1.attestation_digest("not.a.compact", %{})

    for field <- [:issuer, :audience, :budget, :unit] do
      assert {:error, :invalid} =
               V1.verify_attestation(c.compact, Map.put(c.expected, field, "wrong"))
    end

    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | unit: "usd"})

    assert {:error, :invalid} =
             V1.verify_attestation(c.compact, %{c.expected | grant_digest: <<1::256>>})

    assert {:error, :invalid} =
             V1.verify_attestation(c.compact, %{c.expected | grant_digest: <<1::248>>})

    for {field, value} <- [
          {:min_seq, -1},
          {:max_age, -1},
          {:now, -1},
          {:now, 1.0},
          {:min_seq, true},
          {:now, @maximum + 1}
        ] do
      assert {:error, :invalid} =
               V1.verify_attestation(c.compact, Map.put(c.expected, field, value))
    end

    for field <- Map.keys(Map.from_struct(c.expected)) do
      assert {:error, :invalid} = V1.verify_attestation(c.compact, Map.delete(c.expected, field))
    end
  end

  test "window, age, floor, and attestor containment are enforced at their exact edges" do
    c = context()
    # producer: iat 100, nbf 110, exp 200, window [100, 300); attestor [50, 400); now 150
    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | now: 110})
    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | now: 109})
    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | now: 200})
    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | now: 199})

    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | now: 150, max_age: 50})

    assert {:error, :invalid} =
             V1.verify_attestation(c.compact, %{c.expected | now: 150, max_age: 49})

    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | now: 199, max_age: 99})

    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | min_seq: 7})
    assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | min_seq: 8})
    assert {:ok, _} = V1.verify_attestation(c.compact, %{c.expected | min_seq: 0})

    key = c.expected.attestor

    assert {:ok, _} =
             V1.verify_attestation(c.compact, %{c.expected | attestor: %{key | valid_from: 100}})

    assert {:error, :invalid} =
             V1.verify_attestation(c.compact, %{c.expected | attestor: %{key | valid_from: 101}})

    assert {:ok, _} =
             V1.verify_attestation(c.compact, %{c.expected | attestor: %{key | valid_before: 200}})

    assert {:error, :invalid} =
             V1.verify_attestation(c.compact, %{c.expected | attestor: %{key | valid_before: 199}})

    assert {:ok, _} =
             V1.verify_attestation(c.compact, %{
               c.expected
               | attestor: %{key | valid_before: :unbounded}
             })

    for bad <- [
          %{key | key_id: "wrong"},
          %{key | public_key: elem(:crypto.generate_key(:eddsa, :ed25519), 0)},
          %{key | valid_from: 20, valid_before: 10}
        ] do
      assert {:error, :invalid} = V1.verify_attestation(c.compact, %{c.expected | attestor: bad})
    end
  end

  test "producer and parser enforce the structural laws and the non-negative domain symmetrically" do
    c = context()

    for changes <- [
          %{allot: -1},
          %{allot: @maximum + 1},
          %{allot: 1.0},
          %{seq: 0},
          %{seq: -1},
          %{window_start: 111},
          %{window_end: 199},
          %{nbf: 200},
          %{exp: 110},
          %{iat: 111},
          %{iat: -1},
          %{window_start: -1},
          %{grant_digest: <<1>>},
          %{aud: ["audience"]},
          %{budget: ""},
          %{unit: "urn:x#a#b"},
          %{jti: 1}
        ] do
      assert {:error, :invalid} =
               V1.attestation_signing_input(Map.merge(c.producer, changes), %{}),
             inspect(changes)
    end

    assert {:ok, _} = V1.attestation_signing_input(%{c.producer | allot: 0}, %{})

    assert {:ok, _} =
             V1.attestation_signing_input(%{c.producer | allot: @maximum, seq: @maximum}, %{})

    assert {:ok, _} =
             V1.attestation_signing_input(%{c.producer | window_start: 110, window_end: 200}, %{})

    assert {:ok, _} = V1.attestation_signing_input(%{c.producer | iat: 110}, %{})

    assert {:error, :invalid} =
             V1.attestation_signing_input(c.producer, %{integer_magnitude: 299})

    assert {:ok, _} =
             V1.attestation_signing_input(%{c.producer | allot: 300}, %{integer_magnitude: 300})

    for field <- Map.keys(Map.from_struct(c.producer)) do
      assert {:error, :invalid} = V1.attestation_signing_input(Map.delete(c.producer, field), %{})
    end
  end

  test "allotment headroom is exact, downward closed, and refuses every other input with one value" do
    c = context()
    {:ok, facts} = V1.verify_attestation(c.compact, c.expected)
    assert {:ok, 500} = V1.allotment_headroom(facts, 0)
    assert {:ok, 0} = V1.allotment_headroom(facts, 500)
    assert {:ok, 1} = V1.allotment_headroom(facts, 499)
    assert {:error, :exceeded} = V1.allotment_headroom(facts, 501)
    assert {:error, :exceeded} = V1.allotment_headroom(facts, -1)
    assert {:error, :exceeded} = V1.allotment_headroom(facts, 1.0)
    assert {:error, :exceeded} = V1.allotment_headroom(facts, true)
    assert {:error, :exceeded} = V1.allotment_headroom(facts, "1")
    assert {:ok, decoded} = V1.decode_attestation(c.compact, %{})
    assert {:error, :exceeded} = V1.allotment_headroom(decoded, 1)
    assert {:error, :exceeded} = V1.allotment_headroom(%{facts | verification: :not_evaluated}, 1)
    assert {:error, :exceeded} = V1.allotment_headroom(%{facts | trust: :evaluated}, 1)
    assert {:error, :exceeded} = V1.allotment_headroom(%{facts | allot: -1}, 0)
    assert {:error, :exceeded} = V1.allotment_headroom(Map.delete(facts, :digest), 0)
    assert {:error, :exceeded} = V1.allotment_headroom(%{}, 0)

    for draw <- [0, 1, 250, 499, 500] do
      assert {:ok, headroom} = V1.allotment_headroom(facts, draw)
      assert headroom == 500 - draw
    end

    zero = sign(%{c.producer | allot: 0, seq: 8, jti: "attestation-2"}, c.private)
    {:ok, paused} = V1.verify_attestation(zero, c.expected)
    assert {:ok, 0} = V1.allotment_headroom(paused, 0)
    assert {:error, :exceeded} = V1.allotment_headroom(paused, 1)
  end

  test "the grant digest equals the raw ath of the grant's proofs in every major and never parses the grant" do
    assert {:error, :invalid} = V1.grant_digest("", %{})
    assert {:error, :invalid} = V1.grant_digest("a.b", %{})
    assert {:error, :invalid} = V1.grant_digest(:x, %{})
    compact = "eyJhbGciOiJFZERTQSJ9.eyJ2IjoxfQ.c2ln"
    assert {:ok, :crypto.hash(:sha256, compact)} == V1.grant_digest(compact, %{})
    assert {:error, :invalid} = V1.grant_digest(compact, %{compact_bytes: byte_size(compact) - 1})
    {:ok, ath} = CompactJws.ath(compact, %{})
    assert {:ok, Base.url_decode64!(ath, padding: false)} == V1.grant_digest(compact, %{})
  end

  test "successor and equivocation checks accept only complete facts and the lineage relations" do
    c = context()
    {:ok, previous} = V1.verify_attestation(c.compact, c.expected)
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)

    producer = %{
      c.producer
      | attestor_key_id: "rotated",
        jti: "attestation-2",
        aud: "urn:example:acceptor:2",
        grant_digest: :crypto.hash(:sha256, "another grant"),
        allot: 20,
        seq: 9,
        window_start: 300,
        window_end: 600,
        iat: 320,
        nbf: 330,
        exp: 400
    }

    compact = sign(producer, private)

    expected = %{
      c.expected
      | now: 350,
        audience: producer.aud,
        grant_digest: producer.grant_digest,
        attestor: %HistoricalPublicKey{
          key_id: "rotated",
          public_key: public,
          valid_from: 300,
          valid_before: 700
        }
    }

    assert {:ok, next} = V1.verify_attestation(compact, expected)
    assert :ok = V1.verify_successor(previous, next, %{})
    assert {:error, :invalid} = V1.verify_successor(next, previous, %{})
    same_window = %{next | window_start: 100, window_end: 300, iat: 100, nbf: 110, exp: 200}
    assert :ok = V1.verify_successor(previous, same_window, %{})
    assert :ok = V1.verify_successor(previous, %{next | jti: previous.jti}, %{})
    assert :ok = V1.verify_successor(previous, %{next | seq: @maximum}, %{})

    for changes <- [
          %{iss: "other"},
          %{budget: "other"},
          %{unit: "EUR"},
          %{seq: 7},
          %{seq: 6},
          %{iat: 99},
          %{window_start: 299, window_end: 600},
          %{window_start: 100, window_end: 301},
          %{verification: :not_evaluated},
          %{trust: :evaluated},
          %{digest: <<1>>},
          %{allot: -1}
        ] do
      assert {:error, :invalid} = V1.verify_successor(previous, Map.merge(next, changes), %{}),
             inspect(changes)
    end

    for field <- Map.keys(Map.from_struct(previous)) do
      assert {:error, :invalid} = V1.verify_successor(Map.delete(previous, field), next, %{})
      assert {:error, :invalid} = V1.verify_successor(previous, Map.delete(next, field), %{})
    end

    assert {:ok, decoded} = V1.decode_attestation(c.compact, %{})
    assert {:error, :invalid} = V1.verify_successor(decoded, next, %{})
    assert {:error, :invalid} = V1.verify_successor(previous, next, %{integer_magnitude: 1})

    assert {:error, :invalid} =
             V1.verify_successor(previous, %{previous | seq: @maximum + 1}, %{})

    forked = sign(%{c.producer | allot: 999, jti: "attestation-1b"}, c.private)
    {:ok, fork} = V1.verify_attestation(forked, c.expected)
    assert V1.equivocation?(previous, fork)
    assert V1.equivocation?(fork, previous)
    refute V1.equivocation?(previous, previous)
    refute V1.equivocation?(previous, next)
    refute V1.equivocation?(previous, %{fork | budget: "other"})
    refute V1.equivocation?(previous, %{fork | iss: "other"})
    refute V1.equivocation?(previous, %{fork | trust: :evaluated})
    refute V1.equivocation?(previous, decoded)
    refute V1.equivocation?(%{}, fork)
    assert {:error, :invalid} = V1.verify_successor(previous, fork, %{})
    assert {:error, :invalid} = V1.verify_successor(fork, previous, %{})
  end

  test "signature tampering and foreign profile assemblers fail closed" do
    c = context()
    [header, payload, sig] = String.split(c.compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(sig, padding: false)
    changed = Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)

    assert {:error, :invalid} =
             V1.verify_attestation(header <> "." <> payload <> "." <> changed, c.expected)

    assert {:error, :invalid} = BoundedAuthorityProtocol.V1.decode_grant(c.compact, %{})
    assert {:error, :invalid} = BoundedAuthorityProtocol.V2.decode_grant(c.compact, %{})
    assert {:error, :invalid} = BoundedAuthorityProtocol.V3.decode_grant(c.compact, %{})

    assert {:error, :invalid} =
             BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(c.compact, %{})

    assert {:error, :invalid} =
             BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(c.compact, %{})

    assert {:error, :invalid} =
             BoundedAuthorityProtocol.SignedResponse.V1.decode_response(c.compact, %{})

    assert {:ok, input} = V1.attestation_signing_input(c.producer, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [c.private, :ed25519])
    assert {:error, :invalid} = BoundedAuthorityProtocol.V1.assemble_compact(input, signature)

    assert {:error, :invalid} =
             V1.assemble_compact(%{input | kind: :content_assertion}, signature)

    assert {:error, :invalid} = V1.assemble_compact(input, binary_part(signature, 0, 63))

    assert {:error, :invalid} =
             V1.assemble_compact(input, signature, %{compact_bytes: byte_size(c.compact) - 1})

    assert {:ok, _} =
             V1.assemble_compact(input, signature, %{compact_bytes: byte_size(c.compact)})
  end

  test "assembly revalidates each protected header member after signing-input construction" do
    c = context()
    assert {:ok, input} = V1.attestation_signing_input(c.producer, %{})
    header = Base.url_decode64!(input.protected_segment, padding: false)
    signature = :crypto.sign(:eddsa, :none, input.message, [c.private, :ed25519])
    assert {:ok, _} = CompactJws.assemble(input, signature, %{})
    assert {:ok, _} = V1.assemble_compact(input, signature)

    for {original, replacement} <- [
          {~s("EdDSA"), ~s("ES256")},
          {~s("ba+budget-window"), ~s("ba+content-assertion")},
          {~s("attestor-key"), "false"}
        ] do
      changed_header = String.replace(header, original, replacement)
      refute changed_header == header
      protected = Base.url_encode64(changed_header, padding: false)
      message = protected <> "." <> input.payload_segment
      changed = %{input | protected_segment: protected, message: message}
      signature = :crypto.sign(:eddsa, :none, message, [c.private, :ed25519])
      assert {:error, :invalid} = CompactJws.assemble(changed, signature, %{})
      assert {:error, :invalid} = V1.assemble_compact(changed, signature)
    end
  end

  defp context do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)

    producer =
      struct!(V1.BudgetWindow,
        attestor_key_id: "attestor-key",
        jti: "attestation-1",
        iss: "urn:example:issuer:1",
        aud: "urn:example:acceptor:1",
        budget: "urn:example:budget:1",
        grant_digest: :crypto.hash(:sha256, "grant"),
        unit: "USD",
        allot: 500,
        seq: 7,
        window_start: 100,
        window_end: 300,
        iat: 100,
        nbf: 110,
        exp: 200
      )

    expected =
      struct!(V1.ExpectedBudgetWindow,
        attestor: %HistoricalPublicKey{
          key_id: "attestor-key",
          public_key: public,
          valid_from: 50,
          valid_before: 400
        },
        issuer: producer.iss,
        audience: producer.aud,
        budget: producer.budget,
        unit: producer.unit,
        grant_digest: producer.grant_digest,
        min_seq: 0,
        max_age: 1_000,
        now: 150,
        bounds: %{}
      )

    %{producer: producer, expected: expected, compact: sign(producer, private), private: private}
  end

  defp sign(producer, private) do
    {:ok, input} = V1.attestation_signing_input(producer, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])
    {:ok, compact} = V1.assemble_compact(input, signature)
    compact
  end
end
