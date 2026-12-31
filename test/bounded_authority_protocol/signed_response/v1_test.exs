defmodule BoundedAuthorityProtocol.SignedResponse.V1Test do
  # Not async: the work-pin tests trace `crypto:hash/2`, and the trace pattern is VM-global.
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.SignedResponse.V1
  alias BoundedAuthorityProtocol.V1.{Bounds, CompactJws, HistoricalPublicKey}

  @body_domain <<"BAP1-RESPONSE-BODY", 0>>
  @zero <<0::256>>

  test "body digest binds exact decoded content under its own tightenable ceiling; empty content is valid" do
    expected = :crypto.hash(:sha256, <<"BAP1-RESPONSE-BODY", 0, "content">>)
    assert {:ok, ^expected} = V1.body_digest("content", %{})
    assert {:ok, _} = V1.body_digest("", %{})
    assert {:error, :invalid} = V1.body_digest("content", %{response_body_bytes: 6})
    assert {:ok, ^expected} = V1.body_digest("content", %{response_body_bytes: 7})
    assert {:error, :invalid} = V1.body_digest("content", %{response_body_bytes: 16_777_217})
    assert {:error, :invalid} = V1.body_digest(:not_bytes, %{})
    assert {:error, :invalid} = V1.body_digest(["content"], %{})
    refute V1.body_digest("content", %{}) == V1.body_digest("content ", %{})
    refute V1.body_digest("content", %{}) == {:ok, :crypto.hash(:sha256, "content")}
    assert Bounds.maximum().response_body_bytes == 16_777_216
  end

  test "real Ed25519 signature verifies only the complete expected context" do
    c = context()
    assert {:ok, facts} = V1.verify_response(c.compact, c.expected)

    for value <- [c.producer, c.expected] do
      assert inspect(value) =~ "<redacted>"
      refute inspect(value) =~ "responder-key"
    end

    assert {:error, :invalid} = V1.response_signing_input(%{}, %{})
    assert {:error, :invalid} = V1.verify_response(c.compact, %{})
    assert {:error, :invalid} = V1.verify_response(c.compact, %{c.expected | responder: nil})
    assert {:error, :invalid} = V1.verify_response(:not_a_compact, c.expected)

    assert {:error, :invalid} =
             V1.response_signing_input(%{c.producer | responder_key_id: "bad/key"}, %{})

    assert facts.trust == :not_evaluated
    assert facts.verification == :signature_and_binding
    refute Map.has_key?(facts, :authorization)
    assert facts.digest == :crypto.hash(:sha256, c.compact)
    assert facts.body_digest == :crypto.hash(:sha256, [@body_domain, c.producer.content])
    assert facts.provenance == c.producer.provenance
    assert facts.status == 200
    assert inspect(facts) =~ "<redacted>"
    assert {:ok, decoded} = V1.decode_response(c.compact, %{})
    assert decoded.verification == :not_evaluated
    assert decoded.provenance == c.producer.provenance
    assert inspect(decoded) =~ "<redacted>"
    refute inspect(decoded) =~ "responder-key"
    assert {:ok, facts.digest} == V1.response_digest(c.compact, %{})
    assert {:error, :invalid} = V1.response_digest("not.a.compact", %{})

    for field <- [:issuer, :audience] do
      assert {:error, :invalid} =
               V1.verify_response(c.compact, Map.put(c.expected, field, "wrong"))
    end

    for field <- [:request_digest, :context_digest] do
      assert {:error, :invalid} =
               V1.verify_response(c.compact, Map.put(c.expected, field, <<1::256>>))

      assert {:error, :invalid} = V1.verify_response(c.compact, Map.put(c.expected, field, @zero))

      assert {:error, :invalid} =
               V1.verify_response(c.compact, Map.put(c.expected, field, <<1::248>>))
    end

    for status <- [201, 199, 600, "200", 200.0] do
      assert {:error, :invalid} = V1.verify_response(c.compact, %{c.expected | status: status})
    end

    assert {:error, :invalid} = V1.verify_response(c.compact, %{c.expected | content: "other"})
    assert {:error, :invalid} = V1.verify_response(c.compact, %{c.expected | content: ""})

    assert {:error, :invalid} =
             V1.verify_response(c.compact, %{c.expected | content: ["content"]})

    for field <- Map.keys(Map.from_struct(c.expected)) do
      assert {:error, :invalid} = V1.verify_response(c.compact, Map.delete(c.expected, field))
    end
  end

  test "issuance instant containment in the responder window is enforced at its exact edges" do
    c = context()
    key = c.expected.responder

    assert {:ok, _} =
             V1.verify_response(c.compact, %{c.expected | responder: %{key | valid_from: 15}})

    assert {:error, :invalid} =
             V1.verify_response(c.compact, %{c.expected | responder: %{key | valid_from: 16}})

    assert {:error, :invalid} =
             V1.verify_response(c.compact, %{c.expected | responder: %{key | valid_before: 15}})

    assert {:ok, _} =
             V1.verify_response(c.compact, %{c.expected | responder: %{key | valid_before: 16}})

    assert {:ok, _} =
             V1.verify_response(c.compact, %{
               c.expected
               | responder: %{key | valid_before: :unbounded}
             })

    for bad <- [
          %{key | key_id: "wrong"},
          %{key | public_key: elem(:crypto.generate_key(:eddsa, :ed25519), 0)},
          %{key | valid_from: 20, valid_before: 10},
          %{key | public_key: <<0::248>>}
        ] do
      assert {:error, :invalid} = V1.verify_response(c.compact, %{c.expected | responder: bad})
    end
  end

  test "producer and parser enforce the closed claim rules symmetrically" do
    c = context()

    for changes <- [
          %{status: 199},
          %{status: 600},
          %{status: 200.0},
          %{iat: 1.0},
          %{iat: Bounds.maximum().integer_magnitude + 1},
          %{request_digest: @zero},
          %{context_digest: @zero},
          %{request_digest: <<1>>},
          %{context_digest: <<1::264>>},
          %{aud: ["audience"]},
          %{iss: ""},
          %{iss: "urn:x#a#b"},
          %{provenance: Enum.map(1..9, &"t#{&1}")},
          %{provenance: [""]},
          %{provenance: [String.duplicate("t", 257)]},
          %{provenance: ["a", "a"]},
          %{provenance: ["a b"]},
          %{provenance: ["a,b"]},
          %{provenance: ["é"]},
          %{provenance: [1]},
          %{provenance: "a"},
          %{content: :not_bytes},
          %{content: String.duplicate("x", 16_777_217)}
        ] do
      assert {:error, :invalid} =
               V1.response_signing_input(Map.merge(c.producer, changes), %{}),
             inspect(Map.keys(changes))
    end

    assert {:ok, _} = V1.response_signing_input(%{c.producer | status: 599, provenance: []}, %{})
    assert {:ok, _} = V1.response_signing_input(%{c.producer | content: ""}, %{})

    assert {:ok, _} =
             V1.response_signing_input(
               %{c.producer | provenance: [String.duplicate("t", 256), "A-Za-z0-9._~:@/+="]},
               %{}
             )

    assert {:error, :invalid} =
             V1.response_signing_input(c.producer, %{
               response_body_bytes: byte_size(c.producer.content) - 1
             })

    for field <- Map.keys(Map.from_struct(c.producer)) do
      assert {:error, :invalid} = V1.response_signing_input(Map.delete(c.producer, field), %{})
    end
  end

  test "the body is hashed once, only after structure, bindings, and signature pass" do
    c = context()

    assert {{:ok, _}, %{body_hashes: 1, scans: 1}} =
             traced(fn -> V1.verify_response(c.compact, c.expected) end)

    assert {{:error, :invalid}, %{body_hashes: 1, scans: 1}} =
             traced(fn -> V1.verify_response(c.compact, %{c.expected | content: "other"}) end)

    for expected <- [
          %{c.expected | issuer: "wrong"},
          %{c.expected | status: 201},
          %{c.expected | request_digest: <<1::256>>},
          %{c.expected | responder: %{c.expected.responder | valid_from: 16}}
        ] do
      assert {{:error, :invalid}, %{body_hashes: 0, scans: 1}} =
               traced(fn -> V1.verify_response(c.compact, expected) end)
    end

    [header, payload, sig] = String.split(c.compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(sig, padding: false)
    changed = Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)
    tampered = header <> "." <> payload <> "." <> changed

    assert {{:error, :invalid}, %{body_hashes: 0, scans: 1}} =
             traced(fn -> V1.verify_response(tampered, c.expected) end)

    assert {{:error, :invalid}, %{body_hashes: 0, scans: 1}} =
             traced(fn -> V1.verify_response("x.y", c.expected) end)
  end

  test "malformed expected values fail before any parse or hash" do
    c = context()

    for expected <- [
          %{c.expected | request_digest: @zero},
          %{c.expected | context_digest: @zero},
          %{c.expected | request_digest: <<1::248>>},
          %{c.expected | status: 199},
          %{c.expected | issuer: ""},
          %{c.expected | content: String.duplicate("x", 16_777_217)},
          %{c.expected | bounds: %{response_body_bytes: byte_size(c.producer.content) - 1}},
          %{c.expected | bounds: %{response_body_bytes: 16_777_217}},
          %{c.expected | responder: %{c.expected.responder | valid_from: 20, valid_before: 10}},
          Map.delete(c.expected, :content)
        ] do
      assert {{:error, :invalid}, %{body_hashes: 0, scans: 0}} =
               traced(fn -> V1.verify_response(c.compact, expected) end)
    end
  end

  test "signature tampering and foreign profile assemblers fail closed" do
    c = context()
    [header, payload, sig] = String.split(c.compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(sig, padding: false)
    changed = Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)

    assert {:error, :invalid} =
             V1.verify_response(header <> "." <> payload <> "." <> changed, c.expected)

    assert {:error, :invalid} = BoundedAuthorityProtocol.V1.decode_grant(c.compact, %{})
    assert {:error, :invalid} = BoundedAuthorityProtocol.V2.decode_grant(c.compact, %{})
    assert {:error, :invalid} = BoundedAuthorityProtocol.V3.decode_grant(c.compact, %{})

    assert {:error, :invalid} =
             BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(c.compact, %{})

    assert {:error, :invalid} =
             BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(c.compact, %{})

    assert {:ok, input} = V1.response_signing_input(c.producer, %{})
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
    assert {:ok, input} = V1.response_signing_input(c.producer, %{})
    header = Base.url_decode64!(input.protected_segment, padding: false)
    signature = :crypto.sign(:eddsa, :none, input.message, [c.private, :ed25519])
    assert {:ok, _} = CompactJws.assemble(input, signature, %{})
    assert {:ok, _} = V1.assemble_compact(input, signature)

    for {original, replacement} <- [
          {~s("EdDSA"), ~s("ES256")},
          {~s("ba+signed-response"), ~s("ba+signed-response-es256")},
          {~s("ba+signed-response"), ~s("ba+content-assertion")},
          {~s("responder-key"), "false"}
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

  defp traced(fun) do
    parent = self()

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(parent, {:result, fun.()})
        end
      end)

    :erlang.trace(pid, true, [:call])
    :erlang.trace_pattern({:crypto, :hash, 2}, true, [])
    :erlang.trace_pattern({CompactJws, :scan, 2}, true, [])
    send(pid, :go)
    result = receive(do: ({:result, result} -> result))
    receive(do: ({:DOWN, ^monitor, :process, ^pid, _reason} -> :ok))
    :erlang.trace_pattern({:crypto, :hash, 2}, false, [])
    :erlang.trace_pattern({CompactJws, :scan, 2}, false, [])
    {result, drain(%{body_hashes: 0, scans: 0})}
  end

  defp drain(work) do
    receive do
      {:trace, _pid, :call, {:crypto, :hash, [:sha256, [@body_domain, _]]}} ->
        drain(%{work | body_hashes: work.body_hashes + 1})

      {:trace, _pid, :call, {:crypto, :hash, _}} ->
        drain(work)

      {:trace, _pid, :call, {CompactJws, :scan, _}} ->
        drain(%{work | scans: work.scans + 1})
    after
      0 -> work
    end
  end

  defp context do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)

    producer =
      struct!(V1.SignedResponse,
        responder_key_id: "responder-key",
        iss: "urn:example:responder",
        aud: "urn:example:requester",
        iat: 15,
        status: 200,
        request_digest: :crypto.hash(:sha256, "request"),
        content: "content",
        context_digest: :crypto.hash(:sha256, "context"),
        provenance: ["build=1", "contract=2"]
      )

    expected =
      struct!(V1.ExpectedSignedResponse,
        responder: %HistoricalPublicKey{
          key_id: "responder-key",
          public_key: public,
          valid_from: 10,
          valid_before: 30
        },
        issuer: producer.iss,
        audience: producer.aud,
        request_digest: producer.request_digest,
        status: producer.status,
        content: producer.content,
        context_digest: producer.context_digest,
        bounds: %{}
      )

    %{producer: producer, expected: expected, compact: sign(producer, private), private: private}
  end

  defp sign(producer, private) do
    {:ok, input} = V1.response_signing_input(producer, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])
    {:ok, compact} = V1.assemble_compact(input, signature)
    compact
  end
end
