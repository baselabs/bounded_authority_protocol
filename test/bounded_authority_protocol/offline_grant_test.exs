defmodule BoundedAuthorityProtocol.OfflineGrantTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{OfflineGrant, V1, V2, V3}
  alias BoundedAuthorityProtocol.V1.{Jcs, Json, Jwk}

  test "offline final signing bytes honor the compact and both segment ceilings", c do
    assert {:ok, input} = OfflineGrant.grant_signing_input(c.grant, %{})
    ordinary = struct!(V2.Grant, c.grant |> Map.from_struct() |> Map.delete(:limits))
    payload = Base.url_decode64!(input.payload_segment, padding: false)

    for {name, limit} <- [
          compact_bytes: byte_size(input.message) + 86,
          encoded_segment_bytes: byte_size(input.payload_segment) - 1,
          decoded_segment_bytes: byte_size(payload) - 1
        ] do
      assert {:ok, _} = V2.grant_signing_input(ordinary, %{name => limit})

      assert {:error, :invalid} = OfflineGrant.grant_signing_input(c.grant, %{name => limit}),
             Atom.to_string(name)
    end
  end

  setup do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    {holder, holder_key} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder, %{})

    limits =
      struct!(OfflineGrant.Limits,
        count: 3,
        currency: "USD",
        value: 5_000,
        window_end: 190,
        freshness: 60
      )

    grant =
      struct!(OfflineGrant.Grant,
        key_id: "root",
        issuer: "issuer",
        grant_id: "grant",
        audiences: ["endpoint"],
        issued_at: 100,
        not_before: 100,
        expires_at: 200,
        holder_thumbprint: thumbprint,
        operations: [%V2.Operation{name: "accept", selectors: [:all]}],
        limits: limits
      )

    expected = %V1.ExpectedGrant{
      issuer: "issuer",
      audience: "endpoint",
      evaluation_time: 150,
      clock_skew: 0,
      bounds: %{}
    }

    trusted = %V1.TrustedIssuer{key_id: "root", public_key: pub}

    %{
      grant: grant,
      key: key,
      holder: holder,
      holder_key: holder_key,
      expected: expected,
      trusted: trusted
    }
  end

  defp sign(grant, key) do
    {:ok, input} = OfflineGrant.grant_signing_input(grant, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])
    {:ok, compact} = OfflineGrant.assemble_compact(input, signature)
    compact
  end

  defp resign(compact, key, change) do
    [header, payload, _] = String.split(compact, ".")
    {:ok, tree} = Json.decode(Base.url_decode64!(payload, padding: false), %{})
    {:ok, bytes} = Jcs.encode(change.(tree), %{})
    message = header <> "." <> Base.url_encode64(bytes, padding: false)

    message <>
      "." <>
      Base.url_encode64(:crypto.sign(:eddsa, :none, message, [key, :ed25519]), padding: false)
  end

  test "offline limits verify without adding fields to standard facts", c do
    compact = sign(c.grant, c.key)
    assert {:ok, decoded} = OfflineGrant.decode_grant(compact, %{})
    assert decoded.limits == c.grant.limits
    assert {:ok, facts} = OfflineGrant.verify_grant(compact, c.trusted, c.expected)
    assert facts.window_end == 190
    assert Enum.sort(Map.keys(Map.from_struct(facts))) == [:grant, :window_end]
    assert facts.grant.authorization == :not_evaluated
    assert {:ok, %{kid: "root"}} = OfflineGrant.untrusted_key_locator(compact)

    for module <- [V1, V2, V3],
        do: assert({:error, :invalid} == module.decode_grant(compact, %{}))

    normal = struct!(V2.Grant, c.grant |> Map.from_struct() |> Map.delete(:limits))
    {:ok, input} = V2.grant_signing_input(normal, %{})

    {:ok, ordinary} =
      V2.assemble_compact(input, :crypto.sign(:eddsa, :none, input.message, [c.key, :ed25519]))

    assert {:error, :invalid} = OfflineGrant.decode_grant(ordinary, %{})

    assert {:error, :invalid} =
             V2.assemble_compact(
               elem(OfflineGrant.grant_signing_input(c.grant, %{}), 1),
               :crypto.sign(
                 :eddsa,
                 :none,
                 elem(OfflineGrant.grant_signing_input(c.grant, %{}), 1).message,
                 [c.key, :ed25519]
               )
             )
  end

  test "each offline member is closed, bounded and mandatory", c do
    compact = sign(c.grant, c.key)

    for field <- ["cnt", "cur", "fresh", "max", "win"], variant <- [:missing, :wrong] do
      changed =
        resign(compact, c.key, fn {:object, members} ->
          {:object,
           Enum.map(members, fn
             {"ba_offline", {:object, offline}} ->
               changed =
                 if variant == :missing,
                   do: List.keydelete(offline, field, 0),
                   else: List.keyreplace(offline, field, 0, {field, {:array, []}})

               {"ba_offline", {:object, changed}}

             member ->
               member
           end)}
        end)

      assert {:error, :invalid} = OfflineGrant.decode_grant(changed, %{})
    end

    for {field, values} <- [
          count: [0, -1, 1.0, 9_007_199_254_740_992],
          value: [0, -1, 1.0],
          freshness: [0, -1],
          currency: ["usd", "US", "USDD"],
          window_end: [100, 201]
        ] do
      for value <- values do
        grant = %{c.grant | limits: Map.put(c.grant.limits, field, value)}
        assert {:error, :invalid} = OfflineGrant.grant_signing_input(grant, %{})
      end
    end

    assert {:ok, _} =
             OfflineGrant.grant_signing_input(
               %{c.grant | limits: %{c.grant.limits | window_end: 200}},
               %{}
             )

    # 7 * 73 * 127 * 337 * 92737 * 649657 = 2^63 - 1.
    edge = %{
      c.grant
      | limits: %{c.grant.limits | count: 649_657, value: div(9_223_372_036_854_775_807, 649_657)}
    }

    assert {:ok, _} = OfflineGrant.grant_signing_input(edge, %{})

    assert {:error, :invalid} =
             OfflineGrant.grant_signing_input(
               %{edge | limits: %{edge.limits | value: edge.limits.value + 1}},
               %{}
             )
  end

  test "real holder proof binds the exact offline compact", c do
    compact = sign(c.grant, c.key)

    proof = %V2.Proof{
      holder_public_key: c.holder,
      proof_id: "proof",
      method: "POST",
      target_uri: "https://endpoint.example/accept",
      issued_at: 150,
      nonce: nil,
      invocation_id: "00112233-4455-4677-8899-aabbccddeeff",
      operation: "accept",
      grant_compact: compact,
      cast_arguments: {:object, []}
    }

    {:ok, input} = V2.proof_signing_input(proof, %{})

    {:ok, signed} =
      V2.assemble_compact(
        input,
        :crypto.sign(:eddsa, :none, input.message, [c.holder_key, :ed25519])
      )

    credentials = %V1.Credentials{grant: compact, proof: signed}

    expected = %V1.ExpectedRequest{
      trusted_issuer: c.trusted,
      issuer: "issuer",
      audience: "endpoint",
      method: proof.method,
      target_uri: proof.target_uri,
      invocation_id: proof.invocation_id,
      operation: proof.operation,
      cast_arguments: proof.cast_arguments,
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: :not_required,
      bounds: %{}
    }

    assert {:ok, %{window_end: 190} = facts} = OfflineGrant.check_envelope(credentials, expected)

    assert facts.offline_path == [
             %{digest: :crypto.hash(:sha256, compact), count: 3, value: 5000}
           ]

    assert {:error, :invalid} = V2.check_envelope(credentials, expected)
    [header, payload, signature] = String.split(compact, ".")
    bytes = Base.url_decode64!(payload, padding: false) |> String.replace("5000", "5001")
    tampered = header <> "." <> Base.url_encode64(bytes, padding: false) <> "." <> signature
    assert {:error, :invalid} = OfflineGrant.verify_grant(tampered, c.trusted, c.expected)
  end
end
