defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

  alias BoundedAuthorityProtocol.V1.{
    Bounds,
    CompactJws,
    Credentials,
    Jcs,
    Json,
    Jwk,
    TrustedIssuer
  }

  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{Grant, Operation}

  @domain <<"BAP-ARTIFACT-PROOF", 0, "ARTIFACT", 0>>
  @invalid {:error, :invalid}

  test "whole artifact hashing is domain separated, nonempty, and bounded" do
    require_profile!()
    expected = :crypto.hash(:sha256, [@domain, "artifact"])
    assert {:ok, ^expected} = call(:artifact_digest, ["artifact", %{}])
    assert {:ok, _} = call(:artifact_digest, ["x", %{artifact_bytes: 1}])

    for input <- ["", :not_bytes, ["artifact"]] do
      assert @invalid == call(:artifact_digest, [input, %{}])
    end

    assert @invalid == call(:artifact_digest, ["xx", %{artifact_bytes: 1}])
    assert Bounds.maximum().artifact_bytes == 1_073_741_824

    for limit <- [1, 1_073_741_824] do
      assert {:ok, %{artifact_bytes: ^limit}} = Bounds.new(%{artifact_bytes: limit})
    end

    for limit <- [0, 1_073_741_825] do
      assert @invalid == Bounds.new(%{artifact_bytes: limit})
    end
  end

  test "streaming digest preserves previous states and refuses over-bound updates" do
    require_profile!()
    assert {:ok, initial} = call(:artifact_digest_init, [%{artifact_bytes: 8}])
    assert @invalid == call(:artifact_digest_final, [initial])
    assert {:ok, empty} = call(:artifact_digest_update, [initial, ""])
    assert empty == initial
    assert {:ok, prefix} = call(:artifact_digest_update, [initial, "a"])
    assert {:ok, left} = call(:artifact_digest_update, [prefix, "b"])
    assert {:ok, right} = call(:artifact_digest_update, [prefix, "c"])
    assert call(:artifact_digest_final, [left]) == call(:artifact_digest, ["ab", %{}])
    assert call(:artifact_digest_final, [right]) == call(:artifact_digest, ["ac", %{}])
    assert @invalid == call(:artifact_digest_update, [prefix, "12345678"])
    refute inspect(prefix) =~ "hash_state"

    for input <- [nil, %{}, Map.put(prefix, :extra, true)] do
      assert @invalid == call(:artifact_digest_final, [input])
    end
  end

  test "real grant and holder signatures produce only closed non-authorizing artifact facts" do
    require_profile!()
    c = context()
    assert {:ok, facts} = call(:check_envelope, [c.credentials, c.expected])
    assert facts.version == 2
    assert facts.authorization == :not_evaluated

    assert Enum.sort(Map.keys(Map.from_struct(facts))) ==
             Enum.sort([
               :version,
               :issuer,
               :grant_id,
               :issuer_key_fingerprint,
               :holder_thumbprint,
               :matched_audience,
               :issued_at,
               :not_before,
               :expires_at,
               :authorization,
               :proof_id,
               :invocation_id,
               :operation,
               :grant_hash,
               :request_hash,
               :proof_issued_at,
               :artifact_digest,
               :artifact_format
             ])

    assert facts.artifact_digest == c.expected.artifact_digest
    assert facts.artifact_format == "example-record"

    assert facts.request_hash ==
             Base.url_decode64!(elem(V2.request_digest("read_record", c.arguments, %{}), 1),
               padding: false
             )

    assert inspect(facts) =~ "<redacted>"
    refute Map.has_key?(facts, :cast_arguments)
    assert {:ok, decoded} = call(:decode_proof, [c.credentials.proof, %{}])
    assert decoded.verification == :not_evaluated

    for value <- [c.proof, c.expected, decoded] do
      assert inspect(value) == "#" <> inspect(value.__struct__) <> "<redacted>"
    end

    assert @invalid == V2.decode_proof(c.credentials.proof, %{})
  end

  test "artifact, format, arguments, grant, audience, and invocation substitutions fail" do
    require_profile!()
    c = context()

    for changes <- [
          %{artifact_digest: :crypto.hash(:sha256, [@domain, "Artifact"])},
          %{artifact_format: "different-format"},
          %{cast_arguments: {:object, [{"record_id", {:string, "other"}}]}},
          %{
            cast_arguments:
              {:object, [{"record_id", {:string, "record-1"}}, {"extra", {:boolean, true}}]}
          },
          %{audience: "urn:example:other"},
          %{issuer: "urn:example:other"},
          %{invocation_id: "123e4567-e89b-42d3-a456-426614174001"},
          %{operation: "different-operation"}
        ] do
      assert @invalid == call(:check_envelope, [c.credentials, Map.merge(c.expected, changes)])
    end

    assert @invalid ==
             call(:check_envelope, [%{c.credentials | grant: c.credentials.proof}, c.expected])

    assert @invalid ==
             call(:check_envelope, [
               %{c.credentials | proof: tamper(c.credentials.proof)},
               c.expected
             ])
  end

  test "grant and operation proof bindings are isolated from selector denial" do
    c = context()

    for transform <- [
          &Map.put(
            &1,
            "ath",
            Base.url_encode64(:crypto.hash(:sha256, "different-grant"), padding: false)
          ),
          &Map.put(&1, "ba_op", "different-operation")
        ] do
      proof = rewrite(c, transform)
      assert @invalid == Artifact.check_envelope(%{c.credentials | proof: proof}, c.expected)
    end
  end

  test "nonzero digest and exact width are enforced at every boundary" do
    require_profile!()
    c = context()

    for digest <- [<<0::256>>, <<1::248>>, <<1::264>>, "bad"] do
      assert @invalid == call(:proof_signing_input, [%{c.proof | artifact_digest: digest}, %{}])

      assert @invalid ==
               call(:check_envelope, [c.credentials, %{c.expected | artifact_digest: digest}])

      compact =
        rewrite(c, fn payload ->
          Map.put(payload, "ba_art", Base.url_encode64(digest, padding: false))
        end)

      assert @invalid == call(:decode_proof, [compact, %{}])
      assert @invalid == call(:check_envelope, [%{c.credentials | proof: compact}, c.expected])

      assert @invalid ==
               call(:check_envelope, [
                 %{c.credentials | proof: compact},
                 %{c.expected | artifact_digest: digest}
               ])
    end

    for digest <- [Base.url_encode64(c.expected.artifact_digest, padding: true), "_"] do
      compact = rewrite(c, &Map.put(&1, "ba_art", digest))
      assert @invalid == call(:decode_proof, [compact, %{}])
    end

    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    digest = Base.url_encode64(c.expected.artifact_digest, padding: false)
    {index, 1} = :binary.match(alphabet, <<:binary.last(digest)>>)

    noncanonical =
      binary_part(digest, 0, byte_size(digest) - 1) <>
        <<:binary.at(alphabet, Bitwise.bor(index, 1))>>

    refute noncanonical == digest
    compact = rewrite(c, &Map.put(&1, "ba_art", noncanonical))
    assert @invalid == call(:decode_proof, [compact, %{}])
    assert @invalid == call(:check_envelope, [%{c.credentials | proof: compact}, c.expected])
  end

  test "nonce and time checks retain exact inherited bounds" do
    require_profile!()
    c = context()

    for skew <- [0, 60], max_age <- [1, 300] do
      expected = %{c.expected | clock_skew: skew, proof_max_age: max_age}

      for issued <- [1000 - max_age - skew, 1000 + skew] do
        compact = rewrite(c, &Map.put(&1, "iat", issued))
        assert {:ok, _} = call(:check_envelope, [%{c.credentials | proof: compact}, expected])
      end

      for issued <- [1000 - max_age - skew - 1, 1000 + skew + 1] do
        compact = rewrite(c, &Map.put(&1, "iat", issued))
        assert @invalid == call(:check_envelope, [%{c.credentials | proof: compact}, expected])
      end
    end

    assert @invalid ==
             call(:check_envelope, [
               c.credentials,
               %{c.expected | nonce: {:required, "challenge"}}
             ])

    compact = rewrite(c, &Map.put(&1, "nonce", "challenge"))

    assert {:ok, _} =
             call(:check_envelope, [
               %{c.credentials | proof: compact},
               %{c.expected | nonce: {:required, "challenge"}}
             ])

    assert @invalid == call(:check_envelope, [%{c.credentials | proof: compact}, c.expected])
  end

  test "cross-type and closed member rejection use real re-signed proofs" do
    require_profile!()
    c = context()

    for typ <-
          ~w(dpop+jwt ba+loopback-proof ba+cap ba+signed-response ba+budget-window ba+role-attestation ba+content-assertion ba+chain-anchor ba+key-transition ba+artifact-proof-es256) do
      compact = rewrite(c, & &1, &Map.put(&1, "typ", typ))
      assert @invalid == call(:decode_proof, [compact, %{}])
      assert @invalid == call(:check_envelope, [%{c.credentials | proof: compact}, c.expected])
    end

    for transform <- [
          &Map.put(&1, "htm", "POST"),
          &Map.put(&1, "htu", "https://example.test/invoke"),
          &Map.put(&1, "extra", true),
          &Map.delete(&1, "ba_art"),
          &Map.put(&1, "v", 1),
          &Map.put(&1, "v", 3)
        ] do
      compact = rewrite(c, transform)
      assert @invalid == call(:decode_proof, [compact, %{}])
    end
  end

  test "every input and signing construction is revalidated" do
    require_profile!()
    c = context()

    for value <- [nil, %{}, Map.put(c.expected, :extra, 1)] do
      assert @invalid == call(:check_envelope, [c.credentials, value])
    end

    for field <- Map.keys(Map.from_struct(c.expected)) do
      assert @invalid == call(:check_envelope, [c.credentials, Map.delete(c.expected, field)])
    end

    for value <- [nil, %{}, [], :invalid] do
      assert @invalid == Artifact.proof_signing_input(value, %{})
    end

    for field <- Map.keys(Map.from_struct(c.proof)) do
      assert @invalid == call(:proof_signing_input, [Map.delete(c.proof, field), %{}])
    end

    assert {:ok, input} = call(:proof_signing_input, [c.proof, %{}])
    signature = :crypto.sign(:eddsa, :none, input.message, [c.holder_private, :ed25519])
    assert {:ok, compact} = call(:assemble_compact, [input, signature])
    assert compact == c.credentials.proof
    header = input.protected_segment |> Base.url_decode64!(padding: false) |> :json.decode()
    protected = header |> Map.put("typ", "dpop+jwt") |> encode()

    malformed = %{
      input
      | protected_segment: protected,
        message: protected <> "." <> input.payload_segment
    }

    assert {:ok, ^compact} = CompactJws.assemble(input, signature, %{})

    changed_signature =
      :crypto.sign(:eddsa, :none, malformed.message, [c.holder_private, :ed25519])

    assert @invalid == CompactJws.assemble(malformed, changed_signature, %{})
    assert @invalid == call(:assemble_compact, [%{input | kind: :proof}, signature, %{}])
    assert @invalid == call(:assemble_compact, [%{input | message: "changed"}, signature, %{}])
    assert @invalid == call(:assemble_compact, [input, <<0::512>>, %{}])
    assert @invalid == call(:decode_proof, [compact, %{compact_bytes: byte_size(compact) - 1}])
    assert @invalid == call(:assemble_compact, [Map.put(input, :extra, 1), signature, %{}])
    assert @invalid == call(:assemble_compact, [nil, signature, %{}])
    assert @invalid == call(:decode_proof, [nil, %{}])
    assert @invalid == call(:proof_signing_input, [Map.put(c.proof, :extra, true), %{}])
    assert @invalid == call(:check_envelope, [Map.put(c.credentials, :extra, true), c.expected])

    assert @invalid ==
             call(:check_envelope, [
               c.credentials,
               %{c.expected | trusted_issuer: Map.put(c.expected.trusted_issuer, :extra, true)}
             ])

    assert @invalid ==
             call(:proof_signing_input, [
               %{c.proof | artifact_format: "bad"},
               %{operation_bytes: 2}
             ])
  end

  test "artifact producer enforces final JSON and decoded-segment ceilings" do
    require_profile!()
    c = context()
    assert {:ok, input} = call(:proof_signing_input, [c.proof, %{}])

    width =
      max(
        byte_size(Base.url_decode64!(input.protected_segment, padding: false)),
        byte_size(Base.url_decode64!(input.payload_segment, padding: false))
      )

    for key <- [:json_bytes, :decoded_segment_bytes] do
      assert @invalid == call(:proof_signing_input, [c.proof, %{key => width - 1}])
    end
  end

  property "all nonempty chunkings equal the exact domain-separated whole digest" do
    check all(bytes <- binary(min_length: 1, max_length: 4096), width <- integer(1..128)) do
      limits = %{artifact_bytes: byte_size(bytes)}
      assert {:ok, state} = Artifact.artifact_digest_init(limits)
      state = digest_chunks(state, bytes, width)
      assert {:ok, digest} = Artifact.artifact_digest_final(state)
      assert {:ok, ^digest} = Artifact.artifact_digest(bytes, limits)
      assert digest == :crypto.hash(:sha256, [@domain, bytes])
    end
  end

  test "rejected artifacts do no hash work and malformed digests precede key cryptography" do
    assert {_, %{hashed_bytes: 5}} = traced_work(fn -> :crypto.hash(:sha256, "probe") end)
    hash_state = :crypto.hash_init(:sha256)

    assert {_, %{hashed_bytes: 6}} =
             traced_work(fn -> :crypto.hash_update(hash_state, ["io", ["da"], "ta"]) end)

    assert {:ok, domain_state} = Artifact.artifact_digest_init(%{artifact_bytes: 64})

    assert {{:ok, _}, %{hashed_bytes: domain_width}} =
             traced_work(fn -> Artifact.artifact_digest_update(domain_state, @domain) end)

    assert domain_width == byte_size(@domain)
    assert {:ok, initial} = Artifact.artifact_digest_init(%{artifact_bytes: 1})

    assert {{:ok, _}, %{hashed_bytes: 1}} =
             traced_work(fn -> Artifact.artifact_digest_update(initial, "x") end)

    assert {@invalid, %{hashed_bytes: 0}} =
             traced_work(fn -> Artifact.artifact_digest_update(initial, "xx") end)

    assert {@invalid, %{hashed_bytes: 0}} =
             traced_work(fn -> Artifact.artifact_digest("xx", %{artifact_bytes: 1}) end)

    c = context()

    assert {{:ok, _}, %{verifications: 2}} =
             traced_work(fn -> Artifact.check_envelope(c.credentials, c.expected) end)

    assert {true, %{key_checks: 1}} =
             traced_work(fn ->
               BoundedAuthorityProtocol.Ed25519.acceptable_public_key?(
                 c.expected.trusted_issuer.public_key
               )
             end)

    for digest <- [<<0::256>>, <<1::248>>, <<1::264>>, :bad] do
      expected = %{c.expected | artifact_digest: digest}

      assert {@invalid, %{hashed_bytes: 0, verifications: 0, key_checks: 0}} =
               traced_work(fn -> Artifact.check_envelope(c.credentials, expected) end)
    end
  end

  @tag :compiled_maximum
  @tag timeout: 240_000
  test "generated compiled artifact maximum works in whole and incremental forms" do
    chunk = :binary.copy(<<97>>, 1_048_576)
    assert {:ok, state} = Artifact.artifact_digest_init(%{})

    state =
      Enum.reduce(1..1024, state, fn _, acc ->
        {:ok, next} = Artifact.artifact_digest_update(acc, chunk)
        next
      end)

    assert state.count == 1_073_741_824
    assert {:ok, digest} = Artifact.artifact_digest_final(state)
    assert @invalid == Artifact.artifact_digest_update(state, "x")
    bytes = :binary.copy(chunk, 1024)
    assert {:ok, ^digest} = Artifact.artifact_digest(bytes, %{})
    assert digest == :crypto.hash(:sha256, [@domain, bytes])
  end

  test "digest states and all final producer bounds are validated symmetrically" do
    assert {:ok, state} = Artifact.artifact_digest_init(%{})

    for bad <- [
          nil,
          %{},
          %{state | count: -1},
          %{state | limit: 0},
          %{state | count: state.limit + 1},
          %{state | context: :bad}
        ] do
      assert @invalid == Artifact.artifact_digest_update(bad, "x")
      assert @invalid == Artifact.artifact_digest_final(bad)
    end

    assert @invalid == Artifact.artifact_digest_init(%{artifact_bytes: 0})
    assert @invalid == Artifact.artifact_digest_update(state, :bad)
    invalid_context = %{state | count: 1, context: make_ref()}
    assert @invalid == Artifact.artifact_digest_update(invalid_context, "x")
    assert @invalid == Artifact.artifact_digest_final(invalid_context)
    c = context()
    assert {:ok, input} = Artifact.proof_signing_input(c.proof, %{})

    raw_width =
      max(
        byte_size(Base.url_decode64!(input.protected_segment, padding: false)),
        byte_size(Base.url_decode64!(input.payload_segment, padding: false))
      )

    encoded_width = max(byte_size(input.protected_segment), byte_size(input.payload_segment))

    for {key, width} <- [
          json_bytes: raw_width,
          decoded_segment_bytes: raw_width,
          encoded_segment_bytes: encoded_width,
          compact_bytes: byte_size(input.message) + 87
        ] do
      assert {:ok, _} = Artifact.proof_signing_input(c.proof, %{key => width})
      invalid? = Artifact.proof_signing_input(c.proof, %{key => width - 1}) == @invalid
      assert invalid?, "final producer bound #{key} must reject one byte below exact size"
    end
  end

  defp digest_chunks(state, <<>>, _width), do: state

  defp digest_chunks(state, bytes, width) do
    count = min(width, byte_size(bytes))
    <<chunk::binary-size(^count), rest::binary>> = bytes
    {:ok, updated} = Artifact.artifact_digest_update(state, chunk)
    digest_chunks(updated, rest, width)
  end

  defp traced_work(fun) do
    Code.ensure_loaded!(:crypto)
    Code.ensure_loaded!(BoundedAuthorityProtocol.Ed25519)
    parent = self()

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(parent, {:work_result, fun.()})
        end
      end)

    patterns = [
      {BoundedAuthorityProtocol.Ed25519, :acceptable_public_key?, 1},
      {:crypto, :hash, 2},
      {:crypto, :hash_update, 2},
      {:crypto, :verify, 5}
    ]

    :erlang.trace(pid, true, [:call])
    Enum.each(patterns, &:erlang.trace_pattern(&1, true, []))
    send(pid, :go)

    result =
      receive do
        {:work_result, result} -> result
      after
        10_000 -> flunk("work probe timed out")
      end

    receive do
      {:DOWN, ^monitor, :process, ^pid, :normal} -> :ok
    after
      10_000 -> flunk("work probe did not terminate")
    end

    delivered = :erlang.trace_delivered(pid)

    receive do
      {:trace_delivered, ^pid, ^delivered} -> :ok
    after
      10_000 -> flunk("trace delivery timed out")
    end

    Enum.each(patterns, &:erlang.trace_pattern(&1, false, []))
    {result, drain_work(%{hashed_bytes: 0, verifications: 0, key_checks: 0})}
  end

  defp drain_work(work) do
    receive do
      {:trace, _pid, :call, {:crypto, :hash, [_algorithm, bytes]}} ->
        drain_work(%{work | hashed_bytes: work.hashed_bytes + IO.iodata_length(bytes)})

      {:trace, _pid, :call, {:crypto, :hash_update, [_context, bytes]}} ->
        drain_work(%{work | hashed_bytes: work.hashed_bytes + IO.iodata_length(bytes)})

      {:trace, _pid, :call, {BoundedAuthorityProtocol.Ed25519, :acceptable_public_key?, _args}} ->
        drain_work(%{work | key_checks: work.key_checks + 1})

      {:trace, _pid, :call, {:crypto, :verify, _args}} ->
        drain_work(%{work | verifications: work.verifications + 1})
    after
      0 -> work
    end
  end

  test "grant freshness edges, identity, holder, operation and selectors remain inherited" do
    c = context()

    for skew <- [0, 60], max_age <- [1, 300] do
      expected = %{c.expected | clock_skew: skew, proof_max_age: max_age}

      for {field, allowed, denied} <- [
            {"iat", 1000 + skew, 1001 + skew},
            {"nbf", 1000 + skew, 1001 + skew},
            {"exp", 1001 - skew, 1000 - skew}
          ] do
        for {value, verdict} <- [{allowed, :valid}, {denied, :invalid}] do
          credentials = rewrite_grant(c, &Map.put(&1, field, value))
          result = Artifact.check_envelope(credentials, expected)

          assert match?({:ok, _}, result) == (verdict == :valid),
                 "grant #{field} edge #{value} at skew #{skew}"
        end
      end
    end

    assert @invalid ==
             Artifact.check_envelope(c.credentials, %{
               c.expected
               | trusted_issuer: %{c.expected.trusted_issuer | key_id: "other-key"}
             })

    {other_public, _} = :crypto.generate_key(:eddsa, :ed25519)

    assert @invalid ==
             Artifact.check_envelope(c.credentials, %{
               c.expected
               | trusted_issuer: %{c.expected.trusted_issuer | public_key: other_public}
             })

    operations = [%{"name" => "different-operation", "selectors" => [%{"kind" => "all"}]}]

    assert @invalid ==
             Artifact.check_envelope(
               rewrite_grant(c, &Map.put(&1, "operations", operations)),
               c.expected
             )

    operations = [
      %{
        "name" => c.expected.operation,
        "selectors" => [%{"kind" => "equals", "path" => ["record_id"], "value" => "other"}]
      }
    ]

    assert @invalid ==
             Artifact.check_envelope(
               rewrite_grant(c, &Map.put(&1, "operations", operations)),
               c.expected
             )

    {:ok, other_thumbprint} = Jwk.public_key_thumbprint_raw(other_public, %{})

    credentials =
      rewrite_grant(
        c,
        &Map.put(&1, "cnf", %{"jkt" => Base.url_encode64(other_thumbprint, padding: false)})
      )

    assert @invalid == Artifact.check_envelope(credentials, c.expected)
    changed = %{c.credentials | grant: tamper(c.credentials.grant)}
    assert @invalid == Artifact.check_envelope(changed, c.expected)
  end

  defp rewrite_grant(c, transform) do
    [h, p, _] = String.split(c.credentials.grant, ".")
    p = p |> Base.url_decode64!(padding: false) |> :json.decode() |> transform.() |> encode()
    message = h <> "." <> p
    signature = :crypto.sign(:eddsa, :none, message, [c.issuer_private, :ed25519])
    grant = message <> "." <> Base.url_encode64(signature, padding: false)
    {:ok, hash} = CompactJws.hash(grant, %{})
    proof = rewrite(c, &Map.put(&1, "ath", Base.url_encode64(hash, padding: false)))
    %Credentials{grant: grant, proof: proof}
  end

  defp require_profile!,
    do: assert(Code.ensure_loaded?(Artifact), "detached artifact profile is not implemented")

  defp call(name, arguments), do: apply(Artifact, name, arguments)

  defp context do
    {issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
    {holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})
    arguments = {:object, [{"record_id", {:string, "record-1"}}]}

    grant = %Grant{
      key_id: "issuer-artifact",
      issuer: "urn:example:issuer",
      grant_id: "urn:example:grant",
      audiences: ["urn:example:audience"],
      issued_at: 0,
      not_before: 0,
      expires_at: 2000,
      holder_thumbprint: thumbprint,
      operations: [
        %Operation{
          name: "read_record",
          selectors: [{:equals, ["record_id"], {:string, "record-1"}}]
        }
      ]
    }

    {:ok, grant_input} = V2.grant_signing_input(grant, %{})
    signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519])
    {:ok, grant_compact} = V2.assemble_compact(grant_input, signature)
    {:ok, digest} = call(:artifact_digest, ["artifact", %{}])

    proof =
      struct!(Module.concat(Artifact, Proof),
        holder_public_key: holder_public,
        proof_id: "urn:example:proof",
        issued_at: 1000,
        nonce: nil,
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        operation: "read_record",
        grant_compact: grant_compact,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: "example-record"
      )

    {:ok, input} = call(:proof_signing_input, [proof, %{}])
    signature = :crypto.sign(:eddsa, :none, input.message, [holder_private, :ed25519])
    {:ok, compact} = call(:assemble_compact, [input, signature, %{}])

    expected =
      struct!(Module.concat(Artifact, ExpectedArtifact),
        trusted_issuer: %TrustedIssuer{key_id: "issuer-artifact", public_key: issuer_public},
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        invocation_id: proof.invocation_id,
        operation: proof.operation,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: proof.artifact_format,
        evaluation_time: 1000,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: :not_required,
        bounds: %{}
      )

    %{
      proof: proof,
      expected: expected,
      credentials: %Credentials{grant: grant_compact, proof: compact},
      arguments: arguments,
      holder_private: holder_private,
      issuer_private: issuer_private
    }
  end

  defp rewrite(c, payload_fun, header_fun \\ fn h -> h end) do
    [h, p, _] = String.split(c.credentials.proof, ".")
    h = h |> Base.url_decode64!(padding: false) |> :json.decode() |> header_fun.() |> encode()
    p = p |> Base.url_decode64!(padding: false) |> :json.decode() |> payload_fun.() |> encode()
    message = h <> "." <> p
    signature = :crypto.sign(:eddsa, :none, message, [c.holder_private, :ed25519])
    message <> "." <> Base.url_encode64(signature, padding: false)
  end

  defp encode(value),
    do: value |> :json.encode() |> IO.iodata_to_binary() |> Base.url_encode64(padding: false)

  defp tamper(compact) do
    [h, p, s] = String.split(compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(s, padding: false)

    h <>
      "." <>
      p <> "." <> Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)
  end

  test "assembly preserves accepted real signed non-JCS segments exactly" do
    c = context()
    {:ok, produced} = call(:proof_signing_input, [c.proof, %{}])

    non_jcs = fn segment ->
      canonical = Base.url_decode64!(segment, padding: false)
      {:ok, {:object, members}} = Json.decode(canonical, %{})

      entries =
        Enum.map(Enum.reverse(members), fn {name, value} ->
          {:ok, key} = Jcs.encode({:string, name}, %{})
          {:ok, encoded} = Jcs.encode(value, %{})
          " " <> key <> " : " <> encoded <> " "
        end)

      raw = "{\n" <> Enum.join(entries, ",\n") <> "\n}"
      {:ok, decoded} = Json.decode(raw, %{})
      same_canonical? = {:ok, canonical} == Jcs.encode(decoded, %{})
      assert same_canonical?, "alternate JSON must represent the same signed object"
      different_encoding? = raw != canonical
      assert different_encoding?, "the assembly control must use non-JCS bytes"
      Base.url_encode64(raw, padding: false)
    end

    protected = non_jcs.(produced.protected_segment)
    payload = non_jcs.(produced.payload_segment)
    message = protected <> "." <> payload
    input = %{produced | protected_segment: protected, payload_segment: payload, message: message}
    signature = :crypto.sign(:eddsa, :none, message, [c.holder_private, :ed25519])
    exact = message <> "." <> Base.url_encode64(signature, padding: false)
    preserved? = call(:assemble_compact, [input, signature, %{}]) == {:ok, exact}
    assert preserved?, "assembly must preserve the accepted signed segments"
    assert {:ok, _} = call(:decode_proof, [exact, %{}])
    assert {:ok, _} = call(:check_envelope, [%{c.credentials | proof: exact}, c.expected])

    malformed_payload = Base.url_encode64("{", padding: false)

    malformed = %{
      input
      | payload_segment: malformed_payload,
        message: protected <> "." <> malformed_payload
    }

    rejected? = @invalid == call(:assemble_compact, [malformed, signature, %{}])
    assert rejected?, "malformed JSON must remain refused"
  end
end
