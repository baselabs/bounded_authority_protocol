defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactRecoveryTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.V1.{Credentials, Jcs, Json, Jwk, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{Grant, Operation, RequestDigest}

  @invalid {:error, :invalid}
  @scope "urn:example:authority"
  @caller "urn:example:caller"

  property "service members and real verified host facts identify the same bounded arrival" do
    require_recovery!()

    check all(number <- integer(-1000..1000)) do
      args = {:object, [{"count", {:integer, number}}, {"amount", {:float, number / 2}}]}
      c = arrival(args)
      assert {:ok, fingerprint} = Artifact.recovery_fingerprint(c.members, %{})
      assert byte_size(fingerprint) == 32

      assert {:ok, canonical} =
               RequestDigest.canonical_bytes(c.members.operation, c.members.cast_arguments, %{})

      # Independent framing: do not call the runtime Framing owner under test.
      preimage = [
        <<"BAP-ARTIFACT-PROOF", 0, "RECOVERY", 0>>,
        Enum.map(
          [
            c.members.authority_scope,
            c.members.caller_identity,
            c.members.invocation_id,
            c.members.grant_hash,
            c.members.artifact_digest,
            c.members.artifact_format,
            canonical
          ],
          fn bytes -> <<byte_size(bytes)::unsigned-big-64, bytes::binary>> end
        )
      ]

      assert fingerprint == :crypto.hash(:sha256, preimage)

      assert {:ok, ^fingerprint} =
               Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{})
    end
  end

  test "each included member changes recovery identity with real affected signatures" do
    require_recovery!()
    c = arrival({:object, [{"value", {:integer, 3}}]})
    assert {:ok, baseline} = Artifact.recovery_fingerprint(c.members, %{})

    for changes <- [
          %{authority_scope: "urn:example:other-authority"},
          %{caller_identity: "urn:example:other-caller"}
        ] do
      assert {:ok, changed} = Artifact.recovery_fingerprint(Map.merge(c.members, changes), %{})
      refute changed == baseline

      assert {:ok, ^changed} =
               Artifact.recovery_fingerprint_for_facts(
                 c.facts,
                 Map.merge(c.recovery, changes),
                 %{}
               )
    end

    for changes <- [
          %{invocation_id: "123e4567-e89b-42d3-a456-426614174001"},
          %{artifact: "different artifact"},
          %{artifact_format: "other-format"},
          %{operation: "write_record"},
          %{grant_id: "urn:example:reissued-grant"}
        ] do
      changed = arrival(c.arguments, changes, c)
      assert {:ok, value} = Artifact.recovery_fingerprint(changed.members, %{})
      refute value == baseline

      assert {:ok, ^value} =
               Artifact.recovery_fingerprint_for_facts(changed.facts, changed.recovery, %{})
    end

    changed = arrival({:object, [{"value", {:integer, 4}}]}, %{}, c)
    assert {:ok, different_args} = Artifact.recovery_fingerprint(changed.members, %{})
    refute different_args == baseline

    assert {:ok, ^different_args} =
             Artifact.recovery_fingerprint_for_facts(changed.facts, changed.recovery, %{})
  end

  test "fresh proof id time nonce and signature preserve recovery under the same real grant" do
    require_recovery!()
    c = arrival({:object, []})

    other =
      arrival(
        c.arguments,
        %{
          proof_id: "urn:example:fresh-proof",
          proof_time: 1001,
          evaluation_time: 1001,
          nonce: "fresh-challenge"
        },
        c
      )

    assert other.credentials.grant == c.credentials.grant
    refute other.credentials.proof == c.credentials.proof
    refute other.facts.proof_id == c.facts.proof_id
    refute other.facts.proof_issued_at == c.facts.proof_issued_at

    assert Artifact.recovery_fingerprint(c.members, %{}) ==
             Artifact.recovery_fingerprint(other.members, %{})

    assert Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{}) ==
             Artifact.recovery_fingerprint_for_facts(other.facts, other.recovery, %{})
  end

  test "typed numeric identity object order and negative zero follow the existing request algebra" do
    require_recovery!()
    c = arrival({:object, []})

    for {left, right, equal?} <- [
          {{:integer, 3}, {:float, 3.0}, false},
          {{:float, -0.0}, {:float, 0.0}, true},
          {{:object, [{"b", {:integer, 2}}, {"a", {:integer, 1}}]},
           {:object, [{"a", {:integer, 1}}, {"b", {:integer, 2}}]}, true}
        ] do
      a = arrival(left, %{}, c)
      b = arrival(right, %{}, c)
      assert {:ok, av} = Artifact.recovery_fingerprint(a.members, %{})
      assert {:ok, bv} = Artifact.recovery_fingerprint_for_facts(b.facts, b.recovery, %{})
      assert av == bv == equal?
    end
  end

  test "identifiers keep exact bytes and lengths separate" do
    require_recovery!()
    c = arrival({:object, []})

    for value <- ["urn:example:scope", <<"opaque", 0, "identifier">>, String.duplicate("a", 512)] do
      assert {:ok, _} = Artifact.recovery_fingerprint(%{c.members | authority_scope: value}, %{})

      assert {:ok, _} =
               Artifact.recovery_fingerprint_for_facts(
                 c.facts,
                 %{c.recovery | caller_identity: value},
                 %{}
               )
    end

    for value <- ["", "scope:a b", String.duplicate("a", 513), <<255>>, 7, nil] do
      assert @invalid == Artifact.recovery_fingerprint(%{c.members | authority_scope: value}, %{})

      assert @invalid ==
               Artifact.recovery_fingerprint_for_facts(
                 c.facts,
                 %{c.recovery | caller_identity: value},
                 %{}
               )
    end

    pairs = [{"ab", "c"}, {"a", "bc"}, {<<"a", 0>>, "b"}, {"a", <<0, "b">>}]

    values =
      Enum.map(pairs, fn {scope, caller} ->
        {:ok, value} =
          Artifact.recovery_fingerprint(
            %{c.members | authority_scope: scope, caller_identity: caller},
            %{}
          )

        value
      end)

    assert length(Enum.uniq(values)) == length(pairs)
  end

  test "closed facts and contexts reject malformed fields and request mismatches" do
    require_recovery!()
    c = arrival({:object, [{"value", {:integer, 3}}]})

    for bad <- [nil, %{}, Map.put(c.members, :extra, true), Map.delete(c.members, :operation)] do
      assert @invalid == Artifact.recovery_fingerprint(bad, %{})
    end

    for bad <- [
          nil,
          %{},
          Map.put(c.recovery, :extra, true),
          Map.delete(c.recovery, :cast_arguments)
        ] do
      assert @invalid == Artifact.recovery_fingerprint_for_facts(c.facts, bad, %{})
    end

    for bad <- [
          nil,
          %{},
          Map.put(c.facts, :extra, true),
          Map.delete(c.facts, :authorization),
          %{c.facts | authorization: :evaluated},
          %{c.facts | version: 1},
          %{c.facts | issued_at: c.facts.expires_at},
          %{c.facts | not_before: c.facts.expires_at},
          %{c.facts | proof_issued_at: 1.5},
          %{c.facts | issuer_key_fingerprint: <<1>>},
          %{c.facts | holder_thumbprint: <<1>>},
          %{c.facts | grant_hash: <<0::256>>},
          %{c.facts | artifact_digest: <<0::256>>},
          %{c.facts | request_hash: :crypto.hash(:sha256, "other request")}
        ] do
      assert @invalid == Artifact.recovery_fingerprint_for_facts(bad, c.recovery, %{})
    end

    assert @invalid ==
             Artifact.recovery_fingerprint_for_facts(
               c.facts,
               %{c.recovery | cast_arguments: {:object, [{"value", {:integer, 4}}]}},
               %{}
             )
  end

  test "caller tightened bounds apply to both entry points" do
    require_recovery!()
    c = arrival({:object, [{"value", {:integer, 3}}]})

    for bounds <- [%{identifier_bytes: 1}, %{operation_bytes: 1}, %{jcs_bytes: 1}, %{depth: 1}] do
      assert @invalid == Artifact.recovery_fingerprint(c.members, bounds)
      assert @invalid == Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, bounds)
    end

    for args <- [
          {:object, [{"duplicate", :null}, {"duplicate", :null}]},
          {:float, :not_a_float},
          {:object, [{"x", {:integer, 9_007_199_254_740_992}}]}
        ] do
      assert @invalid == Artifact.recovery_fingerprint(%{c.members | cast_arguments: args}, %{})

      assert @invalid ==
               Artifact.recovery_fingerprint_for_facts(
                 c.facts,
                 %{c.recovery | cast_arguments: args},
                 %{}
               )
    end
  end

  test "every verifier-returned coherent grant window passes including proof time after expiration under skew" do
    require_recovery!()

    c =
      arrival({:object, []}, %{
        expires_at: 1000,
        proof_time: 1001,
        evaluation_time: 1001,
        clock_skew: 60
      })

    assert c.facts.proof_issued_at > c.facts.expires_at
    assert {:ok, value} = Artifact.recovery_fingerprint(c.members, %{})
    assert {:ok, ^value} = Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{})
  end

  test "excluded coherent times and fixed major do not consume argument magnitude" do
    require_recovery!()

    for args <- [:null, {:integer, 0}, {:float, 0.0}],
        attrs <- [
          %{
            issued_at: 900,
            not_before: 910,
            expires_at: 1000,
            proof_time: 990,
            evaluation_time: 995,
            clock_skew: 10
          },
          %{
            issued_at: 900,
            not_before: 910,
            expires_at: 1000,
            proof_time: 1003,
            evaluation_time: 995,
            clock_skew: 10
          },
          %{
            issued_at: 900,
            not_before: 910,
            expires_at: 1000,
            proof_time: 690,
            evaluation_time: 995,
            clock_skew: 10
          },
          %{
            issued_at: 920,
            not_before: 910,
            expires_at: 1000,
            proof_time: 990,
            evaluation_time: 995,
            clock_skew: 10
          },
          %{
            issued_at: -40,
            not_before: -30,
            expires_at: -20,
            proof_time: -10,
            evaluation_time: -10,
            clock_skew: 60
          }
        ] do
      c = arrival(args, attrs)
      assert {:ok, value} = Artifact.recovery_fingerprint(c.members, %{})
      assert {:ok, ^value} = Artifact.recovery_fingerprint(c.members, %{integer_magnitude: 1})

      assert {:ok, ^value} =
               Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{
                 integer_magnitude: 1
               })

      assert @invalid ==
               Artifact.check_envelope(
                 c.credentials,
                 %{c.expected | bounds: %{integer_magnitude: 1}}
               )
    end
  end

  test "argument magnitude and wire-only parsing limits remain distinct" do
    require_recovery!()
    c = arrival({:integer, 11})
    assert {:ok, value} = Artifact.recovery_fingerprint(c.members, %{integer_magnitude: 11})

    assert {:ok, ^value} =
             Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{integer_magnitude: 11})

    for f <- [
          fn -> Artifact.recovery_fingerprint(c.members, %{integer_magnitude: 10}) end,
          fn ->
            Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{integer_magnitude: 10})
          end
        ] do
      assert @invalid == f.()
    end

    assert {:ok, _} = Artifact.recovery_fingerprint(c.members, %{number_lexeme_bytes: 1})

    assert {:ok, _} =
             Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{
               number_lexeme_bytes: 1
             })

    assert @invalid == Json.decode("11", %{number_lexeme_bytes: 1})
    null = arrival(:null)
    assert @invalid == Artifact.recovery_fingerprint(null.members, %{string_bytes: 3})
    array = arrival({:array, [{:integer, 1}]})
    assert @invalid == Artifact.recovery_fingerprint(array.members, %{array_items: 1})
  end

  test "printable spaces remain valid operations and formats" do
    require_recovery!()

    for operation <- ["read record", " read", "read ", " "],
        format <- ["example record", " example", "example ", " "] do
      c = arrival(:null, %{operation: operation, artifact_format: format})
      assert {:ok, value} = Artifact.recovery_fingerprint(c.members, %{})
      assert {:ok, ^value} = Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{})
    end
  end

  test "request material is encoded once and reused by the verified facts wrapper" do
    require_recovery!()
    c = arrival({:object, [{"value", {:float, 3.0}}]})
    probe = {:array, [{:string, "observer-probe"}, :null]}

    assert {{:ok, _}, [^probe]} =
             observed_jcs(fn -> Jcs.encode(probe, %{}) end)

    assert {{:ok, _}, inputs} =
             observed_jcs(fn ->
               Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{})
             end)

    operation = c.facts.operation

    assert 1 ==
             Enum.count(inputs, fn
               {:array, [{:string, ^operation}, _]} -> true
               _ -> false
             end)
  end

  test "recovery value inspection and internal defensive clauses stay closed" do
    require_recovery!()
    c = arrival(:null)
    refute inspect(c.members) =~ @scope
    refute inspect(c.recovery) =~ @caller
    assert inspect(c.members) =~ "<redacted>"
    assert inspect(c.recovery) =~ "<redacted>"
    framing = Module.concat(Artifact, Framing)
    assert @invalid == framing.recovery(nil, "")
    assert @invalid == framing.recovery(%{c.members | authority_scope: nil}, "")
    assert @invalid == RequestDigest.digest_raw_from_canonical(nil)
  end

  defp observed_jcs(fun) do
    module = Jcs
    Code.ensure_loaded!(module)
    owner = self()

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(owner, {:observed_result, fun.()})
        end
      end)

    :erlang.trace(pid, true, [:call])
    :erlang.trace_pattern({module, :encode, 2}, true, [])
    send(pid, :go)

    result =
      receive do
        {:observed_result, value} -> value
      after
        10_000 -> flunk("JCS observer timed out")
      end

    receive do
      {:DOWN, ^monitor, :process, ^pid, :normal} -> :ok
    after
      10_000 -> flunk("JCS worker did not exit")
    end

    delivered = :erlang.trace_delivered(pid)

    receive do
      {:trace_delivered, ^pid, ^delivered} -> :ok
    after
      10_000 -> flunk("JCS trace delivery timed out")
    end

    :erlang.trace_pattern({module, :encode, 2}, false, [])
    {result, drain_jcs(pid, [])}
  end

  defp drain_jcs(pid, inputs) do
    receive do
      {:trace, ^pid, :call, {Jcs, :encode, [value, _]}} ->
        drain_jcs(pid, [value | inputs])
    after
      0 -> Enum.reverse(inputs)
    end
  end

  defp require_recovery! do
    Code.ensure_loaded!(Artifact)

    for {function, arity} <- [recovery_fingerprint: 2, recovery_fingerprint_for_facts: 3] do
      assert function_exported?(Artifact, function, arity),
             "recovery interface is not implemented"
    end
  end

  defp arrival(arguments, attrs \\ %{}, previous \\ nil) do
    keys =
      if previous,
        do: previous.keys,
        else: %{
          issuer: :crypto.generate_key(:eddsa, :ed25519),
          holder: :crypto.generate_key(:eddsa, :ed25519)
        }

    {issuer_public, issuer_private} = keys.issuer
    {holder_public, holder_private} = keys.holder
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})

    grant = %Grant{
      key_id: "recovery-issuer",
      issuer: "urn:example:issuer",
      grant_id: Map.get(attrs, :grant_id, "urn:example:grant"),
      audiences: ["urn:example:audience"],
      issued_at: Map.get(attrs, :issued_at, 0),
      not_before: Map.get(attrs, :not_before, 0),
      expires_at: Map.get(attrs, :expires_at, 2000),
      holder_thumbprint: thumbprint,
      operations:
        Enum.map(
          Enum.uniq(["read_record", "write_record", Map.get(attrs, :operation, "read_record")]),
          &%Operation{name: &1, selectors: [:all]}
        )
    }

    {:ok, grant_input} = V2.grant_signing_input(grant, %{})
    signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519])
    {:ok, raw_grant} = V2.assemble_compact(grant_input, signature)
    {:ok, digest} = Artifact.artifact_digest(Map.get(attrs, :artifact, "artifact"), %{})
    nonce = Map.get(attrs, :nonce)

    proof =
      struct!(Module.concat(Artifact, Proof),
        holder_public_key: holder_public,
        proof_id: Map.get(attrs, :proof_id, "urn:example:proof"),
        issued_at: Map.get(attrs, :proof_time, 1000),
        nonce: nonce,
        invocation_id: Map.get(attrs, :invocation_id, "123e4567-e89b-42d3-a456-426614174000"),
        operation: Map.get(attrs, :operation, "read_record"),
        grant_compact: raw_grant,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: Map.get(attrs, :artifact_format, "example-record")
      )

    {:ok, input} = Artifact.proof_signing_input(proof, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [holder_private, :ed25519])
    {:ok, compact} = Artifact.assemble_compact(input, signature)
    credentials = %Credentials{grant: raw_grant, proof: compact}

    expected =
      struct!(Module.concat(Artifact, ExpectedArtifact),
        trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        invocation_id: proof.invocation_id,
        operation: proof.operation,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: proof.artifact_format,
        evaluation_time: Map.get(attrs, :evaluation_time, 1000),
        clock_skew: Map.get(attrs, :clock_skew, 0),
        proof_max_age: 300,
        nonce: if(nonce, do: {:required, nonce}, else: :not_required),
        bounds: %{}
      )

    {:ok, facts} = Artifact.check_envelope(credentials, expected)

    members =
      struct!(Module.concat(Artifact, RecoveryMembers),
        authority_scope: @scope,
        caller_identity: @caller,
        invocation_id: expected.invocation_id,
        grant_hash: :crypto.hash(:sha256, raw_grant),
        artifact_digest: digest,
        artifact_format: expected.artifact_format,
        operation: expected.operation,
        cast_arguments: arguments
      )

    recovery =
      struct!(Module.concat(Artifact, RecoveryContext),
        authority_scope: @scope,
        caller_identity: @caller,
        cast_arguments: arguments
      )

    %{
      keys: keys,
      credentials: credentials,
      facts: facts,
      expected: expected,
      arguments: arguments,
      members: members,
      recovery: recovery
    }
  end
end
