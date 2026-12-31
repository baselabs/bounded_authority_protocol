Code.require_file("../../test_support/delegation_fixture.ex", __DIR__)

defmodule BoundedAuthorityProtocol.ConsumptionRecordTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord, as: Record

  test "a genuine delegated record refuses by its unsupported profile name" do
    alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
    alias BoundedAuthorityProtocol.{Delegation, V1}
    alias BoundedAuthorityProtocol.DelegationFixture, as: F
    world = F.world()
    {child, holder} = F.child(world)
    assert {:ok, _} = Delegation.check_chain(F.chain(world, child), world.expected)

    record = %Record{
      amount: 10,
      unit: "USD",
      endpoint: "A",
      event_time: 200,
      grant_id: "child",
      invocation_id: "123e4567-e89b-42d3-a456-426614174000",
      operation: "accept",
      sequence: 1
    }

    assert {:ok, bytes} = Record.encode(record, %{})
    assert {:ok, digest} = Artifact.artifact_digest(bytes, %{})

    proof = %Artifact.Proof{
      holder_public_key: elem(holder, 0),
      proof_id: "record-proof",
      issued_at: 200,
      nonce: nil,
      invocation_id: record.invocation_id,
      operation: "accept",
      grant_compact: child,
      cast_arguments: {:object, [{"amount", {:integer, 10}}]},
      artifact_digest: digest,
      artifact_format: "io.bounded-authority/consumption-record"
    }

    assert {:ok, input} = Artifact.proof_signing_input(proof, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [elem(holder, 1), :ed25519])
    assert :crypto.verify(:eddsa, :none, input.message, signature, [elem(holder, 0), :ed25519])
    assert {:ok, compact} = Artifact.assemble_compact(input, signature)
    assert {:ok, _} = Artifact.decode_proof(compact, %{})

    expected = %Record.Expected{
      record: record,
      trusted_issuer: %V1.TrustedIssuer{
        key_id: "root",
        public_key: elem(world.root_key, 0)
      },
      issuer: "issuer",
      audience: "A",
      cast_arguments: proof.cast_arguments,
      evaluation_time: 200,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: :not_required,
      bounds: %{}
    }

    assert {:error, :delegated_record_unsupported} =
             Record.check(%V1.Credentials{grant: child, proof: compact}, bytes, expected)
  end

  test "closed canonical journal records validate all eight members" do
    record =
      struct!(Record,
        amount: 10,
        unit: "USD",
        endpoint: "endpoint",
        event_time: -1,
        grant_id: "grant",
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        operation: "accept",
        sequence: 1
      )

    assert {:ok, bytes} = Record.encode(record, %{})
    assert {:ok, ^record} = Record.decode(bytes, %{})
    assert {:error, :invalid} = Record.decode(" " <> bytes, %{})
    assert {:error, :invalid} = Record.encode(Map.put(record, :extra, true), %{})
    assert {:error, :invalid} = Record.encode(record, %{artifact_bytes: 1})

    for {key, value} <- [
          amount: -1,
          unit: "",
          endpoint: "",
          event_time: 1.0,
          grant_id: "",
          invocation_id: "x",
          operation: "",
          sequence: 0
        ] do
      assert {:error, :invalid} = Record.encode(Map.put(record, key, value), %{})
    end
  end
end
