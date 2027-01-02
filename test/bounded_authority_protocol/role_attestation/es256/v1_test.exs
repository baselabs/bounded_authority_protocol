defmodule BoundedAuthorityProtocol.RoleAttestation.ES256.V1Test do
  use ExUnit.Case, async: true
  doctest BoundedAuthorityProtocol.RoleAttestation.ES256.V1

  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1
  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1.{AttestationFacts, DecodedAttestation}
  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1.{ExpectedAttestation, RoleAttestation}
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: EdRole
  alias BoundedAuthorityProtocol.V1.{HistoricalPublicKey, SigningInput}

  @root Path.expand(
          "../../../../priv/conformance/attestation-profiles/role-attestation-es256/v1",
          __DIR__
        )

  setup do
    profile = Path.join(@root, "profile.json") |> File.read!() |> :json.decode()
    cases = Path.join(@root, "attestation-cases.json") |> File.read!() |> :json.decode()
    issuer = Enum.find(cases, &(&1["id"] == "valid-issuer"))
    assembly = Enum.find(cases, &(&1["id"] == "assembly-exact-signing-input"))
    %{"producer" => producer, "signature" => signature} = assembly
    attestor = profile["attestor"]

    expected = %ExpectedAttestation{
      attestor: %HistoricalPublicKey{
        key_id: attestor["key_id"],
        public_key: raw(attestor["public_key"]),
        valid_from: attestor["valid_from"],
        valid_before: attestor["valid_before"]
      },
      subject_key_id: profile["subject"]["key_id"],
      subject_public_key: raw(profile["subject"]["public_key"]),
      now: profile["now"],
      bounds: %{}
    }

    attestation = %RoleAttestation{
      attestor_key_id: producer["attestor_key_id"],
      jti: producer["jti"],
      key_id: producer["key_id"],
      public_key: raw(producer["public_key"]),
      role: producer["role"],
      nbf: producer["nbf"],
      exp: producer["exp"]
    }

    %{
      compact: issuer["compact"],
      expected: expected,
      producer: attestation,
      signature: raw(signature),
      signing: assembly["signing_input"]
    }
  end

  test "the public producer, assembler, decoder, and verifier match the independent known answer",
       %{
         compact: compact,
         expected: expected,
         producer: producer,
         signature: signature,
         signing: signing
       } do
    assert {:ok, %SigningInput{kind: :role_attestation_es256} = input} =
             V1.attestation_signing_input(producer, %{})

    assert input.message == signing["message"]
    assert input.protected_segment == signing["protected_segment"]
    assert input.payload_segment == signing["payload_segment"]
    assert V1.assemble_compact(input, signature) == {:ok, compact}

    assert {:ok, %DecodedAttestation{verification: :not_evaluated} = decoded} =
             V1.decode_attestation(compact, %{})

    assert decoded.public_key == producer.public_key

    assert inspect(decoded) ==
             "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"

    assert {:ok, %AttestationFacts{trust: :not_evaluated, role: "issuer"} = facts} =
             V1.verify_attestation(compact, expected)

    assert inspect(facts) ==
             "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>"

    refute Map.has_key?(facts, :authorization)
    assert EdRole.attestation_signing_input(producer, %{}) == {:error, :invalid}
    assert EdRole.assemble_compact(input, signature) == {:error, :invalid}
    assert EdRole.verify_attestation(compact, expected) == {:error, :invalid}
  end

  test "each producer size ceiling admits equality and refuses one byte beyond it",
       %{compact: compact, producer: producer} do
    [header, payload, signature] = String.split(compact, ".")

    for {name, size} <- [
          anchor_bytes: byte_size(compact),
          compact_bytes: byte_size(compact),
          encoded_segment_bytes: Enum.max(Enum.map([header, payload, signature], &byte_size/1)),
          decoded_segment_bytes:
            Enum.max(Enum.map([header, payload, signature], &byte_size(raw(&1))))
        ] do
      assert {:ok, _} = V1.attestation_signing_input(producer, %{name => size})
      assert V1.attestation_signing_input(producer, %{name => size - 1}) == {:error, :invalid}
    end
  end

  test "malformed producer, signing input, and expected context fail closed",
       %{compact: compact, expected: expected, producer: producer, signature: signature} do
    for key <- [:public_key, :attestor_key_id, :jti, :key_id, :role, :nbf, :exp] do
      assert V1.attestation_signing_input(Map.delete(producer, key), %{}) == {:error, :invalid}
    end

    for public_key <- [<<0::256>>, <<4, 0::512>>, :not_bytes] do
      assert V1.attestation_signing_input(%{producer | public_key: public_key}, %{}) ==
               {:error, :invalid}
    end

    assert {:ok, input} = V1.attestation_signing_input(producer, %{})
    assert V1.assemble_compact(Map.delete(input, :message), signature) == {:error, :invalid}
    assert V1.assemble_compact(input, :not_bytes) == {:error, :invalid}

    for key <- [:attestor, :subject_key_id, :subject_public_key, :now, :bounds] do
      assert V1.verify_attestation(compact, Map.delete(expected, key)) == {:error, :invalid}
    end

    malformed_key = Map.delete(expected.attestor, :public_key)

    assert V1.verify_attestation(compact, %{expected | attestor: malformed_key}) ==
             {:error, :invalid}

    assert V1.decode_attestation(:not_bytes, %{}) == {:error, :invalid}
  end

  defp raw(encoded), do: Base.url_decode64!(encoded, padding: false)
end
