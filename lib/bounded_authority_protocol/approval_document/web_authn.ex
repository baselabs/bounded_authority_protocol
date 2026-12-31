# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.WebAuthn do
  @moduledoc false

  alias BoundedAuthorityProtocol.ApprovalDocument.{AnswerFacts, Codec, Credential}
  alias BoundedAuthorityProtocol.Es256
  alias BoundedAuthorityProtocol.V1.Json

  @invalid {:error, :invalid}

  def verify(document, answer, expected, challenge, bounds) do
    credential = expected.credential

    with true <- Codec.shape?(credential, Credential.__struct__()),
         true <-
           expected.nonce == answer.nonce and credential.credential_id == answer.credential_id,
         true <- valid_identity?(document, expected, bounds),
         true <- valid_window?(credential, expected.time, bounds),
         true <-
           Codec.identifier?(expected.rp_id, bounds) and
             Codec.identifier?(expected.origin, bounds),
         :ok <- client_data(answer.client_data_json, expected.origin, challenge, bounds),
         {:ok, flags} <- authenticator_data(answer.authenticator_data, expected.rp_id),
         message = answer.authenticator_data <> :crypto.hash(:sha256, answer.client_data_json),
         true <- verify_signature(credential.public_key, message, answer.signature) do
      {:ok, flags}
    else
      _ -> @invalid
    end
  end

  def answer_facts(
        {counter, eligible, backed_up},
        %{credential: credential} = expected,
        digest,
        grant_id
      ) do
    %AnswerFacts{
      version: 1,
      document_digest: digest,
      context: expected.context,
      case_id: expected.case_id,
      revision: expected.revision,
      slot: expected.slot,
      role: expected.role,
      action: expected.action,
      nonce: expected.nonce,
      person: expected.person,
      credential_id: credential.credential_id,
      rp_id: expected.rp_id,
      origin: expected.origin,
      sign_count: counter,
      backup_eligible: eligible,
      backed_up: backed_up,
      grant_id: grant_id,
      trust: :not_evaluated
    }
  end

  defp valid_identity?(document, %{credential: credential} = expected, bounds) do
    person = expected.person

    Codec.identifier?(person, bounds) and credential.person === person and
      case expected.separation do
        :not_required ->
          true

        :required ->
          document.initiator != nil and person not in [document.initiator, document.requester]

        _ ->
          false
      end
  end

  defp valid_window?(credential, now, bounds) do
    Codec.integer?(credential.valid_from, bounds) and credential.valid_from <= now and
      (credential.valid_before == :unbounded or
         (Codec.integer?(credential.valid_before, bounds) and now < credential.valid_before))
  end

  defp client_data(bytes, origin, challenge, bounds) do
    encoded = Base.url_encode64(challenge, padding: false)

    with {:ok, {:object, members}} <- Json.decode(bytes, bounds),
         %{
           "type" => {:string, "webauthn.get"},
           "origin" => {:string, ^origin},
           "challenge" => {:string, ^encoded}
         } = fields <- Map.new(members),
         true <- Map.get(fields, "crossOrigin", {:boolean, false}) == {:boolean, false},
         false <- Map.has_key?(fields, "topOrigin") do
      :ok
    else
      _ -> @invalid
    end
  end

  defp authenticator_data(
         <<rp_hash::binary-32, flags, counter::unsigned-big-32, tail::binary>>,
         rp_id
       ) do
    eligible = :erlang.band(flags, 0x08) != 0
    backed_up = :erlang.band(flags, 0x10) != 0
    extension = :erlang.band(flags, 0x80) != 0

    if rp_hash == :crypto.hash(:sha256, rp_id) and
         :erlang.band(flags, 0x05) == 0x05 and :erlang.band(flags, 0x40) == 0 and
         (eligible or not backed_up) and extension == (tail != <<>>) do
      {:ok, {counter, eligible, backed_up}}
    else
      @invalid
    end
  end

  defp verify_signature({:es256, point}, message, signature) do
    with {:ok, raw} <- Es256.der_to_raw(signature),
         {:ok, normalized} <- Es256.normalize_low_s(raw) do
      Es256.verify_strict(message, normalized, point)
    else
      _ -> false
    end
  end

  # The guards admit only a whole modulus of 2048 to 4096 bits, an odd number, the fixed exponent
  # and a signature of the modulus width, so no input on which the backend raises reaches it.
  defp verify_signature({:rs256, <<first, _::binary>> = modulus, 65_537}, message, signature)
       when byte_size(modulus) in 256..512 and first != 0 and
              (byte_size(modulus) > 256 or first >= 128) and
              byte_size(signature) == byte_size(modulus) do
    n = :binary.decode_unsigned(modulus)
    :erlang.band(n, 1) == 1 and :crypto.verify(:rsa, :sha256, message, signature, [65_537, n])
  end

  defp verify_signature(_, _, _), do: false
end
