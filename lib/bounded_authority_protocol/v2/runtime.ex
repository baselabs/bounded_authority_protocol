defmodule BoundedAuthorityProtocol.V2.Runtime do
  @moduledoc false

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding

  @answer_proof_fields Map.keys(Answer.Proof.__struct__())
  @answer_expected_fields Map.keys(Answer.ExpectedAnswer.__struct__())
  @answer_envelope_fields Map.keys(Answer.Envelope.__struct__())
  @answer_payload_keys ~w(ath ba_inv ba_op ba_req iat jti v)
  @answer_operation "ba.acp.permission.approve"

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{
    ArtifactFacts,
    ExpectedArtifact,
    ExpectedArtifactHolder,
    Framing,
    IngestionRecord,
    RecoveryContext,
    RecoveryMembers,
    RetainedPointer
  }

  @artifact_proof_fields Map.keys(Artifact.Proof.__struct__())
  @artifact_expected_fields Map.keys(ExpectedArtifact.__struct__())
  @artifact_facts_fields Map.keys(ArtifactFacts.__struct__())
  @recovery_members_fields Map.keys(RecoveryMembers.__struct__())
  @recovery_context_fields Map.keys(RecoveryContext.__struct__())
  @ingestion_record_fields Map.keys(IngestionRecord.__struct__())
  @retained_pointer_fields Map.keys(RetainedPointer.__struct__())
  @artifact_payload_keys ~w(ath ba_inv ba_op ba_req ba_art ba_art_f iat jti v)
  alias BoundedAuthorityProtocol.Ed25519
  alias BoundedAuthorityProtocol.HolderAdmission

  alias BoundedAuthorityProtocol.V1.{
    AnchoredExportInput,
    ArchivedObject,
    Base64Url,
    BoundaryAnchor,
    Bounds,
    ChainInput,
    CompactJws,
    ConsumptionEntry,
    Credentials,
    ExpectedAnchor,
    ExpectedAnchoredExport,
    ExpectedChain,
    ExpectedExport,
    ExpectedGrant,
    ExpectedHolder,
    ExpectedInvocation,
    ExpectedKeyTransition,
    ExpectedRequest,
    HistoricalKeyChain,
    HistoricalPublicKey,
    Jcs,
    Json,
    Jwk,
    KeyTransition,
    SigningInput,
    StringOrUri,
    TrustedIssuer,
    Uri
  }

  alias BoundedAuthorityProtocol.V2.{
    AnchoredExportCodec,
    BoundaryAnchorCodec,
    ConsumptionChain,
    DecodedGrant,
    DecodedProof,
    EnvelopeFacts,
    Grant,
    GrantFacts,
    KeyTransitionCodec,
    Operation,
    OutsideFacts,
    Proof,
    RequestDigest,
    Selector
  }

  @artifact_signing_fields Map.keys(SigningInput.__struct__())
  @grant_header_keys ~w(alg kid typ)
  @grant_payload_keys ~w(aud cnf exp iat iss jti nbf operations v)
  @proof_header_keys ~w(alg jwk typ)
  @proof_payload_keys ~w(ath ba_inv ba_op ba_req htm htu iat jti nonce v)
  @proof_payload_keys_without_nonce ~w(ath ba_inv ba_op ba_req htm htu iat jti v)
  @token_punctuation ~c"!#$%&'*+-.^_`|~"

  def encode_consumption_entry(%ConsumptionEntry{} = entry, limits) do
    fixed(fn -> ConsumptionChain.encode(entry, limits) end)
  end

  def encode_consumption_entry(_entry, _limits), do: {:error, :invalid}

  def check_chain(%ChainInput{} = input, %ExpectedChain{} = expected) do
    fixed(fn -> ConsumptionChain.check(input, expected) end)
  end

  def check_chain(_input, _expected), do: {:error, :invalid}

  def boundary_anchor_signing_input(%BoundaryAnchor{} = anchor, limits) do
    fixed(fn -> BoundaryAnchorCodec.signing_input(anchor, limits) end)
  end

  def boundary_anchor_signing_input(_anchor, _limits), do: {:error, :invalid}

  def key_transition_signing_input(%KeyTransition{} = transition, limits) do
    fixed(fn -> KeyTransitionCodec.signing_input(transition, limits) end)
  end

  def key_transition_signing_input(_transition, _limits), do: {:error, :invalid}

  def verify_historical_anchor(
        compact,
        %HistoricalPublicKey{} = key,
        %ExpectedAnchor{} = expected
      )
      when is_binary(compact) do
    fixed(fn -> BoundaryAnchorCodec.verify(compact, key, expected) end)
  end

  def verify_historical_anchor(_compact, _key, _expected), do: {:error, :invalid}

  def verify_key_transition(
        compact,
        %HistoricalPublicKey{} = current_key,
        %HistoricalPublicKey{} = next_key,
        %ExpectedKeyTransition{} = expected
      )
      when is_binary(compact) do
    fixed(fn -> KeyTransitionCodec.verify(compact, current_key, next_key, expected) end)
  end

  def verify_key_transition(_compact, _current_key, _next_key, _expected),
    do: {:error, :invalid}

  def encode_anchored_export(
        %AnchoredExportInput{} = input,
        %ExpectedExport{} = expected
      ) do
    fixed(fn -> AnchoredExportCodec.encode(input, expected) end)
  end

  def encode_anchored_export(_input, _expected), do: {:error, :invalid}

  def verify_anchored_export(
        %ArchivedObject{} = archived,
        %HistoricalKeyChain{} = key_chain,
        %ExpectedAnchoredExport{} = expected
      ) do
    fixed(fn -> AnchoredExportCodec.verify(archived, key_chain, expected) end)
  end

  def verify_anchored_export(_archived, _key_chain, _expected),
    do: {:error, :invalid}

  def grant_signing_input(%Grant{} = grant, limits) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           {:ok, header, payload} <- grant_json(grant, bounds),
           {:ok, protected} <- Jcs.encode(header, bounds),
           {:ok, payload_bytes} <- Jcs.encode(payload, bounds) do
        signing_input(:grant, protected, payload_bytes, bounds)
      end
    end)
  end

  def grant_signing_input(_grant, _limits), do: {:error, :invalid}

  def proof_signing_input(%Proof{} = proof, limits),
    do: proof_signing_input_for(proof, limits, :standard)

  def proof_signing_input(_proof, _limits), do: {:error, :invalid}

  def detached_artifact_proof_signing_input(%Artifact.Proof{} = proof, limits) do
    if strict_shape?(proof, @artifact_proof_fields),
      do: proof_signing_input_for(proof, limits, :detached_artifact),
      else: {:error, :invalid}
  end

  def detached_artifact_proof_signing_input(_, _), do: {:error, :invalid}

  def permission_answer_proof_signing_input(%Answer.Proof{} = proof, limits) do
    fixed(fn ->
      with true <- strict_shape?(proof, @answer_proof_fields),
           {:ok, bounds} <- Bounds.coerce(limits),
           {:ok, _digest, arguments} <-
             RequestEncoding.projection(proof.request, proof.selected_option, bounds),
           {:ok, _grant} <- parse_grant(proof.grant_compact, bounds) do
        proof
        |> Map.from_struct()
        |> Map.merge(%{operation: @answer_operation, cast_arguments: arguments})
        |> proof_signing_input_for(bounds, :permission_answer)
      else
        _ -> {:error, :invalid}
      end
    end)
  end

  def permission_answer_proof_signing_input(_, _), do: {:error, :invalid}

  def assemble_permission_answer_compact(
        %SigningInput{kind: :permission_answer_proof} = input,
        signature,
        limits
      )
      when is_binary(signature) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           true <- strict_shape?(input, @artifact_signing_fields),
           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),
           {:ok, _} <- parse_proof(compact, bounds, :permission_answer) do
        {:ok, compact}
      else
        _ -> {:error, :invalid}
      end
    end)
  end

  def assemble_permission_answer_compact(_, _, _), do: {:error, :invalid}

  def decode_permission_answer_proof(compact, limits) when is_binary(compact) do
    fixed(fn ->
      with {:ok, parsed} <- parse_proof(compact, limits, :permission_answer),
           do: {:ok, parsed.decoded}
    end)
  end

  def decode_permission_answer_proof(_, _), do: {:error, :invalid}

  def check_permission_answer_envelope(
        %Answer.Envelope{} = envelope,
        %Answer.ExpectedAnswer{} = expected
      ) do
    fixed(fn ->
      with true <- strict_shape?(envelope, @answer_envelope_fields),
           true <- strict_shape?(expected, @answer_expected_fields),
           true <- is_binary(envelope.grant) and is_binary(envelope.proof),
           {:ok, bounds} <- Bounds.coerce(expected.bounds),
           true <-
             RequestEncoding.allowed_option?(
               expected.allowed_options,
               envelope.selected_option,
               bounds
             ),
           {:ok, digest, arguments} <-
             RequestEncoding.projection(expected.request, envelope.selected_option, bounds) do
        context =
          Map.merge(Map.from_struct(expected), %{
            operation: @answer_operation,
            cast_arguments: arguments,
            request_digest: digest,
            selected_option: envelope.selected_option,
            bounds: bounds
          })

        check_envelope_for(envelope.grant, envelope.proof, context, :permission_answer)
      else
        _ -> {:error, :invalid}
      end
    end)
  end

  def check_permission_answer_envelope(_, _), do: {:error, :invalid}

  defp proof_signing_input_for(proof, limits, profile) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           {:ok, header, payload} <- proof_json(proof, bounds, profile),
           {:ok, protected} <- Jcs.encode(header, bounds),
           {:ok, payload_bytes} <- Jcs.encode(payload, bounds),
           :ok <- validate_produced_segments(profile, protected, payload_bytes, bounds) do
        signing_input(proof_kind(profile), protected, payload_bytes, bounds)
      end
    end)
  end

  def assemble_compact(%SigningInput{} = input, signature, limits) when is_binary(signature) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           :ok <- validate_standard_signing_kind(input.kind),
           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),
           :ok <- validate_assembled_compact(input.kind, compact, bounds) do
        {:ok, compact}
      end
    end)
  end

  def assemble_compact(_input, _signature, _limits), do: {:error, :invalid}

  def assemble_detached_artifact_compact(
        %SigningInput{kind: :detached_artifact_proof} = input,
        signature,
        limits
      )
      when is_binary(signature) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           true <- strict_shape?(input, @artifact_signing_fields),
           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),
           {:ok, _} <- parse_proof(compact, bounds, :detached_artifact) do
        {:ok, compact}
      else
        _ -> {:error, :invalid}
      end
    end)
  end

  def assemble_detached_artifact_compact(_, _, _), do: {:error, :invalid}

  def decode_detached_artifact_proof(compact, limits) when is_binary(compact) do
    fixed(fn ->
      with {:ok, parsed} <- parse_proof(compact, limits, :detached_artifact) do
        {:ok, parsed.decoded}
      end
    end)
  end

  def decode_detached_artifact_proof(_, _), do: {:error, :invalid}

  def check_detached_artifact_envelope(credentials, expected),
    do: check_detached_artifact_envelope(credentials, expected, :standard)

  def check_detached_artifact_envelope(
        %Credentials{grant: grant, proof: proof} = credentials,
        %ExpectedArtifact{} = expected,
        grant_profile
      )
      when is_binary(grant) and is_binary(proof) and grant_profile in [:standard, :offline] do
    if strict_shape?(expected, @artifact_expected_fields) and
         strict_shape?(credentials, Map.keys(Credentials.__struct__())) do
      check_envelope_for(grant, proof, expected, :detached_artifact, grant_profile)
    else
      {:error, :invalid}
    end
  end

  def check_detached_artifact_envelope(_, _, _), do: {:error, :invalid}

  def recovery_fingerprint(%RecoveryMembers{} = members, limits) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           {:ok, canonical} <- recovery_canonical_bytes(members, bounds) do
        Framing.recovery(members, canonical)
      end
    end)
  end

  def recovery_fingerprint(_members, _limits), do: {:error, :invalid}

  def recovery_fingerprint_for_facts(
        %ArtifactFacts{} = facts,
        %RecoveryContext{} = context,
        limits
      ) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           true <- valid_recovery_facts?(facts, bounds),
           true <- valid_recovery_context?(context, bounds),
           members = %RecoveryMembers{
             authority_scope: context.authority_scope,
             caller_identity: context.caller_identity,
             invocation_id: facts.invocation_id,
             grant_hash: facts.grant_hash,
             artifact_digest: facts.artifact_digest,
             artifact_format: facts.artifact_format,
             operation: facts.operation,
             cast_arguments: context.cast_arguments
           },
           {:ok, canonical} <- recovery_canonical_bytes(members, bounds),
           {:ok, request_hash} <- RequestDigest.digest_raw_from_canonical(canonical),
           true <- secure_equal?(request_hash, facts.request_hash) do
        Framing.recovery(members, canonical)
      else
        _invalid -> {:error, :invalid}
      end
    end)
  end

  def recovery_fingerprint_for_facts(_facts, _context, _limits), do: {:error, :invalid}

  def ingestion_reference_digest(%ArtifactFacts{} = facts, %IngestionRecord{} = record, limits) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           true <- valid_recovery_facts?(facts, bounds),
           true <- valid_ingestion_fact_integers?(facts, bounds),
           true <- valid_ingestion_record?(record, bounds) do
        Framing.ingestion(facts, record)
      else
        _invalid -> {:error, :invalid}
      end
    end)
  end

  def ingestion_reference_digest(_facts, _record, _limits), do: {:error, :invalid}

  def decode_grant(compact, limits) when is_binary(compact) do
    fixed(fn ->
      with {:ok, parsed} <- parse_grant(compact, limits) do
        {:ok, parsed.decoded}
      end
    end)
  end

  def decode_grant(_compact, _limits), do: {:error, :invalid}

  def decode_proof(compact, limits) when is_binary(compact) do
    fixed(fn ->
      with {:ok, parsed} <- parse_proof(compact, limits) do
        {:ok, parsed.decoded}
      end
    end)
  end

  def decode_proof(_compact, _limits), do: {:error, :invalid}

  def verify_grant(
        compact,
        %TrustedIssuer{} = trusted,
        %ExpectedGrant{} = expected
      )
      when is_binary(compact) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(expected.bounds),
           :ok <- validate_trusted_issuer(trusted, bounds),
           :ok <- validate_expected_grant(expected, bounds),
           {:ok, parsed} <- parse_grant(compact, bounds),
           {:ok, fingerprint} <- verify_grant_parsed(parsed, trusted, expected, bounds) do
        {:ok, grant_facts(parsed.decoded, fingerprint, expected.audience)}
      end
    end)
  end

  def verify_grant(_compact, _trusted, _expected), do: {:error, :invalid}

  def check_envelope(
        %Credentials{grant: grant, proof: proof},
        %ExpectedRequest{} = expected
      )
      when is_binary(grant) and is_binary(proof) do
    check_envelope_for(grant, proof, expected, :standard)
  end

  def check_envelope(_credentials, _expected), do: {:error, :invalid}

  def verify_holder(
        %Credentials{} = credentials,
        %ExpectedHolder{} = expected
      )
      when map_size(expected) == 11 do
    verify_holder_for(credentials, expected, :standard)
  end

  def verify_holder(_credentials, _expected), do: {:error, :invalid}

  def verify_detached_artifact_holder(
        %Credentials{} = credentials,
        %ExpectedArtifactHolder{} = expected
      )
      when map_size(expected) == 11 do
    verify_holder_for(credentials, expected, :detached_artifact)
  end

  def verify_detached_artifact_holder(_credentials, _expected), do: {:error, :invalid}

  def check_request(admission, expected),
    do: covered(classify_request(admission, expected))

  def classify_request(admission, expected),
    do: classify_request_for(admission, expected, :standard)

  def check_detached_artifact_request(admission, expected),
    do: covered(classify_detached_artifact_request(admission, expected))

  def classify_detached_artifact_request(admission, expected),
    do: classify_request_for(admission, expected, :detached_artifact)

  defp verify_holder_for(
         %Credentials{grant: grant, proof: proof} = credentials,
         expected,
         profile
       )
       when is_binary(grant) and is_binary(proof) and map_size(credentials) == 3 do
    fixed(fn ->
      with %TrustedIssuer{} = issuer when map_size(issuer) == 3 <- expected.trusted_issuer,
           {:ok, bounds} <- Bounds.coerce(expected.bounds),
           :ok <- validate_expected_target(expected, bounds, profile),
           :ok <- validate_expected_holder(expected, bounds, profile),
           {:ok, {grant_parsed, proof_parsed, fingerprint}} <-
             parse_holder(grant, proof, expected, bounds, profile, :standard) do
        admit_holder(grant, grant_parsed, proof_parsed, expected, bounds, profile, fingerprint)
      else
        _failure -> {:error, :invalid}
      end
    end)
  end

  defp verify_holder_for(_credentials, _expected, _profile), do: {:error, :invalid}

  defp classify_request_for(admission, %ExpectedInvocation{} = expected, profile)
       when map_size(expected) == 4 do
    fixed(fn ->
      with {:ok, {_grant, _proof, _audience, _fingerprint, bounds} = context} <-
             HolderAdmission.context(admission, 2, profile),
           {:ok, request_hash} <- validate_expected_invocation(expected, bounds) do
        classify_binding(context, expected, request_hash, profile)
      end
    end)
  end

  defp classify_request_for(_admission, _expected, _profile), do: {:error, :invalid}

  defp check_envelope_for(grant, proof, expected, profile, grant_profile \\ :standard) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(expected.bounds),
           :ok <- preflight_expected_target(expected, bounds, profile),
           :ok <- validate_expected_holder(expected, bounds, profile),
           {:ok, request_hash} <- validate_expected_invocation(expected, bounds),
           {:ok, holder} <- parse_holder(grant, proof, expected, bounds, profile, grant_profile) do
        check_parsed_envelope(
          grant,
          holder,
          expected,
          bounds,
          request_hash,
          profile,
          grant_profile
        )
      end
    end)
  end

  defp check_parsed_envelope(
         grant,
         {grant_parsed, proof_parsed, fingerprint},
         expected,
         bounds,
         request_hash,
         profile,
         grant_profile
       )
       when profile == :detached_artifact or
              (profile == :standard and grant_profile == :standard) do
    with {:ok, admission} <-
           admit_holder(grant, grant_parsed, proof_parsed, expected, bounds, profile, fingerprint),
         {:ok, context} <- HolderAdmission.context(admission, 2, profile) do
      bind_request(context, expected, request_hash, profile)
    end
  end

  defp check_parsed_envelope(
         grant,
         {grant_parsed, proof_parsed, fingerprint},
         expected,
         bounds,
         request_hash,
         profile,
         _grant_profile
       ) do
    with :ok <-
           verify_proof_target(
             proof_parsed.decoded,
             grant,
             grant_parsed,
             expected,
             bounds,
             profile
           ),
         :ok <- verify_request_digest(proof_parsed.decoded, expected, request_hash),
         :ok <- verify_proof_time(proof_parsed.decoded, expected),
         :ok <- verify_selectors(grant_parsed, expected, bounds),
         :ok <- verify_holder_signature(proof_parsed) do
      {:ok, envelope_facts(grant_parsed, proof_parsed.decoded, expected, fingerprint, profile)}
    end
  end

  defp parse_holder(grant, proof, expected, bounds, profile, grant_profile) do
    grant_expected = %ExpectedGrant{
      issuer: expected.issuer,
      audience: expected.audience,
      evaluation_time: expected.evaluation_time,
      clock_skew: expected.clock_skew,
      bounds: bounds
    }

    with {:ok, grant_parsed} <- parse_grant(grant, bounds, grant_profile),
         {:ok, fingerprint} <-
           verify_grant_parsed(grant_parsed, expected.trusted_issuer, grant_expected, bounds),
         {:ok, proof_parsed} <- parse_proof(proof, bounds, profile) do
      {:ok, {grant_parsed.decoded, proof_parsed, fingerprint}}
    end
  end

  defp admit_holder(grant, checked_grant, proof_parsed, expected, bounds, profile, fingerprint) do
    with :ok <-
           verify_proof_target(
             proof_parsed.decoded,
             grant,
             checked_grant,
             expected,
             bounds,
             profile
           ),
         :ok <- verify_proof_time(proof_parsed.decoded, expected),
         :ok <- verify_holder_signature(proof_parsed) do
      admission =
        HolderAdmission.new(
          2,
          profile,
          checked_grant,
          proof_parsed.decoded,
          expected.audience,
          fingerprint,
          bounds
        )

      {:ok, admission}
    end
  end

  defp bind_request(context, expected, request_hash, profile),
    do: covered(classify_binding(context, expected, request_hash, profile))

  defp covered({:ok, facts}), do: {:ok, facts}
  defp covered(_refused), do: {:error, :invalid}

  # The grant is consulted only after the proof is bound to this exact request.
  defp classify_binding(
         {grant, proof, audience, fingerprint, bounds},
         expected,
         request_hash,
         profile
       ) do
    with :ok <- verify_request_digest(proof, expected, request_hash) do
      facts = envelope_facts(grant, proof, %{audience: audience}, fingerprint, profile)

      case classify_operation(grant, expected, bounds) do
        :match -> {:ok, facts}
        :outside -> {:outside, struct!(outside_facts(profile), Map.from_struct(facts))}
        {:error, :invalid} -> {:error, :invalid}
      end
    end
  end

  defp outside_facts(:standard), do: OutsideFacts
  defp outside_facts(:detached_artifact), do: Artifact.OutsideFacts

  @doc false
  def check_delegated_envelope(
        %Credentials{grant: grant, proof: proof},
        %ExpectedRequest{} = expected
      ),
      do: check_envelope_for(grant, proof, expected, :standard, :delegated)

  def check_delegated_envelope(_, _), do: {:error, :invalid}

  defp parse_grant(compact, limits, profile \\ :standard)

  defp parse_grant(compact, limits, :delegated) do
    with {:ok, value} <- BoundedAuthorityProtocol.Delegation.decode_grant(compact, limits),
         {:ok, {h, p, s}} <- CompactJws.scan(compact, limits),
         {:ok, signature} <- Base64Url.decode(s, limits) do
      {:ok,
       %{
         decoded: value.grant,
         offline_limits: value.limits,
         signature: signature,
         message: h <> "." <> p
       }}
    end
  end

  defp parse_grant(compact, limits, profile) do
    case parse_grant_validated(compact, limits, profile) do
      {:ok, parsed} -> {:ok, parsed}
      _failure -> {:error, :invalid}
    end
  end

  defp parse_grant_validated(compact, limits, profile) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, {protected_segment, payload_segment, signature_segment}} <-
           CompactJws.scan(compact, bounds),
         {:ok, protected_bytes} <- Base64Url.decode(protected_segment, bounds),
         {:ok, payload_bytes} <- Base64Url.decode(payload_segment, bounds),
         {:ok, signature} <- Base64Url.decode(signature_segment, bounds),
         true <- byte_size(signature) == bounds.signature_bytes,
         {:ok, {:object, header_members}} <- Json.decode(protected_bytes, bounds),
         {:ok, {:object, payload_members}} <- Json.decode(payload_bytes, bounds),
         {:ok, header} <- closed_map(header_members, @grant_header_keys),
         {:ok, payload} <- closed_map(payload_members, grant_payload_keys(profile)),
         :ok <-
           canonical_profile_bytes(
             header_members,
             payload_members,
             protected_bytes,
             payload_bytes,
             bounds,
             profile
           ),
         {:ok, standard_header, offline_limits} <-
           grant_profile_fields(header, payload, bounds, profile),
         {:ok, decoded} <- decode_grant_fields(standard_header, payload, bounds) do
      {:ok,
       %{
         decoded: decoded,
         offline_limits: offline_limits,
         signature: signature,
         message: protected_segment <> "." <> payload_segment
       }}
    end
  end

  defp grant_payload_keys(:standard), do: @grant_payload_keys
  defp grant_payload_keys(:offline), do: ["ba_offline" | @grant_payload_keys]

  defp grant_profile_fields(header, _payload, _bounds, :standard), do: {:ok, header, nil}

  defp grant_profile_fields(header, payload, bounds, :offline) do
    with {:string, "ba+cap-offline"} <- header["typ"],
         {:integer, issued_at} <- payload["iat"],
         {:integer, expires_at} <- payload["exp"],
         {:ok, limits} <-
           BoundedAuthorityProtocol.OfflineGrant.decode_limits(
             payload["ba_offline"],
             issued_at,
             expires_at,
             bounds
           ),
         {:ok, audiences} <- decode_audiences(payload["aud"], bounds),
         true <- limits.value * limits.count * length(audiences) <= 9_223_372_036_854_775_807 do
      {:ok, Map.put(header, "typ", {:string, "ba+cap"}), limits}
    else
      _ -> {:error, :invalid}
    end
  end

  @doc false
  def decode_offline_grant(compact, limits) do
    fixed(fn ->
      with {:ok, parsed} <- parse_grant(compact, limits, :offline) do
        {:ok,
         %BoundedAuthorityProtocol.OfflineGrant.DecodedGrant{
           grant: parsed.decoded,
           limits: parsed.offline_limits
         }}
      end
    end)
  end

  @doc false
  def verify_offline_grant(compact, %TrustedIssuer{} = trusted, %ExpectedGrant{} = expected) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(expected.bounds),
           :ok <- validate_trusted_issuer(trusted, bounds),
           :ok <- validate_expected_grant(expected, bounds),
           {:ok, parsed} <- parse_grant(compact, bounds, :offline),
           {:ok, fingerprint} <- verify_grant_parsed(parsed, trusted, expected, bounds) do
        {:ok,
         %BoundedAuthorityProtocol.OfflineGrant.Facts{
           grant: grant_facts(parsed.decoded, fingerprint, expected.audience),
           window_end: parsed.offline_limits.window_end
         }}
      end
    end)
  end

  def verify_offline_grant(_, _, _), do: {:error, :invalid}

  @doc false
  def check_offline_envelope(
        %Credentials{grant: grant, proof: proof},
        %ExpectedRequest{} = expected
      ) do
    with {:ok, decoded} <- decode_offline_grant(grant, expected.bounds),
         {:ok, facts} <- check_envelope_for(grant, proof, expected, :standard, :offline) do
      limits = decoded.limits

      {:ok,
       %BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts{
         envelope: facts,
         window_end: limits.window_end,
         offline_path: [
           %{
             digest: :crypto.hash(:sha256, grant),
             count: limits.count,
             value: limits.value
           }
         ]
       }}
    end
  end

  def check_offline_envelope(_, _), do: {:error, :invalid}

  defp parse_proof(compact, limits), do: parse_proof(compact, limits, :standard)

  defp parse_proof(compact, limits, profile) do
    case parse_proof_validated(compact, limits, profile) do
      {:ok, parsed} -> {:ok, parsed}
      _failure -> {:error, :invalid}
    end
  end

  defp parse_proof_validated(compact, limits, profile) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, {protected_segment, payload_segment, signature_segment}} <-
           CompactJws.scan(compact, bounds),
         {:ok, protected_bytes} <- Base64Url.decode(protected_segment, bounds),
         {:ok, payload_bytes} <- Base64Url.decode(payload_segment, bounds),
         {:ok, signature} <- Base64Url.decode(signature_segment, bounds),
         true <- byte_size(signature) == bounds.signature_bytes,
         {:ok, {:object, header_members}} <- Json.decode(protected_bytes, bounds),
         {:ok, {:object, payload_members}} <- Json.decode(payload_bytes, bounds),
         :ok <-
           canonical_profile_bytes(
             header_members,
             payload_members,
             protected_bytes,
             payload_bytes,
             bounds,
             profile
           ),
         {:ok, header} <- closed_map(header_members, @proof_header_keys),
         {:ok, payload} <- closed_proof_payload(payload_members, profile),
         {:ok, decoded} <- decode_proof_fields(header, payload, bounds, profile) do
      {:ok,
       %{
         decoded: decoded,
         signature: signature,
         message: protected_segment <> "." <> payload_segment
       }}
    end
  end

  defp decode_grant_fields(header, payload, bounds) do
    with {:string, "EdDSA"} <- header["alg"],
         {:string, "ba+cap"} <- header["typ"],
         {:string, key_id} <- header["kid"],
         true <- valid_key_id?(key_id, bounds) do
      decode_grant_payload(payload, key_id, bounds)
    else
      _failure -> {:error, :invalid}
    end
  end

  defp decode_grant_payload(payload, key_id, bounds) do
    with {:integer, 2} <- payload["v"],
         {:string, issuer} <- payload["iss"],
         true <- valid_identifier?(issuer, bounds),
         {:string, grant_id} <- payload["jti"],
         true <- valid_identifier?(grant_id, bounds),
         {:ok, audiences} <- decode_audiences(payload["aud"], bounds),
         true <- unique?(audiences),
         {:integer, issued_at} <- payload["iat"],
         {:integer, not_before} <- payload["nbf"],
         {:integer, expires_at} <- payload["exp"],
         true <- coherent_times?(issued_at, not_before, expires_at),
         {:object, confirmation_members} <- payload["cnf"],
         {:ok, confirmation} <- closed_map(confirmation_members, ["jkt"]),
         {:string, holder_thumbprint_encoded} <- confirmation["jkt"],
         {:ok, holder_thumbprint} <- Base64Url.decode(holder_thumbprint_encoded, bounds),
         true <- byte_size(holder_thumbprint) == bounds.digest_bytes,
         {:array, operation_values} <- payload["operations"],
         {:ok, operations} <- operations(operation_values, bounds),
         true <- unique?(Enum.map(operations, & &1.name)) do
      {:ok,
       %DecodedGrant{
         version: 2,
         key_id: key_id,
         issuer: issuer,
         grant_id: grant_id,
         audiences: audiences,
         issued_at: issued_at,
         not_before: not_before,
         expires_at: expires_at,
         holder_thumbprint: holder_thumbprint,
         operations: operations,
         verification: :not_evaluated
       }}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp decode_proof_fields(header, payload, bounds, profile) do
    with {:string, "EdDSA"} <- header["alg"],
         true <- header["typ"] == {:string, proof_type(profile)},
         {:object, jwk_members} <- header["jwk"],
         {:ok, jwk_bytes} <- Jcs.encode({:object, jwk_members}, bounds),
         {:ok, holder_public_key} <- Jwk.decode_public(jwk_bytes, bounds),
         {:ok, holder_thumbprint} <- Jwk.thumbprint_raw(jwk_bytes, bounds),
         {:integer, 2} <- payload["v"],
         {:string, proof_id} <- payload["jti"],
         true <- valid_identifier?(proof_id, bounds),
         {:ok, target_fields} <- decode_proof_target(payload, bounds, profile),
         {:integer, issued_at} <- payload["iat"],
         {:ok, nonce} <- optional_nonce(payload, bounds),
         {:string, invocation_id} <- payload["ba_inv"],
         true <- valid_uuid?(invocation_id),
         {:string, operation} <- payload["ba_op"],
         true <- valid_operation?(operation, bounds),
         {:string, grant_hash_encoded} <- payload["ath"],
         {:ok, grant_hash} <- Base64Url.decode(grant_hash_encoded, bounds),
         true <- byte_size(grant_hash) == bounds.digest_bytes,
         {:string, request_hash_encoded} <- payload["ba_req"],
         {:ok, request_hash} <- Base64Url.decode(request_hash_encoded, bounds),
         true <- byte_size(request_hash) == bounds.digest_bytes do
      {:ok,
       struct!(
         decoded_proof_module(profile),
         Map.merge(target_fields, %{
           version: 2,
           proof_id: proof_id,
           issued_at: issued_at,
           nonce: nonce,
           invocation_id: invocation_id,
           operation: operation,
           grant_hash: grant_hash,
           request_hash: request_hash,
           holder_public_key: holder_public_key,
           holder_thumbprint: holder_thumbprint,
           verification: :not_evaluated
         })
       )}
    else
      _failure -> {:error, :invalid}
    end
  end

  # The approval profile uses the same standard payload rules with no JWS header.
  @doc false
  def approval_grant_payload(members, %Bounds{} = bounds) do
    with {:ok, payload} <- closed_map(members, @grant_payload_keys) do
      decode_grant_payload(payload, nil, bounds)
    end
  end

  @doc false
  def approval_grant_signing_input(payload, key_id, %Bounds{} = bounds) do
    with true <- valid_key_id?(key_id, bounds),
         {:ok, protected} <- Jcs.encode(grant_header(key_id), bounds),
         true <- byte_size(protected) <= bounds.decoded_segment_bytes do
      signing_input(:grant, protected, payload, bounds)
    else
      _failure -> {:error, :invalid}
    end
  end

  defp grant_header(key_id) do
    {:object,
     [
       {"alg", {:string, "EdDSA"}},
       {"kid", {:string, key_id}},
       {"typ", {:string, "ba+cap"}}
     ]}
  end

  defp grant_json(grant, bounds) do
    with true <- valid_key_id?(grant.key_id, bounds),
         true <- valid_identifier?(grant.issuer, bounds),
         true <- valid_identifier?(grant.grant_id, bounds),
         true <- valid_string_list?(grant.audiences, bounds.audiences, bounds.identifier_bytes),
         true <- unique?(grant.audiences),
         true <- coherent_times?(grant.issued_at, grant.not_before, grant.expires_at),
         true <-
           is_binary(grant.holder_thumbprint) and
             byte_size(grant.holder_thumbprint) == bounds.digest_bytes,
         {:ok, operation_values} <- encode_operations(grant.operations, bounds) do
      header = grant_header(grant.key_id)

      payload =
        {:object,
         [
           {"aud", {:array, Enum.map(grant.audiences, &{:string, &1})}},
           {"cnf",
            {:object,
             [
               {"jkt", {:string, Base.url_encode64(grant.holder_thumbprint, padding: false)}}
             ]}},
           {"exp", {:integer, grant.expires_at}},
           {"iat", {:integer, grant.issued_at}},
           {"iss", {:string, grant.issuer}},
           {"jti", {:string, grant.grant_id}},
           {"nbf", {:integer, grant.not_before}},
           {"operations", {:array, operation_values}},
           {"v", {:integer, 2}}
         ]}

      {:ok, header, payload}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp proof_json(proof, bounds, profile) do
    with true <-
           is_binary(proof.holder_public_key) and
             byte_size(proof.holder_public_key) == bounds.public_key_bytes,
         {:ok, jwk_bytes} <- Jwk.encode_public(proof.holder_public_key, bounds),
         {:ok, jwk} <- Json.decode(jwk_bytes, bounds),
         true <- valid_identifier?(proof.proof_id, bounds),
         {:ok, target_members} <- proof_target_json(proof, bounds, profile),
         true <- is_integer(proof.issued_at),
         true <- valid_optional_nonce?(proof.nonce, bounds),
         true <- valid_uuid?(proof.invocation_id),
         true <- valid_operation?(proof.operation, bounds),
         {:ok, grant_hash} <- CompactJws.ath(proof.grant_compact, bounds),
         {:ok, request_hash} <-
           RequestDigest.digest(proof.operation, proof.cast_arguments, bounds) do
      header =
        {:object,
         [
           {"alg", {:string, "EdDSA"}},
           {"jwk", jwk},
           {"typ", {:string, proof_type(profile)}}
         ]}

      payload_members =
        [
          {"ath", {:string, grant_hash}},
          {"ba_inv", {:string, proof.invocation_id}},
          {"ba_op", {:string, proof.operation}},
          {"ba_req", {:string, request_hash}},
          {"iat", {:integer, proof.issued_at}},
          {"jti", {:string, proof.proof_id}},
          {"v", {:integer, 2}}
        ] ++ target_members

      payload_members =
        if is_binary(proof.nonce) do
          [{"nonce", {:string, proof.nonce}} | payload_members]
        else
          payload_members
        end

      {:ok, header, {:object, payload_members}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp verify_grant_parsed(parsed, trusted, expected, bounds) do
    grant = parsed.decoded

    with true <- secure_equal?(grant.key_id, trusted.key_id),
         true <- secure_equal?(grant.issuer, expected.issuer),
         true <- Enum.any?(grant.audiences, &secure_equal?(&1, expected.audience)),
         true <- grant.issued_at <= expected.evaluation_time + expected.clock_skew,
         true <- grant.not_before <= expected.evaluation_time + expected.clock_skew,
         true <- grant.expires_at > expected.evaluation_time - expected.clock_skew,
         true <- verify_signature(parsed.message, parsed.signature, trusted.public_key),
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(trusted.public_key, bounds) do
      {:ok, fingerprint}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp verify_proof_target(proof, grant_compact, grant, expected, bounds, profile) do
    with true <- secure_equal?(proof.holder_thumbprint, grant.holder_thumbprint),
         {:ok, grant_hash} <- CompactJws.hash(grant_compact, bounds),
         true <- secure_equal?(proof.grant_hash, grant_hash),
         true <- proof_target_matches?(proof, expected, profile) do
      :ok
    else
      _failure -> {:error, :invalid}
    end
  end

  defp verify_proof_time(proof, expected) do
    with true <-
           proof.issued_at >=
             expected.evaluation_time - expected.proof_max_age - expected.clock_skew,
         true <- proof.issued_at <= expected.evaluation_time + expected.clock_skew,
         true <- nonce_matches?(proof.nonce, expected.nonce) do
      :ok
    else
      _failure -> {:error, :invalid}
    end
  end

  defp verify_holder_signature(%{
         message: message,
         signature: signature,
         decoded: %{holder_public_key: public_key}
       }) do
    if verify_signature(message, signature, public_key),
      do: :ok,
      else: {:error, :invalid}
  end

  defp verify_request_digest(proof, expected, request_hash) do
    with true <- secure_equal?(proof.invocation_id, expected.invocation_id),
         true <- secure_equal?(proof.operation, expected.operation),
         true <- secure_equal?(proof.request_hash, request_hash) do
      :ok
    else
      _failure -> {:error, :invalid}
    end
  end

  defp verify_selectors(grant, expected, bounds) do
    case classify_operation(grant, expected, bounds) do
      :match -> :ok
      _refused -> {:error, :invalid}
    end
  end

  # Decoding admits each operation name once, so an absent name is the only lookup failure.
  defp classify_operation(grant, expected, bounds) do
    case unique_operation(grant.operations, expected.operation) do
      {:ok, operation} ->
        Selector.classify(operation.selectors, expected.cast_arguments, bounds)

      {:error, :invalid} ->
        :outside
    end
  end

  defp validate_trusted_issuer(%TrustedIssuer{} = trusted, bounds) do
    if valid_key_id?(trusted.key_id, bounds) and is_binary(trusted.public_key) and
         byte_size(trusted.public_key) == bounds.public_key_bytes and
         Ed25519.acceptable_public_key?(trusted.public_key) do
      :ok
    else
      {:error, :invalid}
    end
  end

  defp validate_expected_grant(%ExpectedGrant{} = expected, bounds) do
    if valid_identifier?(expected.issuer, bounds) and
         valid_identifier?(expected.audience, bounds) and is_integer(expected.evaluation_time) and
         is_integer(expected.clock_skew) and expected.clock_skew >= 0 and
         expected.clock_skew <= bounds.clock_skew do
      :ok
    else
      {:error, :invalid}
    end
  end

  # Retain the later target check to preserve the shared context validation path.
  defp preflight_expected_target(expected, bounds, :permission_answer),
    do: validate_expected_target(expected, bounds, :permission_answer)

  defp preflight_expected_target(expected, bounds, :detached_artifact),
    do: validate_expected_target(expected, bounds, :detached_artifact)

  defp preflight_expected_target(_expected, _bounds, :standard), do: :ok

  defp validate_expected_holder(expected, bounds, profile) do
    grant_expected = %ExpectedGrant{
      issuer: expected.issuer,
      audience: expected.audience,
      evaluation_time: expected.evaluation_time,
      clock_skew: expected.clock_skew,
      bounds: bounds
    }

    with :ok <- validate_trusted_issuer(expected.trusted_issuer, bounds),
         :ok <- validate_expected_grant(grant_expected, bounds),
         :ok <- validate_expected_target(expected, bounds, profile),
         true <-
           is_integer(expected.proof_max_age) and expected.proof_max_age > 0 and
             expected.proof_max_age <= bounds.proof_max_age,
         true <- valid_nonce_expectation?(expected.nonce, bounds) do
      :ok
    else
      _failure -> {:error, :invalid}
    end
  end

  defp validate_expected_invocation(expected, bounds) do
    with true <- valid_uuid?(expected.invocation_id),
         true <- valid_operation?(expected.operation, bounds) do
      RequestDigest.digest_raw(expected.operation, expected.cast_arguments, bounds)
    else
      _failure -> {:error, :invalid}
    end
  end

  defp grant_facts(grant, fingerprint, audience) do
    %GrantFacts{
      version: 2,
      issuer: grant.issuer,
      grant_id: grant.grant_id,
      issuer_key_fingerprint: fingerprint,
      holder_thumbprint: grant.holder_thumbprint,
      matched_audience: audience,
      issued_at: grant.issued_at,
      not_before: grant.not_before,
      expires_at: grant.expires_at,
      authorization: :not_evaluated
    }
  end

  defp envelope_facts(grant, proof, expected, fingerprint, :standard) do
    %EnvelopeFacts{
      version: 2,
      issuer: grant.issuer,
      grant_id: grant.grant_id,
      issuer_key_fingerprint: fingerprint,
      holder_thumbprint: grant.holder_thumbprint,
      matched_audience: expected.audience,
      issued_at: grant.issued_at,
      not_before: grant.not_before,
      expires_at: grant.expires_at,
      authorization: :not_evaluated,
      proof_id: proof.proof_id,
      invocation_id: proof.invocation_id,
      operation: proof.operation,
      target_uri: proof.target_uri,
      grant_hash: proof.grant_hash,
      request_hash: proof.request_hash,
      proof_issued_at: proof.issued_at
    }
  end

  defp envelope_facts(grant, proof, expected, fingerprint, :detached_artifact) do
    grant = Map.from_struct(grant_facts(grant, fingerprint, expected.audience))

    struct!(
      ArtifactFacts,
      Map.merge(grant, %{
        proof_id: proof.proof_id,
        invocation_id: proof.invocation_id,
        operation: proof.operation,
        grant_hash: proof.grant_hash,
        request_hash: proof.request_hash,
        proof_issued_at: proof.issued_at,
        artifact_digest: proof.artifact_digest,
        artifact_format: proof.artifact_format
      })
    )
  end

  defp envelope_facts(grant, proof, expected, fingerprint, :permission_answer) do
    grant = Map.from_struct(grant_facts(grant, fingerprint, expected.audience))

    struct!(
      Answer.PermissionAnswerFacts,
      Map.merge(grant, %{
        proof_id: proof.proof_id,
        proof_issued_at: proof.issued_at,
        invocation_id: proof.invocation_id,
        operation: proof.operation,
        grant_hash: proof.grant_hash,
        request_hash: proof.request_hash,
        request_digest: expected.request_digest,
        request_operation: expected.request.operation,
        session_id: expected.request.session_id,
        selected_option: expected.selected_option
      })
    )
  end

  defp validate_produced_segments(:standard, _protected, _payload, _bounds), do: :ok

  defp validate_produced_segments(:permission_answer, protected, payload, bounds),
    do: validate_produced_segments(:detached_artifact, protected, payload, bounds)

  defp validate_produced_segments(:detached_artifact, protected, payload, bounds) do
    with true <- byte_size(protected) <= bounds.decoded_segment_bytes,
         true <- byte_size(payload) <= bounds.decoded_segment_bytes,
         {:ok, _header} <- Json.decode(protected, bounds),
         {:ok, _claims} <- Json.decode(payload, bounds) do
      :ok
    else
      _ -> {:error, :invalid}
    end
  end

  defp signing_input(kind, protected_bytes, payload_bytes, bounds) do
    protected_segment = Base.url_encode64(protected_bytes, padding: false)
    payload_segment = Base.url_encode64(payload_bytes, padding: false)
    message = protected_segment <> "." <> payload_segment

    if byte_size(protected_segment) <= bounds.encoded_segment_bytes and
         byte_size(payload_segment) <= bounds.encoded_segment_bytes and
         byte_size(message) + 1 + 86 <= bounds.compact_bytes do
      {:ok,
       %SigningInput{
         kind: kind,
         protected_segment: protected_segment,
         payload_segment: payload_segment,
         message: message
       }}
    else
      {:error, :invalid}
    end
  end

  defp encode_operations(operations, bounds) when is_list(operations) do
    with true <- nonempty_bounded?(operations, bounds.operations),
         true <- Enum.all?(operations, &match?(%Operation{}, &1)),
         true <- unique?(Enum.map(operations, & &1.name)) do
      map_ok(operations, &encode_operation(&1, bounds))
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_operations(_operations, _bounds), do: {:error, :invalid}

  defp encode_operation(%Operation{name: name, selectors: selectors}, bounds) do
    with true <- valid_operation?(name, bounds),
         true <- nonempty_bounded?(selectors, bounds.selectors),
         {:ok, encoded_selectors} <- map_ok(selectors, &encode_selector(&1, bounds)) do
      {:ok,
       {:object,
        [
          {"name", {:string, name}},
          {"selectors", {:array, encoded_selectors}}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_selector(:all, _bounds),
    do: {:ok, {:object, [{"kind", {:string, "all"}}]}}

  defp encode_selector({:equals, path, value}, bounds) do
    with true <- valid_path?(path, bounds),
         {:ok, _encoded} <- Jcs.encode(value, bounds),
         true <- Selector.integral_float_free?(value) do
      {:ok,
       {:object,
        [
          {"kind", {:string, "equals"}},
          {"path", {:array, Enum.map(path, &{:string, &1})}},
          {"value", value}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_selector({:one_of, path, values}, bounds) do
    with true <- valid_path?(path, bounds),
         true <- nonempty_bounded?(values, bounds.one_of_values),
         true <- Enum.all?(values, &match?({:ok, _}, Jcs.encode(&1, bounds))),
         true <- Enum.all?(values, &Selector.integral_float_free?/1) do
      {:ok,
       {:object,
        [
          {"kind", {:string, "one_of"}},
          {"path", {:array, Enum.map(path, &{:string, &1})}},
          {"values", {:array, values}}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_selector({:lte, path, bound}, bounds) do
    with true <- valid_path?(path, bounds),
         true <- numeric_bound?(bound),
         {:ok, _encoded} <- Jcs.encode(bound, bounds),
         true <- Selector.integral_float_free?(bound) do
      {:ok,
       {:object,
        [
          {"kind", {:string, "lte"}},
          {"path", {:array, Enum.map(path, &{:string, &1})}},
          {"value", bound}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_selector({:gte, path, bound}, bounds) do
    with true <- valid_path?(path, bounds),
         true <- numeric_bound?(bound),
         {:ok, _encoded} <- Jcs.encode(bound, bounds),
         true <- Selector.integral_float_free?(bound) do
      {:ok,
       {:object,
        [
          {"kind", {:string, "gte"}},
          {"path", {:array, Enum.map(path, &{:string, &1})}},
          {"value", bound}
        ]}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp encode_selector(_selector, _bounds), do: {:error, :invalid}

  defp operations(values, bounds) when is_list(values) do
    with true <- nonempty_bounded?(values, bounds.operations),
         {:ok, decoded} <- map_ok(values, &operation(&1, bounds)) do
      {:ok, decoded}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp operation({:object, members}, bounds) do
    with {:ok, operation} <- closed_map(members, ["name", "selectors"]),
         {:string, name} <- operation["name"],
         true <- valid_operation?(name, bounds),
         {:array, selector_values} <- operation["selectors"],
         true <- nonempty_bounded?(selector_values, bounds.selectors),
         {:ok, selectors} <- map_ok(selector_values, &selector(&1, bounds)) do
      {:ok, %Operation{name: name, selectors: selectors}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp operation(_value, _bounds), do: {:error, :invalid}

  defp selector({:object, members}, bounds) do
    case closed_map_one_of(members, [
           ["kind"],
           ["kind", "path", "value"],
           ["kind", "path", "values"]
         ]) do
      {:ok, %{"kind" => {:string, "all"}}} ->
        {:ok, :all}

      {:ok,
       %{
         "kind" => {:string, "equals"},
         "path" => {:array, path_values},
         "value" => value
       }} ->
        with {:ok, path} <- strings(path_values, bounds.path_segments, bounds.key_bytes),
             true <- path != [],
             {:ok, _encoded} <- Jcs.encode(value, bounds),
             true <- Selector.float_zero_free?(value) do
          {:ok, {:equals, path, value}}
        else
          _failure -> {:error, :invalid}
        end

      {:ok,
       %{
         "kind" => {:string, "one_of"},
         "path" => {:array, path_values},
         "values" => {:array, values}
       }} ->
        with {:ok, path} <- strings(path_values, bounds.path_segments, bounds.key_bytes),
             true <- path != [],
             true <- nonempty_bounded?(values, bounds.one_of_values),
             true <- Enum.all?(values, &match?({:ok, _}, Jcs.encode(&1, bounds))),
             true <- Enum.all?(values, &Selector.float_zero_free?/1) do
          {:ok, {:one_of, path, values}}
        else
          _failure -> {:error, :invalid}
        end

      {:ok,
       %{
         "kind" => {:string, "lte"},
         "path" => {:array, path_values},
         "value" => bound
       }} ->
        with {:ok, path} <- strings(path_values, bounds.path_segments, bounds.key_bytes),
             true <- path != [],
             true <- numeric_bound?(bound),
             {:ok, _encoded} <- Jcs.encode(bound, bounds) do
          {:ok, {:lte, path, bound}}
        else
          _failure -> {:error, :invalid}
        end

      {:ok,
       %{
         "kind" => {:string, "gte"},
         "path" => {:array, path_values},
         "value" => bound
       }} ->
        with {:ok, path} <- strings(path_values, bounds.path_segments, bounds.key_bytes),
             true <- path != [],
             true <- numeric_bound?(bound),
             {:ok, _encoded} <- Jcs.encode(bound, bounds) do
          {:ok, {:gte, path, bound}}
        else
          _failure -> {:error, :invalid}
        end

      _failure ->
        {:error, :invalid}
    end
  end

  defp selector(_value, _bounds), do: {:error, :invalid}

  defp validate_assembled_compact(:grant, compact, bounds) do
    case parse_grant(compact, bounds) do
      {:ok, _parsed} -> :ok
      {:error, :invalid} -> {:error, :invalid}
    end
  end

  defp validate_assembled_compact(:proof, compact, bounds) do
    case parse_proof(compact, bounds) do
      {:ok, _parsed} -> :ok
      {:error, :invalid} -> {:error, :invalid}
    end
  end

  defp validate_assembled_compact(:boundary_anchor, compact, bounds) do
    case BoundaryAnchorCodec.parse(compact, bounds) do
      {:ok, _parsed} -> :ok
      {:error, :invalid} -> {:error, :invalid}
    end
  end

  defp validate_assembled_compact(:key_transition, compact, bounds) do
    case KeyTransitionCodec.parse(compact, bounds) do
      {:ok, _parsed} -> :ok
      {:error, :invalid} -> {:error, :invalid}
    end
  end

  defp decode_audiences({:string, audience}, bounds) do
    if valid_identifier?(audience, bounds),
      do: {:ok, [audience]},
      else: {:error, :invalid}
  end

  defp decode_audiences({:array, audience_values}, bounds) do
    with {:ok, audiences} <-
           strings(audience_values, bounds.audiences, bounds.identifier_bytes),
         true <- Enum.all?(audiences, &valid_identifier?(&1, bounds)) do
      {:ok, audiences}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp decode_audiences(_value, _bounds), do: {:error, :invalid}

  defp closed_map(members, keys) when is_list(members) do
    if length(members) == length(keys) and
         Enum.sort(Enum.map(members, &elem(&1, 0))) == Enum.sort(keys) do
      {:ok, Map.new(members)}
    else
      {:error, :invalid}
    end
  end

  defp closed_map_one_of(members, alternatives) do
    Enum.find_value(alternatives, {:error, :invalid}, fn keys ->
      case closed_map(members, keys) do
        {:ok, map} -> {:ok, map}
        {:error, :invalid} -> false
      end
    end)
  end

  defp strings(values, maximum_count, maximum_bytes) when is_list(values) do
    if nonempty_bounded?(values, maximum_count) do
      map_ok(values, fn
        {:string, value}
        when is_binary(value) and byte_size(value) > 0 and byte_size(value) <= maximum_bytes ->
          valid_string(value)

        _invalid ->
          {:error, :invalid}
      end)
    else
      {:error, :invalid}
    end
  end

  defp valid_string(value) do
    if String.valid?(value), do: {:ok, value}, else: {:error, :invalid}
  end

  defp optional_nonce(payload, bounds) do
    case Map.fetch(payload, "nonce") do
      :error ->
        {:ok, nil}

      {:ok, {:string, nonce}} ->
        if valid_nonce?(nonce, bounds), do: {:ok, nonce}, else: {:error, :invalid}

      {:ok, _invalid} ->
        {:error, :invalid}
    end
  end

  defp closed_proof_payload(members, :standard) do
    closed_map_one_of(members, [@proof_payload_keys, @proof_payload_keys_without_nonce])
  end

  defp closed_proof_payload(members, :detached_artifact),
    do: closed_map_one_of(members, [@artifact_payload_keys, ["nonce" | @artifact_payload_keys]])

  defp closed_proof_payload(members, :permission_answer),
    do: closed_map_one_of(members, [@answer_payload_keys, ["nonce" | @answer_payload_keys]])

  defp proof_kind(:standard), do: :proof
  defp proof_kind(:detached_artifact), do: :detached_artifact_proof
  defp proof_kind(:permission_answer), do: :permission_answer_proof
  defp proof_type(:standard), do: "dpop+jwt"
  defp proof_type(:detached_artifact), do: "ba+artifact-proof"
  defp proof_type(:permission_answer), do: "ba+permission-answer-proof"
  defp decoded_proof_module(:standard), do: DecodedProof
  defp decoded_proof_module(:detached_artifact), do: Artifact.DecodedProof
  defp decoded_proof_module(:permission_answer), do: Answer.DecodedProof

  defp canonical_profile_bytes(header, payload, protected, claims, bounds, profile)
       when profile in [:permission_answer, :offline] do
    with {:ok, ^protected} <- Jcs.encode({:object, header}, bounds),
         {:ok, ^claims} <- Jcs.encode({:object, payload}, bounds),
         do: :ok
  end

  defp canonical_profile_bytes(_, _, _, _, _, _), do: :ok

  defp decode_proof_target(payload, bounds, :permission_answer) do
    with {:string, @answer_operation} <- payload["ba_op"],
         {:string, grant} <- payload["ath"],
         {:string, request} <- payload["ba_req"],
         {:ok, grant_hash} <- Base64Url.decode(grant, bounds),
         {:ok, request_hash} <- Base64Url.decode(request, bounds),
         true <- nonzero_digest?(grant_hash) and nonzero_digest?(request_hash) do
      {:ok, %{}}
    else
      _ -> {:error, :invalid}
    end
  end

  defp decode_proof_target(payload, bounds, :standard) do
    with {:string, method} <- payload["htm"],
         true <- valid_method?(method, bounds),
         {:string, uri} <- payload["htu"],
         {:ok, ^uri} <- Uri.normalize(uri, bounds) do
      {:ok, %{method: method, target_uri: uri}}
    else
      _ -> {:error, :invalid}
    end
  end

  defp decode_proof_target(payload, bounds, :detached_artifact) do
    with {:string, encoded} <- payload["ba_art"],
         {:ok, digest} <- Base64Url.decode(encoded, bounds),
         true <- nonzero_digest?(digest),
         {:string, format} <- payload["ba_art_f"],
         true <- valid_operation?(format, bounds) do
      {:ok, %{artifact_digest: digest, artifact_format: format}}
    else
      _ -> {:error, :invalid}
    end
  end

  defp proof_target_json(proof, bounds, :standard) do
    with true <- valid_method?(proof.method, bounds),
         {:ok, uri} <- Uri.normalize(proof.target_uri, bounds),
         true <- uri == proof.target_uri do
      {:ok, [{"htm", {:string, proof.method}}, {"htu", {:string, uri}}]}
    else
      _ -> {:error, :invalid}
    end
  end

  defp proof_target_json(%{operation: @answer_operation}, _bounds, :permission_answer),
    do: {:ok, []}

  defp proof_target_json(proof, bounds, :detached_artifact) do
    if nonzero_digest?(proof.artifact_digest) and valid_operation?(proof.artifact_format, bounds) do
      {:ok,
       [
         {"ba_art", {:string, Base.url_encode64(proof.artifact_digest, padding: false)}},
         {"ba_art_f", {:string, proof.artifact_format}}
       ]}
    else
      {:error, :invalid}
    end
  end

  defp validate_expected_target(expected, bounds, :standard) do
    with true <- valid_method?(expected.method, bounds),
         {:ok, uri} <- Uri.normalize(expected.target_uri, bounds),
         true <- uri == expected.target_uri do
      :ok
    else
      _ -> {:error, :invalid}
    end
  end

  defp validate_expected_target(expected, bounds, :detached_artifact) do
    if strict_shape?(expected.trusted_issuer, Map.keys(TrustedIssuer.__struct__())) and
         nonzero_digest?(expected.artifact_digest) and
         valid_operation?(expected.artifact_format, bounds), do: :ok, else: {:error, :invalid}
  end

  defp validate_expected_target(expected, bounds, :permission_answer) do
    if strict_shape?(expected.trusted_issuer, Map.keys(TrustedIssuer.__struct__())) and
         expected.operation == @answer_operation and
         is_integer(expected.evaluation_time) and
         abs(expected.evaluation_time) <= bounds.integer_magnitude,
       do: :ok,
       else: {:error, :invalid}
  end

  defp proof_target_matches?(proof, expected, :standard),
    do:
      secure_equal?(proof.method, expected.method) and
        secure_equal?(proof.target_uri, expected.target_uri)

  defp proof_target_matches?(proof, expected, :detached_artifact),
    do:
      secure_equal?(proof.artifact_digest, expected.artifact_digest) and
        secure_equal?(proof.artifact_format, expected.artifact_format)

  defp proof_target_matches?(_proof, _expected, :permission_answer), do: true

  defp recovery_canonical_bytes(members, bounds) do
    if valid_recovery_members?(members, bounds) do
      RequestDigest.canonical_bytes(members.operation, members.cast_arguments, bounds)
    else
      {:error, :invalid}
    end
  end

  defp valid_recovery_members?(members, bounds) do
    strict_shape?(members, @recovery_members_fields) and
      valid_identifier?(members.authority_scope, bounds) and
      valid_identifier?(members.caller_identity, bounds) and
      valid_uuid?(members.invocation_id) and
      nonzero_digest?(members.grant_hash) and nonzero_digest?(members.artifact_digest) and
      valid_operation?(members.operation, bounds) and
      valid_operation?(members.artifact_format, bounds)
  end

  defp valid_recovery_context?(context, bounds) do
    strict_shape?(context, @recovery_context_fields) and
      valid_identifier?(context.authority_scope, bounds) and
      valid_identifier?(context.caller_identity, bounds)
  end

  defp valid_recovery_facts?(facts, bounds) do
    strict_shape?(facts, @artifact_facts_fields) and facts.version === 2 and
      facts.authorization === :not_evaluated and valid_artifact_fact_identifiers?(facts, bounds) and
      valid_artifact_fact_digests?(facts) and
      coherent_times?(facts.issued_at, facts.not_before, facts.expires_at) and
      is_integer(facts.proof_issued_at)
  end

  defp valid_artifact_fact_identifiers?(facts, bounds) do
    valid_identifier?(facts.issuer, bounds) and valid_identifier?(facts.grant_id, bounds) and
      valid_identifier?(facts.matched_audience, bounds) and
      valid_identifier?(facts.proof_id, bounds) and valid_uuid?(facts.invocation_id) and
      valid_operation?(facts.operation, bounds) and
      valid_operation?(facts.artifact_format, bounds)
  end

  defp valid_artifact_fact_digests?(facts) do
    Enum.all?(
      [facts.issuer_key_fingerprint, facts.holder_thumbprint, facts.request_hash],
      &match?(<<_::256>>, &1)
    ) and nonzero_digest?(facts.grant_hash) and nonzero_digest?(facts.artifact_digest)
  end

  # Reuse the native closed ArtifactFacts validator above. Only fields encoded
  # as integers acquire ingestion's additional signed-i64/magnitude policy.
  # Recovery continues to omit this magnitude policy for excluded facts times.
  defp valid_ingestion_fact_integers?(facts, bounds) do
    Enum.all?(
      [facts.version, facts.issued_at, facts.not_before, facts.expires_at, facts.proof_issued_at],
      &ingestion_integer?(&1, bounds)
    )
  end

  defp valid_ingestion_record?(record, bounds) do
    strict_shape?(record, @ingestion_record_fields) and
      valid_identifier?(record.record_id, bounds) and
      ingestion_integer?(record.evaluation_time, bounds) and
      valid_ingestion_retention?(record.retention, bounds)
  end

  defp valid_ingestion_retention?({:bytes_digest, digest}, _bounds),
    do: nonzero_digest?(digest)

  defp valid_ingestion_retention?({:immutable_pointer, %RetainedPointer{} = pointer}, bounds) do
    strict_shape?(pointer, @retained_pointer_fields) and
      valid_retained_text?(pointer.location, bounds.retention_location_bytes) and
      valid_retained_text?(pointer.generation, bounds.object_version_bytes)
  end

  defp valid_ingestion_retention?(_retention, _bounds), do: false

  defp valid_retained_text?(value, maximum),
    do: is_binary(value) and byte_size(value) in 1..maximum and String.valid?(value)

  defp ingestion_integer?(value, bounds),
    do:
      is_integer(value) and value >= -9_223_372_036_854_775_808 and
        value <= 9_223_372_036_854_775_807 and abs(value) <= bounds.integer_magnitude

  defp nonzero_digest?(value),
    do: is_binary(value) and byte_size(value) == 32 and value != <<0::256>>

  defp strict_shape?(value, fields), do: Enum.sort(Map.keys(value)) == Enum.sort(fields)

  defp validate_standard_signing_kind(kind)
       when kind in [:grant, :proof, :boundary_anchor, :key_transition],
       do: :ok

  defp validate_standard_signing_kind(_kind), do: {:error, :invalid}

  defp unique_operation(operations, name) do
    Enum.find_value(operations, {:error, :invalid}, fn operation ->
      secure_equal?(operation.name, name) && {:ok, operation}
    end)
  end

  defp nonce_matches?(nil, :not_required), do: true
  defp nonce_matches?(nonce, {:required, expected}), do: secure_equal?(nonce, expected)
  defp nonce_matches?(_nonce, _expectation), do: false

  defp verify_signature(message, signature, public_key),
    do: Ed25519.verify_strict(message, signature, public_key)

  defp secure_equal?(left, right)
       when is_binary(left) and is_binary(right) and byte_size(left) == byte_size(right),
       do: :crypto.hash_equals(left, right)

  defp secure_equal?(_left, _right), do: false

  defp coherent_times?(issued_at, not_before, expires_at),
    do:
      is_integer(issued_at) and is_integer(not_before) and is_integer(expires_at) and
        issued_at < expires_at and not_before < expires_at

  defp valid_key_id?(value, bounds),
    do:
      is_binary(value) and byte_size(value) in 1..bounds.kid_bytes and
        ascii_bytes?(value, fn byte ->
          byte in ?A..?Z or byte in ?a..?z or byte in ?0..?9 or byte in [?-, ?., ?_, ?~]
        end)

  defp valid_identifier?(value, bounds),
    do:
      is_binary(value) and byte_size(value) in 1..bounds.identifier_bytes and
        String.valid?(value) and string_or_uri?(value)

  defp string_or_uri?(value) do
    StringOrUri.valid?(value)
  end

  defp valid_operation?(value, bounds),
    do:
      is_binary(value) and byte_size(value) in 1..bounds.operation_bytes and
        ascii_bytes?(value, &(&1 in 0x20..0x7E))

  defp valid_method?(value, bounds),
    do:
      is_binary(value) and byte_size(value) in 1..bounds.method_bytes and
        ascii_bytes?(value, fn byte ->
          byte in ?A..?Z or byte in ?a..?z or byte in ?0..?9 or byte in @token_punctuation
        end)

  defp valid_uuid?(
         <<a::binary-size(8), "-", b::binary-size(4), "-", version, c::binary-size(3), "-",
           variant, d::binary-size(3), "-", e::binary-size(12)>>
       ) do
    version in ?1..?5 and variant in ~c"89ab" and
      Enum.all?([a, b, c, d, e], &lower_hex?/1)
  end

  defp valid_uuid?(_value), do: false

  defp lower_hex?(value),
    do: ascii_bytes?(value, &(&1 in ?0..?9 or &1 in ?a..?f))

  defp valid_nonce_expectation?(:not_required, _bounds), do: true

  defp valid_nonce_expectation?({:required, nonce}, bounds),
    do: valid_nonce?(nonce, bounds)

  defp valid_nonce_expectation?(_value, _bounds), do: false

  defp valid_optional_nonce?(nil, _bounds), do: true
  defp valid_optional_nonce?(nonce, bounds), do: valid_nonce?(nonce, bounds)

  defp valid_nonce?(nonce, bounds),
    do: is_binary(nonce) and byte_size(nonce) in 1..bounds.nonce_bytes and String.valid?(nonce)

  defp numeric_bound?({:integer, value}), do: is_integer(value)
  defp numeric_bound?({:float, value}), do: is_float(value)
  defp numeric_bound?(_bound), do: false

  defp valid_path?(path, bounds) when is_list(path),
    do:
      nonempty_bounded?(path, bounds.path_segments) and
        Enum.all?(path, fn member ->
          is_binary(member) and byte_size(member) in 1..bounds.key_bytes and String.valid?(member)
        end)

  defp valid_path?(_path, _bounds), do: false

  defp valid_string_list?(values, maximum_count, maximum_bytes) when is_list(values),
    do:
      nonempty_bounded?(values, maximum_count) and
        Enum.all?(values, fn value ->
          is_binary(value) and byte_size(value) in 1..maximum_bytes and String.valid?(value) and
            string_or_uri?(value)
        end)

  defp valid_string_list?(_values, _maximum_count, _maximum_bytes), do: false

  defp nonempty_bounded?([_ | _] = values, maximum),
    do: length(values) <= maximum

  defp nonempty_bounded?(_values, _maximum), do: false

  defp unique?(values), do: MapSet.size(MapSet.new(values)) == length(values)

  defp ascii_bytes?(value, predicate),
    do: value |> :binary.bin_to_list() |> Enum.all?(predicate)

  defp map_ok(values, mapper), do: map_ok(values, mapper, [])
  defp map_ok([], _mapper, accumulator), do: {:ok, Enum.reverse(accumulator)}

  defp map_ok([value | rest], mapper, accumulator) do
    with {:ok, mapped} <- mapper.(value) do
      map_ok(rest, mapper, [mapped | accumulator])
    end
  end

  defp fixed(fun) do
    fun.()
  rescue
    _error -> {:error, :invalid}
  end
end
