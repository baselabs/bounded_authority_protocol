# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument do
  @moduledoc """
  Encodes the exact grant proposed for approval and verifies a passkey answer.

  The host supplies the ceremony context, nonce, time and trusted credential. A verified
  answer authenticates one slot's choice. The host evaluates that choice before issuing a grant.
  """

  alias BoundedAuthorityProtocol.ApprovalDocument.{
    Answer,
    Cap,
    Challenge,
    Codec,
    Context,
    Document
  }

  alias BoundedAuthorityProtocol.ApprovalDocument.{ExpectedAnswer, Grants, WebAuthn}
  alias BoundedAuthorityProtocol.V1.Bounds

  @profile "io.bounded-authority/approval-document"
  @answer_profile "io.bounded-authority/approval-answer"
  @document_domain <<"BAP-APPROVAL-DOCUMENT", 0, "DOCUMENT", 0>>
  @challenge_domain <<"BAP-APPROVAL-DOCUMENT", 0, "CHALLENGE", 0>>
  @context_fields ~w(domain environment realm application)
  @cap_fields ~w(window_seconds max_count sum_path max_sum distinct_path max_distinct release_on_final_result)
  @document_fields ~w(v profile context requester initiator basis profile_revision grant effects form expires_at)
  @terms_document_fields ["terms_digest" | @document_fields]
  @answer_fields ~w(v profile nonce credential_id authenticator_data client_data_json signature)
  @invalid {:error, :invalid}

  @doc """
  Produces the canonical payload bytes of a standard grant.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.grant_payload(nil, %{})
      {:error, :invalid}
  """
  @spec grant_payload(
          BoundedAuthorityProtocol.V1.Grant.t()
          | BoundedAuthorityProtocol.V2.Grant.t()
          | BoundedAuthorityProtocol.V3.Grant.t(),
          Bounds.t() | map()
        ) ::
          {:ok, binary()} | {:error, :invalid}
  def grant_payload(grant, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: Grants.produce(grant, bounds)
  end

  @doc """
  Computes the request digest after checking the grant's one-operation form and coverage.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.invocation_digest("{}", "records.read", {:object, []}, %{})
      {:error, :invalid}
  """
  @spec invocation_digest(
          binary(),
          binary(),
          BoundedAuthorityProtocol.V1.Json.value(),
          Bounds.t() | map()
        ) ::
          {:ok, <<_::256>>} | {:error, :invalid}
  def invocation_digest(grant_payload, operation, cast_arguments, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, terms, _} <- Grants.decode(grant_payload, bounds) do
      Grants.invocation(terms, operation, cast_arguments, bounds)
    end
  end

  @doc """
  Encodes a document with its unchanged grant payload.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.encode(nil, %{})
      {:error, :invalid}
  """
  @spec encode(BoundedAuthorityProtocol.ApprovalDocument.Document.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode(document, limits), do: encode_document(document, nil, 1, limits)

  @doc false
  def encode_document(document, terms_digest, revision, limits) do
    with true <- Codec.shape?(document, Document.__struct__()),
         {:ok, bounds} <- Bounds.coerce(limits),
         true <- Codec.shape?(document.context, Context.__struct__()),
         {:ok, terms, grant} <- Grants.decode(document.grant, bounds),
         true <-
           is_list(document.effects) and length(document.effects) == length(terms.operations),
         fields = revision_fields(document_fields(document, grant), revision, terms_digest),
         {:ok, bytes} <- Codec.encode_object(fields, bounds),
         {:ok, ^document, _, ^terms_digest} <- validated_document(bytes, revision, bounds) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  rescue
    _ -> @invalid
  end

  @doc """
  Decodes a closed, canonical approval document.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.decode("{}", %{})
      {:error, :invalid}
  """
  @spec decode(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.Document.t()} | {:error, :invalid}
  def decode(bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, document, _, _} <- validated_document(bytes, 1, bounds) do
      {:ok, document}
    end
  end

  @doc """
  Returns the proposed grant's terms after validating the document.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.decode_grant("{}", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.GrantTerms.t()} | {:error, :invalid}
  def decode_grant(bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, _, terms, _} <- validated_document(bytes, 1, bounds) do
      {:ok, terms}
    end
  end

  @doc """
  Computes the approval document digest over the exact received bytes.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.digest("{}", %{})
      {:error, :invalid}
  """
  @spec digest(binary(), Bounds.t() | map()) :: {:ok, <<_::256>>} | {:error, :invalid}
  def digest(bytes, limits) do
    with {:ok, _} <- decode(bytes, limits), do: {:ok, document_digest(bytes)}
  end

  @doc """
  Computes the raw WebAuthn challenge for the expected answer slot.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.challenge(
      ...>   %BoundedAuthorityProtocol.ApprovalDocument.Challenge{
      ...>     document_digest: <<1::256>>,
      ...>     case_id: "case-1",
      ...>     revision: 1,
      ...>     slot: "slot-1",
      ...>     role: "owner",
      ...>     action: :approve,
      ...>     nonce: <<2::256>>
      ...>   },
      ...>   %{}
      ...> )
      ...> |> then(fn {:ok, challenge} -> byte_size(challenge) end)
      32
  """
  @spec challenge(BoundedAuthorityProtocol.ApprovalDocument.Challenge.t(), Bounds.t() | map()) ::
          {:ok, <<_::256>>} | {:error, :invalid}
  def challenge(input, limits) do
    with true <- Codec.shape?(input, Challenge.__struct__()),
         {:ok, bounds} <- Bounds.coerce(limits),
         true <-
           Enum.all?([input.case_id, input.slot, input.role], &Codec.identifier?(&1, bounds)),
         true <- Codec.digest?(input.document_digest) and Codec.digest?(input.nonce),
         true <- Codec.integer?(input.revision, bounds) and input.revision >= 1,
         true <- input.action in [:approve, :refuse],
         {:ok, bytes} <- Codec.encode_object(challenge_fields(input), bounds),
         true <- byte_size(bytes) <= bounds.json_bytes do
      {:ok, :crypto.hash(:sha256, [@challenge_domain, bytes])}
    else
      _ -> @invalid
    end
  end

  @doc """
  Encodes the original authenticator data, client data and signature as an answer.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.encode_answer(nil, %{})
      {:error, :invalid}
  """
  @spec encode_answer(BoundedAuthorityProtocol.ApprovalDocument.Answer.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode_answer(answer, limits) do
    with true <- Codec.shape?(answer, Answer.__struct__()),
         true <- valid_answer_bytes?(answer),
         {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, bytes} <- Codec.encode_object(answer_fields(answer), bounds),
         {:ok, ^answer} <- parse_answer(bytes, bounds) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  end

  @doc """
  Decodes an answer without evaluating its WebAuthn assertion.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.decode_answer("{}", %{})
      {:error, :invalid}
  """
  @spec decode_answer(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.Answer.t()} | {:error, :invalid}
  def decode_answer(bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: parse_answer(bytes, bounds)
  end

  @doc """
  Verifies an answer against the caller's trusted credential and expected ceremony.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.verify_answer("{}", "{}", nil)
      {:error, :invalid}
  """
  @spec verify_answer(
          binary(),
          binary(),
          BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts.t()} | {:error, :invalid}
  def verify_answer(document_bytes, answer_bytes, expected) do
    with true <- Codec.shape?(expected, ExpectedAnswer.__struct__()),
         {:ok, facts, _} <- verified_answer(document_bytes, answer_bytes, expected, 1) do
      {:ok, facts}
    else
      _ -> @invalid
    end
  end

  @doc false
  def verified_answer(document_bytes, answer_bytes, expected, revision) do
    with {:ok, bounds} <- Bounds.coerce(expected.bounds),
         {:ok, document, terms, terms_digest} <-
           validated_document(document_bytes, revision, bounds),
         {:ok, answer} <- parse_answer(answer_bytes, bounds),
         true <- document.context === expected.context,
         true <- Codec.integer?(expected.time, bounds) and expected.time < document.expires_at,
         digest = document_digest(document_bytes),
         {:ok, challenge} <- challenge(expected_challenge(expected, digest), bounds),
         {:ok, facts} <- WebAuthn.verify(document, answer, expected, challenge, bounds) do
      {:ok, WebAuthn.answer_facts(facts, expected, digest, terms.grant_id), terms_digest}
    else
      _ -> @invalid
    end
  end

  @doc """
  Builds the selected major's signing input over the unchanged grant payload.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.grant_signing_input("{}", "issuer-key", %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(binary(), binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.V1.SigningInput.t()} | {:error, :invalid}
  def grant_signing_input(bytes, key_id, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, document, terms, _} <- validated_document(bytes, 1, bounds) do
      Grants.signing_input(terms, document.grant, key_id, bounds)
    end
  end

  # The caller's function selects the revision. The bytes never do.
  @doc false
  def validated_document(bytes, revision, %Bounds{} = bounds) do
    with {:ok, fields} <- Codec.canonical_object(bytes, bounds),
         true <- Codec.closed?(fields, members(revision)),
         %{
           "v" => {:integer, ^revision},
           "profile" => {:string, @profile},
           "requester" => {:string, requester},
           "profile_revision" => {:string, profile_revision},
           "expires_at" => {:integer, expires_at}
         } <- fields,
         true <-
           Codec.identifier?(requester, bounds) and Codec.identifier?(profile_revision, bounds),
         {:ok, initiator} <- optional_identifier(fields["initiator"], bounds),
         {:ok, context} <- context(fields["context"], bounds),
         {:ok, basis} <- basis(fields["basis"], bounds),
         {:ok, payload, terms} <- Grants.decode_tagged(fields["grant"], bounds),
         {:ok, effects} <- effects(fields["effects"], terms.operations),
         {:ok, form} <- form(fields["form"], terms, expires_at, bounds),
         {:ok, terms_digest} <- terms_digest(fields, revision) do
      {:ok,
       %Document{
         context: context,
         requester: requester,
         initiator: initiator,
         basis: basis,
         profile_revision: profile_revision,
         expires_at: expires_at,
         grant: payload,
         effects: effects,
         form: form
       }, terms, terms_digest}
    else
      _ -> @invalid
    end
  end

  @doc false
  def document_digest(bytes), do: :crypto.hash(:sha256, [@document_domain, bytes])

  defp members(1), do: @document_fields
  defp members(2), do: @terms_document_fields

  defp terms_digest(_fields, 1), do: {:ok, nil}
  defp terms_digest(fields, 2), do: Codec.decode_digest(fields["terms_digest"])

  defp revision_fields(fields, 1, nil), do: fields

  defp revision_fields(fields, 2, terms_digest) do
    Map.merge(fields, %{"v" => {:integer, 2}, "terms_digest" => Codec.encoded(terms_digest)})
  end

  defp context(value, bounds) do
    with {:ok, fields} <- Codec.object(value, @context_fields),
         %{
           "domain" => {:string, domain},
           "environment" => {:string, environment},
           "realm" => {:string, realm},
           "application" => {:string, application}
         } <- fields,
         true <-
           Enum.all?([domain, environment, realm, application], &Codec.identifier?(&1, bounds)) do
      {:ok,
       %Context{domain: domain, environment: environment, realm: realm, application: application}}
    else
      _ -> @invalid
    end
  end

  defp optional_identifier(:null, _bounds), do: {:ok, nil}

  defp optional_identifier({:string, value}, bounds) do
    if Codec.identifier?(value, bounds), do: {:ok, value}, else: @invalid
  end

  defp optional_identifier(_, _bounds), do: @invalid

  defp basis({:object, members}, bounds) do
    case Map.new(members) do
      %{"kind" => {:string, "parent_grant"}, "id" => {:string, value}} = fields
      when map_size(fields) == 2 ->
        if Codec.identifier?(value, bounds), do: {:ok, {:parent_grant, value}}, else: @invalid

      %{"kind" => {:string, "authority_profile"}, "path" => {:string, value}} = fields
      when map_size(fields) == 2 ->
        if Codec.identifier?(value, bounds),
          do: {:ok, {:authority_profile, value}},
          else: @invalid

      _ ->
        @invalid
    end
  end

  defp basis(_, _), do: @invalid

  defp effects({:array, entries}, operations) when length(entries) == length(operations) do
    operations
    |> Enum.zip(entries)
    |> Enum.reduce_while({:ok, []}, fn {%{name: name}, entry}, {:ok, acc} ->
      case effect(name, entry) do
        {:ok, value} -> {:cont, {:ok, [{name, value} | acc]}}
        @invalid -> {:halt, @invalid}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      @invalid -> @invalid
    end
  end

  defp effects(_, _), do: @invalid

  defp effect(name, {:object, members}) do
    case Map.new(members) do
      %{"kind" => {:string, "absent"}, "operation" => {:string, ^name}} = fields
      when map_size(fields) == 2 ->
        {:ok, :absent}

      %{"kind" => {:string, "statement"}, "operation" => {:string, ^name}, "digest" => value} =
          fields
      when map_size(fields) == 3 ->
        with {:ok, digest} <- Codec.decode_digest(value), do: {:ok, {:statement, digest}}

      _ ->
        @invalid
    end
  end

  defp effect(_, _), do: @invalid

  defp form(value, terms, expires_at, bounds) do
    case value do
      {:object, members} ->
        parse_form(Map.new(members), terms, expires_at, bounds)

      _ ->
        @invalid
    end
  end

  defp parse_form(
         %{"kind" => {:string, "one_operation"}, "invocation" => value} = fields,
         terms,
         expires_at,
         _
       )
       when map_size(fields) == 2 do
    with true <- Grants.one_operation?(terms) and terms.expires_at <= expires_at,
         {:ok, digest} <- Codec.decode_digest(value) do
      {:ok, {:one_operation, digest}}
    else
      _ -> @invalid
    end
  end

  defp parse_form(
         %{"kind" => {:string, "standing"}, "cap" => cap} = fields,
         _terms,
         _expiry,
         bounds
       )
       when map_size(fields) == 2 do
    with {:ok, cap} <- cap(cap, bounds), do: {:ok, {:standing, cap}}
  end

  defp parse_form(_, _, _, _), do: @invalid

  defp cap(:null, _bounds), do: {:ok, nil}

  defp cap(value, bounds) do
    with {:ok, fields} <- Codec.object(value, @cap_fields),
         %{
           "window_seconds" => {:integer, window},
           "release_on_final_result" => {:boolean, release}
         } <- fields,
         true <- window >= 1,
         {:ok, count} <- maximum(fields["max_count"], 1),
         {:ok, sum} <- maximum(fields["max_sum"], 0),
         {:ok, distinct} <- maximum(fields["max_distinct"], 1),
         true <- Enum.any?([count, sum, distinct], &is_integer/1),
         {:ok, sum_path} <- cap_path(fields["sum_path"], sum, bounds),
         {:ok, distinct_path} <- cap_path(fields["distinct_path"], distinct, bounds) do
      {:ok,
       %Cap{
         window_seconds: window,
         max_count: count,
         sum_path: sum_path,
         max_sum: sum,
         distinct_path: distinct_path,
         max_distinct: distinct,
         release_on_final_result: release
       }}
    else
      _ -> @invalid
    end
  end

  defp maximum(:null, _minimum), do: {:ok, nil}
  defp maximum({:integer, value}, minimum) when value >= minimum, do: {:ok, value}
  defp maximum(_, _), do: @invalid

  defp cap_path(:null, nil, _bounds), do: {:ok, nil}

  defp cap_path({:array, values}, maximum, bounds) when is_integer(maximum) do
    path = for {:string, value} <- values, do: value

    if length(path) == length(values) and Codec.path?(path, bounds),
      do: {:ok, path},
      else: @invalid
  end

  defp cap_path(_, _, _), do: @invalid

  defp parse_answer(bytes, bounds) do
    with {:ok, fields} <- Codec.canonical_object(bytes, bounds),
         true <- Codec.closed?(fields, @answer_fields),
         %{"v" => {:integer, 1}, "profile" => {:string, @answer_profile}} <- fields,
         {:ok, nonce} <- Codec.decode_digest(fields["nonce"]),
         {:ok, credential_id} <- Codec.decode_bytes(fields["credential_id"], 1, 1023),
         {:ok, auth_data} <- Codec.decode_bytes(fields["authenticator_data"], 37, 6144),
         {:ok, client_data} <- Codec.decode_bytes(fields["client_data_json"], 1, 6144),
         {:ok, signature} <- Codec.decode_bytes(fields["signature"], 1, 512) do
      {:ok,
       %Answer{
         nonce: nonce,
         credential_id: credential_id,
         authenticator_data: auth_data,
         client_data_json: client_data,
         signature: signature
       }}
    else
      _ -> @invalid
    end
  end

  defp expected_challenge(expected, digest) do
    %Challenge{
      document_digest: digest,
      case_id: expected.case_id,
      revision: expected.revision,
      slot: expected.slot,
      role: expected.role,
      action: expected.action,
      nonce: expected.nonce
    }
  end

  defp challenge_fields(input) do
    %{
      "action" => {:string, Atom.to_string(input.action)},
      "case_id" => {:string, input.case_id},
      "digest" => Codec.encoded(input.document_digest),
      "nonce" => Codec.encoded(input.nonce),
      "revision" => {:integer, input.revision},
      "role" => {:string, input.role},
      "slot" => {:string, input.slot}
    }
  end

  defp valid_answer_bytes?(answer) do
    Codec.digest?(answer.nonce) and
      is_binary(answer.credential_id) and byte_size(answer.credential_id) in 1..1023 and
      is_binary(answer.authenticator_data) and byte_size(answer.authenticator_data) in 37..6144 and
      is_binary(answer.client_data_json) and byte_size(answer.client_data_json) in 1..6144 and
      is_binary(answer.signature) and byte_size(answer.signature) in 1..512
  end

  defp answer_fields(answer) do
    %{
      "v" => {:integer, 1},
      "profile" => {:string, @answer_profile},
      "nonce" => Codec.encoded(answer.nonce),
      "credential_id" => Codec.encoded(answer.credential_id),
      "authenticator_data" => Codec.encoded(answer.authenticator_data),
      "client_data_json" => Codec.encoded(answer.client_data_json),
      "signature" => Codec.encoded(answer.signature)
    }
  end

  defp document_fields(document, grant) do
    %{
      "v" => {:integer, 1},
      "profile" => {:string, @profile},
      "context" => context_json(document.context),
      "requester" => {:string, document.requester},
      "initiator" => optional(document.initiator, :string),
      "basis" => basis_json(document.basis),
      "profile_revision" => {:string, document.profile_revision},
      "grant" => grant,
      "effects" => {:array, Enum.map(document.effects, &effect_json/1)},
      "form" => form_json(document.form),
      "expires_at" => {:integer, document.expires_at}
    }
  end

  defp basis_json({:parent_grant, id}),
    do: {:object, [{"kind", {:string, "parent_grant"}}, {"id", {:string, id}}]}

  defp basis_json({:authority_profile, path}),
    do: {:object, [{"kind", {:string, "authority_profile"}}, {"path", {:string, path}}]}

  defp effect_json({operation, :absent}),
    do: {:object, [{"operation", {:string, operation}}, {"kind", {:string, "absent"}}]}

  defp effect_json({operation, {:statement, digest}}),
    do:
      {:object,
       [
         {"operation", {:string, operation}},
         {"kind", {:string, "statement"}},
         {"digest", Codec.encoded(digest)}
       ]}

  defp form_json({:one_operation, digest}),
    do: {:object, [{"kind", {:string, "one_operation"}}, {"invocation", Codec.encoded(digest)}]}

  defp form_json({:standing, cap}),
    do: {:object, [{"kind", {:string, "standing"}}, {"cap", cap_json(cap)}]}

  defp cap_json(nil), do: :null

  defp cap_json(%Cap{} = cap) do
    {:object,
     [
       {"window_seconds", {:integer, cap.window_seconds}},
       {"max_count", optional(cap.max_count, :integer)},
       {"sum_path", path_json(cap.sum_path)},
       {"max_sum", optional(cap.max_sum, :integer)},
       {"distinct_path", path_json(cap.distinct_path)},
       {"max_distinct", optional(cap.max_distinct, :integer)},
       {"release_on_final_result", {:boolean, cap.release_on_final_result}}
     ]}
  end

  defp path_json(nil), do: :null
  defp path_json(path), do: {:array, Enum.map(path, &{:string, &1})}

  defp optional(nil, _tag), do: :null
  defp optional(value, tag), do: {tag, value}

  defp context_json(context) do
    {:object,
     [
       {"domain", {:string, context.domain}},
       {"environment", {:string, context.environment}},
       {"realm", {:string, context.realm}},
       {"application", {:string, context.application}}
     ]}
  end
end
