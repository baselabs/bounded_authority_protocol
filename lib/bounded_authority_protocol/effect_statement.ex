# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EffectStatement do
  @moduledoc """
  Encodes and verifies an application's effect statement for a proposed grant.

  The caller supplies a trusted attestor, expected document digest and expected context.
  Success authenticates the stated effect text and its bindings to the approval document.
  """

  alias BoundedAuthorityProtocol.ApprovalDocument
  alias BoundedAuthorityProtocol.ApprovalDocument.{Codec, Grants}
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: ContentAssertion
  alias BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion
  alias BoundedAuthorityProtocol.EffectStatement.{Expected, Facts, Statement}
  alias BoundedAuthorityProtocol.V1.Bounds

  @profile "io.bounded-authority/effect-statement"
  @grant_domain <<"BAP-EFFECT-STATEMENT", 0, "GRANT", 0>>
  @fields ~w(v profile application operation request target preconditions purpose effect)
  @invalid {:error, :invalid}

  @doc """
  Computes a grant digest for a standing document.

  ## Examples

      iex> BoundedAuthorityProtocol.EffectStatement.grant_digest("{}", %{})
      {:error, :invalid}
  """
  @spec grant_digest(binary(), Bounds.t() | map()) :: {:ok, <<_::256>>} | {:error, :invalid}
  def grant_digest(grant_payload, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, _, _} <- Grants.decode(grant_payload, bounds) do
      {:ok, hash_grant(grant_payload)}
    end
  end

  @doc """
  Encodes the effect statement content before it is signed with a content assertion.

  ## Examples

      iex> BoundedAuthorityProtocol.EffectStatement.encode(
      ...>   %BoundedAuthorityProtocol.EffectStatement.Statement{
      ...>     application: "records",
      ...>     operation: "records.read",
      ...>     request: {:invocation, <<1::256>>},
      ...>     target: {"record-42", "7"},
      ...>     preconditions: nil,
      ...>     purpose: "approval",
      ...>     effect: "Reads record 42."
      ...>   },
      ...>   %{}
      ...> )
      ...> |> then(fn {:ok, content} ->
      ...>   {:ok, statement} = BoundedAuthorityProtocol.EffectStatement.decode(content, %{})
      ...>   statement.effect
      ...> end)
      "Reads record 42."
  """
  @spec encode(BoundedAuthorityProtocol.EffectStatement.Statement.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode(statement, limits) do
    with true <- Codec.shape?(statement, Statement.__struct__()),
         {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, bytes} <- Codec.encode_object(statement_fields(statement), bounds),
         {:ok, ^statement} <- parse(bytes, bounds) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  rescue
    _ -> @invalid
  end

  @doc """
  Decodes closed, canonical effect statement content.

  ## Examples

      iex> BoundedAuthorityProtocol.EffectStatement.decode("{}", %{})
      {:error, :invalid}
  """
  @spec decode(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.EffectStatement.Statement.t()} | {:error, :invalid}
  def decode(bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: parse(bytes, bounds)
  end

  @doc """
  Returns the profile digest for the content assertion claims.

  ## Examples

      iex> BoundedAuthorityProtocol.EffectStatement.profile_digest() |> byte_size()
      32
  """
  @spec profile_digest() :: <<_::256>>
  def profile_digest, do: :crypto.hash(:sha256, @profile)

  @doc """
  Verifies one effect statement against the document and caller's attestor.

  ## Examples

      iex> BoundedAuthorityProtocol.EffectStatement.verify("{}", "", "{}", nil)
      {:error, :invalid}
  """
  @spec verify(
          binary(),
          binary(),
          binary(),
          BoundedAuthorityProtocol.EffectStatement.Expected.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.EffectStatement.Facts.t()} | {:error, :invalid}
  def verify(document_bytes, assertion, content, expected),
    do: verify_document(document_bytes, assertion, content, expected, 1)

  @doc false
  def verify_document(document_bytes, assertion, content, expected, revision) do
    with true <- Codec.shape?(expected, Expected.__struct__()),
         {:ok, bounds} <- Bounds.coerce(expected.bounds),
         {:ok, %{context: context} = document, terms, _} <-
           ApprovalDocument.validated_document(document_bytes, revision, bounds),
         true <- expected.document_digest === ApprovalDocument.document_digest(document_bytes),
         {:ok, statement} <- parse(content, bounds),
         true <- statement.application == context.application,
         true <- statement.request == request_for(document),
         true <- statement.purpose === expected.purpose,
         {_, {:statement, digest}} <- List.keyfind(document.effects, statement.operation, 0),
         {:ok, ^digest} <- ContentAssertion.assertion_digest(assertion, bounds),
         {:ok, content_digest} <- ContentAssertion.content_digest(content, bounds),
         {:ok, assertion_facts} <-
           ContentAssertion.verify_assertion(
             assertion,
             expectation(expected, terms.grant_id, content_digest, bounds)
           ) do
      {:ok,
       struct!(
         Facts,
         Map.merge(Map.from_struct(statement), %{
           version: 1,
           document_digest: expected.document_digest,
           assertion_digest: digest,
           attestor_key_id: assertion_facts.attestor_key_id,
           trust: :not_evaluated
         })
       )}
    else
      _ -> @invalid
    end
  end

  defp parse(bytes, bounds) do
    with {:ok, fields} <- Codec.canonical_object(bytes, bounds),
         true <- Codec.closed?(fields, @fields),
         %{
           "v" => {:integer, 1},
           "profile" => {:string, @profile},
           "application" => {:string, application},
           "operation" => {:string, operation},
           "purpose" => {:string, purpose},
           "effect" => {:string, effect}
         } <- fields,
         true <- Codec.identifier?(application, bounds) and Codec.identifier?(purpose, bounds),
         true <- Codec.operation?(operation, bounds),
         true <- Codec.text?(effect, bounds.string_bytes),
         {:ok, request} <- request(fields["request"]),
         {:ok, target} <- target(fields["target"], bounds),
         {:ok, preconditions} <- preconditions(fields["preconditions"]) do
      {:ok,
       %Statement{
         application: application,
         operation: operation,
         request: request,
         target: target,
         preconditions: preconditions,
         purpose: purpose,
         effect: effect
       }}
    else
      _ -> @invalid
    end
  end

  defp request(value) do
    with {:ok, %{"kind" => {:string, kind}, "digest" => encoded}} <-
           Codec.object(value, ~w(kind digest)),
         {:ok, digest} <- Codec.decode_digest(encoded) do
      case kind do
        "invocation" -> {:ok, {:invocation, digest}}
        "grant" -> {:ok, {:grant, digest}}
        _ -> @invalid
      end
    else
      _ -> @invalid
    end
  end

  defp target(value, bounds) do
    with {:ok, %{"id" => {:string, id}, "version" => {:string, version}}} <-
           Codec.object(value, ~w(id version)),
         true <- Codec.identifier?(id, bounds) and Codec.identifier?(version, bounds) do
      {:ok, {id, version}}
    else
      _ -> @invalid
    end
  end

  defp preconditions(:null), do: {:ok, nil}
  defp preconditions(value), do: Codec.decode_digest(value)

  defp request_for(%{form: {:one_operation, digest}}), do: {:invocation, digest}
  defp request_for(%{form: {:standing, _}, grant: payload}), do: {:grant, hash_grant(payload)}

  defp hash_grant(payload), do: :crypto.hash(:sha256, [@grant_domain, payload])

  defp expectation(expected, subject, content_digest, bounds) do
    %ExpectedContentAssertion{
      attestor: expected.attestor,
      issuer: expected.issuer,
      audience: expected.audience,
      subject: subject,
      profile: @profile,
      profile_digest: profile_digest(),
      content_digest: content_digest,
      now: expected.time,
      bounds: bounds
    }
  end

  defp statement_fields(%Statement{request: {kind, digest}, target: {id, version}} = value)
       when kind in [:invocation, :grant] do
    %{
      "v" => {:integer, 1},
      "profile" => {:string, @profile},
      "application" => {:string, value.application},
      "operation" => {:string, value.operation},
      "request" =>
        {:object, [{"kind", {:string, Atom.to_string(kind)}}, {"digest", Codec.encoded(digest)}]},
      "target" => {:object, [{"id", {:string, id}}, {"version", {:string, version}}]},
      "preconditions" =>
        if(is_nil(value.preconditions), do: :null, else: Codec.encoded(value.preconditions)),
      "purpose" => {:string, value.purpose},
      "effect" => {:string, value.effect}
    }
  end
end
