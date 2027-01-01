# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.V2 do
  @moduledoc """
  Encodes and verifies approval documents that carry the digest of a host's own terms.

  The host computes `terms_digest` from the terms it stores and enforces outside the grant. A
  document, an answer and a grant signing input each need that digest, so a passkey approval covers
  the terms with the grant. Every function here accepts only revision 2 documents.

  Use `BoundedAuthorityProtocol.ApprovalDocument` for grant payloads, invocation digests, challenges
  and answer encoding. Those values are the same in both revisions.
  """

  alias BoundedAuthorityProtocol.ApprovalDocument
  alias BoundedAuthorityProtocol.ApprovalDocument.{Codec, Grants}
  alias BoundedAuthorityProtocol.ApprovalDocument.V2.{AnswerFacts, Document, ExpectedAnswer}
  alias BoundedAuthorityProtocol.EffectStatement
  alias BoundedAuthorityProtocol.V1.Bounds

  @invalid {:error, :invalid}

  @doc """
  Encodes a document with its unchanged grant payload and the host's terms digest.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.encode(nil, %{})
      {:error, :invalid}
  """
  @spec encode(BoundedAuthorityProtocol.ApprovalDocument.V2.Document.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode(document, limits) do
    if Codec.shape?(document, Document.__struct__()) and
         Codec.digest?(document.terms_digest) do
      {terms_digest, fields} = Map.pop!(Map.from_struct(document), :terms_digest)
      shared = struct!(ApprovalDocument.Document, fields)
      ApprovalDocument.encode_document(shared, terms_digest, 2, limits)
    else
      @invalid
    end
  end

  @doc """
  Decodes a closed, canonical revision 2 document.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.decode("{}", %{})
      {:error, :invalid}
  """
  @spec decode(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.V2.Document.t()} | {:error, :invalid}
  def decode(document_bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, document, _, terms_digest} <-
           ApprovalDocument.validated_document(document_bytes, 2, bounds) do
      fields = Map.merge(Map.from_struct(document), %{terms_digest: terms_digest})
      {:ok, struct!(Document, fields)}
    end
  end

  @doc """
  Returns the proposed grant's terms after validating the document.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.decode_grant("{}", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.GrantTerms.t()} | {:error, :invalid}
  def decode_grant(document_bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, _, terms, _} <- ApprovalDocument.validated_document(document_bytes, 2, bounds) do
      {:ok, terms}
    end
  end

  @doc """
  Computes the approval document digest over the exact received bytes.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.digest("{}", %{})
      {:error, :invalid}
  """
  @spec digest(binary(), Bounds.t() | map()) :: {:ok, <<_::256>>} | {:error, :invalid}
  def digest(document_bytes, limits) do
    with {:ok, _} <- decode(document_bytes, limits),
         do: {:ok, ApprovalDocument.document_digest(document_bytes)}
  end

  @doc """
  Verifies an answer and requires the document to carry the caller's terms digest.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.verify_answer("{}", "{}", nil)
      {:error, :invalid}
  """
  @spec verify_answer(
          binary(),
          binary(),
          BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts.t()} | {:error, :invalid}
  def verify_answer(document_bytes, answer_bytes, expected) do
    with true <- Codec.shape?(expected, ExpectedAnswer.__struct__()),
         {:ok, facts, terms_digest} <-
           ApprovalDocument.verified_answer(document_bytes, answer_bytes, expected, 2),
         true <- expected.terms_digest === terms_digest do
      fields = Map.merge(Map.from_struct(facts), %{version: 2, terms_digest: terms_digest})
      {:ok, struct!(AnswerFacts, fields)}
    else
      _ -> @invalid
    end
  end

  @doc """
  Builds the grant's signing input when the document carries the caller's terms digest.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.grant_signing_input(
      ...>   "{}",
      ...>   <<1::256>>,
      ...>   "issuer-key",
      ...>   %{}
      ...> )
      {:error, :invalid}
  """
  @spec grant_signing_input(binary(), <<_::256>>, binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.V1.SigningInput.t()} | {:error, :invalid}
  def grant_signing_input(document_bytes, terms_digest, key_id, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, document, terms, approved_digest} <-
           ApprovalDocument.validated_document(document_bytes, 2, bounds),
         true <- terms_digest === approved_digest do
      Grants.signing_input(terms, document.grant, key_id, bounds)
    else
      _ -> @invalid
    end
  end

  @doc """
  Verifies one effect statement against a revision 2 document and the caller's attestor.

  The expected document digest covers the terms digest.

  ## Examples

      iex> BoundedAuthorityProtocol.ApprovalDocument.V2.verify_effect_statement("{}", "", "{}", nil)
      {:error, :invalid}
  """
  @spec verify_effect_statement(
          binary(),
          binary(),
          binary(),
          BoundedAuthorityProtocol.EffectStatement.Expected.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.EffectStatement.Facts.t()} | {:error, :invalid}
  def verify_effect_statement(document_bytes, assertion, content, expected),
    do: EffectStatement.verify_document(document_bytes, assertion, content, expected, 2)
end
