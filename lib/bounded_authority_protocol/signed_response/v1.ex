defmodule BoundedAuthorityProtocol.SignedResponse.V1 do
  @moduledoc """
  Verifies that a service signed one HTTP response to one request (profile
  `bap-signed-response/http/1`).

  The responder's Ed25519 signature covers the final HTTP status, the digest of the response
  content, the request's identity, the host context, provenance tokens, and the responder and
  requester identities.

  The caller supplies the digest of a request it authenticated and never reuses, the responder key
  with its validity window, and the content it received. Verification reads no clock, proves no
  freshness and grants no authority.
  """
  alias BoundedAuthorityProtocol.SignedResponse.V1.{
    Codec,
    DecodedSignedResponse,
    ExpectedSignedResponse,
    SignedResponse,
    SignedResponseFacts
  }

  alias BoundedAuthorityProtocol.V1.{Bounds, SigningInput}

  @doc """
  Produces deterministic signing bytes for this closed profile; computes the body digest itself.

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.response_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec response_signing_input(SignedResponse.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate response_signing_input(response, limits), to: Codec, as: :signing_input

  @doc """
  Assembles and revalidates this profile at the maximum bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.assemble_compact(nil, <<>>)
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) :: {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature), do: assemble_compact(input, signature, %{})

  @doc """
  Assembles and revalidates this profile under tightened bounds.

  Assembly refuses, with `{:error, :invalid}`, a signature that no conforming signer emits (an
  Ed25519 signature whose `S` is not below the group order or whose `R` is non-canonical or of
  small order) and never rewrites the signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate assemble_compact(input, signature, limits), to: Codec, as: :assemble

  @doc """
  Decodes bounded fields without evaluating the signature, the bindings, or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.decode_response("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_response(binary(), Bounds.t() | map()) ::
          {:ok, DecodedSignedResponse.t()} | {:error, :invalid}
  defdelegate decode_response(compact, limits), to: Codec, as: :decode

  @doc """
  Verifies against the explicit responder key and window, the expected identities, the request
  and host-context digests, the status, and the received content (hashed after the signature).

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.verify_response(nil, nil)
      {:error, :invalid}
  """
  @spec verify_response(binary(), ExpectedSignedResponse.t()) ::
          {:ok, SignedResponseFacts.t()} | {:error, :invalid}
  defdelegate verify_response(compact, expected), to: Codec, as: :verify

  @doc """
  Hashes exact content bytes (no content coding applied) in the fixed body domain; empty content is valid.

  ## Examples

      iex> {:ok, digest} = BoundedAuthorityProtocol.SignedResponse.V1.body_digest("", %{}); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec body_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate body_digest(content, limits), to: Codec

  @doc """
  Hashes exact profile-parseable compact bytes; establishes no signature or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.SignedResponse.V1.response_digest(nil, %{})
      {:error, :invalid}
  """
  @spec response_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate response_digest(compact, limits), to: Codec
end
