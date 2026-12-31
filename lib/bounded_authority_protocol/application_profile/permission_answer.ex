defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer do
  @moduledoc """
  Verifies a person's signed answer to an Agent Client Protocol permission request.

  The proof uses a contract-major 2 grant and an Ed25519 holder key. Verification binds the answer
  to the caller's pending request and its allowed options. It never reserves replay or authorizes
  execution.

  The caller fixes the meaning of each option and derives trusted context independently.
  Re-verifying the same envelope under the same context succeeds; the host must reserve
  its invocation before acting.
  """
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding

  alias BoundedAuthorityProtocol.V1.{Bounds, SigningInput}
  alias BoundedAuthorityProtocol.V2.Runtime

  @doc """
  Hashes the exact operation, typed arguments and opaque ACP session under a framed domain.

  ## Examples

      iex> request = %BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request{operation: "read", cast_arguments: :null, session_id: "session"}; :ok
      :ok
      iex> {:ok, digest} = BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.request_digest(request, %{}); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec request_digest(
          BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.t(),
          Bounds.t() | map()
        ) :: {:ok, binary()} | {:error, :invalid}
  defdelegate request_digest(request, limits), to: RequestEncoding, as: :digest

  @doc """
  Builds canonical JWS signing bytes for a permission-answer proof without signing.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.proof_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec proof_signing_input(
          BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof.t(),
          Bounds.t() | map()
        ) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate proof_signing_input(proof, limits),
    to: Runtime,
    as: :permission_answer_proof_signing_input

  @doc """
  Assembles a canonical signature under the maximum bounds without verifying it.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.assemble_compact(nil, <<>>)
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) :: {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature), do: assemble_compact(input, signature, %{})

  @doc """
  Assembles and revalidates the exact proof profile under caller-tightened bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate assemble_compact(input, signature, limits),
    to: Runtime,
    as: :assemble_permission_answer_compact

  @doc """
  Decodes only this proof profile; decoding does not establish signature validity or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.decode_proof("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_proof(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof.t()}
          | {:error, :invalid}
  defdelegate decode_proof(compact, limits), to: Runtime, as: :decode_permission_answer_proof

  @doc """
  Verifies raw grant and proof bytes against a pending request and returns non-authorizing facts.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.check_envelope(nil, nil)
      {:error, :invalid}
  """
  @spec check_envelope(
          BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope.t(),
          BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer.t()
        ) ::
          {:ok,
           BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts.t()}
          | {:error, :invalid}
  defdelegate check_envelope(envelope, expected),
    to: Runtime,
    as: :check_permission_answer_envelope
end
