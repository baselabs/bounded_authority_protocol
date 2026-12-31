defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact do
  @moduledoc """
  Explicit detached-artifact holder-proof profile. Artifact digests bind exact nonempty bytes;
  verification receives an independently computed digest and never grants operational authority.
  The profile accepts only contract-major 2 grants and Ed25519 holder keys.
  """
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest

  alias BoundedAuthorityProtocol.HolderAdmission
  alias BoundedAuthorityProtocol.V1.{Bounds, Credentials, ExpectedInvocation, SigningInput}
  alias BoundedAuthorityProtocol.V2.Runtime

  @doc """
  Hashes bounded nonempty artifact bytes in the profile-owned domain.

  ## Examples

      iex> {:ok, digest} = BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest("report", %{}); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec artifact_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate artifact_digest(artifact, limits), to: Digest, as: :digest

  @doc """
  Initializes a bounded incremental digest; the state is immutable.

  ## Examples

      iex> match?({:ok, _state}, BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_init(%{}))
      true
  """
  @spec artifact_digest_init(Bounds.t() | map()) ::
          {:ok,
           BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.t()}
          | {:error, :invalid}
  defdelegate artifact_digest_init(limits), to: Digest, as: :init

  @doc """
  Returns the updated state, refusing an over-bound chunk before hashing it.

  ## Examples

      iex> {:ok, state} = BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_init(%{}); :ok
      :ok
      iex> match?({:ok, _state}, BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_update(state, "report"))
      true
  """
  @spec artifact_digest_update(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.t(),
          binary()
        ) ::
          {:ok,
           BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.t()}
          | {:error, :invalid}
  defdelegate artifact_digest_update(state, chunk), to: Digest, as: :update

  @doc """
  Finalizes a nonempty incremental digest.

  ## Examples

      iex> {:ok, digest} = with {:ok, state} <- BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_init(%{}), {:ok, state} <- BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_update(state, "report"), do: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest_final(state); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec artifact_digest_final(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.t()
        ) :: {:ok, binary()} | {:error, :invalid}
  defdelegate artifact_digest_final(state), to: Digest, as: :final

  @doc """
  Builds exact standard JWS signing bytes without signing.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.proof_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec proof_signing_input(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof.t(),
          Bounds.t() | map()
        ) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate proof_signing_input(proof, limits),
    to: Runtime,
    as: :detached_artifact_proof_signing_input

  @doc """
  Assembles a canonical signature at the profile maxima.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.assemble_compact(nil, <<>>)
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) :: {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature), do: assemble_compact(input, signature, %{})

  @doc """
  Assembles and revalidates an artifact proof under caller-tightened bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate assemble_compact(input, signature, limits),
    to: Runtime,
    as: :assemble_detached_artifact_compact

  @doc """
  Decodes a bounded artifact proof without evaluating trust.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.decode_proof("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_proof(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof.t()}
          | {:error, :invalid}
  defdelegate decode_proof(compact, limits), to: Runtime, as: :decode_detached_artifact_proof

  @doc """
  Re-verifies raw grant and artifact-proof bytes against independently derived context.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_envelope(nil, nil)
      {:error, :invalid}
  """
  @spec check_envelope(
          Credentials.t(),
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.t()}
          | {:error, :invalid}
  defdelegate check_envelope(credentials, expected),
    to: Runtime,
    as: :check_detached_artifact_envelope

  @doc """
  Verifies a grant and detached holder proof before the host casts the operation's arguments.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.verify_holder(nil, nil)
      {:error, :invalid}
  """
  @spec verify_holder(Credentials.t(), __MODULE__.ExpectedArtifactHolder.t()) ::
          {:ok, HolderAdmission.t()} | {:error, :invalid}
  defdelegate verify_holder(credentials, expected),
    to: Runtime,
    as: :verify_detached_artifact_holder

  @doc """
  Binds the host's typed invocation against a detached-artifact holder admission.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_request(nil, nil)
      {:error, :invalid}
  """
  @spec check_request(HolderAdmission.t(), ExpectedInvocation.t()) ::
          {:ok, __MODULE__.ArtifactFacts.t()} | {:error, :invalid}
  defdelegate check_request(admission, expected),
    to: Runtime,
    as: :check_detached_artifact_request

  @doc """
  Classifies the host's typed invocation against a detached-artifact holder admission.

  It decides one thing: whether the grant covers a request that the proof is bound to.

  - `{:ok, facts}`: the proof is bound to this request and the grant covers it. This is exactly
    when `check_request/2` succeeds, with equal facts.
  - `{:outside, facts}`: the proof is bound to this request, but the grant has no operation of that
    name or one of the operation's selectors does not match.
  - `{:error, :invalid}`: any other refusal, including a proof for another request.

  Neither facts value is an authorization.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.classify_request(nil, nil)
      {:error, :invalid}
  """
  @spec classify_request(HolderAdmission.t(), ExpectedInvocation.t()) ::
          {:ok, __MODULE__.ArtifactFacts.t()}
          | {:outside, __MODULE__.OutsideFacts.t()}
          | {:error, :invalid}
  defdelegate classify_request(admission, expected),
    to: Runtime,
    as: :classify_detached_artifact_request

  @doc """
  Computes a pure recovery fingerprint from independently derived expected members.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.recovery_fingerprint(nil, %{})
      {:error, :invalid}
  """
  @spec recovery_fingerprint(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers.t(),
          Bounds.t() | map()
        ) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate recovery_fingerprint(members, limits), to: Runtime

  @doc """
  Checks facts and their request binding before computing the same recovery fingerprint.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.recovery_fingerprint_for_facts(nil, nil, %{})
      {:error, :invalid}
  """
  @spec recovery_fingerprint_for_facts(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.t(),
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext.t(),
          Bounds.t() | map()
        ) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate recovery_fingerprint_for_facts(facts, context, limits), to: Runtime

  @doc """
  Hashes a closed verified-evidence value and explicit host retention record. Grants no authority.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ingestion_reference_digest(nil, nil, %{})
      {:error, :invalid}
  """
  @spec ingestion_reference_digest(
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.t(),
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord.t(),
          Bounds.t() | map()
        ) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate ingestion_reference_digest(facts, record, limits), to: Runtime
end
