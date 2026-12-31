defmodule BoundedAuthorityProtocol.SessionBounds do
  @moduledoc """
  Verifies an issuer's signed limits on an agent session and the host's signed acknowledgment that
  it applied them.

  A session is requested with an ordinary contract-major 2 proof whose arguments the host rebuilds.
  Paths and endpoints are compared as text: no filesystem, DNS, clock or sandbox is consulted.

  A successful check proves the signatures and the stated bindings. The caller selects trusted
  keys, derives policy, reserves replay, installs enforcement and authorizes work. See the
  [session bounds guide](session-bounds.html).
  """
  alias BoundedAuthorityProtocol.SessionBounds.{
    BoundsStatement,
    BoundsStatementFacts,
    Codec,
    DecodedBoundsStatement,
    DecodedEnforcementAcknowledgment,
    EnforcementAcknowledgment,
    EnforcementAcknowledgmentFacts,
    ExpectedAcknowledgment,
    ExpectedBoundsStatement,
    ExpectedSession,
    SandboxBounds,
    SessionContext,
    SessionIntent,
    SessionProof
  }

  alias BoundedAuthorityProtocol.V1.{
    Bounds,
    Credentials,
    ExpectedRequest,
    Json,
    SigningInput
  }

  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{EnvelopeFacts, Proof}

  @operation "ba.acp.session.create"

  @doc """
  Validates and sorts a closed policy, then returns its canonical JCS bytes.

  ## Examples

      iex> policy = %BoundedAuthorityProtocol.SessionBounds.SandboxBounds{file_system_roots: [], command_patterns: [], network_destinations: [], publication: nil}; :ok
      :ok
      iex> {:ok, bytes} = BoundedAuthorityProtocol.SessionBounds.canonical_bounds(policy, %{}); :ok
      :ok
      iex> is_binary(bytes)
      true
  """
  @spec canonical_bounds(SandboxBounds.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate canonical_bounds(policy, limits), to: Codec

  @doc """
  Hashes canonical policy bytes with the session-bounds domain and length frame.

  ## Examples

      iex> policy = %BoundedAuthorityProtocol.SessionBounds.SandboxBounds{file_system_roots: [], command_patterns: [], network_destinations: [], publication: nil}; :ok
      :ok
      iex> {:ok, digest} = BoundedAuthorityProtocol.SessionBounds.bounds_digest(policy, %{}); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec bounds_digest(SandboxBounds.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate bounds_digest(policy, limits), to: Codec

  @doc """
  Produces deterministic issuer signing bytes, computing the policy digest itself.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.bounds_statement_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec bounds_statement_signing_input(BoundsStatement.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def bounds_statement_signing_input(value, limits),
    do: Codec.signing_input(:session_bounds, value, limits)

  @doc """
  Assembles and revalidates a bounds statement under the supplied limits.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.assemble_bounds_statement(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_bounds_statement(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_bounds_statement(input, signature, limits \\ %{}),
    do: Codec.assemble(:session_bounds, input, signature, limits)

  @doc """
  Decodes untrusted bounded statement fields without evaluating a signature or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.decode_bounds_statement("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_bounds_statement(binary(), Bounds.t() | map()) ::
          {:ok, DecodedBoundsStatement.t()} | {:error, :invalid}
  def decode_bounds_statement(compact, limits), do: Codec.decode(:session_bounds, compact, limits)

  @doc """
  Verifies a raw statement against the caller's key, identities, time, and nonce snapshot.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.check_bounds_statement(nil, nil)
      {:error, :invalid}
  """
  @spec check_bounds_statement(binary(), ExpectedBoundsStatement.t()) ::
          {:ok, BoundsStatementFacts.t()} | {:error, :invalid}
  defdelegate check_bounds_statement(compact, expected), to: Codec

  @doc """
  Checks complete lexical containment; malformed inputs and noncontainment return false.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.within_bounds?(nil, nil)
      false
  """
  @spec within_bounds?(SandboxBounds.t(), SessionContext.t()) :: boolean()
  defdelegate within_bounds?(policy, context), to: Codec

  @doc """
  Constructs exactly the required canonical session arguments, including both nonzero digests.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.session_arguments(nil, %{})
      {:error, :invalid}
  """
  @spec session_arguments(SessionIntent.t(), Bounds.t() | map()) ::
          {:ok, Json.value()} | {:error, :invalid}
  defdelegate session_arguments(intent, limits), to: Codec

  @doc """
  Builds a challenged ordinary major-2 proof for POST and the fixed session operation.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.session_proof_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec session_proof_signing_input(SessionProof.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def session_proof_signing_input(%SessionProof{} = value, limits) do
    with true <- Codec.shape?(value, SessionProof),
         true <- Codec.valid_nonce?(value.nonce, limits),
         {:ok, _} <- V2.decode_grant(value.grant_compact, limits),
         {:ok, arguments} <- session_arguments(value.intent, limits) do
      V2.proof_signing_input(
        %Proof{
          holder_public_key: value.holder_public_key,
          grant_compact: value.grant_compact,
          proof_id: value.proof_id,
          invocation_id: value.invocation_id,
          issued_at: value.issued_at,
          nonce: value.nonce,
          method: "POST",
          target_uri: value.target_uri,
          operation: @operation,
          cast_arguments: arguments
        },
        limits
      )
    else
      _ -> {:error, :invalid}
    end
  end

  def session_proof_signing_input(_, _), do: {:error, :invalid}

  @doc """
  Rechecks the raw issuer statement and reconstructs the major-2 verifier's complete context.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.check_session_proof(nil, nil)
      {:error, :invalid}
  """
  @spec check_session_proof(Credentials.t(), ExpectedSession.t()) ::
          {:ok, EnvelopeFacts.t()} | {:error, :invalid}
  def check_session_proof(credentials, %ExpectedSession{} = e) do
    with true <- Codec.shape?(e, ExpectedSession),
         {:ok, statement} <- check_bounds_statement(e.bounds_statement, e.statement_context),
         limits = e.statement_context.bounds,
         {:ok, arguments} <- session_arguments(e.intent, limits),
         true <-
           e.intent.bounds_digest == statement.bounds_digest and
             e.intent.statement_digest == statement.statement_digest,
         true <-
           within_bounds?(statement.sandbox_bounds, %SessionContext{
             working_directory: e.intent.working_directory,
             roots: e.intent.roots,
             tool_servers: e.intent.tool_servers,
             bounds: limits
           }) do
      V2.check_envelope(credentials, %ExpectedRequest{
        trusted_issuer: e.trusted_issuer,
        issuer: e.issuer,
        audience: e.audience,
        method: "POST",
        target_uri: e.target_uri,
        invocation_id: e.invocation_id,
        operation: @operation,
        cast_arguments: arguments,
        evaluation_time: e.statement_context.evaluation_time,
        clock_skew: e.statement_context.clock_skew,
        proof_max_age: e.proof_max_age,
        nonce: {:required, statement.nonce},
        bounds: limits
      })
    else
      _ -> {:error, :invalid}
    end
  end

  def check_session_proof(_, _), do: {:error, :invalid}

  @doc """
  Produces deterministic host signing bytes with canonical enforcement-member ordering.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.enforcement_acknowledgment_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec enforcement_acknowledgment_signing_input(
          EnforcementAcknowledgment.t(),
          Bounds.t() | map()
        ) :: {:ok, SigningInput.t()} | {:error, :invalid}
  def enforcement_acknowledgment_signing_input(value, limits),
    do: Codec.signing_input(:enforcement_acknowledgment, value, limits)

  @doc """
  Assembles and revalidates an enforcement acknowledgment under the supplied limits.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.assemble_enforcement_acknowledgment(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_enforcement_acknowledgment(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_enforcement_acknowledgment(input, signature, limits \\ %{}),
    do: Codec.assemble(:enforcement_acknowledgment, input, signature, limits)

  @doc """
  Decodes an untrusted host claim without evaluating signature, coverage, or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.decode_enforcement_acknowledgment("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_enforcement_acknowledgment(binary(), Bounds.t() | map()) ::
          {:ok, DecodedEnforcementAcknowledgment.t()} | {:error, :invalid}
  def decode_enforcement_acknowledgment(compact, limits),
    do: Codec.decode(:enforcement_acknowledgment, compact, limits)

  @doc """
  Rechecks the raw statement, containment, host signature, session bindings, and exact coverage.

  ## Examples

      iex> BoundedAuthorityProtocol.SessionBounds.check_enforcement_acknowledgment(nil, nil)
      {:error, :invalid}
  """
  @spec check_enforcement_acknowledgment(binary(), ExpectedAcknowledgment.t()) ::
          {:ok, EnforcementAcknowledgmentFacts.t()} | {:error, :invalid}
  defdelegate check_enforcement_acknowledgment(compact, expected), to: Codec
end
