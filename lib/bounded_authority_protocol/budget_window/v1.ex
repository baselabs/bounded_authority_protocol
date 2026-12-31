defmodule BoundedAuthorityProtocol.BudgetWindow.V1 do
  @moduledoc """
  Checks a signed amount that an issuer allots to one service for one time window.

  Use it when a service draws on a shared budget and the issuer does not want to show the service
  the full totals. The profile name is `bap-budget-window/1`.

  An attestor's Ed25519 signature states that, as of `iat`, issuer `iss` allots `allot` units of
  `unit` to the durable draw state `aud`, from budget lineage `budget`, for the window
  `[window_start, window_end)`, for use with the grant whose exact compact bytes hash to
  `grant_digest`, as sequence number `seq` in the lineage. Verification checks signature, window,
  freshness, and the sequence floor only and never grants authority; the draw arithmetic is the
  separately named pure helper `allotment_headroom/2`, and the caller owns trust, the meter
  configuration, the durable draw state, and the decision. See the
  [budget guide](budget-assertion.md#check-a-budget-window).
  """
  alias BoundedAuthorityProtocol.BudgetWindow.V1.{
    BudgetWindow,
    BudgetWindowFacts,
    Codec,
    DecodedBudgetWindow,
    ExpectedBudgetWindow
  }

  alias BoundedAuthorityProtocol.V1.{Bounds, SigningInput}

  @doc """
  Produces deterministic signing bytes for this closed profile.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.attestation_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec attestation_signing_input(BudgetWindow.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate attestation_signing_input(attestation, limits), to: Codec, as: :signing_input

  @doc """
  Assembles and revalidates this profile at the maximum bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.assemble_compact(nil, <<>>)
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

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  defdelegate assemble_compact(input, signature, limits), to: Codec, as: :assemble

  @doc """
  Decodes bounded fields without evaluating the signature, the window, or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.decode_attestation("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_attestation(binary(), Bounds.t() | map()) ::
          {:ok, DecodedBudgetWindow.t()} | {:error, :invalid}
  defdelegate decode_attestation(compact, limits), to: Codec, as: :decode

  @doc """
  Verifies signature and window against explicit public trust, the configured meter, the
  acceptor's draw-state identity, the grant digest, the durable sequence floor, the maximum age,
  and time. It compares no draw.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.verify_attestation(nil, nil)
      {:error, :invalid}
  """
  @spec verify_attestation(binary(), ExpectedBudgetWindow.t()) ::
          {:ok, BudgetWindowFacts.t()} | {:error, :invalid}
  defdelegate verify_attestation(compact, expected), to: Codec, as: :verify

  @doc """
  The one money comparison: `{:ok, allot - draw}` when `facts` are complete verified facts and
  `draw` is an integer with `0 <= draw <= allot`; every other input is `{:error, :exceeded}`.
  Not a decision: the host decides.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.allotment_headroom(nil, nil)
      {:error, :exceeded}
  """
  @spec allotment_headroom(BudgetWindowFacts.t(), integer()) ::
          {:ok, non_neg_integer()} | {:error, :exceeded}
  defdelegate allotment_headroom(facts, draw), to: Codec

  @doc """
  Hashes exact grant compact bytes after compact framing only; equals the raw `ath` of the grant's proofs.

  ## Examples

      iex> {:ok, digest} = BoundedAuthorityProtocol.BudgetWindow.V1.grant_digest("e30.e30.AA", %{}); :ok
      :ok
      iex> byte_size(digest)
      32
  """
  @spec grant_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate grant_digest(compact, limits), to: Codec

  @doc """
  Hashes exact profile-parseable compact bytes; establishes no signature or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.attestation_digest(nil, %{})
      {:error, :invalid}
  """
  @spec attestation_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate attestation_digest(compact, limits), to: Codec

  @doc """
  Checks strict sequence order, nondecreasing issuance, and window partition between two facts of one lineage.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.verify_successor(nil, nil, %{})
      {:error, :invalid}
  """
  @spec verify_successor(BudgetWindowFacts.t(), BudgetWindowFacts.t(), Bounds.t() | map()) ::
          :ok | {:error, :invalid}
  defdelegate verify_successor(previous, next, limits), to: Codec

  @doc """
  True only for two complete facts of one lineage with the same `seq` and different digests.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetWindow.V1.equivocation?(nil, nil)
      false
  """
  @spec equivocation?(BudgetWindowFacts.t(), BudgetWindowFacts.t()) :: boolean()
  defdelegate equivocation?(a, b), to: Codec
end
