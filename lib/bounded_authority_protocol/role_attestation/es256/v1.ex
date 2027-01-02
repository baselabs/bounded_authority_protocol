defmodule BoundedAuthorityProtocol.RoleAttestation.ES256.V1 do
  @moduledoc """
  Produces and verifies standalone P-256 role attestations (`bap-role-attestation-es256/1`).

  An attestor binds a P-256 subject key to the role `"issuer"` or `"holder"` for a
  bounded window. Callers supply the trusted attestor key, expected subject binding,
  and evaluation time. Verified facts carry `trust: :not_evaluated`. The host decides
  which role to require and which attestor to trust.
  """

  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1.{
    AttestationFacts,
    DecodedAttestation,
    ExpectedAttestation,
    RoleAttestation
  }

  alias BoundedAuthorityProtocol.RoleAttestation.V1.Codec
  alias BoundedAuthorityProtocol.V1.{Bounds, SigningInput}

  @doc """
  Builds the deterministic signing input for a P-256 subject key.

  ## Examples

      iex> BoundedAuthorityProtocol.RoleAttestation.ES256.V1.attestation_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec attestation_signing_input(RoleAttestation.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def attestation_signing_input(attestation, limits),
    do: Codec.signing_input(attestation, limits, :es256)

  @doc """
  Assembles an ES256 role attestation under the profile's default bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.RoleAttestation.ES256.V1.assemble_compact(%{}, "")
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) :: {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature),
    do: assemble_compact(signing_input, signature, %{})

  @doc """
  Assembles an ES256 role attestation from the exact signing input and a raw low-S signature.

  The assembler revalidates the profile and size bounds and emits accepted signature bytes intact.

  ## Examples

      iex> BoundedAuthorityProtocol.RoleAttestation.ES256.V1.assemble_compact(%{}, "", %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature, limits),
    do: Codec.assemble(signing_input, signature, limits, :es256)

  @doc """
  Decodes the bounded compact into unverified claims with redacted inspection.

  ## Examples

      iex> BoundedAuthorityProtocol.RoleAttestation.ES256.V1.decode_attestation("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_attestation(binary(), Bounds.t() | map()) ::
          {:ok, DecodedAttestation.t()} | {:error, :invalid}
  def decode_attestation(compact, limits), do: Codec.decode(compact, limits, :es256)

  @doc """
  Verifies the signature, subject binding, and window against the supplied context.

  ## Examples

      iex> BoundedAuthorityProtocol.RoleAttestation.ES256.V1.verify_attestation("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec verify_attestation(binary(), ExpectedAttestation.t()) ::
          {:ok, AttestationFacts.t()} | {:error, :invalid}
  def verify_attestation(compact, expected), do: Codec.verify(compact, expected, :es256)
end
