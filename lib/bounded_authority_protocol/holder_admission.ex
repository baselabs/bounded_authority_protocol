defmodule BoundedAuthorityProtocol.HolderAdmission do
  @moduledoc """
  Holds the verified holder and invocation between the two stages of envelope verification.

  Use it when a host must know who the holder is before it can choose the typed input version for
  the request. The [specification](bap-holder-admission.html) defines both stages.

  Keep an admission inside the verifying caller's own flow. Never serialize it, store it,
  or accept it from another caller. A struct cannot authenticate its origin within the BEAM.
  The accessors expose verified claims for local processing and carry no operational authority.
  """

  alias BoundedAuthorityProtocol.V1.Bounds

  @enforce_keys [:major, :binding, :grant, :proof, :audience, :issuer_key_fingerprint, :bounds]
  defstruct @enforce_keys

  @typep grant :: %{
           required(:grant_id) => binary(),
           required(:issuer) => binary(),
           optional(atom()) => term()
         }
  @typep proof :: %{
           required(:holder_thumbprint) => binary(),
           required(:holder_public_key) => binary(),
           required(:invocation_id) => binary(),
           required(:operation) => binary(),
           optional(atom()) => term()
         }
  @typep binding :: :standard | :detached_artifact
  @typedoc "A holder verified with one contract major and binding, scoped to the caller flow."
  @opaque t :: %__MODULE__{
            major: 1 | 2 | 3,
            binding: binding(),
            grant: grant(),
            proof: proof(),
            audience: binary(),
            issuer_key_fingerprint: binary(),
            bounds: Bounds.t()
          }

  @fixture_admission """
      iex> path = Application.app_dir(:bounded_authority_protocol, "priv/conformance/application-profiles/holder-admission/cases.json")
      iex> [row | _] = path |> File.read!() |> :json.decode()
      iex> alias BoundedAuthorityProtocol.V1
      iex> input = row["holder"]
      iex> credentials = %V1.Credentials{grant: Enum.join(row["grant"], "."), proof: Enum.join(row["proof"], ".")}
      iex> expected = %V1.ExpectedHolder{trusted_issuer: %V1.TrustedIssuer{key_id: input["kid"], public_key: :erlang.list_to_binary(row["keys"]["issuer_raw"])}, issuer: input["issuer"], audience: input["audience"], method: input["method"], target_uri: input["target_uri"], evaluation_time: input["evaluation_time"], clock_skew: input["clock_skew"], proof_max_age: input["proof_max_age"], nonce: :not_required, bounds: %{}}
      iex> {:ok, admission} = V1.verify_holder(credentials, expected); :ok
      :ok
  """

  @doc """
       Returns the raw verified holder thumbprint.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> byte_size(BoundedAuthorityProtocol.HolderAdmission.holder_thumbprint(admission))
             32
         """
  @spec holder_thumbprint(t()) :: binary()
  def holder_thumbprint(%__MODULE__{proof: %{holder_thumbprint: value}}), do: value

  @doc """
       Returns the raw verified public key in the major's native encoding.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> byte_size(BoundedAuthorityProtocol.HolderAdmission.holder_public_key(admission))
             32
         """
  @spec holder_public_key(t()) :: binary()
  def holder_public_key(%__MODULE__{proof: %{holder_public_key: value}}), do: value

  @doc """
       Returns the invocation identifier from the verified proof.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> BoundedAuthorityProtocol.HolderAdmission.invocation_id(admission)
             "123e4567-e89b-42d3-a456-426614174001"
         """
  @spec invocation_id(t()) :: binary()
  def invocation_id(%__MODULE__{proof: %{invocation_id: value}}), do: value

  @doc """
       Returns the operation identifier from the verified proof.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> BoundedAuthorityProtocol.HolderAdmission.operation(admission)
             "update"
         """
  @spec operation(t()) :: binary()
  def operation(%__MODULE__{proof: %{operation: value}}), do: value

  @doc """
       Returns the verified grant identifier.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> BoundedAuthorityProtocol.HolderAdmission.grant_id(admission)
             "grant-admission"
         """
  @spec grant_id(t()) :: binary()
  def grant_id(%__MODULE__{grant: %{grant_id: value}}), do: value

  @doc """
       Returns the verified grant issuer.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> BoundedAuthorityProtocol.HolderAdmission.issuer(admission)
             "urn:example:issuer"
         """
  @spec issuer(t()) :: binary()
  def issuer(%__MODULE__{grant: %{issuer: value}}), do: value

  @doc """
       Returns the host's audience matched during holder verification.

       ## Examples

       """ <>
         @fixture_admission <>
         """
             iex> BoundedAuthorityProtocol.HolderAdmission.audience(admission)
             "urn:example:audience-a"
         """
  @spec audience(t()) :: binary()
  def audience(%__MODULE__{audience: audience}), do: audience

  @doc false
  def new(major, binding, grant, proof, audience, issuer_key_fingerprint, bounds) do
    %__MODULE__{
      major: major,
      binding: binding,
      grant: grant,
      proof: proof,
      audience: audience,
      issuer_key_fingerprint: issuer_key_fingerprint,
      bounds: bounds
    }
  end

  @doc false
  def context(
        %__MODULE__{
          major: major,
          binding: binding,
          grant: grant,
          proof: proof,
          audience: audience,
          issuer_key_fingerprint: fingerprint,
          bounds: bounds
        } = admission,
        major,
        binding
      )
      when map_size(admission) == 8,
      do: {:ok, {grant, proof, audience, fingerprint, bounds}}

  def context(_admission, _major, _binding), do: {:error, :invalid}
end

defimpl Inspect, for: BoundedAuthorityProtocol.HolderAdmission do
  def inspect(_value, _options),
    do: Inspect.Algebra.string("#BoundedAuthorityProtocol.HolderAdmission<redacted>")
end
