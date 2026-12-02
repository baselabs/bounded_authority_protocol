defmodule BoundedAuthorityProtocol.V3 do
  @moduledoc """
  Explicit entry point for the v3 wire profile (contract-major 3, the
  [`BAP3-ES256-SHA256`](../documentation/topics/implementers/registries.md) suite).

  The v3 profile is byte-distinct from v1 and v2: grant and proof payloads carry
  `v: 3`, protected headers carry `alg: "ES256"`, the proof key is the EC P-256
  JWK, domain separators are `BAP3-*`, and signatures are the RFC 7518 §3.4 raw
  `r || s` form with the low-S canonicality rule
  (`spec/bap-v3.md` § 3.2). Each major
  verifies under its own complete closed profile; the v1 and v2 façades reject
  v3 bytes and this façade rejects v1 and v2 bytes.

  Every function here has the contract documented on its `BoundedAuthorityProtocol.V1`
  namespace counterpart (same arguments, same `{:ok, value}` or exactly `{:error, :invalid}`
  results, same redacted facts), applied to this profile, with 65-byte uncompressed SEC1 public
  keys and 64-byte raw signatures. `BoundedAuthorityProtocol.V3.EcJwk` handles the EC JWK, and
  `BoundedAuthorityProtocol.Es256` owns the signature and key rules. The struct types are
  shared, except `Grant`, `Operation`, `Proof`, `Selector`, `DecodedGrant`, `DecodedProof`, and
  the facts, which have their own modules under this namespace.
  """

  alias BoundedAuthorityProtocol.V1.AnchoredExportInput
  alias BoundedAuthorityProtocol.V1.ArchivedObject
  alias BoundedAuthorityProtocol.V1.Base64Url
  alias BoundedAuthorityProtocol.V1.BoundaryAnchor
  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.ChainInput
  alias BoundedAuthorityProtocol.V1.ConsumptionEntry
  alias BoundedAuthorityProtocol.V1.Credentials
  alias BoundedAuthorityProtocol.V1.EncodedAnchoredExport
  alias BoundedAuthorityProtocol.V1.EncodedConsumptionEntry
  alias BoundedAuthorityProtocol.V1.ExpectedAnchor
  alias BoundedAuthorityProtocol.V1.ExpectedAnchoredExport
  alias BoundedAuthorityProtocol.V1.ExpectedChain
  alias BoundedAuthorityProtocol.V1.ExpectedExport
  alias BoundedAuthorityProtocol.V1.ExpectedGrant
  alias BoundedAuthorityProtocol.V1.ExpectedKeyTransition
  alias BoundedAuthorityProtocol.V1.ExpectedRequest
  alias BoundedAuthorityProtocol.V1.HistoricalKeyChain
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V1.KeyLocator
  alias BoundedAuthorityProtocol.V1.KeyTransition
  alias BoundedAuthorityProtocol.V1.SigningInput
  alias BoundedAuthorityProtocol.V1.TrustedIssuer
  alias BoundedAuthorityProtocol.V3.AnchoredExportFacts
  alias BoundedAuthorityProtocol.V3.AnchorFacts
  alias BoundedAuthorityProtocol.V3.ChainFacts
  alias BoundedAuthorityProtocol.V3.DecodedGrant
  alias BoundedAuthorityProtocol.V3.DecodedProof
  alias BoundedAuthorityProtocol.V3.EnvelopeFacts
  alias BoundedAuthorityProtocol.V3.Grant
  alias BoundedAuthorityProtocol.V3.GrantFacts
  alias BoundedAuthorityProtocol.V3.KeyTransitionFacts
  alias BoundedAuthorityProtocol.V3.Proof
  alias BoundedAuthorityProtocol.V3.RequestDigest
  alias BoundedAuthorityProtocol.V3.Runtime

  @doc """
  Parses only the protected grant header and returns its untrusted `kid` hint.

  The complete compact input is bounded. Payload and signature segments are not decoded,
  interpreted, or independently size-checked. The header walk pins this suite's `alg`.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.untrusted_key_locator("", %{})
      {:error, :invalid}
  """
  @spec untrusted_key_locator(binary(), Bounds.t() | map()) ::
          {:ok, KeyLocator.t()} | {:error, :invalid}
  def untrusted_key_locator(compact, limits \\ %{})

  def untrusted_key_locator(compact, limits) when is_binary(compact) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- byte_size(compact) <= bounds.compact_bytes,
         [protected, _payload, _signature] <- :binary.split(compact, <<".">>, [:global]),
         true <- byte_size(protected) <= bounds.encoded_segment_bytes,
         {:ok, header_bytes} <- Base64Url.decode(protected, bounds),
         {:ok, {:object, members}} <- Json.decode(header_bytes, bounds),
         {:ok, kid} <- closed_header(members, nil, nil, nil),
         true <- valid_kid?(kid, bounds.kid_bytes) do
      {:ok, %KeyLocator{kid: kid, trust: :not_evaluated}}
    else
      _failure -> {:error, :invalid}
    end
  end

  def untrusted_key_locator(_compact, _limits), do: {:error, :invalid}

  @doc """
  Builds the deterministic standard-JWS grant signing input.

  ## Examples

      iex> alias BoundedAuthorityProtocol.V3, as: Profile
      iex> grant = %Profile.Grant{key_id: "issuer-1", issuer: "issuer", grant_id: "grant-1", audiences: ["worker"], issued_at: 100, not_before: 100, expires_at: 200, holder_thumbprint: <<0::256>>, operations: [%Profile.Operation{name: "read", selectors: [:all]}]}
      iex> {:ok, input} = BoundedAuthorityProtocol.V3.grant_signing_input(grant, %{})
      iex> is_binary(input.message) and byte_size(input.message) > 0
      true
      iex> BoundedAuthorityProtocol.V3.grant_signing_input(%{grant | operations: []}, %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(Grant.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate grant_signing_input(grant, limits), to: Runtime

  @doc """
  Builds the deterministic standard-JWS holder-proof signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.proof_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec proof_signing_input(Proof.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate proof_signing_input(proof, limits), to: Runtime

  @doc """
  Encodes one exact canonical consumption-chain row.

  ## Examples

      iex> row = %BoundedAuthorityProtocol.V1.ConsumptionEntry{chain_id: "chain-1", sequence: 1, previous_hash: <<0::256>>, commitment: <<1::256>>}
      iex> {:ok, encoded} = BoundedAuthorityProtocol.V3.encode_consumption_entry(row, %{})
      iex> byte_size(encoded.hash)
      32
      iex> BoundedAuthorityProtocol.V3.encode_consumption_entry(%{row | sequence: 0}, %{})
      {:error, :invalid}
  """
  @spec encode_consumption_entry(ConsumptionEntry.t(), Bounds.t() | map()) ::
          {:ok, EncodedConsumptionEntry.t()} | {:error, :invalid}
  defdelegate encode_consumption_entry(entry, limits), to: Runtime

  @doc """
  Checks a raw nonempty consumption-chain range against mandatory caller boundaries.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.check_chain(%{}, %{})
      {:error, :invalid}
  """
  @spec check_chain(ChainInput.t(), ExpectedChain.t()) ::
          {:ok, ChainFacts.t()} | {:error, :invalid}
  defdelegate check_chain(input, expected), to: Runtime

  @doc """
  Builds the deterministic standard-JWS boundary-anchor signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.boundary_anchor_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec boundary_anchor_signing_input(BoundaryAnchor.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate boundary_anchor_signing_input(anchor, limits), to: Runtime

  @doc """
  Builds the deterministic standard-JWS historical-key-transition signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.key_transition_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec key_transition_signing_input(KeyTransition.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate key_transition_signing_input(transition, limits), to: Runtime

  @doc """
  Frames an exact deterministic anchored export after semantic validation.

  Since 0.9.0, encoding also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an ES256 signature with `r` or `s` outside
  `0 < r < n`, `0 < s <= floor(n / 2)` (high-S included); convert a DER signature with
  `BoundedAuthorityProtocol.Es256.der_to_raw/1` and normalize it with
  `BoundedAuthorityProtocol.Es256.normalize_low_s/1` before assembly (erratum 3). It never
  rewrites the signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.encode_anchored_export(%{}, %{})
      {:error, :invalid}
  """
  @spec encode_anchored_export(AnchoredExportInput.t(), ExpectedExport.t()) ::
          {:ok, EncodedAnchoredExport.t()} | {:error, :invalid}
  defdelegate encode_anchored_export(input, expected), to: Runtime

  @doc """
  Assembles a validated signing input and raw ES256 signature at profile maxima.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.assemble_compact(%{}, "")
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature),
    do: assemble_compact(signing_input, signature, %{})

  @doc """
  Assembles a validated signing input and raw ES256 signature under caller bounds.

  Since 0.9.0, assembly also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an ES256 signature with `r` or `s` outside
  `0 < r < n`, `0 < s <= floor(n / 2)` (high-S included); convert a DER signature with
  `BoundedAuthorityProtocol.Es256.der_to_raw/1` and normalize it with
  `BoundedAuthorityProtocol.Es256.normalize_low_s/1` before assembly (erratum 3). It never
  rewrites the signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.assemble_compact(%{}, "", %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature, limits),
    do: Runtime.assemble_compact(signing_input, signature, limits)

  @doc """
  Boundedly decodes a raw compact grant without evaluating trust.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.decode_grant("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) :: {:ok, DecodedGrant.t()} | {:error, :invalid}
  defdelegate decode_grant(compact, limits), to: Runtime

  @doc """
  Boundedly decodes a raw compact proof without evaluating trust.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.decode_proof("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_proof(binary(), Bounds.t() | map()) :: {:ok, DecodedProof.t()} | {:error, :invalid}
  defdelegate decode_proof(compact, limits), to: Runtime

  @doc """
  Verifies one raw compact grant against caller-supplied trust and expected context.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.verify_grant("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_grant(binary(), TrustedIssuer.t(), ExpectedGrant.t()) ::
          {:ok, GrantFacts.t()} | {:error, :invalid}
  defdelegate verify_grant(compact, trusted_issuer, expected_grant), to: Runtime

  @doc """
  Verifies one raw compact boundary anchor against one exact historical public key.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.verify_historical_anchor("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_historical_anchor(binary(), HistoricalPublicKey.t(), ExpectedAnchor.t()) ::
          {:ok, AnchorFacts.t()} | {:error, :invalid}
  defdelegate verify_historical_anchor(compact, key, expected_anchor), to: Runtime

  @doc """
  Verifies one raw compact authenticated historical-key transition.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.verify_key_transition("not.a.compact", %{}, %{}, %{})
      {:error, :invalid}
  """
  @spec verify_key_transition(
          binary(),
          HistoricalPublicKey.t(),
          HistoricalPublicKey.t(),
          ExpectedKeyTransition.t()
        ) :: {:ok, KeyTransitionFacts.t()} | {:error, :invalid}
  defdelegate verify_key_transition(compact, current_key, next_key, expected), to: Runtime

  @doc """
  Atomically verifies one raw anchored export against caller boundaries and key history.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.verify_anchored_export(%{}, %{}, %{})
      {:error, :invalid}
  """
  @spec verify_anchored_export(
          ArchivedObject.t(),
          HistoricalKeyChain.t(),
          ExpectedAnchoredExport.t()
        ) :: {:ok, AnchoredExportFacts.t()} | {:error, :invalid}
  defdelegate verify_anchored_export(archived, key_chain, expected), to: Runtime

  @doc """
  Verifies a raw grant-and-proof envelope against server-derived expected context.

  Derive the typed arguments once at the request boundary. Supply that binding in
  `ExpectedRequest` and dispatch it after the host admits the request.

  ## Examples

      iex> BoundedAuthorityProtocol.V3.check_envelope(%{}, %{})
      {:error, :invalid}
  """
  @spec check_envelope(Credentials.t(), ExpectedRequest.t()) ::
          {:ok, EnvelopeFacts.t()} | {:error, :invalid}
  defdelegate check_envelope(credentials, expected_request), to: Runtime

  @doc """
  Returns the canonical type-preserving request digest.

  ## Examples

      iex> {:ok, integer} = BoundedAuthorityProtocol.V3.request_digest("read", {:integer, 1}, %{})
      iex> {:ok, float} = BoundedAuthorityProtocol.V3.request_digest("read", {:float, 1.0}, %{})
      iex> integer != float and byte_size(integer) == 43
      true
  """
  @spec request_digest(binary(), Json.value(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def request_digest(operation, cast_arguments, limits),
    do: RequestDigest.digest(operation, cast_arguments, limits)

  defp closed_header([], <<"ES256">>, <<"ba+cap">>, kid) when is_binary(kid), do: {:ok, kid}

  defp closed_header([{<<"alg">>, {:string, value}} | rest], nil, typ, kid),
    do: closed_header(rest, value, typ, kid)

  defp closed_header([{<<"typ">>, {:string, value}} | rest], alg, nil, kid),
    do: closed_header(rest, alg, value, kid)

  defp closed_header([{<<"kid">>, {:string, value}} | rest], alg, typ, nil),
    do: closed_header(rest, alg, typ, value)

  defp closed_header(_members, _alg, _typ, _kid), do: {:error, :invalid}

  defp valid_kid?(kid, maximum) when byte_size(kid) > 0 and byte_size(kid) <= maximum,
    do: kid_bytes?(kid)

  defp valid_kid?(_kid, _maximum), do: false

  defp kid_bytes?(<<>>), do: true

  defp kid_bytes?(<<byte, rest::binary>>)
       when byte in ?A..?Z or byte in ?a..?z or byte in ?0..?9 or byte in [?-, ?., ?_, ?~],
       do: kid_bytes?(rest)

  defp kid_bytes?(_kid), do: false
end
