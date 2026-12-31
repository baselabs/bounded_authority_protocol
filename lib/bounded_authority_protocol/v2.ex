defmodule BoundedAuthorityProtocol.V2 do
  @moduledoc """
  Explicit entry point for the v2 wire profile (contract-major 2, the
  [`BAP2-Ed25519-SHA256`](../documentation/topics/implementers/registries.md) suite).

  The v2 profile is byte-distinct from v1: grant and proof payloads carry `v: 2`,
  domain separators are `BAP2-*`, and the selector algebra admits the two
  inclusive range kinds `lte`/`gte` (`spec/bap-v2.md` § 4).
  Each major verifies under its own complete closed profile; the v1 module
  rejects v2 bytes and this module rejects v1 bytes.

  Every function here has the contract documented on its `BoundedAuthorityProtocol.V1`
  namespace counterpart (same arguments, same `{:ok, value}` or exactly `{:error, :invalid}`
  results, same redacted facts), applied to this profile. The struct types are shared, except
  `Grant`, `Operation`, `Proof`, `Selector`, `DecodedGrant`, `DecodedProof`, and the facts,
  which have their own modules under this namespace.
  """

  alias BoundedAuthorityProtocol.HolderAdmission
  alias BoundedAuthorityProtocol.V1, as: V1Facade
  alias BoundedAuthorityProtocol.V1.AnchoredExportInput
  alias BoundedAuthorityProtocol.V1.ArchivedObject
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
  alias BoundedAuthorityProtocol.V1.ExpectedHolder
  alias BoundedAuthorityProtocol.V1.ExpectedInvocation
  alias BoundedAuthorityProtocol.V1.ExpectedKeyTransition
  alias BoundedAuthorityProtocol.V1.ExpectedRequest
  alias BoundedAuthorityProtocol.V1.HistoricalKeyChain
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V1.KeyLocator
  alias BoundedAuthorityProtocol.V1.KeyTransition
  alias BoundedAuthorityProtocol.V1.SigningInput
  alias BoundedAuthorityProtocol.V1.TrustedIssuer
  alias BoundedAuthorityProtocol.V2.AnchoredExportFacts
  alias BoundedAuthorityProtocol.V2.AnchorFacts
  alias BoundedAuthorityProtocol.V2.ChainFacts
  alias BoundedAuthorityProtocol.V2.DecodedGrant
  alias BoundedAuthorityProtocol.V2.DecodedProof
  alias BoundedAuthorityProtocol.V2.EnvelopeFacts
  alias BoundedAuthorityProtocol.V2.Grant
  alias BoundedAuthorityProtocol.V2.GrantFacts
  alias BoundedAuthorityProtocol.V2.KeyTransitionFacts
  alias BoundedAuthorityProtocol.V2.OutsideFacts
  alias BoundedAuthorityProtocol.V2.Proof
  alias BoundedAuthorityProtocol.V2.RequestDigest
  alias BoundedAuthorityProtocol.V2.Runtime

  @doc """
  Parses only the protected grant header and returns its untrusted `kid` hint.

  The complete compact input is bounded. Payload and signature segments are not decoded,
  interpreted, or independently size-checked. The header walk is major-neutral (it inspects
  `alg`/`typ`/`kid` only), so it delegates to the shared v1 implementation.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.untrusted_key_locator("", %{})
      {:error, :invalid}
  """
  @spec untrusted_key_locator(binary(), Bounds.t() | map()) ::
          {:ok, KeyLocator.t()} | {:error, :invalid}
  def untrusted_key_locator(compact, limits \\ %{})

  def untrusted_key_locator(compact, limits),
    do: V1Facade.untrusted_key_locator(compact, limits)

  @doc """
  Builds the deterministic standard-JWS grant signing input.

  ## Examples

      iex> alias BoundedAuthorityProtocol.V2, as: Profile
      iex> grant = %Profile.Grant{key_id: "issuer-1", issuer: "issuer", grant_id: "grant-1", audiences: ["worker"], issued_at: 100, not_before: 100, expires_at: 200, holder_thumbprint: <<0::256>>, operations: [%Profile.Operation{name: "read", selectors: [:all]}]}
      iex> {:ok, input} = BoundedAuthorityProtocol.V2.grant_signing_input(grant, %{})
      iex> is_binary(input.message) and byte_size(input.message) > 0
      true
      iex> BoundedAuthorityProtocol.V2.grant_signing_input(%{grant | operations: []}, %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(Grant.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate grant_signing_input(grant, limits), to: Runtime

  @doc """
  Builds the deterministic standard-JWS holder-proof signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.proof_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec proof_signing_input(Proof.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate proof_signing_input(proof, limits), to: Runtime

  @doc """
  Encodes one exact canonical consumption-chain row.

  ## Examples

      iex> row = %BoundedAuthorityProtocol.V1.ConsumptionEntry{chain_id: "chain-1", sequence: 1, previous_hash: <<0::256>>, commitment: <<1::256>>}
      iex> {:ok, encoded} = BoundedAuthorityProtocol.V2.encode_consumption_entry(row, %{})
      iex> byte_size(encoded.hash)
      32
      iex> BoundedAuthorityProtocol.V2.encode_consumption_entry(%{row | sequence: 0}, %{})
      {:error, :invalid}
  """
  @spec encode_consumption_entry(ConsumptionEntry.t(), Bounds.t() | map()) ::
          {:ok, EncodedConsumptionEntry.t()} | {:error, :invalid}
  defdelegate encode_consumption_entry(entry, limits), to: Runtime

  @doc """
  Checks a raw nonempty consumption-chain range against mandatory caller boundaries.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.check_chain(%{}, %{})
      {:error, :invalid}
  """
  @spec check_chain(ChainInput.t(), ExpectedChain.t()) ::
          {:ok, ChainFacts.t()} | {:error, :invalid}
  defdelegate check_chain(input, expected), to: Runtime

  @doc """
  Builds the deterministic standard-JWS boundary-anchor signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.boundary_anchor_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec boundary_anchor_signing_input(BoundaryAnchor.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate boundary_anchor_signing_input(anchor, limits), to: Runtime

  @doc """
  Builds the deterministic standard-JWS historical-key-transition signing input.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.key_transition_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec key_transition_signing_input(KeyTransition.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate key_transition_signing_input(transition, limits), to: Runtime

  @doc """
  Frames an exact deterministic anchored export after semantic validation.

  Since 0.9.0, encoding also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an Ed25519 signature whose `S` is not below the group
  order or whose `R` is non-canonical or of small order (erratum 3). It never rewrites the
  signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.encode_anchored_export(%{}, %{})
      {:error, :invalid}
  """
  @spec encode_anchored_export(AnchoredExportInput.t(), ExpectedExport.t()) ::
          {:ok, EncodedAnchoredExport.t()} | {:error, :invalid}
  defdelegate encode_anchored_export(input, expected), to: Runtime

  @doc """
  Assembles a validated signing input and raw Ed25519 signature at profile maxima.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.assemble_compact(%{}, "")
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature),
    do: assemble_compact(signing_input, signature, %{})

  @doc """
  Assembles a validated signing input and raw Ed25519 signature under caller bounds.

  Since 0.9.0, assembly also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an Ed25519 signature whose `S` is not below the group
  order or whose `R` is non-canonical or of small order (erratum 3). It never rewrites the
  signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.assemble_compact(%{}, "", %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature, limits),
    do: Runtime.assemble_compact(signing_input, signature, limits)

  @doc """
  Boundedly decodes a raw compact grant without evaluating trust.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.decode_grant("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) :: {:ok, DecodedGrant.t()} | {:error, :invalid}
  defdelegate decode_grant(compact, limits), to: Runtime

  @doc """
  Boundedly decodes a raw compact proof without evaluating trust.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.decode_proof("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_proof(binary(), Bounds.t() | map()) :: {:ok, DecodedProof.t()} | {:error, :invalid}
  defdelegate decode_proof(compact, limits), to: Runtime

  @doc """
  Verifies one raw compact grant against caller-supplied trust and expected context.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.verify_grant("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_grant(binary(), TrustedIssuer.t(), ExpectedGrant.t()) ::
          {:ok, GrantFacts.t()} | {:error, :invalid}
  defdelegate verify_grant(compact, trusted_issuer, expected_grant), to: Runtime

  @doc """
  Verifies one raw compact boundary anchor against one exact historical public key.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.verify_historical_anchor("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_historical_anchor(binary(), HistoricalPublicKey.t(), ExpectedAnchor.t()) ::
          {:ok, AnchorFacts.t()} | {:error, :invalid}
  defdelegate verify_historical_anchor(compact, key, expected_anchor), to: Runtime

  @doc """
  Verifies one raw compact authenticated historical-key transition.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.verify_key_transition("not.a.compact", %{}, %{}, %{})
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

      iex> BoundedAuthorityProtocol.V2.verify_anchored_export(%{}, %{}, %{})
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

      iex> BoundedAuthorityProtocol.V2.check_envelope(%{}, %{})
      {:error, :invalid}
  """
  @spec check_envelope(Credentials.t(), ExpectedRequest.t()) ::
          {:ok, EnvelopeFacts.t()} | {:error, :invalid}
  defdelegate check_envelope(credentials, expected_request), to: Runtime

  @doc """
  Verifies a grant and HTTP holder proof before the host casts the operation's arguments.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.verify_holder(nil, nil)
      {:error, :invalid}
  """
  @spec verify_holder(Credentials.t(), ExpectedHolder.t()) ::
          {:ok, HolderAdmission.t()} | {:error, :invalid}
  defdelegate verify_holder(credentials, expected), to: Runtime

  @doc """
  Binds the host's typed invocation against an HTTP holder admission from this major.

  ## Examples

      iex> BoundedAuthorityProtocol.V2.check_request(nil, nil)
      {:error, :invalid}
  """
  @spec check_request(HolderAdmission.t(), ExpectedInvocation.t()) ::
          {:ok, EnvelopeFacts.t()} | {:error, :invalid}
  defdelegate check_request(admission, expected), to: Runtime

  @doc """
  Classifies the host's typed invocation against an HTTP holder admission from this major.

  It decides one thing: whether the grant covers a request that the proof is bound to.

  - `{:ok, facts}`: the proof is bound to this request and the grant covers it. This is exactly
    when `check_request/2` succeeds, with equal facts.
  - `{:outside, facts}`: the proof is bound to this request, but the grant has no operation of that
    name or one of the operation's selectors does not match.
  - `{:error, :invalid}`: any other refusal, including a proof for another request.

  Neither facts value is an authorization.

  ## Examples

      iex> path = Application.app_dir(:bounded_authority_protocol, "priv/conformance/application-profiles/holder-admission/cases.json")
      iex> row = path |> File.read!() |> :json.decode() |> Enum.find(&(&1["major"] == 2 and &1["binding"] == "http" and &1["id"] == "ungranted-operation"))
      iex> alias BoundedAuthorityProtocol.V1
      iex> input = row["holder"]
      iex> credentials = %V1.Credentials{grant: Enum.join(row["grant"], "."), proof: Enum.join(row["proof"], ".")}
      iex> expected = %V1.ExpectedHolder{trusted_issuer: %V1.TrustedIssuer{key_id: input["kid"], public_key: :erlang.list_to_binary(row["keys"]["issuer_raw"])}, issuer: input["issuer"], audience: input["audience"], method: input["method"], target_uri: input["target_uri"], evaluation_time: input["evaluation_time"], clock_skew: input["clock_skew"], proof_max_age: input["proof_max_age"], nonce: :not_required, bounds: %{}}
      iex> {:ok, admission} = BoundedAuthorityProtocol.V2.verify_holder(credentials, expected); :ok
      :ok
      iex> invocation = %V1.ExpectedInvocation{invocation_id: row["invocation"]["invocation_id"], operation: "remove", cast_arguments: {:object, [{"quantity", {:integer, 3}}]}}
      iex> {:outside, facts} = BoundedAuthorityProtocol.V2.classify_request(admission, invocation)
      iex> {facts.operation, facts.authorization}
      {"remove", :not_evaluated}
      iex> BoundedAuthorityProtocol.V2.check_request(admission, invocation)
      {:error, :invalid}
  """
  @spec classify_request(HolderAdmission.t(), ExpectedInvocation.t()) ::
          {:ok, EnvelopeFacts.t()} | {:outside, OutsideFacts.t()} | {:error, :invalid}
  defdelegate classify_request(admission, expected), to: Runtime

  @doc """
  Returns the canonical type-preserving request digest.

  ## Examples

      iex> {:ok, integer} = BoundedAuthorityProtocol.V2.request_digest("read", {:integer, 1}, %{})
      iex> {:ok, float} = BoundedAuthorityProtocol.V2.request_digest("read", {:float, 1.0}, %{})
      iex> integer != float and byte_size(integer) == 43
      true
  """
  @spec request_digest(binary(), Json.value(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def request_digest(operation, cast_arguments, limits),
    do: RequestDigest.digest(operation, cast_arguments, limits)
end
