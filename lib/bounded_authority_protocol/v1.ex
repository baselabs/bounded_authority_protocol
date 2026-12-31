defmodule BoundedAuthorityProtocol.V1 do
  @moduledoc """
  Explicit entry point for the immutable v1 wire profile (contract-major 1, suite
  `BAP1-Ed25519-SHA256`, normative in `spec/bap-v1.md`).

  The functions fall into three groups:

    * **Producers** build the exact bytes a signer signs and assemble the compact form from a
      signature the caller made elsewhere: `grant_signing_input/2`, `proof_signing_input/2`,
      `boundary_anchor_signing_input/2`, `key_transition_signing_input/2`,
      `assemble_compact/2` and `assemble_compact/3`, `encode_consumption_entry/2`,
      `encode_anchored_export/2`, and `request_digest/3`. None of them takes a private key.
    * **Decoders** read a compact value without checking any signature, for diagnosis only:
      `decode_grant/2`, `decode_proof/2`, and `untrusted_key_locator/2`.
    * **Verifiers** check raw bytes against caller-supplied trusted public keys, expected
      context, time, and limits: `verify_grant/3`, `check_envelope/2`, `check_chain/2`,
      `verify_historical_anchor/3`, `verify_key_transition/4`, and `verify_anchored_export/3`.

  ## Return values

  Every function returns `{:ok, value}` or exactly `{:error, :invalid}`. The error carries no
  reason, on purpose: a wrong key, a changed byte, an expired window, a mismatched expectation,
  and an over-limit input all look the same. Functions never raise on bad input.

  Verified results are facts structs (`GrantFacts`, `EnvelopeFacts`, `ChainFacts`,
  `AnchorFacts`, `KeyTransitionFacts`, `AnchoredExportFacts`). They hold identifiers, digests,
  and times, never raw signatures, keys, nonces, or arguments, and they render as
  `#Module<redacted>`. `GrantFacts`, `EnvelopeFacts`, and `AnchoredExportFacts` carry
  `authorization: :not_evaluated`; `ChainFacts`, `AnchorFacts`, `KeyTransitionFacts`, and
  `AnchoredExportFacts` carry `trust: :not_evaluated`. A facts value is
  never an authorization decision.

  ## Limits

  `limits` is a map of tightening overrides (or a `BoundedAuthorityProtocol.V1.Bounds`
  struct); `%{}` means the profile maxima. See `BoundedAuthorityProtocol.V1.Bounds.coerce/1`.

  ## Example

  The getting-started guide and the README quickstart build a grant and a proof with these
  producers and verify them with `check_envelope/2`; the repository's test suite runs both.
  """

  alias BoundedAuthorityProtocol.HolderAdmission
  alias BoundedAuthorityProtocol.V1.AnchoredExportCodec
  alias BoundedAuthorityProtocol.V1.AnchoredExportFacts
  alias BoundedAuthorityProtocol.V1.AnchoredExportInput
  alias BoundedAuthorityProtocol.V1.AnchorFacts
  alias BoundedAuthorityProtocol.V1.ArchivedObject
  alias BoundedAuthorityProtocol.V1.Base64Url
  alias BoundedAuthorityProtocol.V1.BoundaryAnchor
  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.ChainFacts
  alias BoundedAuthorityProtocol.V1.ChainInput
  alias BoundedAuthorityProtocol.V1.ConsumptionChain
  alias BoundedAuthorityProtocol.V1.ConsumptionEntry
  alias BoundedAuthorityProtocol.V1.Credentials
  alias BoundedAuthorityProtocol.V1.DecodedGrant
  alias BoundedAuthorityProtocol.V1.DecodedProof
  alias BoundedAuthorityProtocol.V1.EncodedAnchoredExport
  alias BoundedAuthorityProtocol.V1.EncodedConsumptionEntry
  alias BoundedAuthorityProtocol.V1.EnvelopeFacts
  alias BoundedAuthorityProtocol.V1.ExpectedAnchor
  alias BoundedAuthorityProtocol.V1.ExpectedAnchoredExport
  alias BoundedAuthorityProtocol.V1.ExpectedChain
  alias BoundedAuthorityProtocol.V1.ExpectedExport
  alias BoundedAuthorityProtocol.V1.ExpectedGrant
  alias BoundedAuthorityProtocol.V1.ExpectedHolder
  alias BoundedAuthorityProtocol.V1.ExpectedInvocation
  alias BoundedAuthorityProtocol.V1.ExpectedKeyTransition
  alias BoundedAuthorityProtocol.V1.ExpectedRequest
  alias BoundedAuthorityProtocol.V1.Grant
  alias BoundedAuthorityProtocol.V1.GrantFacts
  alias BoundedAuthorityProtocol.V1.HistoricalKeyChain
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V1.KeyLocator
  alias BoundedAuthorityProtocol.V1.KeyTransition
  alias BoundedAuthorityProtocol.V1.KeyTransitionFacts
  alias BoundedAuthorityProtocol.V1.OutsideFacts
  alias BoundedAuthorityProtocol.V1.Proof
  alias BoundedAuthorityProtocol.V1.RequestDigest
  alias BoundedAuthorityProtocol.V1.Runtime
  alias BoundedAuthorityProtocol.V1.SigningInput
  alias BoundedAuthorityProtocol.V1.TrustedIssuer

  @doc """
  Encodes a major-1 consumption row carrying the signed offline marker.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.encode_offline_consumption_entry(nil, %{})
      {:error, :invalid}
  """
  @spec encode_offline_consumption_entry(ConsumptionEntry.t(), Bounds.t() | map()) ::
          {:ok, EncodedConsumptionEntry.t()} | {:error, :invalid}
  def encode_offline_consumption_entry(entry, limits),
    do: ConsumptionChain.encode(entry, limits, :offline)

  @doc """
  Checks mixed marked and unmarked rows and returns the authenticated marked count.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.check_offline_chain(nil, nil)
      {:error, :invalid}
  """
  @spec check_offline_chain(ChainInput.t(), ExpectedChain.t()) ::
          {:ok, ChainFacts.t(), non_neg_integer()} | {:error, :invalid}
  def check_offline_chain(input, expected),
    do: ConsumptionChain.check(input, expected, :offline)

  @doc """
  Frames an anchored archive whose rows may carry offline markers.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.encode_offline_anchored_export(nil, %{})
      {:error, :invalid}
  """
  @spec encode_offline_anchored_export(AnchoredExportInput.t(), ExpectedExport.t()) ::
          {:ok, EncodedAnchoredExport.t()} | {:error, :invalid}
  def encode_offline_anchored_export(input, expected),
    do: AnchoredExportCodec.encode(input, expected, :offline)

  @doc """
  Verifies every archive boundary and returns the marked row count.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_offline_anchored_export(nil, nil, %{})
      {:error, :invalid}
  """
  @spec verify_offline_anchored_export(
          ArchivedObject.t(),
          HistoricalKeyChain.t(),
          ExpectedAnchoredExport.t()
        ) :: {:ok, AnchoredExportFacts.t(), non_neg_integer()} | {:error, :invalid}
  def verify_offline_anchored_export(archived, keys, expected),
    do: AnchoredExportCodec.verify(archived, keys, expected, :offline)

  @doc """
  Counts markers using boundaries authenticated only by supplied anchor keys.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.count_offline_entries(nil, nil, %{})
      {:error, :invalid}
  """
  @spec count_offline_entries(ArchivedObject.t(), HistoricalKeyChain.t(), Bounds.t() | map()) ::
          {:ok, AnchoredExportFacts.t(), non_neg_integer()} | {:error, :invalid}
  def count_offline_entries(archived, keys, limits),
    do: AnchoredExportCodec.count_offline(archived, keys, limits)

  @doc """
  Parses only the protected grant header and returns its untrusted `kid` hint.

  The complete compact input is bounded. Payload and signature segments are not decoded,
  interpreted, or independently size-checked.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.untrusted_key_locator("", %{})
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
  Builds the deterministic grant signing input from a `BoundedAuthorityProtocol.V1.Grant`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.SigningInput{}}`; sign its `message` with the
  issuer key, then call `assemble_compact/2`. Returns `{:error, :invalid}` when a field is out
  of profile (for example an empty audience list, an expiry not after the start, or a selector
  outside the closed set) or over `limits`.

  ## Examples

      iex> alias BoundedAuthorityProtocol.V1, as: Profile
      iex> grant = %Profile.Grant{key_id: "issuer-1", issuer: "issuer", grant_id: "grant-1", audiences: ["worker"], issued_at: 100, not_before: 100, expires_at: 200, holder_thumbprint: <<0::256>>, operations: [%Profile.Operation{name: "read", selectors: [:all]}]}
      iex> {:ok, input} = BoundedAuthorityProtocol.V1.grant_signing_input(grant, %{})
      iex> is_binary(input.message) and byte_size(input.message) > 0
      true
      iex> BoundedAuthorityProtocol.V1.grant_signing_input(%{grant | operations: []}, %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(Grant.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate grant_signing_input(grant, limits), to: Runtime

  @doc """
  Builds the deterministic holder-proof signing input from a `BoundedAuthorityProtocol.V1.Proof`.

  The input binds the grant (by the digest of its exact compact bytes), the method, the
  normalized target URI, the invocation id, the operation, the request digest of the typed
  `cast_arguments`, the issue time, and the optional nonce. Returns
  `{:ok, %BoundedAuthorityProtocol.V1.SigningInput{}}` or `{:error, :invalid}`; the holder
  public key must pass `BoundedAuthorityProtocol.Ed25519.acceptable_public_key?/1`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.proof_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec proof_signing_input(Proof.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate proof_signing_input(proof, limits), to: Runtime

  @doc """
  Encodes one consumption-chain row from a `BoundedAuthorityProtocol.V1.ConsumptionEntry`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.EncodedConsumptionEntry{bytes: row, hash: hash}}`
  with the exact canonical row bytes and their domain-separated hash, or `{:error, :invalid}`.

  ## Examples

      iex> row = %BoundedAuthorityProtocol.V1.ConsumptionEntry{chain_id: "chain-1", sequence: 1, previous_hash: <<0::256>>, commitment: <<1::256>>}
      iex> {:ok, encoded} = BoundedAuthorityProtocol.V1.encode_consumption_entry(row, %{})
      iex> byte_size(encoded.hash)
      32
      iex> BoundedAuthorityProtocol.V1.encode_consumption_entry(%{row | sequence: 0}, %{})
      {:error, :invalid}
  """
  @spec encode_consumption_entry(ConsumptionEntry.t(), Bounds.t() | map()) ::
          {:ok, EncodedConsumptionEntry.t()} | {:error, :invalid}
  defdelegate encode_consumption_entry(entry, limits), to: Runtime

  @doc """
  Checks a nonempty range of raw consumption-chain rows (`BoundedAuthorityProtocol.V1.ChainInput`)
  against the caller's predecessor, head, and chain identity
  (`BoundedAuthorityProtocol.V1.ExpectedChain`).

  Returns `{:ok, %BoundedAuthorityProtocol.V1.ChainFacts{}}` or `{:error, :invalid}`. A
  consistent chain proves consistency only; it cannot show that a validly shortened history
  omitted nothing (usage rule 11).

  ## Examples

      iex> BoundedAuthorityProtocol.V1.check_chain(%{}, %{})
      {:error, :invalid}
  """
  @spec check_chain(ChainInput.t(), ExpectedChain.t()) ::
          {:ok, ChainFacts.t()} | {:error, :invalid}
  defdelegate check_chain(input, expected), to: Runtime

  @doc """
  Builds the deterministic boundary-anchor signing input from a
  `BoundedAuthorityProtocol.V1.BoundaryAnchor`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.SigningInput{}}` or `{:error, :invalid}`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.boundary_anchor_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec boundary_anchor_signing_input(BoundaryAnchor.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate boundary_anchor_signing_input(anchor, limits), to: Runtime

  @doc """
  Builds the deterministic historical-key-transition signing input from a
  `BoundedAuthorityProtocol.V1.KeyTransition`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.SigningInput{}}` or `{:error, :invalid}`; both
  keys must pass `BoundedAuthorityProtocol.Ed25519.acceptable_public_key?/1`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.key_transition_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec key_transition_signing_input(KeyTransition.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  defdelegate key_transition_signing_input(transition, limits), to: Runtime

  @doc """
  Frames an anchored export from a `BoundedAuthorityProtocol.V1.AnchoredExportInput` after
  checking it against the caller's `BoundedAuthorityProtocol.V1.ExpectedExport`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.EncodedAnchoredExport{chunks: chunks, digest: digest,
  byte_count: count}}` or `{:error, :invalid}`.

  Since 0.9.0, encoding also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an Ed25519 signature whose `S` is not below the group
  order or whose `R` is non-canonical or of small order (erratum 3). It never rewrites the
  signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.encode_anchored_export(%{}, %{})
      {:error, :invalid}
  """
  @spec encode_anchored_export(AnchoredExportInput.t(), ExpectedExport.t()) ::
          {:ok, EncodedAnchoredExport.t()} | {:error, :invalid}
  defdelegate encode_anchored_export(input, expected), to: Runtime

  @doc """
  Assembles the compact JWS from a signing input and a raw 64-byte Ed25519 signature, at the
  profile maxima. Same as `assemble_compact/3` with `%{}` limits.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.assemble_compact(%{}, "")
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature),
    do: assemble_compact(signing_input, signature, %{})

  @doc """
  Assembles the compact JWS from a `BoundedAuthorityProtocol.V1.SigningInput` and a raw
  64-byte Ed25519 signature under caller `limits`.

  The assembled value is re-parsed as its kind (grant, proof, boundary anchor, or key
  transition) before it is returned as `{:ok, compact}`. The signature is not verified here:
  verification happens in `verify_grant/3`, `check_envelope/2`, and the evidence verifiers.
  Returns `{:error, :invalid}` for a wrong signature width, a signing input that does not
  re-parse, or an over-limit result.

  Since 0.9.0, assembly also refuses, with `{:error, :invalid}`, a
  signature that no conforming signer emits: an Ed25519 signature whose `S` is not below the group
  order or whose `R` is non-canonical or of small order (erratum 3). It never rewrites the
  signature bytes it accepts.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.assemble_compact(%{}, "", %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(signing_input, signature, limits),
    do: Runtime.assemble_compact(signing_input, signature, limits)

  @doc """
  Decodes a raw compact grant within `limits` without checking its signature.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.DecodedGrant{verification: :not_evaluated}}` or
  `{:error, :invalid}`. Use it to diagnose a rejection, never to make a decision.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.decode_grant("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) :: {:ok, DecodedGrant.t()} | {:error, :invalid}
  defdelegate decode_grant(compact, limits), to: Runtime

  @doc """
  Decodes a raw compact holder proof within `limits` without checking its signature.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.DecodedProof{verification: :not_evaluated}}` or
  `{:error, :invalid}`. Use it to diagnose a rejection, never to make a decision.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.decode_proof("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_proof(binary(), Bounds.t() | map()) :: {:ok, DecodedProof.t()} | {:error, :invalid}
  defdelegate decode_proof(compact, limits), to: Runtime

  @doc """
  Verifies one raw compact grant.

  `trusted_issuer` is a `BoundedAuthorityProtocol.V1.TrustedIssuer` with the exact `kid` and
  the raw 32-byte public key your service already trusts. `expected_grant` is a
  `BoundedAuthorityProtocol.V1.ExpectedGrant` with the issuer, the audience, the evaluation
  time, the clock skew (at most 60 seconds), and the limits.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.GrantFacts{authorization: :not_evaluated}}` or
  `{:error, :invalid}`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_grant("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_grant(binary(), TrustedIssuer.t(), ExpectedGrant.t()) ::
          {:ok, GrantFacts.t()} | {:error, :invalid}
  defdelegate verify_grant(compact, trusted_issuer, expected_grant), to: Runtime

  @doc """
  Verifies one raw compact boundary anchor against one exact
  `BoundedAuthorityProtocol.V1.HistoricalPublicKey` and the caller's
  `BoundedAuthorityProtocol.V1.ExpectedAnchor`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.AnchorFacts{trust: :not_evaluated}}` or
  `{:error, :invalid}`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_historical_anchor("not.a.compact", %{}, %{})
      {:error, :invalid}
  """
  @spec verify_historical_anchor(binary(), HistoricalPublicKey.t(), ExpectedAnchor.t()) ::
          {:ok, AnchorFacts.t()} | {:error, :invalid}
  defdelegate verify_historical_anchor(compact, key, expected_anchor), to: Runtime

  @doc """
  Verifies one raw compact historical-key transition, signed by `current_key`, that
  authenticates `next_key` (both `BoundedAuthorityProtocol.V1.HistoricalPublicKey`), against
  the caller's `BoundedAuthorityProtocol.V1.ExpectedKeyTransition`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.KeyTransitionFacts{trust: :not_evaluated}}` or
  `{:error, :invalid}`.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_key_transition("not.a.compact", %{}, %{}, %{})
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
  Verifies one anchored export as a whole: the `BoundedAuthorityProtocol.V1.ArchivedObject`
  bytes and object version, its chunks to exact end of file, its digest, its boundary anchors,
  and the complete ordered `BoundedAuthorityProtocol.V1.HistoricalKeyChain`, against the
  caller's `BoundedAuthorityProtocol.V1.ExpectedAnchoredExport`.

  Returns `{:ok, %BoundedAuthorityProtocol.V1.AnchoredExportFacts{authorization: :not_evaluated}}`
  or `{:error, :invalid}`. Supply the expectations from your own records, never from the
  archive being verified (usage rule 10).

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_anchored_export(%{}, %{}, %{})
      {:error, :invalid}
  """
  @spec verify_anchored_export(
          ArchivedObject.t(),
          HistoricalKeyChain.t(),
          ExpectedAnchoredExport.t()
        ) :: {:ok, AnchoredExportFacts.t()} | {:error, :invalid}
  defdelegate verify_anchored_export(archived, key_chain, expected), to: Runtime

  @doc """
  Verifies a raw grant and holder proof together.

  `credentials` is a `BoundedAuthorityProtocol.V1.Credentials` with the exact grant and proof
  compact values as received. `expected_request` is a `BoundedAuthorityProtocol.V1.ExpectedRequest`
  with the trusted issuer, the expected issuer and audience, and the values your service
  derived from the request: method, normalized target URI, invocation id, operation, typed
  cast arguments, evaluation time, clock skew, proof maximum age (at most 300 seconds), and the
  nonce mode (`:not_required` or `{:required, nonce}`).

  The grant is re-verified, the proof signature is checked under the holder key the grant
  names, every binding is compared, and the arguments must satisfy every selector of the
  operation. Returns `{:ok, %BoundedAuthorityProtocol.V1.EnvelopeFacts{authorization: :not_evaluated}}`
  or `{:error, :invalid}`. The caller tracks the invocation id to prevent replay.

  Derive the typed arguments once at the request boundary. Supply that binding in
  `ExpectedRequest` and dispatch it after the host admits the request.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.check_envelope(%{}, %{})
      {:error, :invalid}
  """
  @spec check_envelope(Credentials.t(), ExpectedRequest.t()) ::
          {:ok, EnvelopeFacts.t()} | {:error, :invalid}
  defdelegate check_envelope(credentials, expected_request), to: Runtime

  @doc """
  Verifies a grant and HTTP holder proof before the host casts the operation's arguments.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.verify_holder(nil, nil)
      {:error, :invalid}
  """
  @spec verify_holder(Credentials.t(), ExpectedHolder.t()) ::
          {:ok, HolderAdmission.t()} | {:error, :invalid}
  defdelegate verify_holder(credentials, expected), to: Runtime

  @doc """
  Binds the host's typed invocation against an HTTP holder admission from this major.

  ## Examples

      iex> BoundedAuthorityProtocol.V1.check_request(nil, nil)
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
      iex> row = path |> File.read!() |> :json.decode() |> Enum.find(&(&1["major"] == 1 and &1["binding"] == "http" and &1["id"] == "ungranted-operation"))
      iex> alias BoundedAuthorityProtocol.V1
      iex> input = row["holder"]
      iex> credentials = %V1.Credentials{grant: Enum.join(row["grant"], "."), proof: Enum.join(row["proof"], ".")}
      iex> expected = %V1.ExpectedHolder{trusted_issuer: %V1.TrustedIssuer{key_id: input["kid"], public_key: :erlang.list_to_binary(row["keys"]["issuer_raw"])}, issuer: input["issuer"], audience: input["audience"], method: input["method"], target_uri: input["target_uri"], evaluation_time: input["evaluation_time"], clock_skew: input["clock_skew"], proof_max_age: input["proof_max_age"], nonce: :not_required, bounds: %{}}
      iex> {:ok, admission} = BoundedAuthorityProtocol.V1.verify_holder(credentials, expected); :ok
      :ok
      iex> invocation = %V1.ExpectedInvocation{invocation_id: row["invocation"]["invocation_id"], operation: "remove", cast_arguments: {:object, [{"quantity", {:integer, 3}}]}}
      iex> {:outside, facts} = BoundedAuthorityProtocol.V1.classify_request(admission, invocation)
      iex> {facts.operation, facts.authorization}
      {"remove", :not_evaluated}
      iex> BoundedAuthorityProtocol.V1.check_request(admission, invocation)
      {:error, :invalid}
  """
  @spec classify_request(HolderAdmission.t(), ExpectedInvocation.t()) ::
          {:ok, EnvelopeFacts.t()} | {:outside, OutsideFacts.t()} | {:error, :invalid}
  defdelegate classify_request(admission, expected), to: Runtime

  @doc """
  Returns `{:ok, digest}`, the base64url SHA-256 request digest over the operation and the
  typed `cast_arguments` (`BAP1-REQUEST` domain), or `{:error, :invalid}`.

  Integer and float arguments stay distinct: `{:integer, 1}` and `{:float, 1.0}` digest
  differently.

  ## Examples

      iex> {:ok, integer} = BoundedAuthorityProtocol.V1.request_digest("read", {:integer, 1}, %{})
      iex> {:ok, float} = BoundedAuthorityProtocol.V1.request_digest("read", {:float, 1.0}, %{})
      iex> integer != float and byte_size(integer) == 43
      true
  """
  @spec request_digest(binary(), Json.value(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def request_digest(operation, cast_arguments, limits),
    do: RequestDigest.digest(operation, cast_arguments, limits)

  defp closed_header([], <<"EdDSA">>, <<"ba+cap">>, kid) when is_binary(kid), do: {:ok, kid}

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
