defmodule BoundedAuthorityProtocol.ContentAssertion.ES256.V1 do
  @moduledoc """
  Standalone ES256 content assertions (`bap-content-assertion-es256/1`).

  Signatures bind exact content digests, caller-pinned profile identity, context, a generation,
  predecessor digest, and a bounded window. These are byte-distinct sibling assertions, not
  grants or request proofs. See the [normative specification](../spec/bap-content-assertion-es256-v1.md).

  ## Required context

  `verify_assertion/2` takes compact bytes and a
  `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion`. Supply the already-trusted
  attestor `BoundedAuthorityProtocol.V1.HistoricalPublicKey`, exact `issuer`, `audience`, `subject`,
  and `profile` strings, raw 32-byte `profile_digest` and `content_digest`, integer Unix seconds
  as `now`, and `bounds`. No digest check can be opted out of. The assertion's entire window must
  fit within the attestor key's validity window, and `nbf <= now < exp`. Bounds can only tighten
  profile maxima; `%{}` uses those maxima. The library reads no clock or key store.

  ## Operations and results

  * `assertion_signing_input/2` returns `{:ok, SigningInput}`; sign its `message` outside this
    package. `assemble_compact/2` and `assemble_compact/3` return `{:ok, compact}` after checking
    the profile and signature encoding, without establishing signature validity or trust.
  * `decode_assertion/2` returns `{:ok, DecodedContentAssertion}` without checking the signature.
  * `verify_assertion/2` returns `{:ok, ContentAssertionFacts}` with redacted inspection and
    `trust: :not_evaluated`. This checks the supplied public key, context, digest, and window.
  * `content_digest/2` returns `{:ok, raw_32_byte_digest}` for nonempty exact content bytes.
    `assertion_digest/2` returns the same result shape for exact profile-parseable compact bytes;
    it does not check their signature or canonicalize them.
  * `verify_successor/4` independently verifies both compacts and returns a `Succession` for
    a consistent pair.

  Each operation returns exactly `{:error, :invalid}` for invalid inputs or a failed check. A
  digest proves neither content meaning nor approval. The caller must verify each assertion,
  choose trusted keys, check revocation, reserve replay, and maintain durable lineage high-water
  state. A valid pair alone cannot exclude a fork or rollback. Success never grants execution.
  """
  alias BoundedAuthorityProtocol.ContentAssertion.ES256.V1.{
    ContentAssertion,
    ContentAssertionFacts,
    DecodedContentAssertion,
    ExpectedContentAssertion,
    Succession
  }

  alias BoundedAuthorityProtocol.ContentAssertion.V1.Codec
  alias BoundedAuthorityProtocol.V1.{Bounds, SigningInput}

  @doc """
  Produces deterministic signing bytes for this closed profile.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.assertion_signing_input(%{}, %{})
      {:error, :invalid}
  """
  @spec assertion_signing_input(ContentAssertion.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def assertion_signing_input(assertion, limits),
    do: Codec.signing_input(assertion, limits, :es256)

  @doc """
  Assembles and revalidates this profile at the maximum bounds.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.assemble_compact(%{}, "")
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary()) :: {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature), do: assemble_compact(input, signature, %{})

  @doc """
  Assembles and revalidates this profile under tightened bounds.

  Accepts a raw 64-byte P-256 signature with in-range scalars and low S.
  Assembly emits the accepted signature bytes unchanged.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.assemble_compact(%{}, "", %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature, limits),
    do: Codec.assemble(input, signature, limits, :es256)

  @doc """
  Decodes bounded fields without evaluating the signature or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.decode_assertion("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec decode_assertion(binary(), Bounds.t() | map()) ::
          {:ok, DecodedContentAssertion.t()} | {:error, :invalid}
  def decode_assertion(compact, limits), do: Codec.decode(compact, limits, :es256)

  @doc """
  Verifies against explicit public trust, complete expected context and time.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.verify_assertion("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec verify_assertion(binary(), ExpectedContentAssertion.t()) ::
          {:ok, ContentAssertionFacts.t()} | {:error, :invalid}
  def verify_assertion(compact, expected), do: Codec.verify(compact, expected, :es256)

  @doc """
  Hashes nonempty exact content bytes in the fixed content domain; never parses them.

  ## Examples

      iex> {:ok, first} = BoundedAuthorityProtocol.ContentAssertion.ES256.V1.content_digest("first", %{})
      iex> {:ok, second} = BoundedAuthorityProtocol.ContentAssertion.ES256.V1.content_digest("second", %{})
      iex> byte_size(first) == 32 and first != second
      true
      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.content_digest("", %{})
      {:error, :invalid}
  """
  @spec content_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  defdelegate content_digest(bytes, limits), to: Codec

  @doc """
  Hashes exact profile-parseable compact bytes; establishes no signature or trust.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.assertion_digest("not.a.compact", %{})
      {:error, :invalid}
  """
  @spec assertion_digest(binary(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  def assertion_digest(compact, limits), do: Codec.assertion_digest(compact, limits, :es256)

  @doc """
  Verifies both compacts against independent expected contexts and checks their lineage.

  Supply the predecessor's historical acceptance time and trusted key. A consistent pair
  yields verified facts for both sides. Hosts own durable high-water state and authorization.

  ## Examples

      iex> BoundedAuthorityProtocol.ContentAssertion.ES256.V1.verify_successor(nil, nil, nil, nil)
      {:error, :invalid}
  """
  @spec verify_successor(
          binary(),
          ExpectedContentAssertion.t(),
          binary(),
          ExpectedContentAssertion.t()
        ) ::
          {:ok, Succession.t()} | {:error, :invalid}
  def verify_successor(previous, previous_expected, next, next_expected),
    do: Codec.verify_successor(previous, previous_expected, next, next_expected, :es256)
end
