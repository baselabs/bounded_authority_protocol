defmodule BoundedAuthorityProtocol.BudgetAssertion do
  @moduledoc """
  Checks an issuer's signed statement of the ceiling and the total spent for one grant and audience.

  Use it to refuse a request that would go over the total, after the request itself has passed
  verification. The issuer raises the sequence with every assertion and signs correct totals. The
  host stores the highest sequence it accepted and reserves each amount before it acts.

  Verification does not authorize an action. See the [budget guide](budget-assertion.md).
  """
  alias BoundedAuthorityProtocol.{Ed25519, OfflineGrant, V2}

  alias BoundedAuthorityProtocol.V1.{
    Base64Url,
    Bounds,
    CompactJws,
    ContextValidation,
    FixedBytes,
    HistoricalPublicKey,
    Jcs,
    Json,
    Jwk,
    SigningInput,
    StringOrUri
  }

  alias BoundedAuthorityProtocol.BudgetAssertion.{Assertion, Decoded, Expected, Facts}
  @payload ~w(aud cap cur digest iat iss jti seq spent v window_end window_start)
  @assertion_fields [
    :__struct__,
    :key_id,
    :jti,
    :iss,
    :aud,
    :grant_digest,
    :currency,
    :cap,
    :spent,
    :seq,
    :window_start,
    :window_end,
    :iat
  ]
  @expected_fields [:__struct__, :root_keys, :issuer, :audience, :min_seq, :now, :bounds]
  @facts_fields [
    :__struct__,
    :version,
    :key_id,
    :key_fingerprint,
    :jti,
    :iss,
    :aud,
    :grant_digest,
    :seq,
    :window_start,
    :window_end,
    :iat,
    :digest,
    :verification,
    :trust
  ]

  @doc """
  Produces canonical JWS signing bytes without receiving a signing key.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec signing_input(BoundedAuthorityProtocol.BudgetAssertion.Assertion.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def signing_input(%Assertion{} = value, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- exact?(value, @assertion_fields),
         :ok <- valid_assertion(value, bounds),
         {:ok, protected} <-
           Jcs.encode(
             {:object,
              [
                {"alg", {:string, "EdDSA"}},
                {"kid", {:string, value.key_id}},
                {"typ", {:string, "ba+budget-assertion"}}
              ]},
             bounds
           ),
         {:ok, payload} <- Jcs.encode(payload(value), bounds),
         {:ok, _} <- Json.decode(protected, bounds),
         {:ok, _} <- Json.decode(payload, bounds),
         true <-
           byte_size(protected) <= bounds.decoded_segment_bytes and
             byte_size(payload) <= bounds.decoded_segment_bytes,
         input = %SigningInput{
           kind: :budget_assertion,
           protected_segment: Base.url_encode64(protected, padding: false),
           payload_segment: Base.url_encode64(payload, padding: false),
           message:
             Base.url_encode64(protected, padding: false) <>
               "." <> Base.url_encode64(payload, padding: false)
         },
         true <-
           byte_size(input.protected_segment) <= bounds.encoded_segment_bytes and
             byte_size(input.payload_segment) <= bounds.encoded_segment_bytes,
         true <- byte_size(input.message) + 87 <= min(bounds.compact_bytes, bounds.anchor_bytes) do
      {:ok, input}
    else
      _ -> {:error, :invalid}
    end
  end

  def signing_input(_, _), do: {:error, :invalid}

  @doc """
  Assembles this profile only and refuses noncanonical signature encodings.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature, limits \\ %{})

  def assemble_compact(%SigningInput{kind: :budget_assertion} = input, signature, limits) do
    with {:ok, compact} <- CompactJws.assemble(input, signature, limits),
         {:ok, _} <- decode(compact, limits),
         do: {:ok, compact}
  end

  def assemble_compact(_, _, _), do: {:error, :invalid}

  @doc """
  Decodes closed canonical claims without establishing trust.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.decode("malformed", %{})
      {:error, :invalid}
  """
  @spec decode(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.BudgetAssertion.Decoded.t()} | {:error, :invalid}
  def decode(compact, limits) do
    with {:ok, parsed} <- parse(compact, limits), do: {:ok, parsed.decoded}
  end

  @doc """
  Checks root-signed accounting attenuation after the caller verifies the chain.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.verify_link(nil, nil)
      {:error, :invalid}
  """
  @spec verify_link(__MODULE__.Link.t(), __MODULE__.ExpectedLink.t()) ::
          {:ok,
           %{
             parent: BoundedAuthorityProtocol.BudgetAssertion.Facts.t(),
             child: BoundedAuthorityProtocol.BudgetAssertion.Facts.t()
           }}
          | {:error, :invalid}
  def verify_link(%__MODULE__.Link{} = link, %__MODULE__.ExpectedLink{} = expected) do
    with true <- exact?(link, Map.keys(__MODULE__.Link.__struct__())),
         true <- exact?(expected, Map.keys(__MODULE__.ExpectedLink.__struct__())),
         {:ok, bounds} <- Bounds.coerce(expected.bounds),
         parent_expected = %Expected{
           root_keys: expected.root_keys,
           issuer: expected.issuer,
           audience: expected.audience,
           min_seq: expected.parent_min_seq,
           now: expected.now,
           bounds: bounds
         },
         child_expected = %{parent_expected | min_seq: expected.child_min_seq},
         :ok <- valid_expected(parent_expected, bounds),
         :ok <- valid_expected(child_expected, bounds),
         true <- expected.child_min_seq >= expected.parent_min_seq,
         {:ok, parent} <- link_grant(link.parent_grant, bounds),
         {:ok, child} <-
           BoundedAuthorityProtocol.Delegation.decode_grant(link.child_grant, bounds),
         true <-
           FixedBytes.equal?(child.parent_digest, :crypto.hash(:sha256, link.parent_grant)),
         {:ok, pa} <- parse(link.parent_assertion, bounds),
         {:ok, ca} <- parse(link.child_assertion, bounds),
         {:ok, pf} <-
           verify_parsed(
             pa,
             link.parent_assertion,
             link.parent_grant,
             parent,
             parent_expected,
             bounds
           ),
         {:ok, cf} <-
           verify_parsed(
             ca,
             link.child_assertion,
             link.child_grant,
             child.grant,
             child_expected,
             bounds
           ),
         true <-
           ca.decoded.window_start >= pa.decoded.window_start and
             ca.decoded.window_end <= pa.decoded.window_end,
         true <- ca.decoded.cap - ca.decoded.spent <= pa.decoded.cap - pa.decoded.spent,
         true <- ca.decoded.cap <= pa.decoded.cap and ca.decoded.currency == pa.decoded.currency do
      {:ok, %{parent: pf, child: cf}}
    else
      _ -> {:error, :invalid}
    end
  end

  def verify_link(_, _), do: {:error, :invalid}

  defp link_grant(compact, bounds) do
    case root_grant(compact, bounds) do
      {:ok, grant} ->
        {:ok, grant}

      _ ->
        case BoundedAuthorityProtocol.Delegation.decode_grant(compact, bounds) do
          {:ok, child} -> {:ok, child.grant}
          _ -> {:error, :invalid}
        end
    end
  end

  @doc """
  Checks the root key, exact grant, assertion window, audience and sequence floor.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.verify(nil, nil, nil)
      {:error, :invalid}
  """
  @spec verify(binary(), binary(), BoundedAuthorityProtocol.BudgetAssertion.Expected.t()) ::
          {:ok, BoundedAuthorityProtocol.BudgetAssertion.Facts.t()} | {:error, :invalid}
  def verify(compact, grant_compact, %Expected{} = expected) do
    with {:ok, bounds} <- Bounds.coerce(expected.bounds),
         :ok <- valid_expected(expected, bounds),
         {:ok, parsed} <- parse(compact, bounds),
         {:ok, grant} <- root_grant(grant_compact, bounds),
         {:ok, grant_key} <- root_key(expected.root_keys, grant.key_id),
         :ok <- signature(grant_compact, grant_key.public_key, bounds),
         {:ok, facts} <- verify_parsed(parsed, compact, grant_compact, grant, expected, bounds) do
      {:ok, facts}
    else
      _ -> {:error, :invalid}
    end
  end

  def verify(_, _, _), do: {:error, :invalid}

  @doc """
  Returns remaining minor units only for matching verified bytes and an integer amount.

  ## Examples

      iex> BoundedAuthorityProtocol.BudgetAssertion.headroom(nil, nil, nil)
      {:error, :exceeded}
  """
  @spec headroom(binary(), BoundedAuthorityProtocol.BudgetAssertion.Facts.t(), non_neg_integer()) ::
          {:ok, non_neg_integer()} | {:error, :exceeded}
  def headroom(compact, %Facts{} = facts, amount) do
    bounds = Bounds.maximum()

    result =
      with true <- valid_facts?(facts, bounds),
           true <- is_integer(amount) and amount >= 0,
           true <- is_binary(compact),
           true <- byte_size(compact) <= min(bounds.compact_bytes, bounds.anchor_bytes),
           true <- FixedBytes.equal?(:crypto.hash(:sha256, compact), facts.digest),
           {:ok, parsed} <- parse(compact, bounds),
           available = parsed.decoded.cap - parsed.decoded.spent,
           true <- amount <= available do
        {:ok, available - amount}
      else
        _ -> {:error, :invalid}
      end

    case result do
      {:ok, remaining} -> {:ok, remaining}
      _ -> {:error, :exceeded}
    end
  end

  def headroom(_, _, _), do: {:error, :exceeded}

  defp parse(compact, limits) when is_binary(compact) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- byte_size(compact) <= min(bounds.compact_bytes, bounds.anchor_bytes),
         {:ok, {h, p, s}} <- CompactJws.scan(compact, bounds),
         {:ok, hb} <- Base64Url.decode(h, bounds),
         {:ok, pb} <- Base64Url.decode(p, bounds),
         {:ok, signature} <- Base64Url.decode(s, bounds),
         true <- byte_size(signature) == 64,
         {:ok, {:object, hm}} <- Json.decode(hb, bounds),
         {:ok, {:object, pm}} <- Json.decode(pb, bounds),
         {:ok, header} <- closed(hm, ~w(alg kid typ)),
         {:ok, claims} <- closed(pm, @payload),
         {:ok, ^hb} <- Jcs.encode({:object, hm}, bounds),
         {:ok, ^pb} <- Jcs.encode({:object, pm}, bounds),
         {:string, "EdDSA"} <- header["alg"],
         {:string, "ba+budget-assertion"} <- header["typ"],
         {:string, kid} <- header["kid"],
         {:integer, 2} <- claims["v"],
         {:string, jti} <- claims["jti"],
         {:string, iss} <- claims["iss"],
         {:string, aud} <- claims["aud"],
         {:string, cur} <- claims["cur"],
         {:string, digest_text} <- claims["digest"],
         {:ok, grant_digest} <- Base64Url.decode(digest_text, bounds),
         {:integer, cap} <- claims["cap"],
         {:integer, spent} <- claims["spent"],
         {:integer, seq} <- claims["seq"],
         {:integer, iat} <- claims["iat"],
         {:integer, first} <- claims["window_start"],
         {:integer, last} <- claims["window_end"],
         value = %Assertion{
           key_id: kid,
           jti: jti,
           iss: iss,
           aud: aud,
           grant_digest: grant_digest,
           currency: cur,
           cap: cap,
           spent: spent,
           seq: seq,
           iat: iat,
           window_start: first,
           window_end: last
         },
         :ok <- valid_assertion(value, bounds) do
      decoded = struct!(Decoded, Map.from_struct(value) |> Map.put(:verification, :not_evaluated))
      {:ok, %{decoded: decoded, signature: signature, message: h <> "." <> p}}
    else
      _ -> {:error, :invalid}
    end
  end

  defp parse(_, _), do: {:error, :invalid}

  defp verify_parsed(parsed, compact, grant_compact, grant, expected, bounds) do
    value = parsed.decoded

    with {:ok, key} <- root_key(expected.root_keys, value.key_id),
         true <- in_window?(value.iat, key),
         true <- FixedBytes.equal?(value.grant_digest, :crypto.hash(:sha256, grant_compact)),
         true <- value.iss == expected.issuer and value.iss == grant.issuer,
         true <- value.aud == expected.audience and value.aud in grant.audiences,
         true <- value.window_end <= grant.expires_at,
         true <- value.window_start <= expected.now and expected.now < value.window_end,
         true <- value.seq >= expected.min_seq,
         true <- Ed25519.verify_strict(parsed.message, parsed.signature, key.public_key),
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(key.public_key, bounds) do
      {:ok,
       %Facts{
         version: 2,
         key_id: value.key_id,
         key_fingerprint: fingerprint,
         jti: value.jti,
         iss: value.iss,
         aud: value.aud,
         grant_digest: value.grant_digest,
         seq: value.seq,
         window_start: value.window_start,
         window_end: value.window_end,
         iat: value.iat,
         digest: :crypto.hash(:sha256, compact),
         verification: :signature_and_window,
         trust: :not_evaluated
       }}
    else
      _ -> {:error, :invalid}
    end
  end

  defp root_grant(compact, bounds) do
    case V2.decode_grant(compact, bounds) do
      {:ok, grant} ->
        {:ok, grant}

      _ ->
        case OfflineGrant.decode_grant(compact, bounds) do
          {:ok, decoded} -> {:ok, decoded.grant}
          _ -> {:error, :invalid}
        end
    end
  end

  defp signature(compact, public, bounds) do
    with {:ok, {h, p, s}} <- CompactJws.scan(compact, bounds),
         {:ok, sig} <- Base64Url.decode(s, bounds),
         true <- Ed25519.verify_strict(h <> "." <> p, sig, public),
         do: :ok,
         else: (_ -> {:error, :invalid})
  end

  defp valid_assertion(value, bounds) do
    if valid_identity?(value, bounds) and
         currency?(value.currency) and digest?(value.grant_digest) and
         Enum.all?(
           [value.cap, value.spent, value.seq, value.window_start, value.window_end, value.iat],
           &magnitude?(&1, bounds)
         ) and
         value.spent <= value.cap and value.seq >= 1 and value.window_start < value.window_end and
         value.iat < value.window_end do
      :ok
    else
      {:error, :invalid}
    end
  end

  defp valid_expected(%Expected{} = expected, bounds) do
    if exact?(expected, @expected_fields) and identifier?(expected.issuer, bounds) and
         identifier?(expected.audience, bounds) and magnitude?(expected.min_seq, bounds) and
         is_integer(expected.now) and valid_root_keys?(expected.root_keys, bounds),
       do: :ok,
       else: {:error, :invalid}
  end

  defp valid_root_keys?(keys, bounds) when is_list(keys) and length(keys) in 1..16 do
    Enum.all?(keys, &(ContextValidation.historical_key(&1, bounds) == :ok)) and
      length(Enum.uniq(Enum.map(keys, & &1.key_id))) == length(keys)
  end

  defp valid_root_keys?(_, _), do: false

  defp root_key(keys, kid) do
    case Enum.find(keys, &(&1.key_id == kid)) do
      %HistoricalPublicKey{} = key -> {:ok, key}
      _ -> {:error, :invalid}
    end
  end

  defp in_window?(iat, key),
    do: iat >= key.valid_from and (key.valid_before == :unbounded or iat < key.valid_before)

  defp valid_identity?(value, bounds) do
    valid_kid?(value.key_id, bounds) and identifier?(value.jti, bounds) and
      identifier?(value.iss, bounds) and identifier?(value.aud, bounds)
  end

  defp facts_shape?(facts) do
    exact?(facts, @facts_fields) and facts.version == 2 and
      facts.verification == :signature_and_window and facts.trust == :not_evaluated
  end

  defp valid_facts?(facts, bounds) do
    facts_shape?(facts) and valid_identity?(facts, bounds) and
      digest?(facts.key_fingerprint) and digest?(facts.grant_digest) and digest?(facts.digest) and
      Enum.all?(
        [facts.seq, facts.window_start, facts.window_end, facts.iat],
        &magnitude?(&1, bounds)
      ) and facts.seq >= 1 and facts.window_start < facts.window_end and
      facts.iat < facts.window_end
  end

  defp payload(value) do
    {:object,
     [
       {"v", {:integer, 2}},
       {"iss", {:string, value.iss}},
       {"jti", {:string, value.jti}},
       {"aud", {:string, value.aud}},
       {"iat", {:integer, value.iat}},
       {"seq", {:integer, value.seq}},
       {"window_start", {:integer, value.window_start}},
       {"window_end", {:integer, value.window_end}},
       {"digest", {:string, Base.url_encode64(value.grant_digest, padding: false)}},
       {"cur", {:string, value.currency}},
       {"cap", {:integer, value.cap}},
       {"spent", {:integer, value.spent}}
     ]}
  end

  defp closed(members, keys) do
    if Enum.sort(Enum.map(members, &elem(&1, 0))) == keys,
      do: {:ok, Map.new(members)},
      else: {:error, :invalid}
  end

  defp magnitude?(n, bounds), do: is_integer(n) and n >= 0 and n <= bounds.integer_magnitude

  defp identifier?(v, bounds),
    do: is_binary(v) and byte_size(v) in 1..bounds.identifier_bytes and StringOrUri.valid?(v)

  defp valid_kid?(v, bounds),
    do:
      is_binary(v) and byte_size(v) in 1..bounds.kid_bytes and
        Enum.all?(
          :binary.bin_to_list(v),
          &(&1 in ?A..?Z or &1 in ?a..?z or &1 in ?0..?9 or &1 in [?-, ?., ?_, ?~])
        )

  defp currency?(<<a, b, c>>), do: a in ?A..?Z and b in ?A..?Z and c in ?A..?Z
  defp currency?(_), do: false
  defp digest?(v), do: is_binary(v) and byte_size(v) == 32 and v != <<0::256>>
  defp exact?(v, keys), do: Enum.sort(Map.keys(v)) == Enum.sort(keys)
end
