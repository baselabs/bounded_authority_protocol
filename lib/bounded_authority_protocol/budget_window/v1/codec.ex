defmodule BoundedAuthorityProtocol.BudgetWindow.V1.Codec do
  @moduledoc false

  alias BoundedAuthorityProtocol.BudgetWindow.V1.{
    BudgetWindow,
    BudgetWindowFacts,
    DecodedBudgetWindow,
    ExpectedBudgetWindow
  }

  alias BoundedAuthorityProtocol.Ed25519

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

  @typ "ba+budget-window"
  @strings [:jti, :iss, :aud, :budget, :unit]
  @digests [:grant_digest]
  @integers [:allot, :seq, :window_start, :window_end, :iat, :nbf, :exp]
  @claims @strings ++ @digests ++ @integers
  @payload_keys Enum.sort(["v" | Enum.map(@claims, &Atom.to_string/1)])
  @producer_fields Map.keys(BudgetWindow.__struct__())
  @facts_fields Map.keys(BudgetWindowFacts.__struct__())
  @expected_fields Map.keys(ExpectedBudgetWindow.__struct__())
  @input_fields Map.keys(SigningInput.__struct__())
  @key_fields Map.keys(HistoricalPublicKey.__struct__())
  @lineage [:iss, :budget, :unit]

  def signing_input(%BudgetWindow{} = value, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- shape?(value, @producer_fields, BudgetWindow),
         true <- valid_claims?(value, bounds),
         {:ok, header} <- Jcs.encode(header(value.attestor_key_id), bounds),
         {:ok, payload} <- Jcs.encode(payload(value), bounds),
         true <- byte_size(header) <= bounds.decoded_segment_bytes,
         true <- byte_size(payload) <= bounds.decoded_segment_bytes,
         {:ok, _} <- Json.decode(header, bounds),
         {:ok, _} <- Json.decode(payload, bounds) do
      build_input(header, payload, bounds)
    else
      _ -> {:error, :invalid}
    end
  end

  def signing_input(_, _), do: {:error, :invalid}

  def assemble(%SigningInput{kind: :budget_window} = input, signature, limits) do
    with true <- shape?(input, @input_fields, SigningInput),
         {:ok, compact} <- CompactJws.assemble(input, signature, limits),
         {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, _} <- parse(compact, bounds) do
      {:ok, compact}
    else
      _ -> {:error, :invalid}
    end
  end

  def assemble(_, _, _), do: {:error, :invalid}

  def decode(compact, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, parsed} <- parse(compact, bounds) do
      {:ok,
       struct!(
         DecodedBudgetWindow,
         public_fields(parsed) |> Map.put(:verification, :not_evaluated)
       )}
    else
      _ -> {:error, :invalid}
    end
  end

  # Signature and window only: no draw comparison, ledger, key selection, or decision.
  def verify(compact, %ExpectedBudgetWindow{} = expected) do
    with true <- shape?(expected, @expected_fields, ExpectedBudgetWindow),
         attestor = expected.attestor,
         {:ok, bounds} <- Bounds.coerce(expected.bounds),
         true <- valid_expected?(expected, bounds),
         :ok <- ContextValidation.historical_key(attestor, bounds),
         {:ok, parsed} <- parse(compact, bounds),
         true <- expected_matches?(parsed, expected),
         true <- contained?(parsed, attestor),
         true <- parsed.nbf <= expected.now and expected.now < parsed.exp,
         true <- expected.now - parsed.iat <= expected.max_age,
         true <- parsed.seq >= expected.min_seq,
         true <- Ed25519.verify_strict(parsed.message, parsed.signature, attestor.public_key),
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(attestor.public_key, bounds) do
      {:ok,
       struct!(
         BudgetWindowFacts,
         Map.merge(public_fields(parsed), %{
           attestor_key_fingerprint: fingerprint,
           digest: :crypto.hash(:sha256, compact),
           verification: :signature_and_window,
           trust: :not_evaluated
         })
       )}
    else
      _ -> {:error, :invalid}
    end
  end

  def verify(_, _), do: {:error, :invalid}

  # The only money arithmetic: exact, downward closed, one refusal value.
  def allotment_headroom(%BudgetWindowFacts{} = facts, draw) do
    if valid_facts?(facts, Bounds.maximum()) and is_integer(draw) and draw >= 0 and
         draw <= facts.allot do
      {:ok, facts.allot - draw}
    else
      {:error, :exceeded}
    end
  end

  def allotment_headroom(_, _), do: {:error, :exceeded}

  # Exact grant bytes after compact framing only; never parsed under any major.
  def grant_digest(compact, limits), do: CompactJws.hash(compact, limits)

  def attestation_digest(compact, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), {:ok, _} <- parse(compact, bounds) do
      CompactJws.hash(compact, bounds)
    else
      _ -> {:error, :invalid}
    end
  end

  def verify_successor(%BudgetWindowFacts{} = previous, %BudgetWindowFacts{} = next, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- valid_facts?(previous, bounds) and valid_facts?(next, bounds),
         true <- Enum.all?(@lineage, &(Map.fetch!(previous, &1) == Map.fetch!(next, &1))),
         true <- next.seq > previous.seq,
         true <- next.iat >= previous.iat,
         true <- partitioned?(previous, next) do
      :ok
    else
      _ -> {:error, :invalid}
    end
  end

  def verify_successor(_, _, _), do: {:error, :invalid}

  def equivocation?(%BudgetWindowFacts{} = a, %BudgetWindowFacts{} = b) do
    maximum = Bounds.maximum()

    valid_facts?(a, maximum) and valid_facts?(b, maximum) and a.iss == b.iss and
      a.budget == b.budget and a.seq == b.seq and not FixedBytes.equal?(a.digest, b.digest)
  end

  def equivocation?(_, _), do: false

  defp partitioned?(previous, next),
    do:
      (next.window_start == previous.window_start and next.window_end == previous.window_end) or
        next.window_start >= previous.window_end

  defp parse(compact, bounds)
       when is_binary(compact) and byte_size(compact) > 0 and
              byte_size(compact) <= bounds.anchor_bytes do
    with {:ok, {h, p, s}} <- CompactJws.scan(compact, bounds),
         {:ok, header_bytes} <- Base64Url.decode(h, bounds),
         {:ok, payload_bytes} <- Base64Url.decode(p, bounds),
         {:ok, signature} <- Base64Url.decode(s, bounds),
         true <- byte_size(signature) == bounds.signature_bytes,
         {:ok, header} <- canonical_object(header_bytes, ~w(alg kid typ), bounds),
         {:string, "EdDSA"} <- header["alg"],
         {:string, @typ} <- header["typ"],
         {:string, kid} <- header["kid"],
         {:ok, claims} <- canonical_object(payload_bytes, @payload_keys, bounds),
         {:integer, 1} <- claims["v"],
         {:ok, values} <- decode_claims(claims, bounds),
         parsed =
           Map.merge(values, %{attestor_key_id: kid, message: h <> "." <> p, signature: signature}),
         true <- valid_claims?(parsed, bounds) do
      {:ok, parsed}
    else
      _ -> {:error, :invalid}
    end
  end

  defp parse(_, _), do: {:error, :invalid}

  defp decode_claims(claims, bounds) do
    Enum.reduce_while(@claims, {:ok, %{}}, fn key, {:ok, acc} ->
      case decode_claim(key, Map.fetch!(claims, Atom.to_string(key)), bounds) do
        {:ok, value} -> {:cont, {:ok, Map.put(acc, key, value)}}
        _ -> {:halt, {:error, :invalid}}
      end
    end)
  end

  defp decode_claim(key, {:string, value}, bounds) when key in @digests,
    do: Base64Url.decode(value, bounds)

  defp decode_claim(key, {:string, value}, _) when key in @strings, do: {:ok, value}
  defp decode_claim(key, {:integer, value}, _) when key in @integers, do: {:ok, value}
  defp decode_claim(_, _, _), do: {:error, :invalid}

  defp canonical_object(bytes, keys, bounds) do
    with {:ok, {:object, members} = value} <- Json.decode(bytes, bounds),
         true <- Enum.sort(Enum.map(members, &elem(&1, 0))) == keys,
         {:ok, canonical} <- Jcs.encode(value, bounds),
         true <- canonical == bytes do
      {:ok, Map.new(members)}
    else
      _ -> {:error, :invalid}
    end
  end

  # The structural laws: 0 <= allot <= M, 1 <= seq <= M,
  # 0 <= window_start <= nbf < exp <= window_end <= M, 0 <= iat <= nbf.
  defp valid_claims?(value, bounds) do
    valid_kid?(value.attestor_key_id, bounds) and
      Enum.all?(@strings, &identifier?(Map.fetch!(value, &1), bounds)) and
      Enum.all?(@digests, &digest?(Map.fetch!(value, &1))) and
      Enum.all?(@integers, &magnitude?(Map.fetch!(value, &1), bounds)) and
      value.seq >= 1 and value.window_start <= value.nbf and value.nbf < value.exp and
      value.exp <= value.window_end and value.iat <= value.nbf
  end

  defp valid_expected?(e, bounds) do
    shape?(e.attestor, @key_fields, HistoricalPublicKey) and
      Enum.all?([:issuer, :audience, :budget, :unit], &identifier?(Map.fetch!(e, &1), bounds)) and
      digest?(e.grant_digest) and magnitude?(e.min_seq, bounds) and
      magnitude?(e.max_age, bounds) and magnitude?(e.now, bounds)
  end

  defp expected_matches?(p, e) do
    key = e.attestor

    p.attestor_key_id == key.key_id and p.iss == e.issuer and p.aud == e.audience and
      p.budget == e.budget and p.unit == e.unit and
      FixedBytes.equal?(p.grant_digest, e.grant_digest)
  end

  defp contained?(p, key),
    do:
      p.iat >= key.valid_from and p.nbf >= key.valid_from and
        (key.valid_before == :unbounded or p.exp <= key.valid_before)

  defp valid_facts?(f, bounds) do
    shape?(f, @facts_fields, BudgetWindowFacts) and f.version == 1 and
      f.verification == :signature_and_window and f.trust == :not_evaluated and
      digest?(f.digest) and digest?(f.attestor_key_fingerprint) and valid_claims?(f, bounds)
  end

  defp shape?(value, fields, module) when is_map(value),
    do: Map.get(value, :__struct__) == module and Enum.sort(Map.keys(value)) == Enum.sort(fields)

  defp shape?(_, _, _), do: false

  defp digest?(value), do: is_binary(value) and byte_size(value) == 32

  # Every magnitude (times, allotments, sequences, draws, ages) is a non-negative integer no
  # larger than the shared integer ceiling.
  defp magnitude?(value, bounds),
    do: is_integer(value) and value >= 0 and value <= bounds.integer_magnitude

  defp identifier?(value, bounds),
    do:
      is_binary(value) and byte_size(value) > 0 and byte_size(value) <= bounds.identifier_bytes and
        String.valid?(value) and StringOrUri.valid?(value)

  defp valid_kid?(value, bounds),
    do:
      is_binary(value) and byte_size(value) > 0 and byte_size(value) <= bounds.kid_bytes and
        ascii_kid?(value)

  defp ascii_kid?(<<>>), do: true

  defp ascii_kid?(<<b, rest::binary>>)
       when b in ?A..?Z or b in ?a..?z or b in ?0..?9 or b in [?-, ?., ?_, ?~],
       do: ascii_kid?(rest)

  defp ascii_kid?(_), do: false

  defp header(kid),
    do:
      {:object, [{"alg", {:string, "EdDSA"}}, {"kid", {:string, kid}}, {"typ", {:string, @typ}}]}

  defp payload(value),
    do:
      {:object,
       [
         {"v", {:integer, 1}}
         | Enum.map(@claims, fn key ->
             {Atom.to_string(key), encode_claim(key, Map.fetch!(value, key))}
           end)
       ]}

  defp encode_claim(key, value) when key in @digests,
    do: {:string, Base.url_encode64(value, padding: false)}

  defp encode_claim(key, value) when key in @strings, do: {:string, value}
  defp encode_claim(_, value), do: {:integer, value}

  defp public_fields(parsed),
    do: parsed |> Map.take([:attestor_key_id | @claims]) |> Map.put(:version, 1)

  defp build_input(header, payload, bounds) do
    h = Base.url_encode64(header, padding: false)
    p = Base.url_encode64(payload, padding: false)
    message = h <> "." <> p
    compact_size = byte_size(message) + 1 + 86

    if byte_size(h) <= bounds.encoded_segment_bytes and
         byte_size(p) <= bounds.encoded_segment_bytes and
         compact_size <= bounds.compact_bytes and compact_size <= bounds.anchor_bytes do
      {:ok,
       %SigningInput{
         kind: :budget_window,
         protected_segment: h,
         payload_segment: p,
         message: message
       }}
    else
      {:error, :invalid}
    end
  end
end
