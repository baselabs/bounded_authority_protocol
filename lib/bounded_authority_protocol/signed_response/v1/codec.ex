defmodule BoundedAuthorityProtocol.SignedResponse.V1.Codec do
  @moduledoc false

  alias BoundedAuthorityProtocol.Ed25519

  alias BoundedAuthorityProtocol.SignedResponse.V1.{
    DecodedSignedResponse,
    ExpectedSignedResponse,
    SignedResponse,
    SignedResponseFacts
  }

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

  @typ "ba+signed-response"
  @body_domain <<"BAP1-RESPONSE-BODY", 0>>
  @strings [:iss, :aud]
  @integers [:iat, :status]
  @digests [:request_digest, :body_digest, :context_digest]
  @nonzero_digests [:request_digest, :context_digest]
  @claims @strings ++ @integers ++ @digests ++ [:provenance]
  @payload_keys Enum.sort(["v" | Enum.map(@claims, &Atom.to_string/1)])
  @producer_fields Map.keys(SignedResponse.__struct__())
  @expected_fields Map.keys(ExpectedSignedResponse.__struct__())
  @input_fields Map.keys(SigningInput.__struct__())
  @key_fields Map.keys(HistoricalPublicKey.__struct__())
  @zero <<0::256>>
  @provenance_tokens 8
  @token_bytes 256

  def signing_input(%SignedResponse{} = value, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- shape?(value, @producer_fields, SignedResponse),
         true <- valid_content?(value.content, bounds),
         claims =
           value
           |> Map.take([:responder_key_id | @claims -- [:body_digest]])
           |> Map.put(:body_digest, hash_body(value.content)),
         true <- valid_claims?(claims, bounds),
         {:ok, header} <- Jcs.encode(header(value.responder_key_id), bounds),
         {:ok, payload} <- Jcs.encode(payload(claims), bounds),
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

  def assemble(%SigningInput{kind: :signed_response} = input, signature, limits) do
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
         DecodedSignedResponse,
         public_fields(parsed) |> Map.put(:verification, :not_evaluated)
       )}
    else
      _ -> {:error, :invalid}
    end
  end

  # Order (REQ-SR1-VERIFY-order): context, structure, cheap bindings, containment, signature,
  # then the body hash. The content bound is enforced before any hashing.
  def verify(compact, %ExpectedSignedResponse{} = expected) do
    with true <- shape?(expected, @expected_fields, ExpectedSignedResponse),
         responder = expected.responder,
         {:ok, bounds} <- Bounds.coerce(expected.bounds),
         true <- valid_expected?(expected, bounds),
         :ok <- ContextValidation.historical_key(responder, bounds),
         {:ok, parsed} <- parse(compact, bounds),
         true <- expected_matches?(parsed, expected),
         true <- contained?(parsed.iat, responder),
         true <- Ed25519.verify_strict(parsed.message, parsed.signature, responder.public_key),
         true <- FixedBytes.equal?(parsed.body_digest, hash_body(expected.content)),
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(responder.public_key, bounds) do
      {:ok,
       struct!(
         SignedResponseFacts,
         Map.merge(public_fields(parsed), %{
           responder_key_fingerprint: fingerprint,
           digest: :crypto.hash(:sha256, compact),
           verification: :signature_and_binding,
           trust: :not_evaluated
         })
       )}
    else
      _ -> {:error, :invalid}
    end
  end

  def verify(_, _), do: {:error, :invalid}

  def body_digest(content, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- valid_content?(content, bounds) do
      {:ok, hash_body(content)}
    else
      _ -> {:error, :invalid}
    end
  end

  def response_digest(compact, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), {:ok, _} <- parse(compact, bounds) do
      CompactJws.hash(compact, bounds)
    else
      _ -> {:error, :invalid}
    end
  end

  defp hash_body(content), do: :crypto.hash(:sha256, [@body_domain, content])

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
           Map.merge(values, %{
             responder_key_id: kid,
             message: h <> "." <> p,
             signature: signature
           }),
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

  defp decode_claim(:provenance, {:array, items}, _) do
    if Enum.all?(items, &match?({:string, _}, &1)),
      do: {:ok, Enum.map(items, fn {:string, token} -> token end)},
      else: {:error, :invalid}
  end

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

  defp valid_claims?(value, bounds) do
    valid_kid?(value.responder_key_id, bounds) and
      Enum.all?(@strings, &identifier?(Map.fetch!(value, &1), bounds)) and
      Enum.all?(@digests, &digest?(Map.fetch!(value, &1))) and
      Enum.all?(@nonzero_digests, &nonzero?(Map.fetch!(value, &1))) and
      integer?(value.iat, bounds) and status?(value.status) and
      provenance?(value.provenance)
  end

  defp valid_expected?(e, bounds) do
    shape?(e.responder, @key_fields, HistoricalPublicKey) and
      identifier?(e.issuer, bounds) and identifier?(e.audience, bounds) and
      digest?(e.request_digest) and nonzero?(e.request_digest) and
      digest?(e.context_digest) and nonzero?(e.context_digest) and
      status?(e.status) and valid_content?(e.content, bounds)
  end

  defp expected_matches?(p, e) do
    key = e.responder

    p.responder_key_id == key.key_id and p.iss == e.issuer and p.aud == e.audience and
      p.status == e.status and
      FixedBytes.equal?(p.request_digest, e.request_digest) and
      FixedBytes.equal?(p.context_digest, e.context_digest)
  end

  defp contained?(iat, key),
    do: iat >= key.valid_from and (key.valid_before == :unbounded or iat < key.valid_before)

  defp shape?(value, fields, module) when is_map(value),
    do: Map.get(value, :__struct__) == module and Enum.sort(Map.keys(value)) == Enum.sort(fields)

  defp shape?(_, _, _), do: false

  defp valid_content?(content, bounds),
    do: is_binary(content) and byte_size(content) <= bounds.response_body_bytes

  defp digest?(value), do: is_binary(value) and byte_size(value) == 32

  defp nonzero?(@zero), do: false
  defp nonzero?(_), do: true

  defp status?(value), do: is_integer(value) and value >= 200 and value <= 599

  defp integer?(value, bounds),
    do:
      is_integer(value) and value >= -bounds.integer_magnitude and
        value <= bounds.integer_magnitude

  defp identifier?(value, bounds),
    do:
      is_binary(value) and byte_size(value) > 0 and byte_size(value) <= bounds.identifier_bytes and
        String.valid?(value) and StringOrUri.valid?(value)

  defp provenance?(tokens) when is_list(tokens),
    do:
      length(tokens) <= @provenance_tokens and Enum.all?(tokens, &token?/1) and
        map_size(Map.new(tokens, &{&1, true})) == length(tokens)

  defp provenance?(_), do: false

  defp token?(token),
    do:
      is_binary(token) and byte_size(token) > 0 and byte_size(token) <= @token_bytes and
        token_bytes?(token)

  defp token_bytes?(<<>>), do: true

  defp token_bytes?(<<b, rest::binary>>)
       when b in ?A..?Z or b in ?a..?z or b in ?0..?9 or
              b in [?., ?_, ?~, ?:, ?@, ?/, ?+, ?=, ?-],
       do: token_bytes?(rest)

  defp token_bytes?(_), do: false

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
  defp encode_claim(:provenance, tokens), do: {:array, Enum.map(tokens, &{:string, &1})}
  defp encode_claim(_, value), do: {:integer, value}

  defp public_fields(parsed),
    do: parsed |> Map.take([:responder_key_id | @claims]) |> Map.put(:version, 1)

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
         kind: :signed_response,
         protected_segment: h,
         payload_segment: p,
         message: message
       }}
    else
      {:error, :invalid}
    end
  end
end
