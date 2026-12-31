defmodule BoundedAuthorityProtocol.Delegation do
  @moduledoc """
  Lets a holder pass a smaller share of its grant to another holder, and checks the result.

  Each holder signs a link that can only narrow its parent. A receiver checks the whole chain back
  to the issuer's grant, together with the issuer's signed list of withdrawn grants. Verification
  does not authorize an action. See the [delegation guide](delegation.md).
  """
  alias BoundedAuthorityProtocol.{Ed25519, OfflineGrant, V1, V2}

  alias V1.{
    Base64Url,
    Bounds,
    CompactJws,
    ContextValidation,
    ExpectedGrant,
    FixedBytes,
    Jcs,
    Json,
    Jwk,
    SigningInput,
    TrustedIssuer
  }

  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content
  alias BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion
  alias BoundedAuthorityProtocol.V1.Selector, as: SharedSelector

  alias BoundedAuthorityProtocol.Delegation.{
    Chain,
    ChainFacts,
    DecodedGrant,
    EnvelopeFacts,
    Expected,
    ExpectedLeaf,
    Grant
  }

  @format "io.bounded-authority/withdrawal-list"
  @payload ~w(aud cnf exp iat iss jti nbf operations v ba_dlg ba_depth)

  @doc """
  Builds exact canonical holder-signing bytes; keeps custody outside the verifier.

  ## Examples

      iex> BoundedAuthorityProtocol.Delegation.grant_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(BoundedAuthorityProtocol.Delegation.Grant.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def grant_signing_input(%Grant{} = value, limits) do
    with true <- exact?(value, Grant.__struct__()),
         {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, _} <- CompactJws.scan(value.parent_compact, bounds),
         {:ok, jwk} <- Jwk.encode_public(value.signer_public_key, bounds),
         {:ok, thumb} <- Jwk.public_key_thumbprint_raw(value.signer_public_key, bounds),
         ordinary =
           struct!(
             V2.Grant,
             Map.take(
               Map.from_struct(value),
               ~w(issuer grant_id audiences issued_at not_before expires_at holder_thumbprint operations)a
             )
             |> Map.put(:key_id, Base.url_encode64(thumb, padding: false))
           ),
         {:ok, source} <- V2.grant_signing_input(ordinary, bounds),
         {:ok, bytes} <- Base64Url.decode(source.payload_segment, bounds),
         {:ok, {:object, members}} <- Json.decode(bytes, bounds),
         true <- is_integer(value.depth) and value.depth in 0..16,
         {:ok, offline} <-
           encode_offline(value.offline, value.issued_at, value.expires_at, bounds),
         true <-
           is_nil(value.offline) or
             value.offline.value * value.offline.count * length(value.audiences) <=
               9_223_372_036_854_775_807,
         {:ok, jwk_value} <- Json.decode(jwk, bounds),
         {:ok, h} <-
           Jcs.encode(
             {:object,
              [
                {"alg", {:string, "EdDSA"}},
                {"jwk", jwk_value},
                {"typ", {:string, "ba+cap-delegated"}}
              ]},
             bounds
           ),
         payload = [
           {"ba_dlg",
            {:string,
             Base.url_encode64(:crypto.hash(:sha256, value.parent_compact), padding: false)}},
           {"ba_depth", {:integer, value.depth}} | members
         ],
         payload = if(is_nil(offline), do: payload, else: [{"ba_offline", offline} | payload]),
         {:ok, p} <- Jcs.encode({:object, payload}, bounds),
         {:ok, _} <- Json.decode(h, bounds),
         {:ok, _} <- Json.decode(p, bounds),
         true <-
           byte_size(h) <= bounds.decoded_segment_bytes and
             byte_size(p) <= bounds.decoded_segment_bytes,
         input = %SigningInput{
           kind: :delegated_grant,
           protected_segment: Base.url_encode64(h, padding: false),
           payload_segment: Base.url_encode64(p, padding: false),
           message:
             Base.url_encode64(h, padding: false) <> "." <> Base.url_encode64(p, padding: false)
         },
         true <-
           byte_size(input.message) + 87 <= bounds.compact_bytes and
             byte_size(input.protected_segment) <= bounds.encoded_segment_bytes and
             byte_size(input.payload_segment) <= bounds.encoded_segment_bytes do
      {:ok, input}
    else
      _ -> {:error, :invalid}
    end
  end

  def grant_signing_input(_, _), do: {:error, :invalid}

  @doc """
  Assembles only this sibling and revalidates the exact canonical claims.

  ## Examples

      iex> BoundedAuthorityProtocol.Delegation.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature, limits \\ %{})

  def assemble_compact(%SigningInput{kind: :delegated_grant} = input, signature, limits) do
    with {:ok, compact} <- CompactJws.assemble(input, signature, limits),
         {:ok, _} <- decode_grant(compact, limits),
         do: {:ok, compact}
  end

  def assemble_compact(_, _, _), do: {:error, :invalid}

  @doc """
  Decodes untrusted link data without conferring trust.

  ## Examples

      iex> BoundedAuthorityProtocol.Delegation.decode_grant("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) ::
          {:ok, BoundedAuthorityProtocol.Delegation.DecodedGrant.t()} | {:error, :invalid}
  def decode_grant(compact, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, {h, p, s}} <- CompactJws.scan(compact, bounds),
         {:ok, hb} <- Base64Url.decode(h, bounds),
         {:ok, pb} <- Base64Url.decode(p, bounds),
         {:ok, {:object, hm}} <- Json.decode(hb, bounds),
         {:ok, {:object, pm}} <- Json.decode(pb, bounds),
         true <- Enum.sort(Enum.map(hm, &elem(&1, 0))) == ~w(alg jwk typ),
         header = Map.new(hm),
         payload = Map.new(pm),
         true <-
           Enum.sort(Map.keys(payload)) ==
             Enum.sort(
               if(Map.has_key?(payload, "ba_offline"),
                 do: ["ba_offline" | @payload],
                 else: @payload
               )
             ),
         {:string, "EdDSA"} <- header["alg"],
         {:string, "ba+cap-delegated"} <- header["typ"],
         {:ok, ^hb} <- Jcs.encode({:object, hm}, bounds),
         {:ok, ^pb} <- Jcs.encode({:object, pm}, bounds),
         {:ok, jb} <- Jcs.encode(header["jwk"], bounds),
         {:ok, public} <- Jwk.decode_public(jb, bounds),
         {:ok, kid} <- Jwk.thumbprint(jb, bounds),
         {:string, parent} <- payload["ba_dlg"],
         {:ok, parent_digest} <- Base64Url.decode(parent, bounds),
         true <- byte_size(parent_digest) == 32 and parent_digest != <<0::256>>,
         {:integer, depth} <- payload["ba_depth"],
         true <- depth in 0..16,
         standard =
           Enum.reject(pm, fn {name, _} -> name in ["ba_dlg", "ba_depth", "ba_offline"] end),
         {:ok, sh} <-
           Jcs.encode(
             {:object,
              [
                {"alg", {:string, "EdDSA"}},
                {"kid", {:string, kid}},
                {"typ", {:string, "ba+cap"}}
              ]},
             bounds
           ),
         {:ok, sp} <- Jcs.encode({:object, standard}, bounds),
         {:ok, grant} <-
           V2.decode_grant(
             Base.url_encode64(sh, padding: false) <>
               "." <> Base.url_encode64(sp, padding: false) <> "." <> s,
             bounds
           ),
         {:ok, offline} <- decode_offline(payload, grant, bounds) do
      {:ok,
       %DecodedGrant{
         grant: grant,
         parent_digest: parent_digest,
         signer_public_key: public,
         depth: depth,
         limits: offline
       }}
    else
      _ -> {:error, :invalid}
    end
  end

  @doc """
  Encodes a bounded strictly ascending list of raw withdrawn grant digests.

  ## Examples

      iex> {:ok, bytes} = BoundedAuthorityProtocol.Delegation.withdrawal_content(<<1::256>>, [<<2::256>>], %{}); :ok
      :ok
      iex> byte_size(bytes)
      64
  """
  @spec withdrawal_content(binary(), [binary()], Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def withdrawal_content(root, withdrawn, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- is_binary(root) and byte_size(root) == 32,
         true <- is_list(withdrawn) and length(withdrawn) <= div(bounds.content_bytes, 32) - 1,
         true <- Enum.all?(withdrawn, fn v -> is_binary(v) and byte_size(v) == 32 end),
         true <- ordered?(withdrawn) do
      {:ok, IO.iodata_to_binary([root | withdrawn])}
    else
      _ -> {:error, :invalid}
    end
  rescue
    _ -> {:error, :invalid}
  end

  @doc """
  Checks all attenuation laws, explicit root trust and signed fresh withdrawals.

  ## Examples

      iex> BoundedAuthorityProtocol.Delegation.check_chain(nil, nil)
      {:error, :invalid}
  """
  @spec check_chain(
          BoundedAuthorityProtocol.Delegation.Chain.t(),
          BoundedAuthorityProtocol.Delegation.Expected.t()
        ) :: {:ok, BoundedAuthorityProtocol.Delegation.ChainFacts.t()} | {:error, :invalid}
  def check_chain(%Chain{} = chain, %Expected{} = expected) do
    with true <- exact?(chain, Chain.__struct__()) and exact?(expected, Expected.__struct__()),
         {:ok, bounds} <- Bounds.coerce(expected.bounds),
         true <- valid_expected?(expected, bounds),
         true <- is_list(chain.grants) and (length(chain.grants) - 1) in 1..expected.max_depth,
         true <-
           Enum.all?(chain.grants, fn c ->
             is_binary(c) and byte_size(c) <= bounds.compact_bytes
           end),
         true <- valid_roots?(expected.root_keys, bounds),
         [root | links] = chain.grants,
         {:ok, root_grant, root_limits} <- root_grant(root, bounds),
         {:ok, key} <- key(expected.root_keys, root_grant.key_id),
         true <- window?(root_grant.issued_at, key),
         :ok <- root_signature(root, root_grant, root_limits, key, expected, bounds),
         {:ok, leaf, leaf_limits, offline_path} <-
           links(
             links,
             root,
             root_grant,
             root_limits,
             expected.max_depth,
             expected,
             bounds,
             if(root_limits, do: [offline_entry(root, root_limits)], else: [])
           ),
         true <- leaf.issuer == expected.issuer and expected.audience in leaf.audiences,
         true <- live?(leaf, expected),
         {:ok, assertion} <- Content.decode_assertion(chain.withdrawal_assertion, bounds),
         {:ok, attestor} <- key(expected.root_keys, assertion.attestor_key_id),
         {:ok, content} <- parse_withdrawal(chain.withdrawal_content, root, bounds),
         {:ok, content_digest} <- Content.content_digest(chain.withdrawal_content, bounds),
         {:ok, _facts} <-
           Content.verify_assertion(chain.withdrawal_assertion, %ExpectedContentAssertion{
             attestor: attestor,
             issuer: expected.issuer,
             audience: expected.audience,
             subject: Base.url_encode64(:crypto.hash(:sha256, root), padding: false),
             profile: @format,
             profile_digest: :crypto.hash(:sha256, @format),
             content_digest: content_digest,
             now: expected.evaluation_time,
             bounds: bounds
           }),
         {:ok, fresh} <- freshness(chain.grants, expected.max_withdrawal_age, bounds),
         true <- expected.evaluation_time - assertion.iat <= fresh,
         true <-
           Enum.all?(chain.grants, fn compact ->
             not Enum.any?(content, &FixedBytes.equal?(&1, :crypto.hash(:sha256, compact)))
           end),
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(key.public_key, bounds) do
      {:ok,
       %ChainFacts{
         version: 2,
         root_digest: :crypto.hash(:sha256, root),
         leaf_digest: :crypto.hash(:sha256, List.last(chain.grants)),
         issuer: expected.issuer,
         root_key_fingerprint: fingerprint,
         holder_thumbprint: leaf.holder_thumbprint,
         matched_audience: expected.audience,
         depth: length(links),
         withdrawal_digest: content_digest,
         withdrawal_issued_at: assertion.iat,
         offline_window_end: if(is_nil(leaf_limits), do: nil, else: leaf_limits.window_end),
         offline_path: offline_path
       }}
    else
      _ -> {:error, :invalid}
    end
  rescue
    _ -> {:error, :invalid}
  end

  def check_chain(_, _), do: {:error, :invalid}

  @doc """
  Checks the chain and a standard holder proof at its leaf.

  ## Examples

      iex> BoundedAuthorityProtocol.Delegation.check_envelope(nil, nil, nil, nil)
      {:error, :invalid}
  """
  @spec check_envelope(
          BoundedAuthorityProtocol.Delegation.Chain.t(),
          binary(),
          BoundedAuthorityProtocol.Delegation.Expected.t(),
          BoundedAuthorityProtocol.Delegation.ExpectedLeaf.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.Delegation.EnvelopeFacts.t()} | {:error, :invalid}
  def check_envelope(
        %Chain{} = chain,
        proof,
        %Expected{} = expected,
        %ExpectedLeaf{} = leaf_expected
      ) do
    with true <- exact?(leaf_expected, ExpectedLeaf.__struct__()),
         {:ok, facts} <- check_chain(chain, expected),
         compact = List.last(chain.grants),
         {:ok, leaf} <- decode_grant(compact, expected.bounds),
         context =
           struct!(
             V1.ExpectedRequest,
             Map.from_struct(leaf_expected)
             |> Map.merge(%{
               trusted_issuer: %TrustedIssuer{
                 key_id: leaf.grant.key_id,
                 public_key: leaf.signer_public_key
               },
               issuer: expected.issuer,
               audience: expected.audience,
               evaluation_time: expected.evaluation_time,
               clock_skew: expected.clock_skew,
               bounds: expected.bounds
             })
           ),
         {:ok, envelope} <-
           V2.Runtime.check_delegated_envelope(
             %V1.Credentials{grant: compact, proof: proof},
             context
           ) do
      {:ok, %EnvelopeFacts{chain: facts, envelope: envelope}}
    else
      _ -> {:error, :invalid}
    end
  end

  def check_envelope(_, _, _, _), do: {:error, :invalid}

  defp valid_expected?(expected, bounds) do
    is_integer(expected.max_depth) and expected.max_depth in 1..16 and
      is_integer(expected.max_withdrawal_age) and
      expected.max_withdrawal_age in 1..bounds.integer_magnitude and
      is_integer(expected.evaluation_time) and
      abs(expected.evaluation_time) <= bounds.integer_magnitude and
      is_integer(expected.clock_skew) and expected.clock_skew in 0..bounds.clock_skew
  end

  defp offline_entry(compact, limits),
    do: %{digest: :crypto.hash(:sha256, compact), count: limits.count, value: limits.value}

  defp links([], _, grant, limits, _, _, _, path),
    do: {:ok, grant, limits, if(limits, do: path, else: nil)}

  defp links([compact | rest], parent, grant, limits, depth, expected, bounds, path) do
    with {:ok, child} <- decode_grant(compact, bounds),
         true <- FixedBytes.equal?(child.parent_digest, :crypto.hash(:sha256, parent)),
         {:ok, thumb} <- Jwk.public_key_thumbprint_raw(child.signer_public_key, bounds),
         true <- FixedBytes.equal?(thumb, grant.holder_thumbprint),
         true <-
           not Enum.any?(
             expected.root_keys,
             &FixedBytes.equal?(&1.public_key, child.signer_public_key)
           ),
         true <- signature?(compact, child.signer_public_key, bounds),
         true <-
           child.grant.not_before >= grant.not_before and
             child.grant.expires_at <= grant.expires_at,
         true <- Enum.all?(child.grant.audiences, &(&1 in grant.audiences)),
         true <- child.depth <= depth - 1,
         true <- attenuates_offline?(limits, child.limits),
         true <- attenuates_operations?(parent, compact, bounds) do
      path = if child.limits, do: path ++ [offline_entry(compact, child.limits)], else: path
      links(rest, compact, child.grant, child.limits, child.depth, expected, bounds, path)
    else
      _ -> {:error, :invalid}
    end
  end

  defp attenuates_operations?(parent, child, bounds) do
    with {:ok, p} <- operations(parent, bounds), {:ok, c} <- operations(child, bounds) do
      Enum.all?(c, &selectors_contained?(&1, p))
    else
      _ -> false
    end
  end

  defp selectors_contained?({name, selectors}, parent) do
    case List.keyfind(parent, name, 0) do
      {_, required} ->
        Enum.all?(required, fn selector ->
          Enum.any?(selectors, &SharedSelector.semantic_equal?(selector, &1))
        end)

      _ ->
        false
    end
  end

  defp operations(compact, bounds) do
    with {:ok, {_, p, _}} <- CompactJws.scan(compact, bounds),
         {:ok, raw} <- Base64Url.decode(p, bounds),
         {:ok, {:object, members}} <- Json.decode(raw, bounds),
         {:array, ops} <- Map.new(members)["operations"] do
      {:ok,
       Enum.map(ops, fn {:object, fields} ->
         op = Map.new(fields)
         {:string, name} = op["name"]
         {:array, selectors} = op["selectors"]

         {name, selectors}
       end)}
    end
  end

  defp attenuates_offline?(_, nil), do: true
  defp attenuates_offline?(nil, _), do: false

  defp attenuates_offline?(p, c),
    do:
      c.count <= p.count and c.value <= p.value and c.window_end <= p.window_end and
        c.freshness <= p.freshness and c.currency == p.currency

  defp root_grant(compact, bounds) do
    case V2.decode_grant(compact, bounds) do
      {:ok, grant} ->
        {:ok, grant, nil}

      _ ->
        case OfflineGrant.decode_grant(compact, bounds) do
          {:ok, value} -> {:ok, value.grant, value.limits}
          _ -> {:error, :invalid}
        end
    end
  end

  defp root_signature(compact, grant, limits, key, expected, bounds) do
    trusted = %TrustedIssuer{key_id: key.key_id, public_key: key.public_key}

    context = %ExpectedGrant{
      issuer: expected.issuer,
      audience: hd(grant.audiences),
      evaluation_time: expected.evaluation_time,
      clock_skew: expected.clock_skew,
      bounds: bounds
    }

    result =
      if is_nil(limits),
        do: V2.verify_grant(compact, trusted, context),
        else: OfflineGrant.verify_grant(compact, trusted, context)

    case result do
      {:ok, _} -> :ok
      _ -> {:error, :invalid}
    end
  end

  defp parse_withdrawal(bytes, root, bounds) when is_binary(bytes) do
    with true <-
           byte_size(bytes) >= 32 and byte_size(bytes) <= bounds.content_bytes and
             rem(byte_size(bytes), 32) == 0,
         <<digest::binary-size(32), rest::binary>> = bytes,
         true <- FixedBytes.equal?(digest, :crypto.hash(:sha256, root)),
         values = for(<<v::binary-size(32) <- rest>>, do: v),
         {:ok, ^bytes} <- withdrawal_content(digest, values, bounds) do
      {:ok, values}
    else
      _ -> {:error, :invalid}
    end
  end

  defp parse_withdrawal(_, _, _), do: {:error, :invalid}

  defp freshness(grants, max, bounds) do
    values =
      Enum.map(grants, fn compact ->
        case root_grant(compact, bounds) do
          {:ok, _, limits} ->
            limits

          _ ->
            {:ok, value} = decode_grant(compact, bounds)
            value.limits
        end
      end)

    {:ok,
     Enum.reduce(values, max, fn value, acc ->
       if is_nil(value), do: acc, else: min(acc, value.freshness)
     end)}
  end

  defp decode_offline(payload, grant, bounds) do
    if Map.has_key?(payload, "ba_offline") do
      with {:ok, value} <-
             OfflineGrant.decode_limits(
               payload["ba_offline"],
               grant.issued_at,
               grant.expires_at,
               bounds
             ),
           true <-
             value.value * value.count * length(grant.audiences) <= 9_223_372_036_854_775_807,
           do: {:ok, value}
    else
      {:ok, nil}
    end
  end

  defp encode_offline(nil, _, _, _), do: {:ok, nil}

  defp encode_offline(value, iat, exp, bounds),
    do: OfflineGrant.encode_limits(value, iat, exp, bounds)

  defp signature?(compact, public, bounds) do
    with {:ok, {h, p, s}} <- CompactJws.scan(compact, bounds),
         {:ok, sig} <- Base64Url.decode(s, bounds),
         do: Ed25519.verify_strict(h <> "." <> p, sig, public)
  end

  defp valid_roots?(keys, bounds),
    do:
      is_list(keys) and length(keys) in 1..16 and
        Enum.all?(keys, &(ContextValidation.historical_key(&1, bounds) == :ok)) and
        length(Enum.uniq(Enum.map(keys, & &1.key_id))) == length(keys)

  defp key(keys, kid) do
    case Enum.filter(keys, &(&1.key_id == kid)) do
      [key] -> {:ok, key}
      _ -> {:error, :invalid}
    end
  end

  defp window?(iat, key),
    do: iat >= key.valid_from and (key.valid_before == :unbounded or iat < key.valid_before)

  defp live?(grant, expected),
    do:
      grant.issued_at <= expected.evaluation_time + expected.clock_skew and
        grant.not_before <= expected.evaluation_time + expected.clock_skew and
        grant.expires_at > expected.evaluation_time - expected.clock_skew

  defp ordered?([]), do: true
  defp ordered?([_]), do: true
  defp ordered?([a, b | rest]), do: a < b and ordered?([b | rest])
  defp exact?(value, shape), do: Enum.sort(Map.keys(value)) == Enum.sort(Map.keys(shape))
end
