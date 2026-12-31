defmodule BoundedAuthorityProtocol.SessionBounds.Codec do
  @moduledoc false

  alias BoundedAuthorityProtocol.Ed25519
  alias BoundedAuthorityProtocol.SessionBounds, as: SB

  alias BoundedAuthorityProtocol.V1.{
    Base64Url,
    Bounds,
    CompactJws,
    ContextValidation,
    HistoricalPublicKey,
    Jcs,
    Json,
    Jwk,
    SigningInput,
    StringOrUri,
    Uri,
    Violation
  }

  @domain <<"BAP-SESSION-BOUNDS", 0, "BOUNDS", 0>>
  @zero <<0::256>>
  @categories [
    {"file_system_roots", "filesystem-mediation"},
    {"command_patterns", "process-mediation"},
    {"network_destinations", "network-mediation"}
  ]
  @statement_keys ~w(aud bounds bounds_digest build_identity decision_id exp iat iss nbf nonce v)
  @ack_keys ~w(ba_inv bounds_digest iat mechanisms session_id statement_digest v)

  @shapes %{
    SB.BoundsStatement =>
      ~w(__struct__ audience build_identity decision_id expires_at issued_at issuer issuer_key_id nonce not_before sandbox_bounds)a,
    SB.BoundsStatementFacts =>
      ~w(__struct__ audience bounds_digest build_identity decision_id expires_at issued_at issuer issuer_key_fingerprint issuer_key_id nonce not_before sandbox_bounds statement_digest trust verification version)a,
    SB.DecodedBoundsStatement =>
      ~w(__struct__ audience bounds_digest build_identity decision_id expires_at issued_at issuer issuer_key_id nonce not_before sandbox_bounds verification version)a,
    SB.DecodedEnforcementAcknowledgment =>
      ~w(__struct__ bounds_digest host_key_id invocation_id issued_at mechanisms session_id statement_digest verification version)a,
    SB.EnforcementAcknowledgment =>
      ~w(__struct__ bounds_digest host_key_id invocation_id issued_at mechanisms session_id statement_digest)a,
    SB.EnforcementAcknowledgmentFacts =>
      ~w(__struct__ bounds_digest host_key_fingerprint host_key_id invocation_id issued_at mechanisms session_id statement_digest trust verification version)a,
    SB.ExpectedAcknowledgment =>
      ~w(__struct__ bounds_statement invocation_id session_context session_id statement_context trusted_host)a,
    SB.ExpectedBoundsStatement =>
      ~w(__struct__ audience bounds build_identity clock_skew decision_id evaluation_time issuer nonce seen_nonces trusted_issuer)a,
    SB.ExpectedSession =>
      ~w(__struct__ audience bounds_statement intent invocation_id issuer proof_max_age statement_context target_uri trusted_issuer)a,
    SB.SandboxBounds =>
      ~w(__struct__ command_patterns file_system_roots network_destinations publication)a,
    SB.SessionContext => ~w(__struct__ bounds roots tool_servers working_directory)a,
    SB.SessionIntent =>
      ~w(__struct__ bounds_digest roots statement_digest tool_servers working_directory)a,
    SB.SessionProof =>
      ~w(__struct__ grant_compact holder_public_key intent invocation_id issued_at nonce proof_id target_uri)a,
    SigningInput => ~w(__struct__ kind message payload_segment protected_segment)a,
    HistoricalPublicKey => ~w(__struct__ key_id public_key valid_before valid_from)a
  }

  def shape?(value, module) when is_map(value),
    do:
      Map.get(value, :__struct__) == module and
        Enum.sort(Map.keys(value)) == Map.get(@shapes, module)

  def shape?(_, _), do: false

  def canonical_bounds(policy, limits),
    do: bounded(limits, fn b -> policy |> policy!(b) |> encode!(b) end)

  def bounds_digest(policy, limits),
    do: bounded(limits, fn b -> policy |> policy!(b) |> policy_digest!(b) end)

  def session_arguments(intent, limits) do
    bounded(limits, fn b ->
      require!(shape?(intent, SB.SessionIntent))
      require!(digest?(intent.bounds_digest) and digest?(intent.statement_digest))
      context = context!(intent, b)

      args =
        Map.merge(context, %{
          "bounds_digest" => b64(intent.bounds_digest),
          "statement_digest" => b64(intent.statement_digest)
        })

      typed = typed!(args, b)
      encode_typed!(typed, b)
      typed
    end)
  end

  def within_bounds?(policy, %SB.SessionContext{bounds: limits} = context) do
    case bounded(limits, fn b ->
           require!(shape?(context, SB.SessionContext))
           contains?(policy!(policy, b), context!(context, b))
         end) do
      {:ok, result} -> result
      _ -> false
    end
  end

  def within_bounds?(_, _), do: false

  def signing_input(kind, value, limits) do
    bounded(limits, fn b ->
      {key, claims} = producer!(kind, value, b)
      header = encode!(%{"typ" => typ(kind), "alg" => "EdDSA", "kid" => key}, b)
      payload = encode!(claims, b)

      require!(
        byte_size(header) <= b.decoded_segment_bytes and
          byte_size(payload) <= b.decoded_segment_bytes
      )

      h = b64(header)
      p = b64(payload)
      message = h <> "." <> p
      size = byte_size(message) + 87

      require!(
        byte_size(h) <= b.encoded_segment_bytes and byte_size(p) <= b.encoded_segment_bytes
      )

      require!(size <= b.compact_bytes and size <= b.anchor_bytes)
      %SigningInput{kind: kind, protected_segment: h, payload_segment: p, message: message}
    end)
  end

  def assemble(kind, input, signature, limits) do
    bounded(limits, fn b ->
      require!(shape?(input, SigningInput) and input.kind == kind)
      compact = unwrap!(CompactJws.assemble(input, signature, b))
      parse!(kind, compact, b)
      compact
    end)
  end

  def decode(kind, compact, limits) do
    bounded(limits, fn b ->
      fields = parse!(kind, compact, b).fields

      module =
        if kind == :session_bounds,
          do: SB.DecodedBoundsStatement,
          else: SB.DecodedEnforcementAcknowledgment

      struct!(module, Map.put(fields, :verification, :not_evaluated))
    end)
  end

  def check_bounds_statement(compact, expected) do
    if shape?(expected, SB.ExpectedBoundsStatement) do
      bounded(expected.bounds, fn b -> statement!(compact, expected, b) end)
    else
      {:error, :invalid}
    end
  end

  def check_enforcement_acknowledgment(compact, expected) do
    if shape?(expected, SB.ExpectedAcknowledgment) and
         shape?(expected.statement_context, SB.ExpectedBoundsStatement) do
      bounded(expected.statement_context.bounds, fn b ->
        statement = statement!(expected.bounds_statement, expected.statement_context, b)
        require!(shape?(expected.session_context, SB.SessionContext))
        # Both limits are validated; the statement's limits govern this complete check.
        unwrap!(Bounds.coerce(expected.session_context.bounds))
        policy = policy!(statement.sandbox_bounds, b)
        require!(contains?(policy, context!(expected.session_context, b)))
        key = expected.trusted_host
        historical!(key, b)
        require!(uuid?(expected.invocation_id) and opaque?(expected.session_id, b))
        parsed = parse!(:enforcement_acknowledgment, compact, b)
        f = parsed.fields
        require!(f.host_key_id == key.key_id and in_window?(f.issued_at, key))

        require!(
          f.bounds_digest == statement.bounds_digest and
            f.statement_digest == statement.statement_digest
        )

        require!(
          f.invocation_id == expected.invocation_id and f.session_id == expected.session_id
        )

        require!(coverage?(f.mechanisms, policy))
        require!(Ed25519.verify_strict(parsed.message, parsed.signature, key.public_key))

        struct!(
          SB.EnforcementAcknowledgmentFacts,
          Map.merge(f, %{
            host_key_fingerprint: unwrap!(Jwk.public_key_thumbprint_raw(key.public_key, b)),
            verification: :signature_and_binding,
            trust: :not_evaluated
          })
        )
      end)
    else
      {:error, :invalid}
    end
  end

  def valid_nonce?(value, limits) do
    case bounded(limits, fn b -> text?(value, b.nonce_bytes) end) do
      {:ok, result} -> result
      _ -> false
    end
  end

  defp expected_statement!(e, b) do
    require!(shape?(e, SB.ExpectedBoundsStatement))
    historical!(e.trusted_issuer, b)

    require!(
      identifier?(e.issuer, b) and identifier?(e.audience, b) and identifier?(e.decision_id, b)
    )

    require!(text?(e.build_identity, b.identifier_bytes) and text?(e.nonce, b.nonce_bytes))

    require!(
      integer?(e.evaluation_time, b) and is_integer(e.clock_skew) and e.clock_skew >= 0 and
        e.clock_skew <= b.clock_skew
    )

    seen_nonces!(e, b)
  end

  defp seen_nonces!(e, b) do
    require!(
      list?(e.seen_nonces, b.array_items) and Enum.all?(e.seen_nonces, &text?(&1, b.nonce_bytes))
    )

    require!(Enum.uniq(e.seen_nonces) == e.seen_nonces and e.nonce not in e.seen_nonces)
  end

  defp statement!(compact, e, b) do
    expected_statement!(e, b)
    p = parse!(:session_bounds, compact, b)
    f = p.fields
    require!(f.bounds_digest == policy_digest!(policy!(f.sandbox_bounds, b), b))

    require!(
      f.issuer_key_id == e.trusted_issuer.key_id and f.issuer == e.issuer and
        f.audience == e.audience
    )

    require!(
      f.build_identity == e.build_identity and f.nonce == e.nonce and
        f.decision_id == e.decision_id
    )

    require!(
      f.issued_at <= e.evaluation_time + e.clock_skew and
        f.not_before <= e.evaluation_time + e.clock_skew and
        f.expires_at > e.evaluation_time - e.clock_skew
    )

    require!(in_window?(f.issued_at, e.trusted_issuer))
    require!(Ed25519.verify_strict(p.message, p.signature, e.trusted_issuer.public_key))

    struct!(
      SB.BoundsStatementFacts,
      Map.merge(f, %{
        issuer_key_fingerprint:
          unwrap!(Jwk.public_key_thumbprint_raw(e.trusted_issuer.public_key, b)),
        statement_digest: :crypto.hash(:sha256, compact),
        verification: :signature_and_binding,
        trust: :not_evaluated
      })
    )
  end

  defp producer!(:session_bounds, v, b) do
    require!(shape?(v, SB.BoundsStatement))
    policy = policy!(v.sandbox_bounds, b)

    claims = %{
      "v" => 1,
      "iss" => v.issuer,
      "aud" => v.audience,
      "build_identity" => v.build_identity,
      "nonce" => v.nonce,
      "iat" => v.issued_at,
      "nbf" => v.not_before,
      "exp" => v.expires_at,
      "decision_id" => v.decision_id,
      "bounds" => policy,
      "bounds_digest" => b64(policy_digest!(policy, b))
    }

    statement_fields!(v.issuer_key_id, claims, b)
    {v.issuer_key_id, claims}
  end

  defp producer!(:enforcement_acknowledgment, v, b) do
    require!(shape?(v, SB.EnforcementAcknowledgment))
    require!(digest?(v.bounds_digest) and digest?(v.statement_digest))
    mechanisms = mechanisms!(v.mechanisms, b, false)

    claims = %{
      "v" => 1,
      "bounds_digest" => b64(v.bounds_digest),
      "statement_digest" => b64(v.statement_digest),
      "ba_inv" => v.invocation_id,
      "session_id" => v.session_id,
      "iat" => v.issued_at,
      "mechanisms" => mechanisms
    }

    acknowledgment_fields!(v.host_key_id, claims, b)
    {v.host_key_id, claims}
  end

  defp parse!(kind, compact, b) do
    require!(
      is_binary(compact) and byte_size(compact) > 0 and byte_size(compact) <= b.anchor_bytes
    )

    {h, p, s} = unwrap!(CompactJws.scan(compact, b))
    header = canonical_object!(unwrap!(Base64Url.decode(h, b)), ~w(alg kid typ), b)
    require!(header["typ"] == typ(kind) and header["alg"] == "EdDSA")
    keys = if kind == :session_bounds, do: @statement_keys, else: @ack_keys
    claims = canonical_object!(unwrap!(Base64Url.decode(p, b)), keys, b)
    require!(claims["v"] === 1)
    signature = unwrap!(Base64Url.decode(s, b))
    require!(byte_size(signature) == b.signature_bytes)

    fields =
      if kind == :session_bounds,
        do: statement_fields!(header["kid"], claims, b),
        else: acknowledgment_fields!(header["kid"], claims, b)

    %{fields: fields, message: h <> "." <> p, signature: signature}
  end

  defp statement_fields!(kid, c, b) do
    require!(kid?(kid, b))
    require!(Enum.all?(~w(iss aud decision_id), &identifier?(c[&1], b)))
    require!(text?(c["build_identity"], b.identifier_bytes) and text?(c["nonce"], b.nonce_bytes))
    require!(Enum.all?(~w(iat nbf exp), &integer?(c[&1], b)))
    require!(c["iat"] < c["exp"] and c["nbf"] < c["exp"])
    policy = policy_from_wire!(c["bounds"], b)
    digest = digest_decode!(c["bounds_digest"], b)

    %{
      version: 1,
      issuer_key_id: kid,
      issuer: c["iss"],
      audience: c["aud"],
      build_identity: c["build_identity"],
      nonce: c["nonce"],
      issued_at: c["iat"],
      not_before: c["nbf"],
      expires_at: c["exp"],
      decision_id: c["decision_id"],
      sandbox_bounds: policy,
      bounds_digest: digest
    }
  end

  defp acknowledgment_fields!(kid, c, b) do
    require!(
      kid?(kid, b) and uuid?(c["ba_inv"]) and opaque?(c["session_id"], b) and
        integer?(c["iat"], b)
    )

    %{
      version: 1,
      host_key_id: kid,
      bounds_digest: digest_decode!(c["bounds_digest"], b),
      statement_digest: digest_decode!(c["statement_digest"], b),
      invocation_id: c["ba_inv"],
      session_id: c["session_id"],
      issued_at: c["iat"],
      mechanisms: mechanisms!(c["mechanisms"], b, true)
    }
  end

  defp policy!(policy, b) do
    require!(shape?(policy, SB.SandboxBounds))
    roots = roots!(policy.file_system_roots, b)
    commands = commands!(policy.command_patterns, b)
    destinations = policy.network_destinations

    require!(
      list?(destinations, min(64, b.array_items)) and
        Enum.all?(destinations, &destination?(&1, b))
    )

    require!(Enum.uniq(destinations) == destinations)

    object = %{
      "file_system_roots" => roots,
      "command_patterns" => commands,
      "network_destinations" => Enum.sort(destinations)
    }

    object =
      if policy.publication == nil,
        do: object,
        else: Map.put(object, "publication", publication!(policy.publication, b))

    require!(
      4 + length(roots) + length(commands) + length(destinations) +
        if(policy.publication == nil, do: 0, else: 1) <= b.array_items
    )

    encode!(object, b)
    object
  end

  defp policy_from_wire!(object, b) do
    keys = ~w(file_system_roots command_patterns network_destinations)
    require!(closed?(object, keys) or closed?(object, ["publication" | keys]))
    require!(not Map.has_key?(object, "publication") or object["publication"] != nil)

    policy = %SB.SandboxBounds{
      file_system_roots: object["file_system_roots"],
      command_patterns: object["command_patterns"],
      network_destinations: object["network_destinations"],
      publication: object["publication"]
    }

    require!(policy!(policy, b) == object)
    policy
  end

  defp roots!(roots, b) do
    require!(list?(roots, min(64, b.array_items)))

    require!(
      Enum.all?(roots, fn r ->
        closed?(r, ~w(path mode)) and path?(r["path"], b) and r["mode"] in ["read", "write"]
      end)
    )

    paths = Enum.map(roots, & &1["path"])
    require!(Enum.uniq(paths) == paths)
    Enum.sort_by(roots, & &1["path"])
  end

  defp commands!(commands, b) do
    require!(list?(commands, min(64, b.array_items)))

    require!(
      Enum.all?(commands, fn c ->
        closed?(c, ~w(executable arguments)) and path?(c["executable"], b) and
          pattern?(c["arguments"], b)
      end)
    )

    pairs = Enum.map(commands, &{encode!(&1, b), &1})
    require!(length(Enum.uniq_by(pairs, &elem(&1, 0))) == length(pairs))
    pairs |> Enum.sort_by(&elem(&1, 0)) |> Enum.map(&elem(&1, 1))
  end

  defp pattern?(args, b) do
    list?(args, b.array_items) and
      Enum.all?(Enum.with_index(args), fn {arg, i} ->
        argument?(arg, b) or (i == length(args) - 1 and arg == %{"rest" => true})
      end)
  end

  defp publication!(value, b) do
    require!(closed?(value, ["broker"]) and destination?(value["broker"], b))
    value
  end

  defp context!(context, b) do
    require!(path?(context.working_directory, b))
    roots = roots!(context.roots, b)
    require!(covered?(context.working_directory, "read", roots))
    servers = context.tool_servers
    require!(list?(servers, min(64, b.array_items)))
    require!(Enum.all?(servers, &server?(&1, b)))
    names = Enum.map(servers, & &1["name"])
    require!(Enum.uniq(names) == names)

    object = %{
      "working_directory" => context.working_directory,
      "roots" => roots,
      "tool_servers" => Enum.sort_by(servers, & &1["name"])
    }

    encode!(object, b)
    object
  end

  defp server?(s, b), do: (remote_server?(s, b) or local_server?(s, b)) and opaque?(s["name"], b)

  defp remote_server?(s, b),
    do:
      closed?(s, ~w(type name url headers)) and s["type"] in ["http", "sse"] and
        destination?(s["url"], b) and s["headers"] == []

  defp local_server?(s, b),
    do:
      closed?(s, ~w(name command args env)) and path?(s["command"], b) and
        list?(s["args"], b.array_items) and Enum.all?(s["args"], &argument?(&1, b)) and
        s["env"] == []

  defp contains?(policy, context) do
    roots = policy["file_system_roots"]

    # context! already covers the directory with a requested root. Containing every
    # requested root therefore also contains the directory by segment transitivity.
    Enum.all?(context["roots"], &covered?(&1["path"], &1["mode"], roots)) and
      Enum.all?(context["tool_servers"], fn s ->
        if Map.has_key?(s, "type") do
          s["url"] in policy["network_destinations"]
        else
          covered?(s["command"], "read", roots) and
            Enum.any?(policy["command_patterns"], &command_matches?(&1, s))
        end
      end)
  end

  defp covered?(path, mode, roots),
    do:
      Enum.any?(roots, fn r ->
        (mode == "read" or r["mode"] == "write") and
          (r["path"] == "/" or path == r["path"] or String.starts_with?(path, r["path"] <> "/"))
      end)

  defp command_matches?(pattern, server),
    do:
      pattern["executable"] == server["command"] and
        arguments_match?(pattern["arguments"], server["args"])

  defp arguments_match?([%{"rest" => true}], _args), do: true
  defp arguments_match?([], []), do: true
  defp arguments_match?([same | rest], [same | args]), do: arguments_match?(rest, args)
  defp arguments_match?(_, _), do: false

  defp mechanisms!(entries, b, ordered?) do
    require!(list?(entries, b.array_items))

    require!(
      Enum.all?(entries, fn e ->
        closed?(e, ~w(member mechanism)) and mechanism_member?(e["member"], e["mechanism"])
      end)
    )

    sorted = Enum.sort_by(entries, & &1["member"])
    names = Enum.map(sorted, & &1["member"])
    require!(Enum.uniq(names) == names and (not ordered? or sorted == entries))
    encode!(sorted, b)
    sorted
  end

  defp mechanism_member?(member, mechanism) when is_binary(member) do
    mechanism in [
      "filesystem-mediation",
      "process-mediation",
      "network-mediation",
      "publication-broker",
      "deny-all"
    ] and
      (member in ["/publication", "/publication/broker"] or
         Regex.match?(
           ~r/\A\/(?:file_system_roots|command_patterns|network_destinations)(?:\/(?:0|[1-9][0-9]*))?\z/,
           member
         ))
  end

  defp mechanism_member?(_, _), do: false

  defp coverage?(entries, policy) do
    required =
      Enum.flat_map(@categories, fn {name, mechanism} ->
        values = policy[name]

        [
          {"/" <> name, if(values == [], do: [mechanism, "deny-all"], else: [mechanism])}
          | Enum.with_index(values, fn _, index ->
              {"/" <> name <> "/" <> Integer.to_string(index), [mechanism]}
            end)
        ]
      end)

    publication =
      if Map.has_key?(policy, "publication"),
        do: [
          {"/publication", ["publication-broker"]},
          {"/publication/broker", ["publication-broker"]}
        ],
        else: [{"/publication", ["deny-all"]}]

    expected = Map.new(required ++ publication)

    length(entries) == map_size(expected) and
      Enum.all?(entries, fn e ->
        e["mechanism"] in Map.get(expected, e["member"], [])
      end)
  end

  defp path?(value, b) do
    text?(value, b.string_bytes) and String.starts_with?(value, "/") and
      not String.contains?(value, "\\") and
      Enum.all?(:binary.bin_to_list(value), &(&1 >= 32 and &1 != 127)) and
      (value == "/" or
         (
           segments = value |> String.split("/") |> tl()

           length(segments) <= b.path_segments and
             Enum.all?(segments, &(&1 not in ["", ".", ".."]))
         ))
  end

  defp destination?(value, b),
    do:
      text?(value, b.uri_bytes) and Uri.normalize(value, b) == {:ok, value} and
        not String.contains?(value, "*") and
        not Regex.match?(~r/\Ahttps:\/\/\[v[0-9a-f]+\./i, value) and
        not Regex.match?(~r/\Ahttps:\/\/\[[^\]]*%/, value)

  defp argument?(value, b),
    do: text?(value, b.string_bytes, false) and not String.contains?(value, <<0>>)

  defp opaque?(value, b),
    do:
      text?(value, b.identifier_bytes) and
        Enum.all?(String.to_charlist(value), &(&1 not in 0..31 and &1 not in 127..159))

  defp identifier?(value, b), do: text?(value, b.identifier_bytes) and StringOrUri.valid?(value)

  defp kid?(value, b),
    do: text?(value, b.kid_bytes) and Regex.match?(~r/\A[A-Za-z0-9._~-]+\z/, value)

  defp uuid?(value),
    do:
      is_binary(value) and
        Regex.match?(
          ~r/\A[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/,
          value
        )

  defp text?(value, max, nonempty \\ true),
    do:
      is_binary(value) and String.valid?(value) and byte_size(value) <= max and
        (not nonempty or byte_size(value) > 0)

  defp integer?(value, b), do: is_integer(value) and abs(value) <= b.integer_magnitude
  defp digest?(value), do: is_binary(value) and byte_size(value) == 32 and value != @zero

  defp digest_decode!(value, b) do
    raw = unwrap!(Base64Url.decode(value, b))
    require!(digest?(raw))
    raw
  end

  defp closed?(value, keys), do: is_map(value) and Enum.sort(Map.keys(value)) == Enum.sort(keys)
  defp list?([], _remaining), do: true
  defp list?([_ | rest], remaining) when remaining > 0, do: list?(rest, remaining - 1)
  defp list?(_, _), do: false

  defp historical!(key, b) do
    require!(shape?(key, HistoricalPublicKey))
    require!(ContextValidation.historical_key(key, b) == :ok)
  end

  defp in_window?(iat, key),
    do: iat >= key.valid_from and (key.valid_before == :unbounded or iat < key.valid_before)

  defp policy_digest!(policy, b) do
    bytes = encode!(policy, b)
    :crypto.hash(:sha256, [@domain, <<byte_size(bytes)::unsigned-big-64>>, bytes])
  end

  defp canonical_object!(bytes, keys, b) do
    typed = unwrap!(Json.decode(bytes, b))
    require!(match?({:object, _}, typed) and unwrap!(Jcs.encode(typed, b)) == bytes)
    value = native(typed)
    require!(closed?(value, keys))
    value
  end

  defp native({:object, members}), do: Map.new(members, fn {k, v} -> {k, native(v)} end)
  defp native({:array, values}), do: Enum.map(values, &native/1)
  defp native(:null), do: nil
  defp native({_kind, value}), do: value
  defp encode!(value, b), do: value |> typed!(b) |> encode_typed!(b)

  defp encode_typed!(value, b) do
    bytes = unwrap!(Jcs.encode(value, b))
    require!(byte_size(bytes) <= b.json_bytes)
    bytes
  end

  defp typed!(value, b), do: elem(convert!(value, b, 0, 0), 0)

  defp convert!(value, b, depth, nodes) do
    require!(depth <= b.depth and nodes < b.total_nodes)
    nodes = nodes + 1

    convert_value!(value, b, depth, nodes)
  end

  defp convert_value!(value, b, depth, nodes) when is_map(value) do
    require!(depth < b.depth and map_size(value) <= b.object_members)

    {members, count} =
      Enum.map_reduce(value, nodes, fn {k, v}, n ->
        require!(text?(k, b.key_bytes, false))
        {t, next} = convert!(v, b, depth + 1, n)
        {{k, t}, next}
      end)

    {{:object, members}, count}
  end

  defp convert_value!(value, b, depth, nodes) when is_list(value) do
    require!(depth < b.depth and list?(value, b.array_items))
    {values, count} = Enum.map_reduce(value, nodes, &convert!(&1, b, depth + 1, &2))
    {{:array, values}, count}
  end

  defp convert_value!(value, b, _depth, nodes) when is_binary(value) do
    require!(text?(value, b.string_bytes, false))
    {{:string, value}, nodes}
  end

  defp convert_value!(value, b, _depth, nodes) when is_integer(value) do
    require!(integer?(value, b))
    {{:integer, value}, nodes}
  end

  defp convert_value!(value, _b, _depth, nodes) when is_boolean(value),
    do: {{:boolean, value}, nodes}

  defp typ(:session_bounds), do: "ba+session-bounds"
  defp typ(:enforcement_acknowledgment), do: "ba+enforcement-acknowledgment"
  defp b64(value), do: Base.url_encode64(value, padding: false)
  defp require!(true), do: :ok
  defp require!(_), do: raise(Violation)
  defp unwrap!({:ok, value}), do: value
  defp unwrap!(_), do: raise(Violation)

  defp bounded(limits, fun) do
    with {:ok, b} <- Bounds.coerce(limits) do
      try do
        {:ok, fun.(b)}
      rescue
        _ in [Violation, ArgumentError] -> {:error, :invalid}
      end
    end
  end
end
