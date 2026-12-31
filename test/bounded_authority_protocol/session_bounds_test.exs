defmodule BoundedAuthorityProtocol.SessionBoundsTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.SessionBounds, as: SB

  alias BoundedAuthorityProtocol.V1.{
    Bounds,
    Credentials,
    ExpectedRequest,
    HistoricalPublicKey,
    Jcs,
    Json,
    Jwk,
    TrustedIssuer,
    Uri
  }

  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{Grant, Operation, Proof}
  alias BoundedAuthorityProtocol.V3.EcJwk

  @operation "ba.acp.session.create"
  @invocation "123e4567-e89b-42d3-a456-426614174000"
  @domain <<"BAP-SESSION-BOUNDS", 0, "BOUNDS", 0>>
  @zero <<0::256>>

  setup do
    assert Code.ensure_loaded?(SB), "session-bounds profile is not implemented"
    :ok
  end

  test "canonical policy bytes and domain framing are independently specified" do
    policy = policy()

    expected =
      ~s({"command_patterns":[{"arguments":["--serve",{"rest":true}],"executable":"/opt/bin/tool"}],"file_system_roots":[{"mode":"read","path":"/opt"},{"mode":"write","path":"/work"}],"network_destinations":["https://api.example.test/events","https://api.example.test/mcp"],"publication":{"broker":"https://broker.example.test/publish"}})

    assert ok!(call(:canonical_bounds, [policy, %{}])) == expected

    assert ok!(call(:bounds_digest, [policy, %{}])) ==
             :crypto.hash(:sha256, [@domain, <<byte_size(expected)::unsigned-big-64>>, expected])

    refute ok!(call(:bounds_digest, [policy, %{}])) == :crypto.hash(:sha256, expected)
  end

  property "producer ordering does not change canonical policy or session arguments" do
    check all(
            reverse_roots <- boolean(),
            reverse_destinations <- boolean(),
            reverse_servers <- boolean(),
            max_runs: 20
          ) do
      p = policy()

      changed = %{
        p
        | file_system_roots: maybe_reverse(p.file_system_roots, reverse_roots),
          network_destinations: maybe_reverse(p.network_destinations, reverse_destinations)
      }

      assert call(:canonical_bounds, [p, %{}]) == call(:canonical_bounds, [changed, %{}])
      c = context()

      changed_intent = %{
        c.intent
        | roots: maybe_reverse(c.intent.roots, reverse_roots),
          tool_servers: maybe_reverse(c.intent.tool_servers, reverse_servers)
      }

      assert call(:session_arguments, [changed_intent, %{}]) ==
               call(:session_arguments, [c.intent, %{}])
    end
  end

  for {label, bad} <- [
        relative: "work",
        empty: "",
        duplicate_slash: "/work//a",
        dot: "/work/.",
        parent: "/work/../a",
        trailing_slash: "/work/",
        backslash: "/work\\a",
        nul: "/work\0a",
        control: "/work\na",
        del: <<"/work", 127>>,
        invalid_utf8: <<"/work", 255>>,
        windows_drive: "C:/work",
        windows_unc: "\\\\host\\share"
      ] do
    test "path grammar refuses #{label} with a valid positive control" do
      p = policy()
      ok!(call(:canonical_bounds, [p, %{}]))

      invalid!(
        call(:canonical_bounds, [
          %{p | file_system_roots: [%{"path" => unquote(bad), "mode" => "read"}]},
          %{}
        ])
      )

      c = session_context()
      assert call(:within_bounds?, [p, c])
      refute call(:within_bounds?, [p, %{c | working_directory: unquote(bad)}])
    end
  end

  test "paths preserve Unicode case and literal percent bytes and accept the root path" do
    for path <- ["/", "/Work", "/work/é", "/work/%2e%2e"] do
      p = %{empty_policy() | file_system_roots: [%{"path" => path, "mode" => "read"}]}

      c =
        value(:SessionContext,
          working_directory: path,
          roots: p.file_system_roots,
          tool_servers: [],
          bounds: %{}
        )

      ok!(call(:canonical_bounds, [p, %{}]))
      assert call(:within_bounds?, [p, c])
    end
  end

  for {label, bad} <- [
        http: "http://api.example.test/mcp",
        uppercase: "https://API.example.test/mcp",
        default_port: "https://api.example.test:443/mcp",
        leading_port: "https://api.example.test:0444/mcp",
        query: "https://api.example.test/mcp?q=1",
        fragment: "https://api.example.test/mcp#part",
        userinfo: "https://user@api.example.test/mcp",
        wildcard: "https://*.example.test/mcp",
        ipvfuture: "https://[v1.ab]/mcp",
        zone: "https://[fe80::1%25eth0]/mcp"
      ] do
    test "destination grammar refuses #{label} with an exact endpoint control" do
      p = policy()
      ok!(call(:canonical_bounds, [p, %{}]))
      invalid!(call(:canonical_bounds, [%{p | network_destinations: [unquote(bad)]}, %{}]))
      invalid!(call(:canonical_bounds, [%{p | publication: %{"broker" => unquote(bad)}}, %{}]))
    end
  end

  test "destination acceptance is exactly the inherited fixed point with the three extra refusals" do
    p = policy()

    for endpoint <- [
          "https://api.example.test./mcp",
          "https://a!b.example.test/mcp",
          "https://127.0.0.1/mcp",
          "https://[::1]/mcp",
          "https://api.example.test:444/mcp"
        ] do
      assert {:ok, endpoint} == Uri.normalize(endpoint, %{})
      ok!(call(:canonical_bounds, [%{p | network_destinations: [endpoint]}, %{}]))
    end
  end

  test "root boundaries modes and union semantics are independent of input order" do
    p = %{
      empty_policy()
      | file_system_roots: [
          %{"path" => "/work", "mode" => "read"},
          %{"path" => "/work/output", "mode" => "write"}
        ]
    }

    c =
      value(:SessionContext,
        working_directory: "/work/output",
        roots: [%{"path" => "/work/output", "mode" => "write"}],
        tool_servers: [],
        bounds: %{}
      )

    assert call(:within_bounds?, [p, c])
    assert call(:within_bounds?, [%{p | file_system_roots: Enum.reverse(p.file_system_roots)}, c])

    for roots <- [
          [%{"path" => "/work", "mode" => "write"}],
          [%{"path" => "/workspace", "mode" => "read"}]
        ] do
      refute call(:within_bounds?, [p, %{c | roots: roots}])
    end

    refute call(:within_bounds?, [p, %{c | working_directory: "/workspace"}])
    refute call(:within_bounds?, [p, %{c | roots: []}])
    refute call(:within_bounds?, [empty_policy(), c])
    p = %{empty_policy() | file_system_roots: [%{"path" => "/", "mode" => "write"}]}
    assert call(:within_bounds?, [p, c])
  end

  test "command patterns match exact argv with only a terminal rest token" do
    p = policy()
    c = session_context()
    assert call(:within_bounds?, [p, c])

    for args <- [["--serve"], ["--serve", ""], ["--serve", "one", "two"]] do
      assert call(:within_bounds?, [
               p,
               %{
                 c
                 | tool_servers: [
                     %{
                       "name" => "helper",
                       "command" => "/opt/bin/tool",
                       "args" => args,
                       "env" => []
                     }
                   ]
               }
             ])
    end

    for {command, args} <- [
          {"/opt/bin/tool-other", ["--serve"]},
          {"/opt/bin/tool", []},
          {"/opt/bin/tool", ["--other"]}
        ] do
      refute call(:within_bounds?, [
               p,
               %{
                 c
                 | tool_servers: [
                     %{"name" => "helper", "command" => command, "args" => args, "env" => []}
                   ]
               }
             ])
    end

    exact = %{
      p
      | command_patterns: [%{"executable" => "/opt/bin/tool", "arguments" => ["--serve"]}]
    }

    assert call(:within_bounds?, [
             exact,
             %{
               c
               | tool_servers: [
                   %{
                     "name" => "helper",
                     "command" => "/opt/bin/tool",
                     "args" => ["--serve"],
                     "env" => []
                   }
                 ]
             }
           ])

    refute call(:within_bounds?, [exact, c])

    refute call(:within_bounds?, [
             %{p | file_system_roots: [%{"path" => "/work", "mode" => "write"}]},
             c
           ])

    for arguments <- [
          [%{"rest" => true}, "late"],
          [%{"rest" => false}],
          [%{"rest" => true, "extra" => true}],
          [nil],
          ["a\0b"]
        ] do
      invalid!(
        call(:canonical_bounds, [
          %{p | command_patterns: [%{"executable" => "/opt/bin/tool", "arguments" => arguments}]},
          %{}
        ])
      )
    end
  end

  test "remote endpoints use exact equality and publication grants no network access" do
    p = policy()
    c = session_context()
    assert call(:within_bounds?, [p, c])

    for url <- [
          "https://api.example.test/",
          "https://api.example.test/mcp/child",
          "https://other.example.test/mcp",
          p.publication["broker"]
        ] do
      refute call(:within_bounds?, [
               p,
               %{
                 c
                 | tool_servers: [
                     %{"type" => "http", "name" => "api", "url" => url, "headers" => []}
                   ]
               }
             ])
    end

    for type <- ["http", "sse"] do
      assert call(:within_bounds?, [
               p,
               %{
                 c
                 | tool_servers: [
                     %{
                       "type" => type,
                       "name" => "api",
                       "url" => "https://api.example.test/mcp",
                       "headers" => []
                     }
                   ]
               }
             ])
    end
  end

  test "policy and session members are closed and duplicates are rejected" do
    p = policy()
    c = session_context()

    for bad <- [
          nil,
          %{},
          Map.from_struct(p),
          Map.put(p, :extra, true),
          Map.delete(p, :command_patterns)
        ] do
      invalid!(call(:canonical_bounds, [bad, %{}]))
      refute call(:within_bounds?, [bad, c])
    end

    for bad <- [nil, %{}, Map.from_struct(c), Map.put(c, :extra, true), Map.delete(c, :roots)] do
      refute call(:within_bounds?, [p, bad])
    end

    for field <- Map.keys(c) do
      refute call(:within_bounds?, [p, Map.delete(c, field)])
    end

    for field <- [:file_system_roots, :command_patterns, :network_destinations] do
      list = Map.fetch!(p, field)
      invalid!(call(:canonical_bounds, [Map.put(p, field, list ++ [hd(list)]), %{}]))
    end

    for publication <- [
          %{},
          %{"broker" => "https://broker.example.test/publish", "extra" => true},
          true,
          :null
        ] do
      invalid!(call(:canonical_bounds, [%{p | publication: publication}, %{}]))
    end

    for root <- [
          %{"path" => "/work"},
          %{"path" => "/work", "mode" => "execute"},
          %{"path" => "/work", "mode" => "read", "extra" => true}
        ] do
      invalid!(call(:canonical_bounds, [%{p | file_system_roots: [root]}, %{}]))
    end

    for server <- [
          %{
            "type" => "stdio",
            "name" => "helper",
            "command" => "/opt/bin/tool",
            "args" => ["--serve"],
            "env" => []
          },
          %{
            "type" => "http",
            "name" => "api",
            "url" => "https://api.example.test/mcp",
            "headers" => [%{"name" => "x", "value" => "x"}]
          },
          %{
            "name" => "helper",
            "command" => "/opt/bin/tool",
            "args" => ["--serve"],
            "env" => [%{"name" => "X", "value" => "x"}]
          }
        ] do
      refute call(:within_bounds?, [p, %{c | tool_servers: [server]}])
    end

    refute call(:within_bounds?, [p, %{c | tool_servers: c.tool_servers ++ [hd(c.tool_servers)]}])
    assert call(:within_bounds?, [p, %{c | tool_servers: []}])
    ok!(call(:canonical_bounds, [empty_policy(), %{}]))
  end

  test "resource limits tighten including projected bytes and complete acknowledgment size" do
    p = policy()
    bytes = ok!(call(:canonical_bounds, [p, %{}]))
    ok!(call(:canonical_bounds, [p, %{jcs_bytes: byte_size(bytes)}]))
    invalid!(call(:canonical_bounds, [p, %{jcs_bytes: byte_size(bytes) - 1}]))

    for limits <- [
          %{array_items: 5},
          %{path_segments: 1},
          %{string_bytes: 4},
          %{uri_bytes: 10},
          %{total_nodes: 5},
          %{object_members: 1},
          %{depth: 1},
          %{array_items: 257},
          %{unknown: 1},
          nil
        ] do
      invalid!(call(:canonical_bounds, [p, limits]))
    end

    roots = Enum.map(0..63, &%{"path" => "/r#{&1}", "mode" => "read"})
    large = %{empty_policy() | file_system_roots: roots}
    ok!(call(:canonical_bounds, [large, %{}]))

    invalid!(
      call(:canonical_bounds, [
        %{large | file_system_roots: roots ++ [%{"path" => "/overflow", "mode" => "read"}]},
        %{}
      ])
    )

    invalid!(call(:canonical_bounds, [large, %{array_items: 67}]))
    ok!(call(:canonical_bounds, [large, %{array_items: 68}]))
    c = context()
    invalid!(call(:bounds_statement_signing_input, [c.statement, %{decoded_segment_bytes: 20}]))
    invalid!(call(:session_arguments, [c.intent, %{jcs_bytes: 30}]))
  end

  test "real statements return exact non-authorizing facts and matching decoded fields" do
    c = context()
    facts = ok!(call(:check_bounds_statement, [c.statement_compact, c.statement_expected]))
    decoded = ok!(call(:decode_bounds_statement, [c.statement_compact, %{}]))
    assert facts.version == 1
    assert facts.verification == :signature_and_binding
    assert facts.trust == :not_evaluated
    assert decoded.verification == :not_evaluated
    assert facts.bounds_digest == c.intent.bounds_digest
    assert facts.statement_digest == :crypto.hash(:sha256, c.statement_compact)
    assert facts.nonce == c.statement.nonce

    assert Enum.sort(Map.keys(Map.from_struct(facts))) ==
             Enum.sort(
               ~w(version issuer_key_id issuer_key_fingerprint issuer audience build_identity nonce issued_at not_before expires_at decision_id sandbox_bounds bounds_digest statement_digest verification trust)a
             )

    for field <- [
          :issuer_key_id,
          :issuer,
          :audience,
          :build_identity,
          :nonce,
          :issued_at,
          :not_before,
          :expires_at,
          :decision_id,
          :sandbox_bounds,
          :bounds_digest
        ] do
      assert Map.fetch!(facts, field) == Map.fetch!(decoded, field)
    end

    for v <- [
          c.statement,
          c.statement_expected,
          c.intent,
          c.session_context,
          c.statement.sandbox_bounds,
          c.session_expected,
          c.proof,
          facts,
          decoded
        ] do
      assert inspect(v) == "#" <> inspect(v.__struct__) <> "<redacted>"
    end
  end

  for field <- [:issuer, :audience, :build_identity, :nonce, :decision_id] do
    test "statement expected #{field} equality is required" do
      c = context()
      ok!(call(:check_bounds_statement, [c.statement_compact, c.statement_expected]))

      invalid!(
        call(:check_bounds_statement, [
          c.statement_compact,
          Map.put(c.statement_expected, unquote(field), "other")
        ])
      )
    end
  end

  test "seen nonce membership distinguishes a different seen nonce from replay" do
    c = context()
    e = %{c.statement_expected | seen_nonces: ["already-seen"]}
    ok!(call(:check_bounds_statement, [c.statement_compact, e]))

    invalid!(
      call(:check_bounds_statement, [
        c.statement_compact,
        %{e | seen_nonces: ["already-seen", c.statement.nonce]}
      ])
    )

    for seen <- [["same", "same"], [""], [1], nil, ["a" | :bad]] do
      invalid!(call(:check_bounds_statement, [c.statement_compact, %{e | seen_nonces: seen}]))
    end

    invalid!(
      call(:check_bounds_statement, [
        c.statement_compact,
        %{e | seen_nonces: Enum.map(0..256, &"nonce#{&1}")}
      ])
    )
  end

  test "statement freshness and historical-key windows hold at every exact edge" do
    c = context()

    for skew <- [0, 5] do
      e = %{c.statement_expected | clock_skew: skew}

      for {field, good, bad} <- [
            {"iat", 1000 + skew, 1001 + skew},
            {"nbf", 1000 + skew, 1001 + skew},
            {"exp", 1001 - skew, 1000 - skew}
          ] do
        ok!(
          call(:check_bounds_statement, [
            rewrite(c.statement_compact, c.issuer_private, &Map.put(&1, field, good)),
            e
          ])
        )

        invalid!(
          call(:check_bounds_statement, [
            rewrite(c.statement_compact, c.issuer_private, &Map.put(&1, field, bad)),
            e
          ])
        )
      end
    end

    for {field, good, bad} <- [{:valid_from, 990, 991}, {:valid_before, 991, 990}] do
      key = c.statement_expected.trusted_issuer

      ok!(
        call(:check_bounds_statement, [
          c.statement_compact,
          %{c.statement_expected | trusted_issuer: Map.put(key, field, good)}
        ])
      )

      invalid!(
        call(:check_bounds_statement, [
          c.statement_compact,
          %{c.statement_expected | trusted_issuer: Map.put(key, field, bad)}
        ])
      )
    end

    for changes <- [%{"iat" => 1200}, %{"nbf" => 1200}, %{"iat" => "990"}, %{"exp" => "1200"}] do
      invalid!(
        call(:decode_bounds_statement, [
          rewrite(c.statement_compact, c.issuer_private, &Map.merge(&1, changes)),
          %{}
        ])
      )
    end
  end

  test "widened bounds require their new digest and expected policy derivation remains external" do
    c = context()

    changed = %{
      c.statement
      | sandbox_bounds: %{
          c.statement.sandbox_bounds
          | file_system_roots: [%{"path" => "/", "mode" => "write"}]
        }
    }

    broader = sign(:bounds_statement, changed, c.issuer_private)
    ok!(call(:check_bounds_statement, [broader, c.statement_expected]))

    invalid!(
      call(:check_bounds_statement, [
        rewrite(
          broader,
          c.issuer_private,
          &Map.put(&1, "bounds_digest", b64(c.intent.bounds_digest))
        ),
        c.statement_expected
      ])
    )
  end

  for artifact <- [:bounds_statement, :enforcement_acknowledgment] do
    test "#{artifact} wire structure closure canonical bytes and signature controls" do
      c = context()
      {compact, key, expected, kind} = artifact(c, unquote(artifact))
      checker = function(:check, unquote(artifact))
      decoder = function(:decode, unquote(artifact))
      producer = if unquote(artifact) == :bounds_statement, do: c.statement, else: c.ack
      input = ok!(call(function(:signing_input, unquote(artifact)), [producer, %{}]))
      assert input.kind == kind
      ok!(call(checker, [compact, expected]))
      {header, payload} = json(compact)

      for changed_header <- [Map.put(header, "alg", "ES256"), Map.put(header, "typ", "other")] do
        segment = b64(jcs(changed_header))

        forged = %{
          input
          | protected_segment: segment,
            message: segment <> "." <> input.payload_segment
        }

        signature = :crypto.sign(:eddsa, :none, forged.message, [key, :ed25519])
        invalid!(call(function(:assemble, unquote(artifact)), [forged, signature, %{}]))
      end

      for field <- Map.keys(header) do
        invalid!(call(decoder, [rewrite(compact, key, & &1, &Map.delete(&1, field)), %{}]))
      end

      for field <- Map.keys(payload) do
        invalid!(call(decoder, [rewrite(compact, key, &Map.delete(&1, field)), %{}]))
      end

      for value <- [0, 2, "1"] do
        invalid!(call(decoder, [rewrite(compact, key, &Map.put(&1, "v", value)), %{}]))
      end

      for {h, p} <- [
            {Map.put(header, "extra", true), payload},
            {header, Map.put(payload, "extra", true)}
          ] do
        invalid!(call(decoder, [raw_sign(jcs(h), jcs(p), key), %{}]))
      end

      for {h, p} <- [
            {" " <> jcs(header), jcs(payload)},
            {jcs(header), " " <> jcs(payload)},
            {String.replace_suffix(jcs(header), "}", ",\"typ\":\"duplicate\"}"), jcs(payload)},
            {jcs(header), String.replace_suffix(jcs(payload), "}", ",\"v\":1}")}
          ] do
        invalid!(call(decoder, [raw_sign(h, p, key), %{}]))
      end

      signature = :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])
      assert ok!(call(function(:assemble, unquote(artifact)), [input, signature])) == compact
      <<first, rest::binary>> = signature

      invalid!(
        call(checker, [
          input.message <> "." <> b64(<<Bitwise.bxor(first, 1), rest::binary>>),
          expected
        ])
      )

      for bad <- [<<0::512>>, <<0::504>>, signature <> <<0>>, <<255::512>>] do
        invalid!(call(function(:assemble, unquote(artifact)), [input, bad, %{}]))
      end

      for bad <- [
            %{input | kind: :proof},
            %{input | message: input.message <> "x"},
            Map.put(input, :extra, true)
          ] do
        invalid!(call(function(:assemble, unquote(artifact)), [bad, signature, %{}]))
      end

      invalid!(call(decoder, [compact <> "=", %{}]))
      invalid!(call(checker, [nil, expected]))

      for field <- Map.keys(Map.from_struct(expected)) do
        invalid!(call(checker, [compact, Map.delete(expected, field)]))
      end

      invalid!(call(checker, [compact, Map.put(expected, :extra, true)]))

      for field <- Map.keys(Map.from_struct(producer)) do
        invalid!(
          call(function(:signing_input, unquote(artifact)), [Map.delete(producer, field), %{}])
        )
      end

      invalid!(
        call(function(:signing_input, unquote(artifact)), [
          Map.put(producer, :suite, :ed25519),
          %{}
        ])
      )
    end
  end

  test "both artifacts refuse real P-256 signatures and their reserved ES256 identities" do
    c = context()
    {_, private} = :crypto.generate_key(:ecdh, :secp256r1)

    for name <- [:bounds_statement, :enforcement_acknowledgment] do
      {compact, key, expected, _} = artifact(c, name)
      {header, payload} = json(compact)
      message = b64(jcs(%{header | "alg" => "ES256"})) <> "." <> b64(jcs(payload))
      der = :crypto.sign(:ecdsa, :sha256, message, [private, :secp256r1])
      {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)
      token = message <> "." <> b64(<<r::unsigned-big-256, s::unsigned-big-256>>)
      invalid!(call(function(:check, name), [token, expected]))
      invalid!(call(function(:decode, name), [token, %{}]))

      reserved =
        rewrite(compact, key, & &1, &Map.update!(&1, "typ", fn typ -> typ <> "-es256" end))

      invalid!(call(function(:check, name), [reserved, expected]))
    end
  end

  test "integral JSON lexemes and strict signature encodings remain enforced" do
    c = context()

    rows =
      File.read!("priv/conformance/strict-ed25519/cases/primitive/verify-strict.json")
      |> :json.decode()
      |> Map.fetch!("cases")

    signatures =
      Enum.filter(rows, fn row ->
        signature = row["construction"]["signature"]

        signature in [
          "zero",
          "key-holder-identity-r",
          "key-holder-order8-r",
          "identity-r-s-l",
          "s-2^256-1"
        ] or
          String.starts_with?(signature, [
            "noncanonical-r",
            "key-holder-noncanonical-r",
            "key-holder-small-r",
            "s-plus-"
          ])
      end)

    assert length(signatures) == 52

    for name <- [:bounds_statement, :enforcement_acknowledgment] do
      {compact, key, expected, _} = artifact(c, name)
      {h, p} = json(compact)
      payload = jcs(p) |> String.replace("\"v\":1", "\"v\":1.0")
      invalid!(call(function(:decode, name), [raw_sign(jcs(h), payload, key), %{}]))
      producer = if name == :bounds_statement, do: c.statement, else: c.ack
      input = ok!(call(function(:signing_input, name), [producer, %{}]))

      for row <- signatures do
        signature = Base.url_decode64!(row["input"]["signature"], padding: false)
        invalid!(call(function(:assemble, name), [input, signature, %{}]))
        invalid!(call(function(:check, name), [input.message <> "." <> b64(signature), expected]))
      end
    end
  end

  test "noncanonical policy order on a validly signed wire object is refused" do
    c = context()

    for field <- ["file_system_roots", "network_destinations"] do
      token =
        rewrite(
          c.statement_compact,
          c.issuer_private,
          &update_in(&1, ["bounds", field], fn rows -> Enum.reverse(rows) end)
        )

      invalid!(call(:check_bounds_statement, [token, c.statement_expected]))
    end
  end

  test "session construction carries both raw digest identities and generic major two accepts its reconstructed request" do
    c = context()
    args = ok!(call(:session_arguments, [c.intent, %{}]))

    assert ok!(Jcs.encode(args, %{})) ==
             jcs(%{
               "working_directory" => c.intent.working_directory,
               "roots" => Enum.sort_by(c.intent.roots, & &1["path"]),
               "tool_servers" => Enum.sort_by(c.intent.tool_servers, & &1["name"]),
               "bounds_digest" => b64(c.intent.bounds_digest),
               "statement_digest" => b64(c.intent.statement_digest)
             })

    {:object, _} = args
    facts = ok!(call(:check_session_proof, [c.credentials, c.session_expected]))
    assert facts.authorization == :not_evaluated
    assert facts.operation == @operation
    ok!(V2.check_envelope(c.credentials, ordinary_expected(c, args)))
    assert ok!(call(:session_proof_signing_input, [c.proof, %{}])).kind == :proof
  end

  test "genuine ordinary proofs omitting either digest stay generic but fail the session wrapper" do
    c = context()
    {:object, members} = ok!(call(:session_arguments, [c.intent, %{}]))

    for field <- ["bounds_digest", "statement_digest"] do
      args = {:object, List.keydelete(members, field, 0)}

      proof = %Proof{
        holder_public_key: c.holder_public,
        proof_id: c.proof.proof_id,
        method: "POST",
        target_uri: c.proof.target_uri,
        issued_at: c.proof.issued_at,
        nonce: c.proof.nonce,
        invocation_id: c.proof.invocation_id,
        operation: @operation,
        grant_compact: c.credentials.grant,
        cast_arguments: args
      }

      input = ok!(V2.proof_signing_input(proof, %{}))

      compact =
        ok!(
          V2.assemble_compact(
            input,
            :crypto.sign(:eddsa, :none, input.message, [c.holder_private, :ed25519])
          )
        )

      credentials = %{c.credentials | proof: compact}
      ok!(V2.check_envelope(credentials, ordinary_expected(c, args)))
      invalid!(call(:check_session_proof, [credentials, c.session_expected]))
    end
  end

  test "session intent refuses zero wrong width omitted extra and noncanonical context members" do
    c = context()

    for malformed <- [nil, %{}, Map.from_struct(c.proof)] do
      invalid!(call(:session_proof_signing_input, [malformed, %{}]))
      invalid!(call(:check_session_proof, [c.credentials, malformed]))
    end

    invalid!(call(:session_proof_signing_input, [c.proof, %{nonce_bytes: 0}]))

    for field <- [:bounds_digest, :statement_digest], digest <- [@zero, <<1>>, <<1::264>>, nil] do
      intent = Map.put(c.intent, field, digest)
      invalid!(call(:session_arguments, [intent, %{}]))
      invalid!(call(:session_proof_signing_input, [%{c.proof | intent: intent}, %{}]))

      invalid!(
        call(:check_session_proof, [c.credentials, %{c.session_expected | intent: intent}])
      )
    end

    for intent <- [
          Map.put(c.intent, :extra, true),
          Map.delete(c.intent, :roots),
          %{c.intent | roots: []}
        ] do
      invalid!(call(:session_arguments, [intent, %{}]))
    end
  end

  test "session wrapper binds changed directory roots servers statement target invocation and nonce" do
    c = context()

    for field <- [:bounds_digest, :statement_digest] do
      intent = Map.put(c.intent, field, <<1::256>>)
      signed = sign_session(%{c.proof | intent: intent}, c.holder_private)
      credentials = %{c.credentials | proof: signed}
      arguments = ok!(call(:session_arguments, [intent, %{}]))
      ok!(V2.check_envelope(credentials, ordinary_expected(c, arguments)))

      invalid!(call(:check_session_proof, [credentials, %{c.session_expected | intent: intent}]))
    end

    for intent <- [
          %{c.intent | working_directory: "/work/other"},
          %{c.intent | roots: [%{"path" => "/work", "mode" => "read"}]},
          %{c.intent | tool_servers: []},
          %{c.intent | bounds_digest: <<1::256>>},
          %{c.intent | statement_digest: <<1::256>>}
        ] do
      invalid!(
        call(:check_session_proof, [c.credentials, %{c.session_expected | intent: intent}])
      )
    end

    for {field, v} <- [
          {:target_uri, "https://other.example.test/acp"},
          {:invocation_id, "123e4567-e89b-42d3-a456-426614174001"},
          {:issuer, "urn:other"},
          {:audience, "urn:other"},
          {:proof_max_age, 0}
        ] do
      invalid!(call(:check_session_proof, [c.credentials, Map.put(c.session_expected, field, v)]))
    end

    invalid!(call(:session_proof_signing_input, [%{c.proof | nonce: nil}, %{}]))
    wrong_nonce = sign_session(%{c.proof | nonce: "other"}, c.holder_private)

    invalid!(
      call(:check_session_proof, [%{c.credentials | proof: wrong_nonce}, c.session_expected])
    )

    fresh = sign(:bounds_statement, %{c.statement | nonce: "fresh"}, c.issuer_private)

    invalid!(
      call(:check_session_proof, [
        c.credentials,
        %{
          c.session_expected
          | bounds_statement: fresh,
            statement_context: %{c.statement_expected | nonce: "fresh"}
        }
      ])
    )

    invalid!(
      call(:check_session_proof, [
        c.credentials,
        Map.put(
          c.session_expected,
          :expected_request,
          ordinary_expected(c, ok!(call(:session_arguments, [c.intent, %{}])))
        )
      ])
    )

    bad_proof = rewrite(c.credentials.proof, c.holder_private, &Map.put(&1, "nonce", "other"))

    invalid!(
      call(:check_session_proof, [%{c.credentials | proof: bad_proof}, c.session_expected])
    )
  end

  test "grant selector exclusions and major mismatches are retained" do
    c = context()

    grant = %{
      c.grant
      | operations: [
          %Operation{
            name: @operation,
            selectors: [{:equals, ["working_directory"], {:string, "/other"}}]
          }
        ]
    }

    compact = sign_grant(grant, c.issuer_private)
    proof = %{c.proof | grant_compact: compact}
    signed = sign_session(proof, c.holder_private)

    invalid!(
      call(:check_session_proof, [%Credentials{grant: compact, proof: signed}, c.session_expected])
    )

    {ec_public, ec_private} = :crypto.generate_key(:ecdh, :secp256r1)
    {ec_holder, _} = :crypto.generate_key(:ecdh, :secp256r1)
    ec_thumb = ok!(EcJwk.public_key_thumbprint_raw(ec_holder, %{}))

    for {module, public, private, thumb} <- [
          {BoundedAuthorityProtocol.V1, c.statement_expected.trusted_issuer.public_key,
           c.issuer_private, c.grant.holder_thumbprint},
          {BoundedAuthorityProtocol.V3, ec_public, ec_private, ec_thumb}
        ] do
      operation = struct!(Module.concat(module, :Operation), name: @operation, selectors: [:all])

      grant =
        struct!(
          Module.concat(module, :Grant),
          Map.merge(Map.from_struct(c.grant), %{operations: [operation], holder_thumbprint: thumb})
        )

      input = ok!(module.grant_signing_input(grant, %{}))

      signature =
        if module == BoundedAuthorityProtocol.V3,
          do: sign_es256(input.message, private),
          else: :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])

      compact = ok!(module.assemble_compact(input, signature))

      expected = %BoundedAuthorityProtocol.V1.ExpectedGrant{
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        evaluation_time: 1000,
        clock_skew: 0,
        bounds: %{}
      }

      trusted = %TrustedIssuer{key_id: grant.key_id, public_key: public}
      ok!(module.verify_grant(compact, trusted, expected))
      invalid!(call(:session_proof_signing_input, [%{c.proof | grant_compact: compact}, %{}]))

      proof =
        rewrite(
          c.credentials.proof,
          c.holder_private,
          &Map.put(&1, "ath", b64(:crypto.hash(:sha256, compact)))
        )

      invalid!(
        call(:check_session_proof, [
          %Credentials{grant: compact, proof: proof},
          %{c.session_expected | trusted_issuer: trusted}
        ])
      )
    end
  end

  test "host acknowledgment binds exact statement invocation session and canonical complete coverage" do
    c = context()

    invalid!(
      call(:enforcement_acknowledgment_signing_input, [
        %{c.ack | mechanisms: [%{"member" => nil, "mechanism" => "deny-all"}]},
        %{}
      ])
    )

    facts = ok!(call(:check_enforcement_acknowledgment, [c.ack_compact, c.ack_expected]))
    decoded = ok!(call(:decode_enforcement_acknowledgment, [c.ack_compact, %{}]))
    assert facts.trust == :not_evaluated
    assert facts.verification == :signature_and_binding
    assert facts.mechanisms == c.ack.mechanisms
    assert decoded.verification == :not_evaluated

    assert Enum.sort(Map.keys(Map.from_struct(facts))) ==
             Enum.sort(
               ~w(version host_key_id host_key_fingerprint bounds_digest statement_digest invocation_id session_id issued_at mechanisms verification trust)a
             )

    for v <- [c.ack, c.ack_expected, facts, decoded],
        do: assert(inspect(v) == "#" <> inspect(v.__struct__) <> "<redacted>")

    for {field, value} <- [
          {"bounds_digest", b64(<<1::256>>)},
          {"statement_digest", b64(<<1::256>>)},
          {"ba_inv", "123e4567-e89b-42d3-a456-426614174001"},
          {"session_id", "session:other"}
        ] do
      token = rewrite(c.ack_compact, c.host_private, &Map.put(&1, field, value))
      invalid!(call(:check_enforcement_acknowledgment, [token, c.ack_expected]))
    end

    for field <- [:bounds_digest, :statement_digest], digest <- [@zero, <<1>>, <<1::264>>] do
      invalid!(
        call(:enforcement_acknowledgment_signing_input, [Map.put(c.ack, field, digest), %{}])
      )
    end

    for field <- [:invocation_id, :session_id] do
      invalid!(
        call(:check_enforcement_acknowledgment, [
          c.ack_compact,
          Map.put(c.ack_expected, field, "other")
        ])
      )
    end
  end

  test "every coverage leaf and category is required even for empty policies" do
    c = context()

    for entry <- c.ack.mechanisms do
      token =
        rewrite(
          c.ack_compact,
          c.host_private,
          &Map.put(&1, "mechanisms", List.delete(c.ack.mechanisms, entry))
        )

      invalid!(call(:check_enforcement_acknowledgment, [token, c.ack_expected]))
    end

    for mechanisms <- [
          [%{"member" => nil, "mechanism" => "deny-all"}],
          c.ack.mechanisms ++ [hd(c.ack.mechanisms)],
          c.ack.mechanisms ++ [%{"member" => "/extra", "mechanism" => "deny-all"}],
          Enum.reverse(c.ack.mechanisms)
        ] do
      invalid!(
        call(:decode_enforcement_acknowledgment, [
          rewrite(c.ack_compact, c.host_private, &Map.put(&1, "mechanisms", mechanisms)),
          %{}
        ])
      )
    end

    for mechanism <- ["none", "best-effort", "unknown", "deny-all", "network-mediation"] do
      entries =
        Enum.map(c.ack.mechanisms, fn entry ->
          if entry["member"] == "/file_system_roots/0",
            do: %{entry | "mechanism" => mechanism},
            else: entry
        end)

      invalid!(
        call(:check_enforcement_acknowledgment, [
          rewrite(c.ack_compact, c.host_private, &Map.put(&1, "mechanisms", entries)),
          c.ack_expected
        ])
      )
    end

    restricted = %{empty_policy() | file_system_roots: [%{"path" => "/work", "mode" => "read"}]}

    d =
      context(
        restricted,
        value(:SessionContext,
          working_directory: "/work",
          roots: restricted.file_system_roots,
          tool_servers: [],
          bounds: %{}
        )
      )

    ok!(call(:check_enforcement_acknowledgment, [d.ack_compact, d.ack_expected]))

    for category <- ["/command_patterns", "/network_destinations", "/publication"] do
      assert Enum.find(d.ack.mechanisms, &(&1["member"] == category))["mechanism"] == "deny-all"
      entries = Enum.reject(d.ack.mechanisms, &(&1["member"] == category))

      invalid!(
        call(:check_enforcement_acknowledgment, [
          rewrite(d.ack_compact, d.host_private, &Map.put(&1, "mechanisms", entries)),
          d.ack_expected
        ])
      )
    end
  end

  test "coverage indices are ordered by bytes including indices ten and above" do
    roots = Enum.map(0..11, &%{"path" => "/r#{&1}", "mode" => "read"})
    p = %{empty_policy() | file_system_roots: roots}

    c =
      context(
        p,
        value(:SessionContext,
          working_directory: "/r0",
          roots: [%{"path" => "/r0", "mode" => "read"}],
          tool_servers: [],
          bounds: %{}
        )
      )

    ok!(call(:check_enforcement_acknowledgment, [c.ack_compact, c.ack_expected]))
    names = Enum.map(c.ack.mechanisms, & &1["member"])

    assert Enum.find_index(names, &(&1 == "/file_system_roots/10")) <
             Enum.find_index(names, &(&1 == "/file_system_roots/2"))
  end

  test "acknowledgment iat is contained in the host window without an invented freshness window" do
    c = context()

    for {field, good, bad} <- [{:valid_from, 995, 996}, {:valid_before, 996, 995}] do
      key = c.ack_expected.trusted_host

      ok!(
        call(:check_enforcement_acknowledgment, [
          c.ack_compact,
          %{c.ack_expected | trusted_host: Map.put(key, field, good)}
        ])
      )

      invalid!(
        call(:check_enforcement_acknowledgment, [
          c.ack_compact,
          %{c.ack_expected | trusted_host: Map.put(key, field, bad)}
        ])
      )
    end

    future = sign(:enforcement_acknowledgment, %{c.ack | issued_at: 5000}, c.host_private)
    ok!(call(:check_enforcement_acknowledgment, [future, c.ack_expected]))
  end

  test "fresh statements with identical bounds cannot reuse an old acknowledgment" do
    c = context()

    for {field, changed} <- [{:nonce, "new-challenge"}, {:build_identity, "blueprint:new-build"}] do
      statement = Map.put(c.statement, field, changed)
      compact = sign(:bounds_statement, statement, c.issuer_private)
      expected = Map.put(c.statement_expected, field, changed)
      ok!(call(:check_bounds_statement, [compact, expected]))

      invalid!(
        call(:check_enforcement_acknowledgment, [
          c.ack_compact,
          %{c.ack_expected | bounds_statement: compact, statement_context: expected}
        ])
      )
    end

    invalid!(
      call(:check_enforcement_acknowledgment, [
        c.ack_compact,
        %{
          c.ack_expected
          | bounds_statement:
              ok!(call(:check_bounds_statement, [c.statement_compact, c.statement_expected]))
        }
      ])
    )

    invalid!(
      call(:check_enforcement_acknowledgment, [
        c.ack_compact,
        %{c.ack_expected | session_context: %{c.session_context | working_directory: "/outside"}}
      ])
    )
  end

  test "trusted key substitution shape and strict key acceptance are enforced on both artifacts" do
    c = context()
    {other, _} = :crypto.generate_key(:eddsa, :ed25519)

    keys =
      File.read!(
        "priv/conformance/strict-ed25519/cases/key-acceptance/acceptable-public-key.json"
      )
      |> :json.decode()
      |> Map.fetch!("cases")

    refused = Enum.filter(keys, &(&1["expected"]["verdict"] == "invalid"))
    assert length(refused) == 52

    for {name, field} <- [
          {:bounds_statement, :trusted_issuer},
          {:enforcement_acknowledgment, :trusted_host}
        ] do
      {compact, _, expected, _} = artifact(c, name)
      key = Map.fetch!(expected, field)

      for bad <- [
            %{key | public_key: other},
            %{key | key_id: "other"},
            %{key | valid_from: 10, valid_before: 5},
            Map.put(key, :extra, true),
            Map.from_struct(key)
          ] do
        invalid!(call(function(:check, name), [compact, Map.put(expected, field, bad)]))
      end

      for row <- refused do
        invalid_key = Base.url_decode64!(row["input"]["public_key"], padding: false)

        invalid!(
          call(function(:check, name), [
            compact,
            Map.put(expected, field, %{key | public_key: invalid_key})
          ])
        )
      end
    end
  end

  test "statement and acknowledgment types are mutually exclusive and reject existing profile types" do
    c = context()

    for name <- [:bounds_statement, :enforcement_acknowledgment] do
      {compact, key, expected, _} = artifact(c, name)
      {header, _} = json(compact)

      for typ <- [
            "ba+session-bounds",
            "ba+enforcement-acknowledgment",
            "ba+signed-response",
            "ba+budget-window",
            "dpop+jwt",
            "ba+permission-answer-proof",
            "ba+artifact-proof"
          ],
          typ != header["typ"] do
        changed = rewrite(compact, key, & &1, &Map.put(&1, "typ", typ))
        invalid!(call(function(:decode, name), [changed, %{}]))
        invalid!(call(function(:check, name), [changed, expected]))
      end

      for {module, decoder} <- [
            {BoundedAuthorityProtocol.SignedResponse.V1, :decode_response},
            {BoundedAuthorityProtocol.BudgetWindow.V1, :decode_attestation},
            {V2, :decode_proof},
            {BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, :decode_proof},
            {BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, :decode_proof}
          ] do
        invalid!(apply(module, decoder, [compact, %{}]))
      end
    end
  end

  test "existing profile controls remain accepted and re-signed types cannot cross the boundary" do
    c = context()

    response = %BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse{
      responder_key_id: "issuer-session",
      iss: "urn:example:issuer",
      aud: "urn:example:host",
      iat: 1000,
      status: 200,
      request_digest: c.intent.bounds_digest,
      content: "response bytes",
      context_digest: c.intent.statement_digest,
      provenance: []
    }

    budget = %BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow{
      attestor_key_id: "issuer-session",
      jti: "urn:example:budget",
      iss: "urn:example:issuer",
      aud: "urn:example:host",
      budget: "budget",
      grant_digest: :crypto.hash(:sha256, c.credentials.grant),
      unit: "count",
      allot: 10,
      seq: 1,
      window_start: 900,
      window_end: 1200,
      iat: 900,
      nbf: 900,
      exp: 1200
    }

    permission = %BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof{
      holder_public_key: c.holder_public,
      grant_compact: c.credentials.grant,
      proof_id: "urn:example:answer",
      invocation_id: @invocation,
      issued_at: 1000,
      nonce: nil,
      request: %BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request{
        operation: "read",
        cast_arguments: {:object, []},
        session_id: "session:existing"
      },
      selected_option: "allow"
    }

    artifact = %BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof{
      holder_public_key: c.holder_public,
      grant_compact: c.credentials.grant,
      proof_id: "urn:example:artifact",
      invocation_id: @invocation,
      issued_at: 1000,
      nonce: nil,
      operation: "read",
      cast_arguments: {:object, []},
      artifact_digest: c.intent.bounds_digest,
      artifact_format: "example-format"
    }

    profiles = [
      {BoundedAuthorityProtocol.SignedResponse.V1, :response_signing_input, :assemble_compact,
       :decode_response, response, c.issuer_private},
      {BoundedAuthorityProtocol.BudgetWindow.V1, :attestation_signing_input, :assemble_compact,
       :decode_attestation, budget, c.issuer_private},
      {BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, :proof_signing_input,
       :assemble_compact, :decode_proof, permission, c.holder_private},
      {BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, :proof_signing_input,
       :assemble_compact, :decode_proof, artifact, c.holder_private}
    ]

    controls =
      Enum.map(profiles, fn {module, producer, assembler, decoder, value, key} ->
        input = ok!(apply(module, producer, [value, %{}]))
        signature = :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])
        compact = ok!(apply(module, assembler, [input, signature, %{}]))
        ok!(apply(module, decoder, [compact, %{}]))
        {module, decoder, compact, key}
      end)

    controls = [{V2, :decode_proof, c.credentials.proof, c.holder_private} | controls]

    for {module, decoder, compact, key} <- controls do
      ok!(apply(module, decoder, [compact, %{}]))

      for {name, typ} <- [
            {:bounds_statement, "ba+session-bounds"},
            {:enforcement_acknowledgment, "ba+enforcement-acknowledgment"}
          ] do
        changed = rewrite(compact, key, & &1, &Map.put(&1, "typ", typ))
        invalid!(apply(module, decoder, [changed, %{}]))
        invalid!(call(function(:decode, name), [compact, %{}]))
        invalid!(call(function(:decode, name), [changed, %{}]))
      end
    end
  end

  defp policy do
    value(:SandboxBounds,
      file_system_roots: [
        %{"path" => "/work", "mode" => "write"},
        %{"path" => "/opt", "mode" => "read"}
      ],
      command_patterns: [
        %{"executable" => "/opt/bin/tool", "arguments" => ["--serve", %{"rest" => true}]}
      ],
      network_destinations: ["https://api.example.test/mcp", "https://api.example.test/events"],
      publication: %{"broker" => "https://broker.example.test/publish"}
    )
  end

  defp empty_policy,
    do:
      value(:SandboxBounds,
        file_system_roots: [],
        command_patterns: [],
        network_destinations: [],
        publication: nil
      )

  defp session_context,
    do:
      value(:SessionContext,
        working_directory: "/work/project",
        roots: [
          %{"path" => "/work/project", "mode" => "write"},
          %{"path" => "/opt", "mode" => "read"}
        ],
        tool_servers: [
          %{
            "type" => "http",
            "name" => "api",
            "url" => "https://api.example.test/mcp",
            "headers" => []
          },
          %{
            "name" => "helper",
            "command" => "/opt/bin/tool",
            "args" => ["--serve", "extra"],
            "env" => []
          }
        ],
        bounds: %{}
      )

  defp context(policy \\ nil, session \\ nil) do
    policy = policy || policy()
    session = session || session_context()
    {issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
    {holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
    {host_public, host_private} = :crypto.generate_key(:eddsa, :ed25519)

    statement =
      value(:BoundsStatement,
        issuer_key_id: "issuer-session",
        issuer: "urn:example:issuer",
        audience: "urn:example:host",
        build_identity: "blueprint:opaque-build",
        nonce: "fresh-challenge",
        issued_at: 990,
        not_before: 980,
        expires_at: 1200,
        decision_id: "urn:example:decision",
        sandbox_bounds: policy
      )

    statement_compact = sign(:bounds_statement, statement, issuer_private)

    historical = %HistoricalPublicKey{
      key_id: statement.issuer_key_id,
      public_key: issuer_public,
      valid_from: 0,
      valid_before: :unbounded
    }

    statement_expected =
      value(:ExpectedBoundsStatement,
        trusted_issuer: historical,
        issuer: statement.issuer,
        audience: statement.audience,
        build_identity: statement.build_identity,
        nonce: statement.nonce,
        decision_id: statement.decision_id,
        evaluation_time: 1000,
        clock_skew: 0,
        seen_nonces: [],
        bounds: %{}
      )

    intent =
      value(:SessionIntent,
        working_directory: session.working_directory,
        roots: session.roots,
        tool_servers: session.tool_servers,
        bounds_digest: ok!(call(:bounds_digest, [policy, %{}])),
        statement_digest: :crypto.hash(:sha256, statement_compact)
      )

    grant = %Grant{
      key_id: "issuer-session",
      issuer: statement.issuer,
      grant_id: "urn:example:session-grant",
      audiences: [statement.audience],
      issued_at: 0,
      not_before: 0,
      expires_at: 2000,
      holder_thumbprint: ok!(Jwk.public_key_thumbprint_raw(holder_public, %{})),
      operations: [%Operation{name: @operation, selectors: [:all]}]
    }

    grant_compact = sign_grant(grant, issuer_private)

    proof =
      value(:SessionProof,
        holder_public_key: holder_public,
        grant_compact: grant_compact,
        proof_id: "urn:example:session-proof",
        invocation_id: @invocation,
        issued_at: 1000,
        nonce: statement.nonce,
        target_uri: "https://agent.example.test/acp",
        intent: intent
      )

    credentials = %Credentials{grant: grant_compact, proof: sign_session(proof, holder_private)}

    session_expected =
      value(:ExpectedSession,
        trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        target_uri: proof.target_uri,
        invocation_id: proof.invocation_id,
        proof_max_age: 300,
        intent: intent,
        bounds_statement: statement_compact,
        statement_context: statement_expected
      )

    ack =
      value(:EnforcementAcknowledgment,
        host_key_id: "host-session",
        bounds_digest: intent.bounds_digest,
        statement_digest: intent.statement_digest,
        invocation_id: @invocation,
        session_id: "session:created",
        issued_at: 995,
        mechanisms: coverage(policy)
      )

    ack_compact = sign(:enforcement_acknowledgment, ack, host_private)

    ack_expected =
      value(:ExpectedAcknowledgment,
        trusted_host: %HistoricalPublicKey{
          key_id: ack.host_key_id,
          public_key: host_public,
          valid_from: 0,
          valid_before: :unbounded
        },
        invocation_id: @invocation,
        session_id: ack.session_id,
        bounds_statement: statement_compact,
        statement_context: statement_expected,
        session_context: session
      )

    %{
      statement: statement,
      statement_compact: statement_compact,
      statement_expected: statement_expected,
      intent: intent,
      session_context: session,
      grant: grant,
      proof: proof,
      credentials: credentials,
      session_expected: session_expected,
      ack: ack,
      ack_compact: ack_compact,
      ack_expected: ack_expected,
      issuer_private: issuer_private,
      holder_private: holder_private,
      holder_public: holder_public,
      host_private: host_private
    }
  end

  defp coverage(p) do
    categories = [
      {"file_system_roots", p.file_system_roots, "filesystem-mediation"},
      {"command_patterns", p.command_patterns, "process-mediation"},
      {"network_destinations", p.network_destinations, "network-mediation"}
    ]

    base =
      Enum.flat_map(categories, fn {name, rows, mechanism} ->
        [
          %{
            "member" => "/" <> name,
            "mechanism" => if(rows == [], do: "deny-all", else: mechanism)
          }
        ] ++
          Enum.with_index(rows, fn _, i ->
            %{"member" => "/#{name}/#{i}", "mechanism" => mechanism}
          end)
      end)

    publication =
      if p.publication == nil,
        do: [%{"member" => "/publication", "mechanism" => "deny-all"}],
        else: [
          %{"member" => "/publication", "mechanism" => "publication-broker"},
          %{"member" => "/publication/broker", "mechanism" => "publication-broker"}
        ]

    Enum.sort_by(base ++ publication, & &1["member"])
  end

  defp ordinary_expected(c, args),
    do: %ExpectedRequest{
      trusted_issuer: c.session_expected.trusted_issuer,
      issuer: c.session_expected.issuer,
      audience: c.session_expected.audience,
      method: "POST",
      target_uri: c.proof.target_uri,
      invocation_id: @invocation,
      operation: @operation,
      cast_arguments: args,
      evaluation_time: 1000,
      clock_skew: 0,
      proof_max_age: 300,
      nonce: {:required, c.statement.nonce},
      bounds: %{}
    }

  defp sign_es256(message, private) do
    der = :crypto.sign(:ecdsa, :sha256, message, [private, :secp256r1])
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    s = min(s, order - s)
    <<r::unsigned-big-256, s::unsigned-big-256>>
  end

  defp sign_grant(grant, key) do
    input = ok!(V2.grant_signing_input(grant, %{}))
    ok!(V2.assemble_compact(input, :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])))
  end

  defp sign_session(proof, key) do
    input = ok!(call(:session_proof_signing_input, [proof, %{}]))
    ok!(V2.assemble_compact(input, :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])))
  end

  defp sign(name, producer, key) do
    input = ok!(call(function(:signing_input, name), [producer, %{}]))

    ok!(
      call(function(:assemble, name), [
        input,
        :crypto.sign(:eddsa, :none, input.message, [key, :ed25519]),
        %{}
      ])
    )
  end

  defp artifact(c, :bounds_statement),
    do: {c.statement_compact, c.issuer_private, c.statement_expected, :session_bounds}

  defp artifact(c, :enforcement_acknowledgment),
    do: {c.ack_compact, c.host_private, c.ack_expected, :enforcement_acknowledgment}

  defp function(:signing_input, name), do: String.to_existing_atom("#{name}_signing_input")
  defp function(prefix, name), do: String.to_existing_atom("#{prefix}_#{name}")

  defp rewrite(compact, key, payload_fn, header_fn \\ fn h -> h end) do
    {h, p} = json(compact)
    raw_sign(jcs(header_fn.(h)), jcs(payload_fn.(p)), key)
  end

  defp json(compact) do
    [h, p, _] = String.split(compact, ".")

    {:json.decode(Base.url_decode64!(h, padding: false)),
     :json.decode(Base.url_decode64!(p, padding: false))}
  end

  defp raw_sign(h, p, key) do
    message = b64(h) <> "." <> b64(p)
    message <> "." <> b64(:crypto.sign(:eddsa, :none, message, [key, :ed25519]))
  end

  defp jcs(v), do: ok!(Jcs.encode(typed(v), %{}))
  defp typed(v), do: ok!(Json.decode(IO.iodata_to_binary(:json.encode(v)), Bounds.maximum()))
  defp maybe_reverse(v, true), do: Enum.reverse(v)
  defp maybe_reverse(v, false), do: v
  defp b64(v), do: Base.url_encode64(v, padding: false)
  defp value(name, fields), do: struct!(Module.concat(SB, name), fields)
  defp call(name, args), do: apply(SB, name, args)
  defp ok!({:ok, value}), do: value
  defp ok!(_), do: flunk("expected valid result")
  defp invalid!(value), do: assert(value == {:error, :invalid}, "expected value-free refusal")
end
