defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCallTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
  alias BoundedAuthorityProtocol.V1.{Credentials, Json}

  @format "io.bounded-authority/mcp-tool-call"
  @carrier "io.bounded-authority/capability-authorization"
  @revision "io.modelcontextprotocol/protocolVersion"
  @capabilities "io.modelcontextprotocol/clientCapabilities"
  @invalid {:error, :invalid}

  test "canonical bytes own both dispatch and argument numeric tags" do
    for literal <- ["3", "3.0", "3e0"] do
      assert {:ok, prepared} =
               prepare(
                 frame(%{"arguments" => %{"x" => 0}})
                 |> String.replace("\"x\":0", "\"x\":" <> literal)
               )

      assert prepared.artifact == ~s({"arguments":{"x":3},"name":"query"})
      assert prepared.cast_arguments == {:object, [{"x", {:integer, 3}}]}
      assert {:ok, prepared.dispatch_parameters} == Json.decode(prepared.artifact, %{})
      assert {:ok, prepared.artifact_digest} == Artifact.artifact_digest(prepared.artifact, %{})
      assert prepared.credentials == %Credentials{grant: "g.g.g", proof: "p.p.p"}
      assert prepared.verification == :not_evaluated
      assert prepared.artifact_format == @format
      assert prepared.operation == "query"
    end

    assert {:ok, fractional} = prepare(frame(%{"arguments" => %{"x" => 3.5}}))
    assert fractional.cast_arguments == {:object, [{"x", {:float, 3.5}}]}
    assert {:ok, absent} = prepare(frame())
    assert absent.cast_arguments == {:object, []}
    assert absent.artifact == ~s({"name":"query"})
  end

  property "metadata changes preserve bytes while effect inputs change bytes" do
    check all(
            value <- integer(-1000..1000),
            level <- member_of(~w(debug info notice warning error critical alert emergency))
          ) do
      raw = frame(%{"arguments" => %{"n" => value, "_meta" => %{"signed" => true}}})
      assert {:ok, original} = prepare(raw)

      assert {:ok, transit} =
               prepare(
                 frame(%{"arguments" => %{"n" => value, "_meta" => %{"signed" => true}}}, %{
                   "progressToken" => value,
                   "io.modelcontextprotocol/logLevel" => level,
                   "com.example/trace" => %{"n" => value}
                 }),
                 context(["com.example/trace"])
               )

      assert transit.artifact == original.artifact
      assert transit.artifact_digest == original.artifact_digest
      assert original.cast_arguments |> elem(1) |> List.keyfind("_meta", 0)
      refute original.artifact =~ "com.example/trace"
      assert {:ok, changed} = prepare(frame(%{"arguments" => %{"n" => value + 1}}))
      refute changed.artifact_digest == original.artifact_digest
    end
  end

  test "input responses and request state are covered and identical resend is deterministic" do
    assert {:ok, baseline} = prepare(frame())

    for extra <- [
          %{"requestState" => "server state"},
          %{
            "inputResponses" => %{
              "round" => %{"action" => "accept", "content" => %{"answer" => "yes"}}
            }
          }
        ] do
      raw = frame(extra)
      assert {:ok, changed} = prepare(raw)
      assert {:ok, ^changed} = prepare(raw)
      refute changed.artifact_digest == baseline.artifact_digest
      assert changed.cast_arguments == {:object, []}
    end
  end

  test "closed frame, carrier, metadata, context and parameter shapes refuse" do
    good = :json.decode(frame())

    for bad <- [
          Map.delete(good, "id"),
          Map.put(good, "id", 1.0),
          Map.put(good, "id", :null),
          Map.put(good, "id", true),
          Map.put(good, "extra", true),
          Map.put(good, "method", "other"),
          Map.put(good, "jsonrpc", "1.0"),
          [good],
          Map.put(good, "params", :null)
        ] do
      assert @invalid == prepare(IO.iodata_to_binary(:json.encode(bad)))
    end

    for extra <- [
          %{"arguments" => :null},
          %{"name" => "other"},
          %{"extra" => true},
          %{"requestState" => 1},
          %{"inputResponses" => []}
        ] do
      assert @invalid == prepare(frame(extra))
    end

    for metadata <- [
          %{@revision => "wrong"},
          %{@capabilities => :null},
          %{@carrier => %{"grant" => "", "proof" => "p.p.p"}},
          %{@carrier => %{"grant" => "g.g.g", "proof" => "p.p.p", "extra" => true}},
          %{"arguments" => %{}},
          %{"skip-check" => true},
          %{"com.example/unknown" => true}
        ] do
      assert @invalid == prepare(frame(%{}, metadata))
    end

    for key <- [
          "arguments",
          "name",
          "format",
          "authority",
          "io.bounded-authority/trace",
          "io.modelcontextprotocol/trace",
          "dev.mcp/trace"
        ] do
      assert @invalid == prepare(frame(), context([key]))
    end

    assert @invalid == prepare(frame(), Map.put(context(), :extra, true))
    assert @invalid == prepare(frame(), Map.put(context(), :artifact_format, "unknown"))

    assert {:ok, _} = prepare(frame(), context(), %{operation_bytes: byte_size(@format)})
    assert @invalid == prepare(frame(), context(), %{operation_bytes: byte_size(@format) - 1})

    for operation <- ["", "nonasciié", "control" <> <<127>>, String.duplicate("x", 129)] do
      assert @invalid ==
               prepare(frame(%{"name" => operation}), Map.put(context(), :operation, operation))
    end

    assert @invalid == prepare(frame(), Map.put(context(), :required_capabilities, [[]]))

    assert @invalid ==
             prepare(
               frame(),
               Map.put(
                 context(),
                 :transit_metadata_keys,
                 Enum.map(1..17, &"com.example/key#{&1}")
               )
             )

    assert @invalid == prepare(frame(), %{})

    prefixes = [
      "io.MCP/trace",
      "IO.mcp/trace",
      "io.ModelContextProtocol/trace",
      "IO.MODELCONTEXTPROTOCOL/trace",
      "IO.bounded-authority/trace",
      "io.BOUNDED-AUTHORITY/trace",
      "example.MCP/trace",
      "io.MCP.extra/trace"
    ]

    closed_prefixes = Enum.map(prefixes, &(prepare(frame(), context([&1])) == @invalid))

    {@invalid, positive_calls} =
      traced_calls(
        fn -> BoundedAuthorityProtocol.V2.decode_grant("bad", %{}) end,
        [{BoundedAuthorityProtocol.V2.Runtime, :fixed, 1}],
        [:local]
      )

    assert positive_calls == 1, "the instrument must see the existing real private rescue owner"

    {{:ok, _prepared}, fixed_calls} =
      traced_calls(fn -> prepare(frame()) end, [{ToolCall, :fixed, 1}], [:local])

    assert {fixed_calls, closed_prefixes} == {1, List.duplicate(true, length(prefixes))}
    refute ToolCall.Schema.metadata_key?(1)
    refute ToolCall.Schema.transit_key?(1)

    assert {:ok, _} = prepare(frame(), context(Enum.map(1..16, &"com.example/key#{&1}")))
    assert {:ok, _} = prepare(frame(), context([String.duplicate("a", 128)]))

    for key <- [1, <<255>>, String.duplicate("a", 129)] do
      assert @invalid == prepare(frame(), Map.put(context(), :transit_metadata_keys, [key]))
    end

    assert @invalid == prepare(frame(), Map.put(context(), :transit_metadata_keys, :invalid))
    assert @invalid == prepare(frame(), Map.put(context(), :required_capabilities, :invalid))

    caps = %{@capabilities => %{"custom" => true}}
    exact = Map.put(context(), :required_capabilities, List.duplicate(["custom"], 256))
    over = Map.put(context(), :required_capabilities, List.duplicate(["custom"], 257))
    assert {:ok, _} = prepare(frame(%{}, caps), exact)
    assert @invalid == prepare(frame(%{}, caps), over)

    for {path, capabilities, expected} <- [
          {["a", "b"], %{"a" => %{"b" => true}}, :valid},
          {["a", "b", "c"], %{"a" => %{"b" => %{"c" => true}}}, :invalid}
        ] do
      ctx = Map.put(context(), :required_capabilities, [path])
      result = prepare(frame(%{}, %{@capabilities => capabilities}), ctx, %{path_segments: 2})

      if expected == :valid,
        do: assert(match?({:ok, _}, result)),
        else: assert(result == @invalid)
    end

    path = List.duplicate("a", 10)
    capabilities = Enum.reduce(path, true, fn key, value -> %{key => value} end)
    ctx = Map.put(context(), :required_capabilities, [path, path])

    assert {:ok, _} =
             prepare(frame(%{}, %{@capabilities => capabilities}), ctx, %{total_nodes: 23})

    assert {:ok, _} =
             prepare(frame(%{}, %{@capabilities => capabilities}), ctx, %{total_nodes: 22})

    assert @invalid ==
             prepare(frame(%{}, %{@capabilities => capabilities}), ctx, %{total_nodes: 21})
  end

  test "required capability paths remain host owned and known shapes remain schema constrained" do
    ctx = Map.put(context(), :required_capabilities, [["sampling", "tools"]])
    assert @invalid == prepare(frame(), ctx)

    assert @invalid ==
             prepare(frame(%{}, %{@capabilities => %{"sampling" => %{"tools" => :null}}}), ctx)

    assert {:ok, _} =
             prepare(frame(%{}, %{@capabilities => %{"sampling" => %{"tools" => %{}}}}), ctx)

    assert @invalid ==
             prepare(
               frame(%{}, %{@capabilities => %{"custom" => false}}),
               Map.put(context(), :required_capabilities, [["custom", "child"]])
             )

    custom = Map.put(context(), :required_capabilities, [["custom"]])

    for terminal <- [:null, false, 1, "", [], %{}] do
      assert {:ok, _} = prepare(frame(%{}, %{@capabilities => %{"custom" => terminal}}), custom)
    end
  end

  test "whole frame malformed JSON and noncharacters fail before any actual hash call" do
    good = frame()

    malformed = [
      good <> "x",
      String.replace(good, "\"name\":\"query\"", "\"name\":\"query\",\"na\\u006de\":\"query\""),
      String.replace(good, "\"query\"", "\"\\ud800\""),
      String.replace(good, "\"query\"", "\"" <> <<255>> <> "\""),
      frame(%{"arguments" => %{"n" => 0}}) |> String.replace("\"n\":0", "\"n\":NaN")
    ]

    noncharacters =
      Enum.to_list(0xFDD0..0xFDEF) ++
        for(plane <- 0..16, suffix <- [0xFFFE, 0xFFFF], do: plane * 65_536 + suffix)

    raw =
      for cp <- noncharacters, location <- [:value, :key, :metadata] do
        text = <<cp::utf8>>

        case location do
          :value -> frame(%{"arguments" => %{"x" => text}})
          :key -> frame(%{"arguments" => %{text => "x"}})
          :metadata -> frame(%{}, %{"com.example/trace" => text})
        end
      end

    assert {:ok, _} = prepare(frame(%{"arguments" => %{"x" => [1]}}), context(), %{depth: 6})

    assert_zero_hashes(fn ->
      for bytes <- malformed ++ raw,
          do: assert(@invalid == prepare(bytes, context(["com.example/trace"])))

      for cp <- ["\\uFDD0", "\\uFFFF", "\\ud83f\\udffe", "\\udbff\\udfff"] do
        bytes =
          frame(%{"arguments" => %{"x" => "noncharacter"}}) |> String.replace("noncharacter", cp)

        assert @invalid == prepare(bytes)
      end

      for metadata <- [%{@revision => "wrong"}, %{@capabilities => :null}] do
        assert @invalid == prepare(frame(%{}, metadata))
      end

      assert @invalid ==
               prepare(frame(), Map.put(context(), :required_capabilities, [["missing"]]))

      assert @invalid == prepare(frame(), context(), %{operation_bytes: byte_size(@format) - 1})

      # The typed request representation adds tags and nesting. Its bound is preflighted,
      # without computing and discarding a request digest or hashing the artifact first.
      assert @invalid == prepare(frame(%{"arguments" => %{"x" => [1]}}), context(), %{depth: 5})
    end)
  end

  test "carried strings and request state honor exact 8192 and 8193 ceilings" do
    for field <- [:grant, :proof, :state] do
      for {size, result} <- [{8192, :ok}, {8193, :invalid}] do
        text =
          if field == :state,
            do: String.duplicate("x", size),
            else: "a.b." <> String.duplicate("x", size - 4)

        {params, metadata} =
          case field do
            :grant -> {%{}, %{@carrier => %{"grant" => text, "proof" => "p.p.p"}}}
            :proof -> {%{}, %{@carrier => %{"grant" => "g.g.g", "proof" => text}}}
            :state -> {%{"requestState" => text}, %{}}
          end

        actual = prepare(frame(params, metadata))
        if result == :ok, do: assert(match?({:ok, _}, actual)), else: assert(actual == @invalid)
      end
    end

    raw = frame(%{"arguments" => %{"x" => "value"}})
    assert {:ok, _} = prepare(raw, context(), %{json_bytes: byte_size(raw)})
    assert @invalid == prepare(raw, context(), %{json_bytes: byte_size(raw) - 1})
    assert {:ok, p} = prepare(raw)
    assert {:ok, _} = prepare(raw, context(), %{artifact_bytes: byte_size(p.artifact)})
    assert @invalid == prepare(raw, context(), %{artifact_bytes: byte_size(p.artifact) - 1})
    assert @invalid == prepare(raw, context(), %{compact_bytes: 1})
  end

  test "real signed float bound refuses integral canonical projection and accepts fractional projection" do
    alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, Proof}
    alias BoundedAuthorityProtocol.V1.{Jwk, TrustedIssuer}
    alias BoundedAuthorityProtocol.V2
    alias BoundedAuthorityProtocol.V2.{Grant, Operation}

    {issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
    {holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})

    grant = %Grant{
      key_id: "tool-range-issuer",
      issuer: "urn:example:tool-range-issuer",
      grant_id: "urn:example:tool-range-grant",
      audiences: ["urn:example:tool-host"],
      issued_at: 900,
      not_before: 900,
      expires_at: 1100,
      holder_thumbprint: thumbprint,
      operations: [%Operation{name: "query", selectors: [{:gte, ["x"], {:float, 3.25}}]}]
    }

    {:ok, signing_input} = V2.grant_signing_input(grant, %{})

    {:ok, grant_compact} =
      V2.assemble_compact(
        signing_input,
        :crypto.sign(:eddsa, :none, signing_input.message, [issuer_private, :ed25519]),
        %{}
      )

    for {number, verdict} <- [{3.0, :invalid}, {3.5, :valid}] do
      assert {:ok, holder_prepared} = prepare(frame(%{"arguments" => %{"x" => number}}))

      proof = %Proof{
        holder_public_key: holder_public,
        proof_id: "urn:example:tool-range-proof",
        issued_at: 1000,
        nonce: nil,
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        operation: "query",
        grant_compact: grant_compact,
        cast_arguments: holder_prepared.cast_arguments,
        artifact_digest: holder_prepared.artifact_digest,
        artifact_format: @format
      }

      {:ok, proof_input} = Artifact.proof_signing_input(proof, %{})

      {:ok, proof_compact} =
        Artifact.assemble_compact(
          proof_input,
          :crypto.sign(:eddsa, :none, proof_input.message, [holder_private, :ed25519]),
          %{}
        )

      assert {:ok, received} =
               prepare(
                 frame(%{"arguments" => %{"x" => number}}, %{
                   @carrier => %{"grant" => grant_compact, "proof" => proof_compact}
                 })
               )

      expected = %ExpectedArtifact{
        trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        invocation_id: proof.invocation_id,
        operation: "query",
        cast_arguments: received.cast_arguments,
        artifact_digest: received.artifact_digest,
        artifact_format: @format,
        evaluation_time: 1000,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: :not_required,
        bounds: %{}
      }

      result = Artifact.check_envelope(received.credentials, expected)

      if verdict == :valid do
        assert {:ok, %{authorization: :not_evaluated}} = result
        assert received.cast_arguments == {:object, [{"x", {:float, 3.5}}]}
      else
        assert @invalid == result
        assert received.cast_arguments == {:object, [{"x", {:integer, 3}}]}
      end
    end
  end

  test "prepared output has exact fields, redacted inspection and no generic JSON encoder" do
    assert {:ok, p} = prepare(frame())

    assert Enum.sort(Map.keys(Map.from_struct(p))) ==
             Enum.sort(
               ~w(artifact artifact_digest artifact_format operation cast_arguments credentials dispatch_parameters verification)a
             )

    assert inspect(p) =~ "<redacted>"
    refute inspect(p) =~ "g.g.g"
    assert_raise Protocol.UndefinedError, fn -> JSON.encode!(p) end
  end

  defp context(keys \\ []) do
    struct!(Module.concat(ToolCall, ToolCallContext),
      artifact_format: @format,
      operation: "query",
      required_capabilities: [],
      transit_metadata_keys: keys
    )
  end

  defp prepare(raw, ctx \\ nil, limits \\ %{}) do
    assert Code.ensure_loaded?(ToolCall), "tool-call preparation is not implemented"
    ToolCall.prepare(raw, ctx || context(), limits)
  end

  defp frame(params \\ %{}, metadata \\ %{}) do
    meta =
      Map.merge(
        %{
          @carrier => %{"grant" => "g.g.g", "proof" => "p.p.p"},
          @revision => "2026-07-28",
          @capabilities => %{}
        },
        metadata
      )

    :json.encode(%{
      "jsonrpc" => "2.0",
      "id" => 1,
      "method" => "tools/call",
      "params" => Map.merge(%{"name" => "query", "_meta" => meta}, params)
    })
    |> IO.iodata_to_binary()
  end

  defp assert_zero_hashes(fun) do
    {{:ok, _}, positive} = traced_hashes(fn -> prepare(frame()) end)
    assert positive == 1, "one real artifact hash; typed request preflight must not hash"
    {_result, count} = traced_hashes(fun)
    assert count == 0
  end

  defp traced_hashes(fun) do
    traced_calls(fun, [{:crypto, :hash, 2}, {:crypto, :hash_init, 1}])
  end

  defp traced_calls(fun, patterns, options \\ []) do
    Enum.each(patterns, fn {module, _function, _arity} -> Code.ensure_loaded!(module) end)
    parent = self()

    {pid, monitor} =
      spawn_monitor(fn ->
        receive do
          :go -> send(parent, {:work_result, fun.()})
        end
      end)

    :erlang.trace(pid, true, [:call])
    Enum.each(patterns, &:erlang.trace_pattern(&1, true, options))

    try do
      send(pid, :go)

      result =
        receive do
          {:work_result, value} -> value
        after
          10_000 -> flunk("hash probe timed out")
        end

      receive do
        {:DOWN, ^monitor, :process, ^pid, :normal} -> :ok
      after
        10_000 -> flunk("hash probe did not terminate")
      end

      ref = :erlang.trace_delivered(pid)

      receive do
        {:trace_delivered, ^pid, ^ref} -> :ok
      after
        10_000 -> flunk("trace delivery timeout")
      end

      {result, drain_calls(0)}
    after
      Enum.each(patterns, &:erlang.trace_pattern(&1, false, options))
    end
  end

  defp drain_calls(count) do
    receive do
      {:trace, _, :call, {_module, _function, _arguments}} ->
        drain_calls(count + 1)
    after
      0 -> count
    end
  end
end
