Code.require_file("../../tools/architecture_gate.exs", __DIR__)
Code.require_file("../../test_support/portable.ex", __DIR__)

defmodule BoundedAuthorityProtocol.Architecture.PurityTest do
  use ExUnit.Case, async: false

  # Fixture projects compile in `mix compile` subprocesses; ExUnit's 60-second default is too
  # small for a loaded runner.
  @moduletag timeout: 300_000

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord
  alias BoundedAuthorityProtocol.ArchitectureGate
  alias BoundedAuthorityProtocol.BudgetAssertion
  alias BoundedAuthorityProtocol.BudgetAssertion.Facts, as: BudgetAssertionFacts
  alias BoundedAuthorityProtocol.BuildPath
  alias BoundedAuthorityProtocol.OfflineGrant
  alias BoundedAuthorityProtocol.TestSupport.Portable
  alias BoundedAuthorityProtocol.V1.Bounds

  @root Path.expand("../..", __DIR__)

  test "the actual runtime source and project declaration are pure" do
    assert [] == ArchitectureGate.check(@root, compiled: false)
  end

  test "the compiled application has no runtime or OTP-service surface" do
    assert [] == ArchitectureGate.check_compiled(@root)
  end

  test "compiled lookup honors relative and absolute roots and explicit build paths" do
    original = for key <- ["MIX_BUILD_ROOT", "MIX_BUILD_PATH"], do: {key, System.get_env(key)}

    on_exit(fn ->
      for {key, value} <- original do
        if value == nil, do: System.delete_env(key), else: System.put_env(key, value)
      end
    end)

    root = fixture_root!("def read(path), do: File.read!(path)")
    relative_root = "custom-build"
    absolute_root = Path.join(root, relative_root)
    build_path = Path.join(root, "explicit-build")

    for {configured_root, configured_path} <- [
          {relative_root, nil},
          {absolute_root, nil},
          {Path.join(root, "unused-root"), build_path}
        ] do
      System.put_env("MIX_BUILD_ROOT", configured_root)

      if configured_path == nil,
        do: System.delete_env("MIX_BUILD_PATH"),
        else: System.put_env("MIX_BUILD_PATH", configured_path)

      assert {output, 0} =
               System.cmd("mix", ["compile", "--force"],
                 cd: root,
                 env: [{"MIX_ENV", "prod"}],
                 stderr_to_stdout: true
               )

      assert output =~ "Generated bounded_authority_protocol app"

      violations =
        ArchitectureGate.check_compiled(root, build_path: BuildPath.resolve(root, "prod"))

      refute Enum.any?(violations, &(&1.category == :compiled_artifact))

      assert Enum.any?(violations, fn violation ->
               violation.category == :filesystem and
                 violation.detail =~ "compiled import File.read!"
             end)
    end

    missing = Path.join(root, "missing-build")
    System.put_env("MIX_BUILD_PATH", missing)

    assert [%{category: :compiled_artifact, path: ^missing}] =
             ArchitectureGate.check_compiled(root, build_path: BuildPath.resolve(root, "prod"))
  end

  test "a compiled copy never writes into the running project's inherited build path" do
    original = System.get_env("MIX_BUILD_PATH")
    root = fixture_root!("def probe, do: :ok")
    inherited = Path.join(root, "inherited-build")

    on_exit(fn ->
      if original == nil,
        do: System.delete_env("MIX_BUILD_PATH"),
        else: System.put_env("MIX_BUILD_PATH", original)
    end)

    System.put_env("MIX_BUILD_PATH", inherited)
    compile_copy!(root, ["compile"])

    refute File.exists?(inherited)
    assert File.dir?(Path.join(copy_build_path(root), "lib/bounded_authority_protocol/ebin"))
  end

  # Deletion-invisibility guard (keys-subset-of-present): a pinned module deleted or renamed
  # without updating the allowance must RED, not vanish silently.
  test "every pinned beam is present in the compiled application" do
    present = MapSet.new(ArchitectureGate.pinned_beams())
    assert [] == ArchitectureGate.missing_pinned_beam_violations(present)
  end

  test "a deleted pinned beam is a public-surface violation (non-vacuity)" do
    pinned = ArchitectureGate.pinned_beams()
    refute pinned == []
    dropped = hd(pinned)
    present = pinned |> MapSet.new() |> MapSet.delete(dropped)

    violations = ArchitectureGate.missing_pinned_beam_violations(present)

    assert Enum.any?(violations, fn v -> v.path == dropped and v.category == :public_surface end),
           "dropping the pinned beam #{dropped} must produce a public-surface violation; got: " <>
             inspect(violations)
  end

  test "the source gate rejects every prohibited surface family" do
    cases = [
      database: "Ecto.Query.from(item in Item)",
      database: ":mnesia.start()",
      database: "Postgrex.query!(nil, \"select 1\", [])",
      http: "Req.get!(\"https://example.invalid\")",
      http: "Finch.request!(nil, nil)",
      http: "Plug.Conn.fetch_query_params(nil)",
      telemetry: ":telemetry.execute([:event], %{}, %{})",
      product: "Ash.read!(nil)",
      product: "HostProduct.API.run(:forbidden)",
      product: "HostProduct.Authority.verify(:forbidden)",
      private_runtime: "BoundedAuthority.verify(:forbidden)",
      filesystem: "File.read!(\"secret\")",
      network: ":gen_tcp.connect(~c\"localhost\", 443, [])",
      network: ":socket.open(:inet, :stream, :tcp)",
      network: ":gen_sctp.open([])",
      network: ":rpc.call(:peer, Kernel, :node, [])",
      network: ":net_adm.ping(:peer)",
      network: ":net_kernel.connect_node(:peer)",
      network: ":erl_epmd.names(~c\"localhost\")",
      network: ":inet.getaddr(~c\"localhost\", :inet)",
      network: ":inet_tcp.connect(~c\"localhost\", 443, [], 1_000)",
      network: ":inet6_udp.open(0, [])",
      network: ":gen_tcp_socket.connect(~c\"localhost\", 443, [])",
      network: ":diameter.add_transport(:service, [])",
      application_env: "Application.fetch_env!(:app, :key)",
      otp_service: "Application.ensure_all_started(:diameter)",
      system_env: "System.fetch_env!(\"SECRET\")",
      clock: "DateTime.utc_now()",
      randomness: ":crypto.strong_rand_bytes(32)",
      randomness: ":crypto.generate_key(:ecdh, :x25519)",
      randomness: ":public_key.generate_key({:namedCurve, :secp256r1})",
      process: "spawn(fn -> :ok end)",
      process: ":persistent_term.put(:key, :value)",
      process: ":atomics.new(1, [])",
      process: ":counters.new(1, [])",
      process_dictionary: "Process.put(:key, :value)",
      otp_service: "GenServer.start_link(__MODULE__, [], [])",
      dynamic_dispatch:
        "def probe(module, function, arguments), do: Kernel.apply(module, function, arguments)",
      dynamic_dispatch:
        "def probe(module, function, arguments), do: :erlang.apply(module, function, arguments)",
      dynamic_dispatch: "def probe(function, argument), do: function.(argument)",
      dynamic_dispatch: "def probe(module, function), do: Function.capture(module, function, 0)",
      dynamic_dispatch: "def probe(items, callback), do: Enum.map(items, callback)",
      dynamic_dispatch: "def probe(items, callback), do: Enum.reduce(items, 0, callback)",
      dynamic_dispatch: "def probe(map, callback), do: Map.update(map, :key, nil, callback)",
      dynamic_dispatch: "def probe(map, callback), do: Map.get_lazy(map, :key, callback)",
      dynamic_dispatch: "def probe(left, right, callback), do: Map.merge(left, right, callback)",
      dynamic_dispatch:
        "def probe(keyword, callback), do: Keyword.update(keyword, :key, nil, callback)",
      dynamic_dispatch:
        "def probe(keyword, callback), do: Keyword.get_lazy(keyword, :key, callback)",
      dynamic_dispatch:
        "def probe(left, right, callback), do: Keyword.merge(left, right, callback)",
      dynamic_dispatch: "def probe(list, callback), do: List.update_at(list, 0, callback)",
      dynamic_dispatch:
        "def probe(left, right, callback), do: List.myers_difference(left, right, callback)",
      dynamic_dispatch: "def probe(value, callback), do: Kernel.then(value, callback)",
      dynamic_dispatch:
        "def probe(data, keys, callback), do: Kernel.get_and_update_in(data, keys, callback)",
      dynamic_dispatch: "def probe(value, callback), do: then(value, callback)",
      dynamic_dispatch: "def probe(value, callback), do: tap(value, callback)",
      dynamic_dispatch: "def probe(items, callback), do: :lists.map(callback, items)",
      dynamic_dispatch: "def probe(items, callback), do: :lists.foreach(callback, items)",
      dynamic_dispatch: "def probe(map, callback), do: :maps.map(callback, map)",
      dynamic_dispatch: "def probe(value), do: inspect(value)",
      dynamic_dispatch: "def probe(value), do: to_string(value)",
      unapproved_runtime: "String.Chars.to_string(:value)",
      unapproved_runtime: "Map.intersect(%{}, %{}, fn _key, left, _right -> left end)",
      unapproved_runtime: "Map.split_with(%{}, fn {_key, _value} -> true end)",
      unapproved_runtime: "MysteryRuntime.perform(:effect)",
      unapproved_runtime: ":json.encode(%{})",
      process: "def probe, do: receive(do: (message -> message))",
      dynamic_module: "Module.concat([\"File\"])",
      code_evaluation: "Code.eval_string(\"File.read!(secret)\")"
    ]

    Enum.each(cases, fn {category, expression} ->
      body =
        if String.starts_with?(expression, "def "),
          do: expression,
          else: "def probe, do: #{expression}"

      root = fixture_root!(body)

      assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
               violation.category == category
             end),
             "expected #{category} violation for #{expression}"
    end)
  end

  test "the project gate rejects every prohibited direct dependency" do
    Enum.each(
      [:ecto_sql, :postgrex, :req, :finch, :telemetry, :plug, :ash, :host_product],
      fn dependency ->
        root = copy_actual_project!()
        mix_path = Path.join(root, "mix.exs")

        mutated =
          mix_path
          |> File.read!()
          |> String.replace(
            "defp deps do\n    [",
            "defp deps do\n    [\n      {#{inspect(dependency)}, \"~> 0.0\"},",
            global: false
          )

        File.write!(mix_path, mutated)

        assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
                 violation.category == :dependency_policy and
                   violation.detail =~ inspect(dependency)
               end),
               "expected dependency policy violation for #{inspect(dependency)}"
      end
    )
  end

  test "the source gate accepts pure code and verification-only crypto" do
    root =
      fixture_root!("""
      def digest(bytes) when is_binary(bytes), do: :crypto.hash(:sha256, bytes)
      def add(left, right), do: left + right
      """)

    assert [] == ArchitectureGate.check(root, compiled: false)
  end

  test "the source gate handles local module aliases without crashing" do
    root =
      fixture_root!("""
      alias __MODULE__.Value
      def marker, do: :ok
      """)

    assert [] == ArchitectureGate.check(root, compiled: false)
  end

  test "the source gate rejects an otherwise unused external module alias" do
    root = fixture_root!("alias MysteryRuntime")

    assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
             violation.category == :unapproved_runtime and
               violation.detail == "forbidden module MysteryRuntime"
           end)
  end

  test "the source gate rejects an external alias shadowing the package root" do
    bodies = [
      """
      alias MysteryRuntime, as: BoundedAuthorityProtocol
      def effect, do: BoundedAuthorityProtocol.perform(:effect)
      """,
      """
      alias MysteryRuntime.BoundedAuthorityProtocol
      def effect, do: BoundedAuthorityProtocol.perform(:effect)
      """,
      """
      alias BoundedAuthorityProtocolEvil, as: BoundedAuthorityProtocol
      def effect, do: BoundedAuthorityProtocol.perform(:effect)
      """
    ]

    Enum.each(bodies, fn body ->
      root = fixture_root!(body)

      assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
               violation.category == :unapproved_runtime and
                 violation.detail == "external alias cannot shadow BoundedAuthorityProtocol"
             end)
    end)
  end

  test "a package alias is allowed only in its lexical scope" do
    package = "BoundedAuthorityProtocol.ActionApproval.V1"

    root =
      fixture_root!("""
      alias #{package}, as: Approval
      def probe, do: Approval.profile_digest()
      """)

    assert [] == ArchitectureGate.check(root, compiled: false)

    root =
      fixture_root!("""
      def bound do
        alias #{package}, as: Approval
        Approval.profile_digest()
      end
      def unbound, do: Approval.profile_digest()
      """)

    details = Enum.map(ArchitectureGate.check(root, compiled: false), & &1.detail)

    assert Enum.sort(details) == [
             "forbidden call Approval.profile_digest",
             "forbidden module Approval"
           ]
  end

  test "compiled imports require a package module identity" do
    root = fixture_root!("def probe, do: Approval.profile_digest()")

    File.write!(Path.join(root, "lib/approval.ex"), """
    defmodule Approval do
      def profile_digest, do: :external
    end
    """)

    compile_copy!(root, ["compile"])

    assert Enum.any?(compiled_copy_violations(root), fn violation ->
             violation.category == :unapproved_runtime and
               violation.detail == "compiled import Approval.profile_digest/0"
           end)
  end

  test "the source gate rejects external compile-time directives" do
    bodies = [
      {"external require is forbidden",
       """
       require MysteryRuntime, as: BoundedAuthorityProtocol
       def effect, do: BoundedAuthorityProtocol.perform(:effect)
       """},
      {"external import is forbidden",
       """
       import MysteryRuntime
       def effect, do: perform(:effect)
       """},
      {"external require is forbidden",
       """
       require MysteryRuntime
       def effect, do: MysteryRuntime.perform(:effect)
       """},
      {"external use is forbidden",
       """
       use MysteryRuntime
       """}
    ]

    Enum.each(bodies, fn {expected_detail, body} ->
      root = fixture_root!(body)

      assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
               violation.category == :unapproved_runtime and
                 violation.detail == expected_detail
             end)
    end)
  end

  test "the source gate rejects compile-time hook attributes" do
    attributes = [
      "@after_compile MysteryRuntime",
      "@after_verify MysteryRuntime",
      "@before_compile MysteryRuntime",
      "@behaviour MysteryRuntime",
      "@compile {:parse_transform, MysteryRuntime}",
      "@derive MysteryRuntime",
      "@external_resource \"forbidden.txt\"",
      "@on_definition MysteryRuntime",
      "@on_load :initialize"
    ]

    Enum.each(attributes, fn attribute ->
      root = fixture_root!(attribute)

      assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
               violation.category == :unapproved_runtime and
                 violation.detail =~ "implicit execution hook @"
             end)
    end)
  end

  test "the compiled gate goes red for a forbidden BEAM import" do
    root =
      fixture_root!("""
      def read(path), do: File.read!(path)
      def transport, do: :diameter.add_transport(:service, [])
      def external_callback, do: &MysteryRuntime.perform/1
      def random, do: :crypto.strong_rand_bytes(32)
      def callback(value, function), do: then(value, function)
      def mailbox, do: receive(do: (message -> message), after: (0 -> :empty))
      @on_load :initialize
      def initialize, do: :ok
      """)

    compile_copy!(root, ["compile"])

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :filesystem and
                 violation.detail =~ "compiled import File.read!"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :network and
                 violation.detail =~ "compiled import :diameter.add_transport"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :unapproved_runtime and
                 violation.detail =~ "compiled external function MysteryRuntime.perform/1"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :randomness and
                 violation.detail =~ "compiled import :crypto.strong_rand_bytes/1"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :dynamic_dispatch and
                 violation.detail == "compiled variable function invocation"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :process and
                 violation.detail == "compiled mailbox receive"
             end
           )

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :unapproved_runtime and
                 violation.detail == "compiled module load hook"
             end
           )
  end

  test "malformed runtime source fails closed" do
    root = fixture_root!("def broken(")

    assert [%{category: :parse_failure}] =
             ArchitectureGate.check(root, compiled: false)
             |> Enum.filter(&(&1.category == :parse_failure))
  end

  test "the compiled walker retains findings nested inside a forbidden node" do
    root =
      fixture_root!("""
      def nested(function) do
        receive do
          message -> function.(message)
        after
          0 -> &MysteryRuntime.perform/1
        end
      end
      """)

    compile_copy!(root, ["compile"])

    violations = compiled_copy_violations(root)

    assert Enum.any?(violations, &(&1.detail == "compiled mailbox receive"))
    assert Enum.any?(violations, &(&1.detail == "compiled variable function invocation"))

    assert Enum.any?(
             violations,
             &(&1.detail =~ "compiled external function MysteryRuntime.perform/1")
           )
  end

  test "compiled dynamic-call allowances are bound to exact existing counts" do
    root = copy_actual_project!()

    compile_copy!(root, ["compile"])

    refute Enum.any?(
             compiled_copy_violations(root),
             &(&1.category == :dynamic_dispatch)
           )

    path = Path.join(root, "lib/bounded_authority_protocol/v1/bounds.ex")
    original = File.read!(path)

    mutated =
      String.replace(
        original,
        "def new(overrides) when is_map(overrides) do",
        "def new(overrides) when is_map(overrides) do\n" <>
          "    _unexpected = Enum.reduce(Map.to_list(overrides), 0, fn {_key, value}, sum -> value + sum end)",
        global: false
      )

    assert mutated != original
    File.write!(path, mutated)

    compile_copy!(root, ["compile", "--force"])

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :dynamic_dispatch and
                 violation.detail =~ "compiled dynamic-call allowance" and
                 violation.detail =~ "{:new, 1}"
             end
           )

    runtime_path = Path.join(root, "lib/bounded_authority_protocol/v1/runtime.ex")
    runtime = File.read!(runtime_path)
    mutated_runtime = String.replace(runtime, "fun.()", "fun.()\n    fun.()", global: false)

    assert mutated_runtime != runtime
    File.write!(runtime_path, mutated_runtime)

    assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
             violation.category == :dynamic_dispatch and
               violation.detail == "source dynamic-call allowance expected 2, got 3"
           end)

    compile_copy!(root, ["compile", "--force"])

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :dynamic_dispatch and
                 violation.detail =~ "compiled dynamic-call allowance" and
                 violation.detail =~ "{:fixed, 1}"
             end
           )
  end

  test "fixed-byte comparison is pinned to constant-time crypto and is mutation-red" do
    root = copy_actual_project!()
    path = Path.join(root, "lib/bounded_authority_protocol/v1/fixed_bytes.ex")
    original = File.read!(path)

    mutated =
      String.replace(
        original,
        ":crypto.hash_equals(left, right)",
        "left == right",
        global: false
      )

    assert mutated != original
    File.write!(path, mutated)

    assert Enum.any?(ArchitectureGate.check(root, compiled: false), fn violation ->
             violation.category == :crypto_contract and
               violation.detail =~ "exactly one :crypto.hash_equals/2"
           end)
  end

  test "archive version and digest reject before parsing and signature verification" do
    source =
      File.read!(Path.join(@root, "lib/bounded_authority_protocol/v1/anchored_export_codec.ex"))

    positions =
      for marker <- [
            "validate_historical_key_shapes(",
            "validate_object_versions(archived.version, expected.object_version, bounds)",
            "validate_chunks(archived.chunks, bounds, 0, 0)",
            "digest <- hash_chunks(archived.chunks)",
            "true <- FixedBytes.equal?(digest, expected.digest)",
            "{:ok, parsed} <- parse_archive(archived.chunks, bounds)",
            "verify_transitions("
          ] do
        {position, _length} = :binary.match(source, marker)
        position
      end

    assert positions == Enum.sort(positions)
  end

  test "performance samples use fresh monitored processes with bounded teardown" do
    source =
      File.read!(Path.join(@root, "scripts/check_chain_archive_performance.exs"))

    assert source =~ "spawn_monitor(fn ->"
    assert source =~ "send(parent, {reference, self(), sample})"
    assert source =~ "{:DOWN, ^monitor, :process, ^pid, :normal} ->"
    assert source =~ "send(pid, {reference, :acknowledged})"
    assert source =~ "@sample_timeout_milliseconds"
    assert source =~ "Process.exit(pid, :kill)"
  end

  test "consumption record exports only its closed journal and verification surface" do
    assert Enum.sort(ConsumptionRecord.__info__(:functions)) ==
             Enum.sort(__struct__: 0, __struct__: 1, encode: 2, decode: 2, check: 3)
  end

  test "delegation has only explicit closed routes" do
    assert Enum.sort(BoundedAuthorityProtocol.Delegation.__info__(:functions)) ==
             Enum.sort(
               grant_signing_input: 2,
               assemble_compact: 2,
               assemble_compact: 3,
               decode_grant: 2,
               withdrawal_content: 3,
               check_chain: 2,
               check_envelope: 4
             )
  end

  test "budget assertion has a closed export inventory and value-free facts fields" do
    assert Enum.sort(BudgetAssertion.__info__(:functions)) ==
             Enum.sort(
               signing_input: 2,
               assemble_compact: 2,
               assemble_compact: 3,
               decode: 2,
               verify: 3,
               headroom: 3,
               verify_link: 2
             )

    fields = Map.keys(BudgetAssertionFacts.__struct__())
    refute :cap in fields or :spent in fields or :currency in fields
  end

  test "offline chain routes are named and present without a bounds field" do
    assert Code.ensure_loaded?(BoundedAuthorityProtocol.V1)

    for {name, arity} <- [
          encode_offline_consumption_entry: 2,
          check_offline_chain: 2,
          encode_offline_anchored_export: 2,
          verify_offline_anchored_export: 3,
          count_offline_entries: 3
        ] do
      assert function_exported?(BoundedAuthorityProtocol.V1, name, arity)
    end

    refute Map.has_key?(Bounds.maximum(), :offline)
  end

  test "offline grant sibling has an exact named export inventory" do
    assert Enum.sort(OfflineGrant.__info__(:functions)) ==
             Enum.sort(
               assemble_compact: 2,
               assemble_compact: 3,
               check_envelope: 2,
               decode_grant: 2,
               decode_limits: 4,
               encode_limits: 4,
               grant_signing_input: 2,
               untrusted_key_locator: 1,
               untrusted_key_locator: 2,
               verify_grant: 3
             )
  end

  test "new protocol mechanics have exact compiled public exports" do
    root = copy_actual_project!()

    compile_copy!(root, ["compile"])

    refute Enum.any?(
             compiled_copy_violations(root),
             &(&1.category == :public_surface)
           )

    path = Path.join(root, "lib/bounded_authority_protocol/v1/anchor_facts.ex")
    original = File.read!(path)

    mutated =
      String.replace(
        original,
        "defstruct @enforce_keys",
        "defstruct @enforce_keys\n\n  def unexpected_export, do: :forbidden",
        global: false
      )

    assert mutated != original
    File.write!(path, mutated)

    compile_copy!(root, ["compile", "--force"])

    assert Enum.any?(
             compiled_copy_violations(root),
             fn violation ->
               violation.category == :public_surface and
                 violation.detail =~ "unexpected_export"
             end
           )
  end

  test "content succession exports accept compacts and declare their own suite result" do
    for {facade, result} <- [
          {BoundedAuthorityProtocol.ContentAssertion.V1,
           BoundedAuthorityProtocol.ContentAssertion.V1.Succession},
          {BoundedAuthorityProtocol.ContentAssertion.ES256.V1,
           BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession}
        ] do
      assert {:module, ^facade} = Code.ensure_loaded(facade)
      assert function_exported?(facade, :verify_successor, 4)
      refute function_exported?(facade, :verify_successor, 3)

      assert result |> struct() |> Map.from_struct() |> Map.keys() |> Enum.sort() ==
               [:predecessor, :successor]
    end

    codec = BoundedAuthorityProtocol.ContentAssertion.V1.Codec
    assert {:module, ^codec} = Code.ensure_loaded(codec)
    refute function_exported?(codec, :successor_relation, 2)
  end

  test "chain facts expose no generic collection or string protocol and no raw evidence fields" do
    modules = %{
      BoundedAuthorityProtocol.V1.AnchorFacts =>
        ~w(anchor_id anchored_at chain_hash chain_id key_fingerprint sequence trust verification version)a,
      BoundedAuthorityProtocol.V1.AnchoredExportFacts =>
        ~w(authorization chain_id digest end_anchor_id end_anchored_at end_key_fingerprint
           first_sequence last_hash last_sequence previous_hash row_count start_anchor_id
           start_anchored_at start_key_fingerprint transition_count trust verification version)a,
      BoundedAuthorityProtocol.V1.ChainFacts =>
        ~w(chain_id first_sequence last_hash last_sequence previous_hash row_count trust
           verification version)a,
      BoundedAuthorityProtocol.V1.KeyTransitionFacts =>
        ~w(chain_id current_key_fingerprint effective_at next_key_fingerprint transition_id trust
           verification version)a
    }

    forbidden_fields = [
      :bytes,
      :chunks,
      :commitment,
      :object_version,
      :public_key,
      :rows,
      :signature
    ]

    for {module, exact_fields} <- modules do
      value = module.__struct__()

      assert Enum.sort(Map.keys(value) -- [:__struct__]) == Enum.sort(exact_fields)
      assert Inspect.impl_for(value)
      refute Enumerable.impl_for(value)
      refute Collectable.impl_for(value)
      refute String.Chars.impl_for(value)
      refute function_exported?(module, :fetch, 2)
      refute Enum.any?(forbidden_fields, &Map.has_key?(value, &1))
    end
  end

  test "the CI entrypoint goes red for a planted forbidden dependency and green after removal" do
    root = copy_actual_project!()
    script = Path.join(@root, "scripts/check_architecture.exs")

    assert {green_output, 0} =
             System.cmd("elixir", [script, "--root", root, "--skip-compiled"],
               stderr_to_stdout: true
             )

    assert green_output =~ "architecture boundary passed"

    mix_path = Path.join(root, "mix.exs")
    original = File.read!(mix_path)

    mutated =
      String.replace(
        original,
        "defp deps do\n    [",
        "defp deps do\n    [\n      {:ecto_sql, \"~> 3.0\"},",
        global: false
      )

    File.write!(mix_path, mutated)

    assert {red_output, status} =
             System.cmd("elixir", [script, "--root", root, "--skip-compiled"],
               stderr_to_stdout: true
             )

    assert status != 0
    assert red_output =~ "dependency_policy"

    File.write!(mix_path, original)

    assert {_restored_output, 0} =
             System.cmd("elixir", [script, "--root", root, "--skip-compiled"],
               stderr_to_stdout: true
             )
  end

  # A copy is another Mix project: it compiles into a build path of its own, never into the
  # inherited MIX_BUILD_PATH or MIX_BUILD_ROOT that names the running project's build.
  defp compile_copy!(root, arguments) do
    assert {_output, 0} =
             System.cmd("mix", arguments,
               cd: root,
               env: [{"MIX_ENV", "prod"}, {"MIX_BUILD_PATH", copy_build_path(root)}],
               stderr_to_stdout: true
             )
  end

  defp copy_build_path(root), do: BuildPath.isolated(root, "prod")

  defp compiled_copy_violations(root),
    do: ArchitectureGate.check_compiled(root, build_path: copy_build_path(root))

  defp fixture_root!(body) do
    root = tmp_root!()
    File.mkdir_p!(Path.join(root, "lib"))

    File.write!(
      Path.join(root, "lib/bounded_authority_protocol.ex"),
      """
      defmodule BoundedAuthorityProtocol do
        #{body}
      end
      """
    )

    File.cp!(Path.join(@root, "mix.exs"), Path.join(root, "mix.exs"))
    root
  end

  defp copy_actual_project! do
    root = tmp_root!()
    File.cp!(Path.join(@root, "mix.exs"), Path.join(root, "mix.exs"))
    File.cp_r!(Path.join(@root, "lib"), Path.join(root, "lib"))

    root
  end

  defp tmp_root! do
    root = Portable.tmp_dir!("bounded-authority-architecture")
    File.mkdir!(root)

    on_exit(fn -> File.rm_rf!(root) end)
    root
  end
end
