# Actual integration adapter only, recompiled in fresh VMs; checkout bytes never mutate.
adapter = "test/support/reference_adapter.ex"
test_file = "test/query_projection_engine_test.exs"
source = File.read!(adapter)

mutations = [
  {"float-as-integer", "if is_nil(value), do: :null, else: {:float, materialize_float(value)}",
   "if is_nil(value), do: :null, else: {:integer, trunc(materialize_float(value))}"},
  {"enum-internal-name",
   "if is_nil(value), do: :null, else: {:enumeration, Type.Enum.serialize(enum, value)}",
   "if is_nil(value), do: :null, else: {:enumeration, Atom.to_string(value)}"},
  {"omit-schema-defaults", "    Enum.map(values, fn {identifier, value} ->",
   "    values\n    |> Enum.reject(fn {identifier, value} ->\n      Map.fetch!(definitions, identifier).default_value == value\n    end)\n    |> Enum.map(fn {identifier, value} ->"},
  {"field-as-alias", "      field: definition.name,",
   "      field: info.definition.alias || definition.name,"},
  {"raw-selections", "    projected_fields = Resolution.project(info)",
   "    projected_fields = info.definition.selections"},
  {"drop-nested-argument-refusal",
   "      if map_size(field.schema_node.args) > 0 or field.arguments != [] or\n           field.argument_data != %{}, do: refuse!()",
   "      if false, do: refuse!()"},
  {"unknown-scalar-as-string",
   "      _ ->\n        # Even an opaque scalar that happens to return a string needs its own agreed mapping.\n        refuse!()",
   "      _ ->\n        {:string, value}"},
  {"policy-in-source", "    page_members = page(arguments)",
   "    page_members = Map.put(page(arguments), \"limit\", Map.get(info.context.policy, :default_limit, 2))"},
  {"skip-artifact-equality",
   "  defp require_expected!(_artifact, _expected), do: refuse!(:artifact_mismatch)",
   "  defp require_expected!(_artifact, _expected), do: :ok"},
  {"major-one-digest", "  alias BoundedAuthorityProtocol.V2",
   "  alias BoundedAuthorityProtocol.V1, as: V2"}
]

Enum.each(mutations, fn {name, needle, _replacement} ->
  unless length(:binary.matches(source, needle)) == 1,
    do: raise("adapter mutation #{name}: target must occur exactly once")
end)

evidence =
  Path.join(
    System.tmp_dir!(),
    "bap-query-adapter-" <> Integer.to_string(System.unique_integer([:positive]))
  )

File.mkdir_p!(evidence)

try do
  paths = [
    adapter,
    test_file,
    "test/test_helper.exs",
    "test/support/schema.ex",
    "test/support/dataset.ex",
    "mix.exs",
    "mix.lock"
  ]

  hashes = fn ->
    Map.new(paths, fn path ->
      {path, :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)}
    end)
  end

  before = hashes.()
  File.write!(Path.join(evidence, "inputs.json"), [:json.encode(before), "\n"])
  args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])
  started = System.monotonic_time(:second)

  run = fn compiled_source, label, expected_exit ->
    remaining = 900 - (System.monotonic_time(:second) - started)
    if remaining <= 0, do: raise("adapter mutation total deadline reached")

    code = """
    Code.compiler_options(ignore_module_conflict: true)
    Code.compile_string(#{inspect(compiled_source, limit: :infinity, printable_limit: :infinity)})
    {:ok, _} = Application.ensure_all_started(:absinthe)
    ExUnit.start(autorun: false, seed: 42)
    Code.require_file(#{inspect(test_file)})
    result = ExUnit.run()
    IO.puts("ADAPTER_MUTATION_RESULT total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
    System.halt(if result.total != 8, do: 1, else: if(result.failures == 0, do: 0, else: 42))
    """

    {output, status} =
      System.cmd(
        "python3",
        ["../../scripts/run_with_deadline.py", "#{min(120, remaining)}", "elixir"] ++
          args ++ ["-e", code],
        stderr_to_stdout: true
      )

    File.write!(Path.join(evidence, label <> ".log"), output)

    unless status == expected_exit and
             String.contains?(output, "ADAPTER_MUTATION_RESULT total=8 failures=") do
      IO.write(output)
      raise("adapter mutation #{label}: expected exit #{expected_exit}, actual #{status}")
    end

    failures =
      Regex.scan(~r/\d+\) test ([^\n]+) \(QueryProjectionEngineTest\)/, output)
      |> Enum.map(fn [_whole, name] -> name end)

    if expected_exit == 42 and failures == [] do
      IO.write(output)
      raise("adapter mutation #{label}: missing named real test failure")
    end

    IO.puts("#{label}: exit=#{status} tests=8 named_failures=#{length(failures)}")
    %{name: label, exit: status, tests: 8, failed_tests: failures}
  end

  control = run.(source, "unchanged-control", 0)

  results =
    Enum.map(mutations, fn {name, needle, replacement} ->
      run.(String.replace(source, needle, replacement, global: false), name, 42)
    end)

  restored = run.(File.read!(adapter), "restored-control", 0)
  unless before == hashes.(), do: raise("adapter mutation source/lock/capture bytes changed")

  receipt = %{
    state: "passed",
    mutants_killed: length(results),
    control: control,
    restored: restored,
    results: results,
    input_sha256: before,
    elapsed_seconds: System.monotonic_time(:second) - started,
    construction: "real Absinthe 1.12.0 and actual Dataset; adapter-only fresh-VM compilation",
    temporary_source_overlays: 0,
    child_timeout_seconds: 120,
    total_timeout_seconds: 900
  }

  IO.puts(["ADAPTER_MUTATION_EVIDENCE ", :json.encode(receipt)])

  IO.puts(
    "adapter mutations: #{length(results)} killed; unchanged/restored eight-test controls passed"
  )
after
  File.rm_rf!(evidence)
end
