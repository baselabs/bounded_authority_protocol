# Source-isolated fresh VMs use the real owners, dependencies and query unit tests.
core = "lib/bounded_authority_protocol/query_projection.ex"
owner = "lib/bounded_authority_protocol/v2/request_digest.ex"
test_file = "test/bounded_authority_protocol/query_projection_test.exs"

mutations = [
  {"owner-extra-inner-encode", owner,
   [
     {"{:ok, projected, _nodes} <- typed(cast_arguments, bounds, 1, 2) do",
      "{:ok, projected, _discarded} <- typed_projection(cast_arguments, bounds) do"}
   ]},
  {"owner-projection-array-bound", owner,
   [{"when count < bounds.array_items do", "when is_integer(count) do"}]},
  # Membership and fixed size are independent barriers; the cost guard is tested separately.
  {"closed-struct", core,
   [
     {"true <- map_size(query) == 8,", "true <- true,"},
     {"true <- Enum.sort(Map.keys(query)) == Enum.sort(@struct_keys),", "true <- true,"}
   ]},
  {"struct-preallocation-bound", core, [{"true <- map_size(query) == 8,", "true <- true,"}]},
  {"closed-output", core,
   [{"true <- Enum.sort(Map.keys(fields)) == Enum.sort(@query_keys),", "true <- true,"}]},
  {"native-float-tag", core,
   [
     {"  defp descriptor(value), do: {:ok, value}",
      "  defp descriptor({:float, value}), do: {:ok, {:integer, trunc(value)}}\n  defp descriptor(value), do: {:ok, value}"}
   ]},
  {"nonempty-enum", core, [{"when is_binary(name) and name != \"\",", "when is_binary(name),"}]},
  {"duplicate-source-members", core,
   [
     {"with true <- byte_size(key) <= bounds.key_bytes and String.valid?(key),\n             false <- MapSet.member?(seen, key),",
      "with true <- byte_size(key) <= bounds.key_bytes and String.valid?(key),\n             false <- false,"},
     {"map_ok(members, &descriptor_member/1)",
      "map_ok(Enum.uniq_by(members, &elem(&1, 0)), &descriptor_member/1)"}
   ]},
  {"source-array-bound", core,
   [
     {"level < bounds.depth and bounded_list?(values, bounds.array_items)",
      "level < bounds.depth"}
   ]},
  {"source-node-bound", core,
   [{"next <= bounds.total_nodes and level <= bounds.depth", "level <= bounds.depth"}]},
  {"proper-container", core,
   [
     {"defp bounded_list?(_value, _remaining), do: false",
      "defp bounded_list?(_value, _remaining), do: true"}
   ]},
  {"path-segment-count", core,
   [{"bounded_list?(segments, bounds.path_segments) and", "true and"}]},
  {"nonempty-path-segment", core,
   [
     {"value != \"\" and byte_size(value) <= bounds.string_bytes and String.valid?(value)",
      "byte_size(value) <= bounds.string_bytes and String.valid?(value)"}
   ]},
  {"path-value-not-key", core,
   [
     {"value != \"\" and byte_size(value) <= bounds.string_bytes and String.valid?(value)",
      "value != \"\" and byte_size(value) <= bounds.key_bytes and String.valid?(value)"}
   ]},
  {"truth-arity", core,
   [
     {"defp filter({:array, [{:string, operator}]}, _bounds, _mode)",
      "defp filter({:array, [{:string, operator} | _ignored]}, _bounds, _mode)"}
   ]},
  {"filter-operator", core,
   [
     {"defp filter(_value, _bounds, _mode), do: {:error, :invalid}",
      "defp filter(_value, _bounds, _mode), do: {:ok, {:array, [{:string, \"true\"}]}}"}
   ]},
  {"explicit-null-predicate", core,
   [{"false <- converted == :null and operator in [\"eq\", \"ne\"] do", "false <- false do"}]},
  {"boolean-keeps-duplicates", core,
   [
     {"ordered(converted, bounds, false, mode == :strict)",
      "ordered(converted, bounds, true, mode == :strict)"}
   ]},
  {"membership-deduplicates", core,
   [
     {"ordered(converted, bounds, true, mode == :strict)",
      "ordered(converted, bounds, false, mode == :strict)"}
   ]},
  {"selections-deduplicate", core,
   [
     {"ordered(selections, bounds, true, mode == :strict)",
      "ordered(selections, bounds, false, mode == :strict)"}
   ]},
  {"utf8-collection-order", core,
   [
     {"sorted = Enum.sort_by(keyed, &elem(&1, 0))",
      "sorted = Enum.sort_by(keyed, fn {bytes, _} -> :unicode.characters_to_binary(bytes, :utf8, {:utf16, :big}) end)"}
   ]},
  {"sort-precedence", core,
   [{"{:ok, _seen} -> {:ok, value}", "{:ok, _seen} -> {:ok, {:array, Enum.sort(pairs)}}"}]},
  {"sort-path-unique", core,
   [
     {"{:ok, _typed, key} <- RequestDigest.typed_projection(path, bounds),\n               false <- MapSet.member?(seen, key) do",
      "{:ok, _typed, key} <- RequestDigest.typed_projection(path, bounds),\n               false <- false do"}
   ]},
  {"page-key-kind", core,
   [
     {"{key, {:integer, value}} when key in [\"limit\", \"offset\"] and value >= 0 -> true",
      "{_key, _value} -> true"}
   ]},
  {"nonnegative-page", core,
   [
     {"when key in [\"limit\", \"offset\"] and value >= 0 -> true",
      "when key in [\"limit\", \"offset\"] -> true"}
   ]},
  {"strict-output-order", core,
   [
     {"if not strict or Enum.map(keyed, &elem(&1, 0)) == Enum.map(normalized, &elem(&1, 0)),",
      "if true,"}
   ]},
  {"canonical-readback", core,
   [{"{:ok, _encoded} <- Json.decode(bytes, bounds) do", "{:ok, _encoded} <- {:ok, :ignored} do"}]},
  {"canonical-received-bytes", core,
   [
     {"{:ok, ^bytes} <- Jcs.encode(encoded, bounds),",
      "{:ok, _canonical} <- Jcs.encode(encoded, bounds),"},
     {"{:ok, ^bytes} <- render(checked, bounds) do",
      "{:ok, _canonical} <- render(checked, bounds) do"}
   ]},
  {"artifact-byte-bound", core,
   [
     {"byte_size(bytes) <= bounds.json_bytes and byte_size(bytes) <= bounds.artifact_bytes do",
      "byte_size(bytes) <= bounds.json_bytes do"}
   ]},
  {"minimum-request-capacity", core,
   [{"case RequestDigest.canonical_bytes(\"q\", value, bounds) do", "case {:ok, :ignored} do"}]},
  {"minimum-request-must-not-hash", core,
   [
     {"RequestDigest.canonical_bytes(\"q\", value, bounds)",
      "RequestDigest.digest_raw(\"q\", value, bounds)"}
   ]},
  {"project-not-artifact", core,
   [
     {":ok <- minimum_request(value, bounds) do",
      "{:ok, _bytes} <- checked_artifact(value, bounds) do"}
   ]},
  # Individual inverse removals survived historically behind validation/render barriers.
  # These explicit family mutations also remove final render equality, retaining wire JCS.
  {"inverse-integer-and-render-closure", core,
   [
     {"defp invert({:array, [{:string, \"integer\"}, {:integer, value}]}, _bounds),\n    do: {:ok, {:integer, value}}",
      "defp invert({:array, [{:string, \"integer\"}, {kind, value}]}, _bounds) when kind in [:integer, :float],\n    do: {:ok, {:integer, trunc(value)}}"},
     {"{:ok, ^bytes} <- render(checked, bounds) do",
      "{:ok, _rendered} <- render(checked, bounds) do"}
   ]},
  {"inverse-float-integer-lexeme", core,
   [{"when kind in [:integer, :float] do", "when kind == :float do"}]},
  {"inverse-unknown-and-render-closure", core,
   [
     {"defp invert(_value, _bounds), do: {:error, :invalid}",
      "defp invert(_value, _bounds), do: {:ok, :null}"},
     {"{:ok, ^bytes} <- render(checked, bounds) do",
      "{:ok, _rendered} <- render(checked, bounds) do"}
   ]}
]

sources = Map.new([owner, core], &{&1, File.read!(&1)})

Enum.each(mutations, fn {name, path, edits} ->
  Enum.reduce(edits, Map.fetch!(sources, path), fn {old, replacement}, source ->
    unless length(:binary.matches(source, old)) == 1,
      do: raise("query mutation #{name}: expected exactly one source target")

    String.replace(source, old, replacement, global: false)
  end)
end)

paths = [
  owner,
  core,
  test_file,
  "mix.lock",
  "scripts/check_query_projection_mutations.exs",
  "lib/bounded_authority_protocol/v1/bounds.ex",
  "lib/bounded_authority_protocol/v1/jcs.ex",
  "priv/conformance/application-profiles/query-projection/index.json"
]

hashes = fn ->
  Map.new(paths, fn path ->
    {path, :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)}
  end)
end

before = hashes.()
identity = :crypto.hash(:sha256, Enum.map(paths, &File.read!/1)) |> Base.encode16(case: :lower)

evidence =
  Path.join(
    System.tmp_dir!(),
    "bap-query-projection-mutations-" <>
      identity <> "-" <> Integer.to_string(System.system_time(:microsecond))
  )

File.mkdir_p!(evidence)

try do
  File.write!(Path.join(evidence, "inputs.json"), [:json.encode(before), "\n"])
  args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])
  started = System.monotonic_time(:second)

  run = fn compiled, label, expected ->
    remaining = 900 - (System.monotonic_time(:second) - started)
    if remaining <= 0, do: raise("query mutation total deadline reached")

    code = """
    Code.compiler_options(ignore_module_conflict: true)
    Enum.each(#{inspect([owner, core])}, fn path ->
      Code.compile_string(Map.fetch!(#{inspect(compiled, limit: :infinity, printable_limit: :infinity)}, path), path)
    end)
    {:ok, _} = Application.ensure_all_started(:stream_data)
    ExUnit.start(autorun: false, seed: 42)
    Code.require_file(#{inspect(test_file)})
    result = ExUnit.run()
    IO.puts("QUERY_MUTATION_RESULT total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
    System.halt(if result.total != 18, do: 1, else: if(result.failures == 0, do: 0, else: 42))
    """

    {output, status} =
      System.cmd(
        "python3",
        ["scripts/run_with_deadline.py", "#{min(120, remaining)}", "elixir"] ++
          args ++ ["-e", code],
        stderr_to_stdout: true
      )

    File.write!(Path.join(evidence, label <> ".log"), output)

    unless status in [0, 42] and
             String.contains?(output, "QUERY_MUTATION_RESULT total=18 failures=") do
      IO.write(output)
      raise("query mutation #{label}: instrumentation contract failed, exit=#{status}")
    end

    failed =
      Regex.scan(
        ~r/\d+\) (?:test|property) ([^\n]+) \(BoundedAuthorityProtocol.QueryProjectionTest\)/,
        output
      )
      |> Enum.map(fn [_all, name] -> name end)

    if status == 42 and failed == [],
      do: raise("query mutation #{label}: no named real test failure")

    if label == "minimum-request-must-not-hash" and status == 42 and
         "projection and artifact helpers never invoke the actual cryptographic hash backend" not in failed,
       do: raise("hash mutation did not reach the real hash observer")

    required_test =
      case label do
        "owner-extra-inner-encode" ->
          "request encoding shares validation without a discarded inner JCS encode"

        "owner-projection-array-bound" ->
          "both request projection entry points refuse a container over its bound before encoding"

        "source-node-bound" ->
          "bounds distinguish path strings, member names, collection counts, and raw nodes"

        "struct-preallocation-bound" ->
          "closed struct, strict output, page grammar, and no resource operation grammar"

        inverse
        when inverse in [
               "inverse-integer-and-render-closure",
               "inverse-unknown-and-render-closure"
             ] ->
          "inverse token guards use canonical fractional and wrong-kind integer payloads"

        _other ->
          nil
      end

    if expected == 42 and required_test != nil and required_test not in failed,
      do: raise("query mutation #{label}: required real witness did not fail")

    if expected == 0 and status != 0 do
      IO.write(output)
      raise("query unchanged/restored control failed")
    end

    if expected == 42 and status != 42 do
      File.write!(
        Path.join(evidence, "unexpected-survivor.json"),
        [:json.encode(%{state: "unexpected_survivor", name: label, exit: status}), "\n"]
      )

      raise("query mutation #{label}: unexpected survivor; no replay")
    end

    IO.puts(
      "#{label}: exit=#{status} tests=18 #{if status == expected, do: "expected", else: "SURVIVED"}"
    )

    %{name: label, exit: status, expected_exit: expected, failed_tests: failed}
  end

  control = run.(sources, "unchanged-control", 0)

  results =
    Enum.map(mutations, fn {name, path, edits} ->
      changed =
        Enum.reduce(edits, Map.fetch!(sources, path), fn {old, replacement}, source ->
          String.replace(source, old, replacement, global: false)
        end)

      run.(Map.put(sources, path, changed), name, 42)
    end)

  restored = run.(Map.new([owner, core], &{&1, File.read!(&1)}), "restored-control", 0)
  unless before == hashes.(), do: raise("query mutation source changed during execution")
  survivors = for %{exit: 0, name: name} <- results, do: name

  receipt = %{
    state: if(survivors == [], do: "passed", else: "witness_gap"),
    source_sha256: identity,
    input_sha256: before,
    control: control,
    restored: restored,
    mutants_killed: length(results) - length(survivors),
    survivors: survivors,
    results: results,
    elapsed_seconds: System.monotonic_time(:second) - started,
    temporary_source_overlays: 0,
    child_timeout_seconds: 120,
    total_timeout_seconds: 900
  }

  File.write!(Path.join(evidence, "receipt.json"), [:json.encode(receipt), "\n"])

  IO.puts(
    "query mutation battery: #{length(results) - length(survivors)}/#{length(results)} killed"
  )
after
  File.rm_rf!(evidence)
end
