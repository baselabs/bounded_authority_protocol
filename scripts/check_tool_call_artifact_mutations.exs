# Each mutant compiles in a fresh VM; no source checkout or disk overlay changes.
mutations = [
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "format-operation-bound", "byte_size(@format) <= operation_limit", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "ijson-order", "true <- i_json?(frame),", "true <- true,"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "ijson-bmp", "cp not in 0xFDD0..0xFDEF", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "ijson-plane", "rem(cp, 65_536) not in [0xFFFE, 0xFFFF]", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "ijson-keys", "string_i_json?(key) and i_json?(value)", "i_json?(value)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "frame-members", "Enum.sort(Map.keys(map)) == Enum.sort(@frame_keys)", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "rpc-id-float", "when kind in [:integer, :string]",
   "when kind in [:integer, :string, :float]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "rpc-revision", "{:string, \"2.0\"} <- Map.get(map, \"jsonrpc\")",
   "{:string, _revision} <- Map.get(map, \"jsonrpc\")"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "rpc-method", "{:string, \"tools/call\"} <- Map.get(map, \"method\")",
   "{:string, _method} <- Map.get(map, \"method\")"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "params-members", "Enum.all?(params, fn {key, _} -> key in @parameter_keys end)", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex", "schema",
   "true <- Schema.valid?(params, :CallToolRequestParams),", "true <- true,"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "context-shape", "Enum.sort(Map.keys(context)) == Enum.sort(@context_keys)", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex", "format",
   "context.artifact_format == @format", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "operation-equality", "true <- operation == context.operation,", "true <- true,"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "protocol-revision", "{:string, @revision} <- Map.get(meta, @protocol)",
   "{:string, _revision} <- Map.get(meta, @protocol)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "metadata-members", "key in @fixed or key in context.transit_metadata_keys", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "required-capability",
   "Enum.all?(context.required_capabilities, &capability_present?(capabilities, &1))", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "carrier-members", "Enum.sort(Map.keys(carrier)) == [\"grant\", \"proof\"]", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "compact-shape", "match?({:ok, _}, CompactJws.scan(value, bounds))", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "canonical-readback", "{:ok, dispatch} <- Json.decode(artifact, bounds),",
   "{:ok, dispatch} <- {:ok, without_metadata(params)},"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "typed-preflight", "RequestDigest.canonical_bytes(context.operation, arguments, bounds)",
   "{:ok, <<>>}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "discarded-request-hash",
   "RequestDigest.canonical_bytes(context.operation, arguments, bounds)",
   "RequestDigest.digest_raw(context.operation, arguments, bounds)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "artifact-domain-input", "Artifact.artifact_digest(artifact, bounds)",
   "Artifact.artifact_digest(raw, bounds)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "forward-metadata", "{:object, List.keydelete(members, \"_meta\", 0)}", "{:object, members}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "omit-name", "{:object, List.keydelete(members, \"_meta\", 0)}",
   "{:object, members |> List.keydelete(\"_meta\", 0) |> List.keydelete(\"name\", 0)}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "omit-input-responses", "{:object, List.keydelete(members, \"_meta\", 0)}",
   "{:object, members |> List.keydelete(\"_meta\", 0) |> List.keydelete(\"inputResponses\", 0)}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "omit-state", "{:object, List.keydelete(members, \"_meta\", 0)}",
   "{:object, members |> List.keydelete(\"_meta\", 0) |> List.keydelete(\"requestState\", 0)}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "capability-count", "bounded_list?(paths, bounds.array_items)", "is_list(paths)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "capability-path-bound", "bounded_list?(path, bounds.path_segments)", "is_list(path)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "capability-empty-path", "path != []", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "transit-count", "bounded_list?(keys, min(16, bounds.array_items))", "is_list(keys)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "context-key-bound", "byte_size(value) <= bounds.key_bytes", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "override-transit", "key not in @overrides", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "fixed-transit", "key not in @fixed", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
   "hash-before-ijson", "true <- i_json?(frame),",
   "{:ok, _early} <- Artifact.artifact_digest(raw, bounds),\n         true <- i_json?(frame),"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-integer-fraction", "trunc(value) == value", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-integer-integral", "trunc(value) == value", "false"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-enum", "value in values", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-constant", "value == expected", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-anyof", "Enum.any?(alternatives, &matches?(value, &1))",
   "Enum.all?(alternatives, &matches?(value, &1))"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-priority-min", "value >= low", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-priority-max", "value <= high", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-extra-open", "Map.get(types, key, extra)", "Map.get(types, key, :forbidden)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-required", "Enum.all?(required, &Map.has_key?(map, &1))", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-extension-prefix", "length(String.split(key, \"/\")) == 2", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "schema-root-uri", "String.starts_with?(uri, \"file://\")", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "metadata-own-namespace",
   "not String.starts_with?(String.downcase(key), \"io.bounded-authority/\")", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "metadata-mcp-namespace", "not reserved_prefix?(key)", "true"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "metadata-prefix-grammar", "[prefix, name] -> prefix?(prefix) and valid_name?(name)",
   "[prefix, name] -> valid_name?(name)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
   "metadata-name-grammar", "[prefix, name] -> prefix?(prefix) and valid_name?(name)",
   "[prefix, name] -> prefix?(prefix)"}
]

Enum.each(mutations, fn {path, name, old, _replacement} ->
  unless length(:binary.matches(File.read!(path), old)) == 1,
    do: raise("tool-call mutation #{name} must match exactly one target")
end)

test_files = [
  "test/bounded_authority_protocol/application_profile/tool_call_test.exs",
  "test/conformance/tool_call_artifact_corpus_test.exs"
]

expected_tests = 10
source_paths = Enum.uniq(Enum.map(mutations, &elem(&1, 0)))

inputs =
  source_paths ++
    test_files ++
    [
      "lib/bounded_authority_protocol/v1/bounds.ex",
      "priv/conformance/application-profiles/tool-call-artifact/index.json"
    ]

identity = :crypto.hash(:sha256, Enum.map(inputs, &File.read!/1)) |> Base.encode16(case: :lower)

evidence =
  Path.join(
    System.tmp_dir!(),
    "bap-tool-call-mutations-" <>
      identity <> "-" <> Integer.to_string(System.system_time(:microsecond))
  )

File.mkdir_p!(evidence)

try do
  aggregate = Path.join(evidence, "aggregate.log")
  args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

  run = fn source, label, expected_exit ->
    code = """
    Code.compiler_options(ignore_module_conflict: true)
    Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
    {:ok, _} = Application.ensure_all_started(:stream_data)
    ExUnit.start(autorun: false, seed: 42)
    Enum.each(#{inspect(test_files)}, &Code.require_file/1)
    result = ExUnit.run()
    IO.puts("TOOL_CALL_MUTATION_RESULT executed=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
    System.halt(if result.total == #{expected_tests} and result.failures > 0, do: 42, else: if(result.total == #{expected_tests} and result.failures == 0, do: 0, else: 1))
    """

    {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

    File.write!(
      aggregate,
      [
        "CASE ",
        label,
        " EXPECTED ",
        Integer.to_string(expected_exit),
        " ACTUAL ",
        Integer.to_string(status),
        "\n",
        output,
        "\n"
      ],
      [:append]
    )

    unless status == expected_exit and
             String.contains?(
               output,
               "TOOL_CALL_MUTATION_RESULT executed=#{expected_tests} failures="
             ) do
      IO.write(output)
      raise "tool-call mutation #{label} failed execution contract: exit=#{status}"
    end

    IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
    %{"name" => label, "exit" => status, "expected_tests" => expected_tests}
  end

  control =
    run.(
      File.read!(
        "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex"
      ),
      "unmodified",
      0
    )

  results =
    for {path, label, old, replacement} <- mutations do
      source = File.read!(path)

      unless length(:binary.matches(source, old)) == 1,
        do: raise("tool-call mutation #{label} must match exactly one target")

      run.(String.replace(source, old, replacement, global: false), label, 42)
    end

  unless identity ==
           :crypto.hash(:sha256, Enum.map(inputs, &File.read!/1)) |> Base.encode16(case: :lower),
         do: raise("tool-call source changed during mutations")

  receipt = %{
    "state" => "passed",
    "source_sha256" => identity,
    "control" => control,
    "mutants_killed" => length(results),
    "results" => results,
    "temporary_overlays" => 0,
    "aggregate_sha256" =>
      :crypto.hash(:sha256, File.read!(aggregate)) |> Base.encode16(case: :lower),
    "construction" => "io.bounded-authority/mcp-tool-call"
  }

  File.write!(Path.join(evidence, "receipt.json"), [:json.encode(receipt), "\n"])
  IO.puts("tool-call mutation battery: #{length(results)} mutants killed")
after
  File.rm_rf!(evidence)
end
