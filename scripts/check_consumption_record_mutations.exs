# Compile each guard deletion only inside a fresh VM; no installed source is replaced.
paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

mutations = [
  {"canonical",
   "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
   "{:ok, ^bytes} <- encode(record, bounds)", "{:ok, _canonical} <- encode(record, bounds)"},
  {"journal",
   "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
   "{:ok, ^bytes} <- encode(expected.record, expected.bounds)",
   "{:ok, _journal} <- encode(expected.record, expected.bounds)"},
  {"grant-id",
   "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
   "facts.grant_id == record.grant_id", "true"}
]

run = fn source, expected, label ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/consumption_record_test.exs")
  Code.require_file("test/conformance/consumption_record_corpus_test.exs")
  result = ExUnit.run()
  IO.puts("CONSUMPTION_RECORD_MUTATION total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 3 and result.failures > 0, do: 42, else: if(result.total == 3 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected and
           String.contains?(output, "CONSUMPTION_RECORD_MUTATION total=3 failures="),
         do: raise(label <> ": " <> output)

  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(
  File.read!(
    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex"
  ),
  0,
  "unmodified"
)

for {name, path, needle, replacement} <- mutations do
  source = File.read!(path)
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous mutation " <> name)
  run.(String.replace(source, needle, replacement, global: false), 42, name)
end
