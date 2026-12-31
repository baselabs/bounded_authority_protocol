# Compile each guard deletion only inside a fresh VM; no installed source is replaced.
paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

mutations = [
  {"strict-row-route", "lib/bounded_authority_protocol/v1/consumption_chain.ex",
   "defp closed_row(members, :offline) when length(members) == 6",
   "defp closed_row(members, _mode) when length(members) == 6"},
  {"marker-count", "lib/bounded_authority_protocol/v1/consumption_chain.ex",
   "count + if(marked, do: 1, else: 0)", "count"},
  {"predecessor-link", "lib/bounded_authority_protocol/v1/consumption_chain.ex",
   "FixedBytes.equal?(entry.previous_hash, prior_hash)", "true"},
  {"row-domain", "lib/bounded_authority_protocol/v1/consumption_chain.ex",
   "@domain \"BAP1-CHAIN\\0\"", "@domain \"BAP1-CHAIN\""}
]

run = fn source, expected, label ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/offline_chain_test.exs")
  Code.require_file("test/conformance/offline_chain_corpus_test.exs")
  result = ExUnit.run()
  IO.puts("OFFLINE_CHAIN_MUTATION total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 5 and result.failures > 0, do: 42, else: if(result.total == 5 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected and
           String.contains?(output, "OFFLINE_CHAIN_MUTATION total=5 failures="),
         do: raise(label <> ": " <> output)

  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(File.read!("lib/bounded_authority_protocol/v1/consumption_chain.ex"), 0, "unmodified")

for {name, path, needle, replacement} <- mutations do
  source = File.read!(path)
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous mutation " <> name)
  run.(String.replace(source, needle, replacement, global: false), 42, name)
end
