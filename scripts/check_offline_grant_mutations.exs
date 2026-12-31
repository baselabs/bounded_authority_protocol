# Compile each guard deletion only inside a fresh VM; no installed source is replaced.
paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

mutations = [
  {"positive-ceilings", "lib/bounded_authority_protocol/offline_grant.ex", "n > 0", "n >= 0"},
  {"currency-alphabet", "lib/bounded_authority_protocol/offline_grant.ex",
   "a in ?A..?Z and b in ?A..?Z and c in ?A..?Z",
   "is_integer(a) and is_integer(b) and is_integer(c)"},
  {"window-lower", "lib/bounded_authority_protocol/offline_grant.ex", "issued_at < window_end",
   "issued_at <= window_end"},
  {"window-upper", "lib/bounded_authority_protocol/offline_grant.ex", "window_end <= expires_at",
   "window_end <= expires_at + 1"},
  {"exposure", "lib/bounded_authority_protocol/v2/runtime.ex",
   "limits.value * limits.count * length(audiences) <= 9_223_372_036_854_775_807", "true"},
  {"profile-identity", "lib/bounded_authority_protocol/v2/runtime.ex",
   "{:string, \"ba+cap-offline\"} <- header[\"typ\"]", "{:string, _} <- header[\"typ\"]"},
  {"canonical-bytes", "lib/bounded_authority_protocol/v2/runtime.ex",
   "profile in [:permission_answer, :offline]", "profile in [:permission_answer]"}
]

run = fn source, expected, label ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/offline_grant_test.exs")
  Code.require_file("test/conformance/offline_grant_corpus_test.exs")
  result = ExUnit.run()
  IO.puts("OFFLINE_MUTATION total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 6 and result.failures > 0, do: 42, else: if(result.total == 6 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected and String.contains?(output, "OFFLINE_MUTATION total=6 failures="),
    do: raise(label <> ": " <> output)

  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(File.read!("lib/bounded_authority_protocol/offline_grant.ex"), 0, "unmodified")

for {name, path, needle, replacement} <- mutations do
  source = File.read!(path)
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous mutation " <> name)
  run.(String.replace(source, needle, replacement, global: false), 42, name)
end
