# Compile each guard deletion only inside a fresh VM; no installed source is replaced.
paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

mutations = [
  {"canonical-header", "lib/bounded_authority_protocol/budget_assertion.ex",
   "{:ok, ^hb} <- Jcs.encode({:object, hm}, bounds)",
   "{:ok, _canonical} <- Jcs.encode({:object, hm}, bounds)"},
  {"canonical-payload", "lib/bounded_authority_protocol/budget_assertion.ex",
   "{:ok, ^pb} <- Jcs.encode({:object, pm}, bounds)",
   "{:ok, _canonical} <- Jcs.encode({:object, pm}, bounds)"},
  {"version", "lib/bounded_authority_protocol/budget_assertion.ex",
   "{:integer, 2} <- claims[\"v\"]", "{:integer, _} <- claims[\"v\"]"},
  {"nonzero-digest", "lib/bounded_authority_protocol/budget_assertion.ex", "v != <<0::256>>",
   "true"},
  {"root-count", "lib/bounded_authority_protocol/budget_assertion.ex", "length(keys) in 1..16",
   "length(keys) in 1..17"},
  {"assertion-signature", "lib/bounded_authority_protocol/budget_assertion.ex",
   "Ed25519.verify_strict(parsed.message, parsed.signature, key.public_key)", "true"},
  {"grant-signature", "lib/bounded_authority_protocol/budget_assertion.ex",
   "Ed25519.verify_strict(h <> \".\" <> p, sig, public)", "true"},
  {"grant-digest", "lib/bounded_authority_protocol/budget_assertion.ex",
   "FixedBytes.equal?(value.grant_digest, :crypto.hash(:sha256, grant_compact))", "true"},
  {"issuer", "lib/bounded_authority_protocol/budget_assertion.ex",
   "value.iss == expected.issuer and value.iss == grant.issuer", "true"},
  {"audience", "lib/bounded_authority_protocol/budget_assertion.ex",
   "value.aud == expected.audience and value.aud in grant.audiences", "true"},
  {"grant-expiry", "lib/bounded_authority_protocol/budget_assertion.ex",
   "value.window_end <= grant.expires_at", "true"},
  {"current-window", "lib/bounded_authority_protocol/budget_assertion.ex",
   "value.window_start <= expected.now and expected.now < value.window_end", "true"},
  {"sequence-floor", "lib/bounded_authority_protocol/budget_assertion.ex",
   "value.seq >= expected.min_seq", "true"},
  {"key-window", "lib/bounded_authority_protocol/budget_assertion.ex",
   "in_window?(value.iat, key)", "true"},
  {"spent-cap", "lib/bounded_authority_protocol/budget_assertion.ex", "value.spent <= value.cap",
   "true"},
  {"headroom-digest", "lib/bounded_authority_protocol/budget_assertion.ex",
   "FixedBytes.equal?(:crypto.hash(:sha256, compact), facts.digest)", "true"},
  {"headroom-amount", "lib/bounded_authority_protocol/budget_assertion.ex", "amount <= available",
   "amount <= available + 1"}
]

run = fn source, expected, label ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/budget_assertion_test.exs")
  Code.require_file("test/conformance/budget_assertion_corpus_test.exs")
  result = ExUnit.run()
  IO.puts("BUDGET_ASSERTION_MUTATION total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 6 and result.failures > 0, do: 42, else: if(result.total == 6 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected and
           String.contains?(output, "BUDGET_ASSERTION_MUTATION total=6 failures="),
         do: raise(label <> ": " <> output)

  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(File.read!("lib/bounded_authority_protocol/budget_assertion.ex"), 0, "unmodified")

for {name, path, needle, replacement} <- mutations do
  source = File.read!(path)
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous mutation " <> name)
  run.(String.replace(source, needle, replacement, global: false), 42, name)
end
