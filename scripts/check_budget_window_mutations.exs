# Each mutant is compiled only in a fresh VM's memory. The checkout and loaded
# application of the parent process remain unchanged; no application copy is made.
source = File.read!("lib/bounded_authority_protocol/budget_window/v1/codec.ex")

mutations = [
  {"signature", "Ed25519.verify_strict(", "true or Ed25519.verify_strict("},
  {"expected-key", "p.attestor_key_id == key.key_id", "true"},
  {"expected-issuer", "p.iss == e.issuer", "true"},
  {"expected-audience", "p.aud == e.audience", "true"},
  {"expected-budget", "p.budget == e.budget", "true"},
  {"expected-unit", "p.unit == e.unit", "true"},
  {"expected-grant-digest", "FixedBytes.equal?(p.grant_digest, e.grant_digest)", "true"},
  {"key-lower-window", "p.iat >= key.valid_from and p.nbf >= key.valid_from", "true"},
  {"key-upper-window", "p.exp <= key.valid_before", "true"},
  {"current-window", "parsed.nbf <= expected.now and expected.now < parsed.exp", "true"},
  {"max-age", "expected.now - parsed.iat <= expected.max_age", "true"},
  {"min-seq", "parsed.seq >= expected.min_seq", "true"},
  {"allot-range", "Enum.all?(@integers, &magnitude?(Map.fetch!(value, &1), bounds))", "true"},
  {"window-start-containment", "value.window_start <= value.nbf", "true"},
  {"window-end-containment", "value.exp <= value.window_end", "true"},
  {"iat-before-nbf", "value.iat <= value.nbf", "true"},
  {"validity-order", "value.nbf < value.exp", "true"},
  {"seq-floor-one", "value.seq >= 1", "true"},
  {"non-negative-domain",
   "is_integer(value) and value >= 0 and value <= bounds.integer_magnitude",
   "is_integer(value) and value <= bounds.integer_magnitude"},
  {"integer-ceiling", "is_integer(value) and value >= 0 and value <= bounds.integer_magnitude",
   "is_integer(value) and value >= 0"},
  {"canonical-bytes", "canonical == bytes", "true"},
  {"closed-members", "Enum.sort(Enum.map(members, &elem(&1, 0))) == keys", "true"},
  {"headroom-comparison", "draw <= facts.allot", "draw <= facts.allot + 1"},
  {"headroom-negative-draw", "is_integer(draw) and draw >= 0 and", "is_integer(draw) and"},
  {"headroom-facts-shape", "valid_facts?(facts, Bounds.maximum()) and is_integer(draw)",
   "is_integer(draw)"},
  {"successor-strict-seq", "next.seq > previous.seq", "next.seq >= previous.seq"},
  {"successor-time", "next.iat >= previous.iat", "true"},
  {"successor-window-partition", "next.window_start >= previous.window_end", "true"},
  {"successor-lineage", "@lineage [:iss, :budget, :unit]", "@lineage []"},
  {"successor-facts-completeness",
   "valid_facts?(previous, bounds) and valid_facts?(next, bounds)", "true"},
  {"equivocation-same-seq", "a.budget == b.budget and a.seq == b.seq and",
   "a.budget == b.budget and"},
  {"equivocation-digest", "not FixedBytes.equal?(a.digest, b.digest)", "true"},
  {"facts-verification", "f.verification == :signature_and_window", "true"},
  {"facts-trust", "f.trust == :not_evaluated", "true"},
  {"grant-digest-domain",
   "def grant_digest(compact, limits), do: CompactJws.hash(compact, limits)",
   "def grant_digest(compact, limits) do\n    with {:ok, _} <- CompactJws.scan(compact, limits), do: {:ok, :crypto.hash(:sha256, [<<\"BAP1-GRANT\", 0>>, compact])}\n  end"}
]

paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

run = fn changed, label, expected_exit ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(changed, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/budget_window/v1_test.exs")
  Code.require_file("test/bounded_authority_protocol/budget_window/corpus_test.exs")
  result = ExUnit.run()
  IO.puts("BUDGET_WINDOW_MUTATION_RESULT total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 14 and result.failures > 0, do: 42, else: if(result.total == 14 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected_exit and
           String.contains?(output, "BUDGET_WINDOW_MUTATION_RESULT total=14 failures=") do
    IO.puts(output)
    raise "budget window mutation #{label} did not produce expected test verdict: #{status}"
  end

  IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
end

run.(source, "unmodified", 0)

Enum.each(mutations, fn {label, old, replacement} ->
  unless length(:binary.matches(source, old)) == 1,
    do: raise("mutation #{label} does not have exactly one target")

  run.(String.replace(source, old, replacement, global: false), label, 42)
end)

compact_source = File.read!("lib/bounded_authority_protocol/v1/compact_jws.ex")

header_guard = """
  defp exact_signing_header?(:budget_window, members, bounds) when length(members) == 3 do
    case Map.new(members) do
"""

unless length(:binary.matches(compact_source, header_guard)) == 1,
  do: raise("budget window assembly header mutation does not have exactly one target")

IO.puts("budget window mutation battery: #{length(mutations)} mutants killed")
