# Each mutant is compiled only in a fresh VM's memory. The checkout and loaded
# application of the parent process remain unchanged; no application copy is made.
source = File.read!("lib/bounded_authority_protocol/signed_response/v1/codec.ex")

mutations = [
  {"signature", "Ed25519.verify_strict(", "true or Ed25519.verify_strict("},
  {"expected-key", "p.responder_key_id == key.key_id", "true"},
  {"expected-issuer", "p.iss == e.issuer", "true"},
  {"expected-audience", "p.aud == e.audience", "true"},
  {"expected-status", "p.status == e.status", "true"},
  {"expected-request", "FixedBytes.equal?(p.request_digest, e.request_digest)", "true"},
  {"expected-context", "FixedBytes.equal?(p.context_digest, e.context_digest)", "true"},
  {"expected-body", "FixedBytes.equal?(parsed.body_digest, hash_body(expected.content))", "true"},
  {"body-compared-with-itself",
   "FixedBytes.equal?(parsed.body_digest, hash_body(expected.content))",
   "FixedBytes.equal?(parsed.body_digest, parsed.body_digest)"},
  {"body-domain", "<<\"BAP1-RESPONSE-BODY\", 0>>", "<<\"BAP1-RESPONSE-BODY\">>"},
  {"zero-digest-claims", "Enum.all?(@nonzero_digests, &nonzero?(Map.fetch!(value, &1)))", "true"},
  {"zero-digest-expected", "digest?(e.request_digest) and nonzero?(e.request_digest)",
   "digest?(e.request_digest)"},
  {"containment-lower", "iat >= key.valid_from and", "true and"},
  {"containment-upper", "iat < key.valid_before", "true"},
  {"canonical-bytes", "canonical == bytes", "true"},
  {"closed-members", "Enum.sort(Enum.map(members, &elem(&1, 0))) == keys", "true"},
  {"version", "{:integer, 1} <- claims[\"v\"]", "{:integer, _} <- claims[\"v\"]"},
  {"status-range", "value >= 200 and value <= 599", "true"},
  {"provenance-count", "length(tokens) <= @provenance_tokens", "true"},
  {"provenance-alphabet", "b in [?., ?_, ?~, ?:, ?@, ?/, ?+, ?=, ?-]",
   "b in [?., ?_, ?~, ?:, ?@, ?/, ?+, ?=, ?-, ?\\s, ?,, ?\", ?#, ?%, ?;, 0x7F, 0xC3, 0xA9]"},
  {"provenance-token-length", "byte_size(token) <= @token_bytes", "true"},
  {"provenance-uniqueness", "map_size(Map.new(tokens, &{&1, true})) == length(tokens)", "true"},
  {"content-bound", "byte_size(content) <= bounds.response_body_bytes", "true"},
  {"compact-bound", "byte_size(compact) <= bounds.anchor_bytes", "true"},
  {"kid-binding-shape", "valid_kid?(value.responder_key_id, bounds)", "true"},
  {"facts-verification", "verification: :signature_and_binding,",
   "verification: :not_evaluated,"},
  {"body-hash-before-cheap-checks",
   "         {:ok, parsed} <- parse(compact, bounds),\n         true <- expected_matches?(parsed, expected),",
   "         {:ok, parsed} <- parse(compact, bounds),\n         true <- FixedBytes.equal?(parsed.body_digest, hash_body(expected.content)),\n         true <- expected_matches?(parsed, expected),"},
  {"expected-value-checks-removed", "         true <- valid_expected?(expected, bounds),\n",
   "         true <- expected == expected,\n"}
]

paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

run = fn changed, label, expected_exit ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(changed, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/signed_response/v1_test.exs")
  Code.require_file("test/bounded_authority_protocol/signed_response/corpus_test.exs")
  result = ExUnit.run()
  IO.puts("SIGNED_RESPONSE_MUTATION_RESULT total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 11 and result.failures > 0, do: 42, else: if(result.total == 11 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected_exit and
           String.contains?(output, "SIGNED_RESPONSE_MUTATION_RESULT total=11 failures=") do
    IO.puts(output)
    raise "signed response mutation #{label} did not produce expected test verdict: #{status}"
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
  defp exact_signing_header?(:signed_response, members, bounds) when length(members) == 3 do
    case Map.new(members) do
"""

unless length(:binary.matches(compact_source, header_guard)) == 1,
  do: raise("signed response assembly header mutation does not have exactly one target")

IO.puts("signed response mutation battery: #{length(mutations)} mutants killed")
