# Each mutant runs in a fresh VM; no checkout file is modified.
mutations = [
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "policy-domain",
   "<<\"BAP-SESSION-BOUNDS\", 0, \"BOUNDS\", 0>>", "<<\"BAP-SESSION-BOUNDS\", 0, \"BOUNDS\">>"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "policy-framing",
   "byte_size(bytes)::unsigned-big-64", "byte_size(bytes)::unsigned-little-64"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "closed-record",
   "Enum.sort(Map.keys(value)) == Map.get(@shapes, module)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "policy-digest",
   "f.bounds_digest == policy_digest!(policy!(f.sandbox_bounds, b), b)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-issuer-key",
   "f.issuer_key_id == e.trusted_issuer.key_id", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-issuer",
   "f.issuer == e.issuer", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-audience",
   "f.audience == e.audience", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-build",
   "f.build_identity == e.build_identity", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-nonce",
   "f.nonce == e.nonce", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-decision",
   "f.decision_id == e.decision_id", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-issued",
   "f.issued_at <= e.evaluation_time + e.clock_skew", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-not-before",
   "f.not_before <= e.evaluation_time + e.clock_skew", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-expiry",
   "f.expires_at > e.evaluation_time - e.clock_skew", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "seen-nonce",
   "e.nonce not in e.seen_nonces", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "seen-duplicates",
   "Enum.uniq(e.seen_nonces) == e.seen_nonces", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "key-window-lower",
   "iat >= key.valid_from", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "key-window-upper",
   "iat < key.valid_before", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "statement-signature",
   "Ed25519.verify_strict(p.message, p.signature, e.trusted_issuer.public_key)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-signature",
   "Ed25519.verify_strict(parsed.message, parsed.signature, key.public_key)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-key-id",
   "f.host_key_id == key.key_id", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-bounds-digest",
   "f.bounds_digest == statement.bounds_digest", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-statement-digest",
   "f.statement_digest == statement.statement_digest", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-invocation",
   "f.invocation_id == expected.invocation_id", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-session",
   "f.session_id == expected.session_id", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "ack-coverage",
   "require!(coverage?(f.mechanisms, policy))", "require!(true)"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "canonical-json",
   "unwrap!(Jcs.encode(typed, b)) == bytes", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "canonical-policy-order",
   "require!(policy!(policy, b) == object)", "policy!(policy, b)"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "requested-directory",
   "require!(covered?(context.working_directory, \"read\", roots))", "require!(true)"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "root-mode",
   "(mode == \"read\" or r[\"mode\"] == \"write\")", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "root-segment-boundary",
   "String.starts_with?(path, r[\"path\"] <> \"/\")", "String.starts_with?(path, r[\"path\"])"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "remote-endpoint",
   "s[\"url\"] in policy[\"network_destinations\"]", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "local-readable-root",
   "covered?(s[\"command\"], \"read\", roots)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "local-command-pattern",
   "Enum.any?(policy[\"command_patterns\"], &command_matches?(&1, s))", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "exact-executable",
   "pattern[\"executable\"] == server[\"command\"]", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "destination-fixed-point",
   "Uri.normalize(value, b) == {:ok, value}", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "mechanism-duplicates",
   "Enum.uniq(names) == names and (not ordered? or sorted == entries)",
   "not ordered? or sorted == entries"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "mechanism-order",
   "(not ordered? or sorted == entries)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "coverage-member-count",
   "length(entries) == map_size(expected)", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "coverage-applicability",
   "e[\"mechanism\"] in Map.get(expected, e[\"member\"], [])", "true"},
  {"lib/bounded_authority_protocol/session_bounds/codec.ex", "nonzero-digest", "value != @zero",
   "true"},
  {"lib/bounded_authority_protocol/session_bounds.ex", "session-bounds-digest",
   "e.intent.bounds_digest == statement.bounds_digest", "true"},
  {"lib/bounded_authority_protocol/session_bounds.ex", "session-statement-digest",
   "e.intent.statement_digest == statement.statement_digest", "true"},
  {"lib/bounded_authority_protocol/session_bounds.ex", "session-challenge",
   "nonce: {:required, statement.nonce}", "nonce: :not_required"},
  {"lib/bounded_authority_protocol/v1/compact_jws.ex", "assembly-signature",
   "true <- Ed25519.signature_gate?(signature),",
   "true <- input.kind in [:session_bounds, :enforcement_acknowledgment] or Ed25519.signature_gate?(signature),"}
]

args = Path.wildcard("_build/test/lib/*/ebin") |> Enum.flat_map(&["-pa", &1])

run = fn source, label, expected_exit ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  {:ok, _} = Application.ensure_all_started(:stream_data)
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/session_bounds_test.exs")
  Code.require_file("test/conformance/session_bounds_corpus_test.exs")
  result = ExUnit.run()
  executed = result.total - result.excluded
  IO.puts("SESSION_MUTATION_RESULT executed=" <> Integer.to_string(executed) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if executed == 64 and result.failures > 0, do: 42, else: if(executed == 64 and result.failures == 0, do: 0, else: 1))
  """

  # The checks are sequential; bounded child schedulers avoid exhausting worker
  # thread limits when another qualification process is running.
  {output, status} =
    System.cmd("elixir", ["--erl", "+S 4:4 +SDcpu 2 +SDio 2"] ++ args ++ ["-e", code],
      stderr_to_stdout: true
    )

  unless status == expected_exit and
           String.contains?(output, "SESSION_MUTATION_RESULT executed=64 failures=") do
    summary =
      output
      |> String.split("\n")
      |> Enum.filter(&String.starts_with?(&1, "SESSION_MUTATION_RESULT"))
      |> Enum.join("\n")

    startup =
      if summary == "" do
        output
        |> String.split("\n")
        |> Enum.filter(
          &String.starts_with?(&1, ["Failed to create", "Can not execute", "** (", "error:"])
        )
        |> Enum.map_join("\n", &String.slice(&1, 0, 200))
      else
        ""
      end

    raise "session-bounds mutant #{label}: exit=#{status} #{summary} #{startup}"
  end

  IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
end

run.(File.read!("lib/bounded_authority_protocol/session_bounds/codec.ex"), "unmodified", 0)

for {path, label, old, replacement} <- mutations do
  source = File.read!(path)

  unless length(:binary.matches(source, old)) == 1,
    do: raise("mutant #{label} must match exactly one guard")

  run.(String.replace(source, old, replacement, global: false), label, 42)
end

IO.puts("session-bounds mutation battery: #{length(mutations)} mutants killed")
