# Each mutant is compiled only in a fresh VM; no source checkout is changed.
runtime_path = "lib/bounded_authority_protocol/v2/runtime.ex"

request_path =
  "lib/bounded_authority_protocol/application_profile/permission_answer/request_encoding.ex"

compact_path = "lib/bounded_authority_protocol/v1/compact_jws.ex"
test_file = "test/bounded_authority_protocol/application_profile/permission_answer_test.exs"

runtime_mutations = [
  {"assembly-input-shape",
   "true <- strict_shape?(input, @artifact_signing_fields),\n           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),\n           {:ok, _} <- parse_proof(compact, bounds, :permission_answer)",
   "true <- true,\n           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),\n           {:ok, _} <- parse_proof(compact, bounds, :permission_answer)"},
  {"request-binding", "secure_equal?(proof.request_hash, request_hash)", "true"},
  {"grant-binding", "secure_equal?(proof.grant_hash, grant_hash)", "true"},
  {"holder-binding", "secure_equal?(proof.holder_thumbprint, grant.holder_thumbprint)", "true"},
  {"invocation-binding", "secure_equal?(proof.invocation_id, expected.invocation_id)", "true"},
  {"issuer-binding", "secure_equal?(grant.issuer, expected.issuer)", "true"},
  {"issuer-key-id", "secure_equal?(grant.key_id, trusted.key_id)", "true"},
  {"audience-binding", "Enum.any?(grant.audiences, &secure_equal?(&1, expected.audience))",
   "true"},
  {"grant-issued-edge", "grant.issued_at <= expected.evaluation_time + expected.clock_skew",
   "true"},
  {"grant-not-before-edge", "grant.not_before <= expected.evaluation_time + expected.clock_skew",
   "true"},
  {"grant-expiry-edge", "grant.expires_at > expected.evaluation_time - expected.clock_skew",
   "true"},
  {"proof-old-edge",
   "proof.issued_at >=\n             expected.evaluation_time - expected.proof_max_age - expected.clock_skew",
   "true"},
  {"proof-future-edge", "proof.issued_at <= expected.evaluation_time + expected.clock_skew",
   "true"},
  {"nonce-mode", "nonce_matches?(proof.nonce, expected.nonce)", "true"},
  {"selectors", "Selector.classify(operation.selectors, expected.cast_arguments, bounds)",
   ":match"},
  {"strict-signature", "Ed25519.verify_strict(message, signature, public_key)", "true"},
  {"profile-type", "true <- header[\"typ\"] == {:string, proof_type(profile)},", "true <- true,"},
  {"nonzero-digests", "true <- nonzero_digest?(grant_hash) and nonzero_digest?(request_hash)",
   "true <- true"},
  {"closed-payload",
   "do: closed_map_one_of(members, [@answer_payload_keys, [\"nonce\" | @answer_payload_keys]])",
   "do: {:ok, Map.new(members)}"},
  {"proof-shape", "true <- strict_shape?(proof, @answer_proof_fields),", "true <- true,"},
  {"envelope-shape", "true <- strict_shape?(envelope, @answer_envelope_fields),",
   "true <- true,"},
  {"expected-shape", "true <- strict_shape?(expected, @answer_expected_fields),",
   "true <- true,"},
  {"canonical-header", "{:ok, ^protected} <- Jcs.encode({:object, header}, bounds),",
   "{:ok, _} <- Jcs.encode({:object, header}, bounds),"},
  {"canonical-payload", "{:ok, ^claims} <- Jcs.encode({:object, payload}, bounds),",
   "{:ok, _} <- Jcs.encode({:object, payload}, bounds),"}
]

request_mutations = [
  {"digest-domain", "<<\"BAP-PERMISSION-ANSWER\", 0, \"REQUEST\", 0>>",
   "<<\"BAP-PERMISSION-ANSWER\", 0, \"REQUEST\">>"},
  {"framing-endian", "unsigned-big-64", "unsigned-little-64"},
  {"request-shape", "Enum.sort(Map.keys(request)) == Enum.sort(@fields)", "true"},
  {"option-membership", "selected in options", "true"},
  {"option-duplicates", "Enum.uniq(options) == options", "true"},
  {"opaque-controls",
   "Enum.all?(String.to_charlist(value), &(&1 not in 0..31 and &1 not in 127..159))", "true"}
]

compact_mutations = [
  {"assembly-signature-gate", "true <- Ed25519.signature_gate?(signature),",
   "true <- input.kind == :permission_answer_proof or Ed25519.signature_gate?(signature),"}
]

args = Path.wildcard("_build/test/lib/*/ebin") |> Enum.flat_map(&["-pa", &1])

run = fn source, label, expected_exit ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  {:ok, _} = Application.ensure_all_started(:stream_data)
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file(#{inspect(test_file)})
  result = ExUnit.run()
  executed = result.total - result.excluded
  IO.puts("PERMISSION_MUTATION_RESULT executed=" <> Integer.to_string(executed) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if executed == 25 and result.failures > 0, do: 42, else: if(executed == 25 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected_exit and
           String.contains?(output, "PERMISSION_MUTATION_RESULT executed=25 failures=") do
    # Print counts only; failing test diagnostics may contain caller-owned material.
    summary =
      output
      |> String.split("\n")
      |> Enum.filter(&String.starts_with?(&1, "PERMISSION_MUTATION_RESULT"))
      |> Enum.join("\n")

    raise "permission-answer mutant #{label}: exit=#{status} #{summary}"
  end

  IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
end

run.(File.read!(runtime_path), "unmodified", 0)

for {path, mutations} <- [
      {runtime_path, runtime_mutations},
      {request_path, request_mutations},
      {compact_path, compact_mutations}
    ] do
  source = File.read!(path)

  for {label, old, replacement} <- mutations do
    unless length(:binary.matches(source, old)) == 1,
      do: raise("mutant #{label} must match exactly one guard")

    run.(String.replace(source, old, replacement, global: false), label, 42)
  end
end

IO.puts(
  "permission-answer mutation battery: #{length(runtime_mutations) + length(request_mutations) + length(compact_mutations)} mutants killed"
)
