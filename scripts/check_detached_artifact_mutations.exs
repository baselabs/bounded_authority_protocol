# Mutants compile only in a fresh VM's memory. No checkout or application copy is changed.
runtime_path = "lib/bounded_authority_protocol/v2/runtime.ex"
digest_path = "lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex"
framing_path = "lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex"
compact_path = "lib/bounded_authority_protocol/v1/compact_jws.ex"

runtime_mutations = [
  {"expected-hash-before-target", ":ok <- preflight_expected_target(expected, bounds, profile),",
   ":ok <- (:crypto.hash(:sha256, <<0>>); preflight_expected_target(expected, bounds, profile)),"},
  {"expected-target-before-key-cryptography",
   ":ok <- preflight_expected_target(expected, bounds, profile),", ":ok <- :ok,"},
  {"artifact-binding", "secure_equal?(proof.artifact_digest, expected.artifact_digest)", "true"},
  {"format-binding", "secure_equal?(proof.artifact_format, expected.artifact_format)", "true"},
  {"request-binding", "secure_equal?(proof.request_hash, request_hash)", "true"},
  {"grant-binding", "secure_equal?(proof.grant_hash, grant_hash)", "true"},
  {"holder-binding", "secure_equal?(proof.holder_thumbprint, grant.holder_thumbprint)", "true"},
  {"invocation-binding", "secure_equal?(proof.invocation_id, expected.invocation_id)", "true"},
  {"operation-binding", "secure_equal?(proof.operation, expected.operation)", "true"},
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
  {"selector-conjunction",
   "Selector.classify(operation.selectors, expected.cast_arguments, bounds)", ":match"},
  {"strict-signatures", "Ed25519.verify_strict(message, signature, public_key)", "true"},
  {"nonzero-decoder", "true <- nonzero_digest?(digest),",
   "true <- is_binary(digest) and byte_size(digest) == 32,"},
  {"nonzero-producer", "nonzero_digest?(proof.artifact_digest) and",
   "is_binary(proof.artifact_digest) and byte_size(proof.artifact_digest) == 32 and"},
  {"nonzero-expected", "nonzero_digest?(expected.artifact_digest) and",
   "is_binary(expected.artifact_digest) and byte_size(expected.artifact_digest) == 32 and"},
  {"profile-type", "true <- header[\"typ\"] == {:string, proof_type(profile)},", "true <- true,"},
  {"closed-payload",
   "do: closed_map_one_of(members, [@artifact_payload_keys, [\"nonce\" | @artifact_payload_keys]])",
   "do: {:ok, Map.new(members)}"},
  {"producer-segments",
   ":ok <- validate_produced_segments(profile, protected, payload_bytes, bounds)", ":ok <- :ok"},
  {"producer-decoded-segments",
   "true <- byte_size(protected) <= bounds.decoded_segment_bytes,\n         true <- byte_size(payload) <= bounds.decoded_segment_bytes,",
   "true <- true,"},
  {"producer-json-payload", "{:ok, _claims} <- Json.decode(payload, bounds)",
   "{:ok, _claims} <- {:ok, :null}"},
  {"assembly-input-shape",
   "true <- strict_shape?(input, @artifact_signing_fields),\n           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),\n           {:ok, _} <- parse_proof(compact, bounds, :detached_artifact)",
   "true <- true,\n           {:ok, compact} <- CompactJws.assemble(input, signature, bounds),\n           {:ok, _} <- parse_proof(compact, bounds, :detached_artifact)"},
  {"expected-shape", "strict_shape?(expected, @artifact_expected_fields) and", "true and"},
  {"proof-shape", "if strict_shape?(proof, @artifact_proof_fields),", "if true,"}
]

framing_mutations = [
  {"digest-domain", "<<\"BAP-ARTIFACT-PROOF\", 0, \"ARTIFACT\", 0>>",
   "<<\"BAP-ARTIFACT-PROOF\", 0, \"ARTIFACT\">>"}
]

digest_mutations = [
  {"whole-before-hash",
   "true <- byte_size(bytes) > 0 and byte_size(bytes) <= bounds.artifact_bytes,",
   "true <- byte_size(bytes) > 0 and (byte_size(bytes) <= bounds.artifact_bytes or (:crypto.hash_update(:crypto.hash_init(:sha256), bytes) == :never)),"},
  {"chunk-before-hash",
   "if valid_state?(state) and byte_size(bytes) <= state.limit - state.count do",
   "if valid_state?(state) and (byte_size(bytes) <= state.limit - state.count or (:crypto.hash_update(state.context, bytes) == :never)) do"},
  {"whole-direct-hash-before-bound",
   "true <- byte_size(bytes) > 0 and byte_size(bytes) <= bounds.artifact_bytes,",
   "true <- byte_size(bytes) > 0 and (byte_size(bytes) <= bounds.artifact_bytes or (:crypto.hash(:sha256, bytes) == :never)),"},
  {"chunk-direct-hash-before-bound",
   "if valid_state?(state) and byte_size(bytes) <= state.limit - state.count do",
   "if valid_state?(state) and (byte_size(bytes) <= state.limit - state.count or (:crypto.hash(:sha256, bytes) == :never)) do"},
  {"empty-stream", "valid_state?(state) and state.count > 0", "valid_state?(state)"},
  {"state-shape", "Enum.sort(Map.keys(state)) == Enum.sort(@fields) and", "true and"}
]

compact_mutations = [
  {"artifact-assembly-signature-gate", "true <- Ed25519.signature_gate?(signature),",
   "true <- input.kind == :detached_artifact_proof or Ed25519.signature_gate?(signature),"},
  {"artifact-assembly-header-type",
   "defp exact_signing_header?(:detached_artifact_proof, members, bounds)\n       when length(members) == 3 do\n    case Map.new(members) do\n      %{\n        \"alg\" => {:string, \"EdDSA\"},\n        \"jwk\" => jwk,\n        \"typ\" => {:string, \"ba+artifact-proof\"}",
   "defp exact_signing_header?(:detached_artifact_proof, members, bounds)\n       when length(members) == 3 do\n    case Map.new(members) do\n      %{\n        \"alg\" => {:string, \"EdDSA\"},\n        \"jwk\" => jwk,\n        \"typ\" => {:string, _type}"}
]

paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])
test_file = "test/bounded_authority_protocol/application_profile/detached_artifact_test.exs"

source_identity =
  :crypto.hash(:sha256, [
    File.read!(runtime_path),
    File.read!(digest_path),
    File.read!(framing_path),
    File.read!(compact_path),
    File.read!(test_file)
  ])
  |> Base.encode16(case: :lower)

evidence_dir =
  Path.join(
    System.tmp_dir!(),
    "bap-artifact-mutations-" <>
      source_identity <> "-" <> Integer.to_string(System.system_time(:microsecond))
  )

File.mkdir_p!(evidence_dir)

try do
  IO.puts("artifact mutation evidence: #{evidence_dir}")

  run = fn source, label, expected_exit ->
    code = """
    Code.compiler_options(ignore_module_conflict: true)
    Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
    {:ok, _} = Application.ensure_all_started(:stream_data)
    ExUnit.start(autorun: false, seed: 42, exclude: [:compiled_maximum])
    Code.require_file(#{inspect(test_file)})
    result = ExUnit.run()
    executed = result.total - result.excluded
    IO.puts("ARTIFACT_MUTATION_RESULT executed=" <> Integer.to_string(executed) <> " failures=" <> Integer.to_string(result.failures))
    System.halt(if executed == 15 and result.failures > 0, do: 42, else: if(executed == 15 and result.failures == 0, do: 0, else: 1))
    """

    {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)
    File.write!(Path.join(evidence_dir, label <> ".log"), output)

    unless status == expected_exit and
             String.contains?(output, "ARTIFACT_MUTATION_RESULT executed=15 failures=") do
      summary =
        output
        |> String.split("\n")
        |> Enum.filter(
          &(String.contains?(&1, "ARTIFACT_MUTATION_RESULT") or String.starts_with?(&1, "** ("))
        )
        |> Enum.join("\n")

      raise "artifact mutation #{label} failed its execution contract: exit=#{status} #{summary}"
    end

    IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
  end

  runtime = File.read!(runtime_path)
  run.(runtime, "unmodified", 0)

  for {path, mutations} <- [
        {runtime_path, runtime_mutations},
        {digest_path, digest_mutations},
        {framing_path, framing_mutations},
        {compact_path, compact_mutations}
      ] do
    source = File.read!(path)

    for {label, old, replacement} <- mutations do
      unless length(:binary.matches(source, old)) == 1,
        do: raise("artifact mutation #{label} must match exactly one target")

      run.(String.replace(source, old, replacement, global: false), label, 42)
    end
  end

  IO.puts(
    "detached artifact mutation battery: #{length(runtime_mutations) + length(digest_mutations) + length(framing_mutations) + length(compact_mutations)} mutants killed"
  )
after
  files = length(File.ls!(evidence_dir))
  File.rm_rf!(evidence_dir)
  IO.puts("artifact mutation temporary logs removed: #{files} files")
end

# Recovery mutants run in independent fresh VMs; source files are never modified.
# Pin the complete execution census beside its roster; test additions update this count.
recovery_test_count = 22

recovery_test_files = [
  "test/bounded_authority_protocol/application_profile/detached_artifact_recovery_test.exs",
  "test/bounded_authority_protocol/application_profile/detached_artifact_digest_corpus_test.exs",
  "test/bounded_authority_protocol/v1/jcs_validation_test.exs"
]

recovery_mutations = [
  {"lib/bounded_authority_protocol/v2/request_digest.ex", "projection-array-bound-deferred",
   "when count < bounds.array_items do", "when is_integer(count) do"},
  {"lib/bounded_authority_protocol/v2/request_digest.ex", "discarded-raw-serialization",
   "{:ok, projected, _nodes} <- typed(cast_arguments, bounds, 1, 2) do",
   "{:ok, _discarded_raw} <- Jcs.encode(cast_arguments, bounds),\n         {:ok, projected, _nodes} <- typed(cast_arguments, bounds, 1, 2) do"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "recovery-domain", "<<\"BAP-ARTIFACT-PROOF\", 0, \"RECOVERY\", 0>>",
   "<<\"BAP-ARTIFACT-PROOF\", 0, \"RECOVERY\">>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "frame-width", "<<byte_size(part)::unsigned-big-64>>", "<<byte_size(part)::unsigned-big-32>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "frame-endian", "<<byte_size(part)::unsigned-big-64>>",
   "<<byte_size(part)::unsigned-little-64>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "frame-length", "[<<byte_size(part)::unsigned-big-64>>, part]", "[part]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "scope-caller-order", "members.authority_scope,\n      members.caller_identity,",
   "members.caller_identity,\n      members.authority_scope,"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-authority_scope", "      members.authority_scope,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-caller_identity", "      members.caller_identity,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-invocation_id", "      members.invocation_id,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-grant_hash", "      members.grant_hash,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-artifact_digest", "      members.artifact_digest,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-artifact_format", "      members.artifact_format,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-request-material", "      members.artifact_format,\n      canonical\n",
   "      members.artifact_format\n"},
  {"lib/bounded_authority_protocol/v2/request_digest.ex", "operation-in-request",
   "[{:string, operation}, projected]", "[{:string, \"\"}, projected]"},
  {"lib/bounded_authority_protocol/v2/request_digest.ex", "arguments-in-request",
   "[{:string, operation}, projected]",
   "[{:string, operation}, {:array, [{:string, \"null\"}]}]"},
  {"lib/bounded_authority_protocol/v2/request_digest.ex", "numeric-identity",
   "scalar(\"float\", {:float, value}, bounds, nodes)",
   "scalar(\"integer\", {:float, value}, bounds, nodes)"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "request-facts-binding",
   "true <- secure_equal?(request_hash, facts.request_hash) do", "true <- true do"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "member-authority_scope",
   "valid_identifier?(members.authority_scope, bounds) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "member-caller_identity",
   "valid_identifier?(members.caller_identity, bounds) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "identifier-uri", "StringOrUri.valid?(value)",
   "true"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "member-shape",
   "strict_shape?(members, @recovery_members_fields) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "context-shape",
   "strict_shape?(context, @recovery_context_fields) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "facts-shape",
   "strict_shape?(facts, @artifact_facts_fields) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "facts-major", "facts.version === 2 and",
   "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "facts-marker",
   "facts.authorization === :not_evaluated and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "facts-digests",
   "valid_artifact_fact_digests?(facts) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "coherent-facts-times",
   "coherent_times?(facts.issued_at, facts.not_before, facts.expires_at) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "integral-proof-time",
   "is_integer(facts.proof_issued_at)", "true"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "nonzero-member-grant",
   "nonzero_digest?(members.grant_hash) and",
   "(is_binary(members.grant_hash) and byte_size(members.grant_hash) == 32) and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "nonzero-member-artifact",
   "nonzero_digest?(members.artifact_digest) and",
   "(is_binary(members.artifact_digest) and byte_size(members.artifact_digest) == 32) and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "caller-argument-bounds",
   "RequestDigest.canonical_bytes(members.operation, members.cast_arguments, bounds)",
   "RequestDigest.canonical_bytes(members.operation, members.cast_arguments, Bounds.maximum())"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "major-magnitude", "facts.version === 2 and",
   "abs(facts.version) <= bounds.integer_magnitude and facts.version === 2 and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "grant-time-magnitude",
   "facts.version === 2 and",
   "Enum.all?([facts.issued_at, facts.not_before, facts.expires_at], &(abs(&1) <= bounds.integer_magnitude)) and facts.version === 2 and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "proof-time-magnitude",
   "facts.version === 2 and",
   "abs(facts.proof_issued_at) <= bounds.integer_magnitude and facts.version === 2 and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "include-excluded-proof-id",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        Framing.recovery(members, canonical)",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        {:ok, recovery} = Framing.recovery(members, canonical)\n        {:ok, :crypto.hash(:sha256, [recovery, facts.proof_id])}"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "include-excluded-proof-time",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        Framing.recovery(members, canonical)",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        {:ok, recovery} = Framing.recovery(members, canonical)\n        {:ok, :crypto.hash(:sha256, [recovery, Integer.to_string(facts.proof_issued_at)])}"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "include-excluded-audience",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        Framing.recovery(members, canonical)",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        {:ok, recovery} = Framing.recovery(members, canonical)\n        {:ok, :crypto.hash(:sha256, [recovery, facts.matched_audience])}"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "include-excluded-holder",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        Framing.recovery(members, canonical)",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        {:ok, recovery} = Framing.recovery(members, canonical)\n        {:ok, :crypto.hash(:sha256, [recovery, facts.holder_thumbprint])}"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "encode-request-twice",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        Framing.recovery(members, canonical)",
   "true <- secure_equal?(request_hash, facts.request_hash) do\n        {:ok, _extra} = RequestDigest.canonical_bytes(members.operation, members.cast_arguments, bounds)\n        Framing.recovery(members, canonical)"}
]

recovery_inputs =
  Enum.uniq([
    runtime_path,
    framing_path,
    "lib/bounded_authority_protocol/v1/jcs.ex",
    "lib/bounded_authority_protocol/v2/request_digest.ex" | recovery_test_files
  ])

recovery_identity =
  :crypto.hash(:sha256, Enum.map(recovery_inputs, &File.read!/1)) |> Base.encode16(case: :lower)

recovery_evidence =
  Path.join(
    System.tmp_dir!(),
    "bap-recovery-mutations-" <>
      recovery_identity <> "-" <> Integer.to_string(System.system_time(:microsecond))
  )

File.mkdir_p!(recovery_evidence)

try do
  IO.puts("recovery mutation evidence: #{recovery_evidence}")

  recovery_run = fn source, label, expected_exit ->
    code = """
    Code.compiler_options(ignore_module_conflict: true)
    Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
    {:ok, _} = Application.ensure_all_started(:stream_data)
    ExUnit.start(autorun: false, seed: 42)
    Enum.each(#{inspect(recovery_test_files)}, &Code.require_file/1)
    result = ExUnit.run()
    IO.puts("RECOVERY_MUTATION_RESULT executed=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
    System.halt(if result.total == #{recovery_test_count} and result.failures > 0, do: 42, else: if(result.total == #{recovery_test_count} and result.failures == 0, do: 0, else: 1))
    """

    {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)
    File.write!(Path.join(recovery_evidence, label <> ".log"), output)

    unless status == expected_exit and
             String.contains?(
               output,
               "RECOVERY_MUTATION_RESULT executed=#{recovery_test_count} failures="
             ) do
      IO.write(output)

      raise "recovery mutation #{label} failed execution contract: expected_tests=#{recovery_test_count} exit=#{status}"
    end

    IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
  end

  recovery_run.(File.read!(runtime_path), "unmodified", 0)

  for {path, label, old, replacement} <- recovery_mutations do
    source = File.read!(path)

    unless length(:binary.matches(source, old)) == 1,
      do: raise("recovery mutation #{label} must match exactly one target")

    recovery_run.(String.replace(source, old, replacement, global: false), label, 42)
  end

  IO.puts("recovery mutation battery: #{length(recovery_mutations)} mutants killed")
after
  files = length(File.ls!(recovery_evidence))
  File.rm_rf!(recovery_evidence)
  IO.puts("recovery mutation temporary logs removed: #{files} files")
end

# Ingestion uses the same public alias and fresh-VM mutation mechanism.
Code.require_file("check_ingestion_mutations.exs", __DIR__)
