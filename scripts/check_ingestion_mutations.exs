# Each mutant is compiled in a fresh VM; no checkout, application copy, or disk overlay changes.
mutations = [
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-version", "      integers.version,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-issuer", "      facts.issuer,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-grant_id", "      facts.grant_id,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-matched_audience", "      facts.matched_audience,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-issuer_key_fingerprint", "      facts.issuer_key_fingerprint,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-holder_thumbprint", "      facts.holder_thumbprint,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-issued_at", "      integers.issued_at,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-not_before", "      integers.not_before,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-expires_at", "      integers.expires_at,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-proof_id", "      facts.proof_id,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-invocation_id", "      facts.invocation_id,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-operation", "      facts.operation,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-proof_issued_at", "      integers.proof_issued_at,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-grant_hash", "      facts.grant_hash,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-request_hash", "      facts.request_hash,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-artifact_digest", "      facts.artifact_digest,\n", ""},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-fact-artifact_format", "      facts.artifact_digest,\n      facts.artifact_format\n",
   "      facts.artifact_digest\n"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex", "domain",
   "@ingestion_prefix <<\"BAP-ARTIFACT-PROOF\", 0, \"INGESTION\", 0>>",
   "@ingestion_prefix <<\"BAP-ARTIFACT-PROOF\", 0, \"INGESTION\">>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "fact-order", "      facts.issuer,\n      facts.grant_id,",
   "      facts.grant_id,\n      facts.issuer,"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "nested-width", "<<length::unsigned-big-64>>", "<<length::unsigned-big-32>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "nested-endian", "<<length::unsigned-big-64>>", "<<length::unsigned-little-64>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "nested-length-value", "<<length::unsigned-big-64>>", "<<length+1::unsigned-big-64>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "integer-width", "<<value::signed-big-64>>", "<<value::signed-big-32>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "integer-endian", "<<value::signed-big-64>>", "<<value::signed-little-64>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "integer-text", "<<value::signed-big-64>>", "Integer.to_string(value)"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "integer-negative-sign", "<<value::signed-big-64>>", "<<abs(value)::signed-big-64>>"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-facts-outer", "[@ingestion_prefix, facts_outer, record_outer, retention]",
   "[@ingestion_prefix, facts_frames, record_outer, retention]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-record-outer", "[@ingestion_prefix, facts_outer, record_outer, retention]",
   "[@ingestion_prefix, facts_outer, record_frames, retention]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-record-id", "[record.record_id, integers.evaluation_time]",
   "[integers.evaluation_time]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-record-time", "[record.record_id, integers.evaluation_time]", "[record.record_id]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-pointer-location", "[pointer.location, pointer.generation]", "[pointer.generation]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "omit-pointer-generation", "[pointer.location, pointer.generation]", "[pointer.location]"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex", "bytes-tag",
   "{:ok, [<<0>>, frames]}", "{:ok, [\"00\", frames]}"},
  {"lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
   "pointer-tag", "{:ok, [<<1>>, frames]}", "{:ok, [\"01\", frames]}"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "fact-magnitude",
   "true <- valid_ingestion_fact_integers?(facts, bounds),", "true <- true,"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-record-shape",
   "strict_shape?(record, @ingestion_record_fields) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-record-id",
   "valid_identifier?(record.record_id, bounds) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-record-time",
   "ingestion_integer?(record.evaluation_time, bounds) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-pointer-shape",
   "strict_shape?(pointer, @retained_pointer_fields) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-pointer-location",
   "valid_retained_text?(pointer.location, bounds.retention_location_bytes) and", "true and"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "refusal-pointer-generation",
   "valid_retained_text?(pointer.generation, bounds.object_version_bytes)", "true"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "inverse-argument-policy",
   "true <- valid_ingestion_fact_integers?(facts, bounds),",
   "true <- valid_ingestion_fact_integers?(facts, bounds),\n           true <- bounds.jcs_bytes >= 32,"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "native-facts-contract",
   "true <- valid_recovery_facts?(facts, bounds),\n           true <- valid_ingestion_fact_integers?(facts, bounds),",
   "true <- true,\n           true <- valid_ingestion_fact_integers?(facts, bounds),"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "retained-digest-nonzero",
   "defp valid_ingestion_retention?({:bytes_digest, digest}, _bounds),\n    do: nonzero_digest?(digest)",
   "defp valid_ingestion_retention?({:bytes_digest, digest}, _bounds),\n    do: is_binary(digest) and byte_size(digest) == 32"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "retained-digest-width",
   "defp valid_ingestion_retention?({:bytes_digest, digest}, _bounds),\n    do: nonzero_digest?(digest)",
   "defp valid_ingestion_retention?({:bytes_digest, digest}, _bounds),\n    do: is_binary(digest) and digest != <<0::256>>"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "pointer-utf8",
   "do: is_binary(value) and byte_size(value) in 1..maximum and String.valid?(value)",
   "do: is_binary(value) and byte_size(value) in 1..maximum"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "inverse-pointer-uri",
   "do: is_binary(value) and byte_size(value) in 1..maximum and String.valid?(value)",
   "do: is_binary(value) and byte_size(value) in 1..maximum and String.valid?(value) and StringOrUri.valid?(value)"},
  {"lib/bounded_authority_protocol/v2/runtime.ex", "inverse-RF8",
   "      is_integer(facts.proof_issued_at)\n",
   "      is_integer(facts.proof_issued_at) and valid_ingestion_fact_integers?(facts, bounds)\n"}
]

test_files = [
  "test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_test.exs",
  "test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_corpus_test.exs"
]

expected_tests = 12
source_paths = Enum.uniq(Enum.map(mutations, &elem(&1, 0)))

inputs =
  source_paths ++
    test_files ++
    [
      "lib/bounded_authority_protocol/v1/bounds.ex",
      "priv/conformance/application-profiles/detached-artifact-digests/index.json"
    ]

identity = :crypto.hash(:sha256, Enum.map(inputs, &File.read!/1)) |> Base.encode16(case: :lower)

evidence =
  Path.join(
    System.tmp_dir!(),
    "bap-ingestion-mutations-" <>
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
    IO.puts("INGESTION_MUTATION_RESULT executed=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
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
               "INGESTION_MUTATION_RESULT executed=#{expected_tests} failures="
             ) do
      IO.write(output)
      raise "ingestion mutation #{label} failed execution contract: exit=#{status}"
    end

    IO.puts("#{label}: #{if status == 0, do: "control passed", else: "mutation killed"}")
    %{"name" => label, "exit" => status, "expected_tests" => expected_tests}
  end

  control = run.(File.read!("lib/bounded_authority_protocol/v2/runtime.ex"), "unmodified", 0)

  results =
    for {path, label, old, replacement} <- mutations do
      source = File.read!(path)

      unless length(:binary.matches(source, old)) == 1,
        do: raise("ingestion mutation #{label} must match exactly one target")

      run.(String.replace(source, old, replacement, global: false), label, 42)
    end

  unless identity ==
           :crypto.hash(:sha256, Enum.map(inputs, &File.read!/1)) |> Base.encode16(case: :lower),
         do: raise("ingestion source changed during mutations")

  receipt = %{
    "state" => "passed",
    "source_sha256" => identity,
    "control" => control,
    "mutants_killed" => length(results),
    "results" => results,
    "temporary_overlays" => 0,
    "aggregate_sha256" =>
      :crypto.hash(:sha256, File.read!(aggregate)) |> Base.encode16(case: :lower),
    "historical_uint64_allocation" => "unmaterialized/not_executed; excluded"
  }

  File.write!(Path.join(evidence, "receipt.json"), [:json.encode(receipt), "\n"])
  IO.puts("ingestion mutation battery: #{length(results)} mutants killed")
after
  File.rm_rf!(evidence)
end
