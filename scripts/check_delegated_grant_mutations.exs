# Compile each guard deletion only inside a fresh VM; no installed source is replaced.
paths = Path.wildcard("_build/test/lib/*/ebin")
args = Enum.flat_map(paths, &["-pa", &1])

mutations = [
  {"offline-path-dropped", "lib/bounded_authority_protocol/delegation.ex",
   "offline_path: offline_path", "offline_path: nil"},
  {"offline-path-link-omitted", "lib/bounded_authority_protocol/delegation.ex",
   "path ++ [offline_entry(compact, child.limits)]", "path"},
  {"offline-path-digest-unbound", "lib/bounded_authority_protocol/delegation.ex",
   "digest: :crypto.hash(:sha256, compact), count: limits.count",
   "digest: :crypto.hash(:sha256, <<>>), count: limits.count"},
  {"online-leaf-offline-path", "lib/bounded_authority_protocol/delegation.ex",
   "if(limits, do: path, else: nil)", "path"},
  {"selector-object-order", "lib/bounded_authority_protocol/delegation.ex",
   "Enum.any?(selectors, &SharedSelector.semantic_equal?(selector, &1))",
   "Enum.any?(selectors, &(elem(&1,0) != :x and (elem(selector,1) == elem(&1,1))))"},
  {"leaf-context", "lib/bounded_authority_protocol/delegation.ex",
   "leaf.issuer == expected.issuer and expected.audience in leaf.audiences", "true"},
  {"leaf-live", "lib/bounded_authority_protocol/delegation.ex", "true <- live?(leaf, expected)",
   "true <- true"},
  {"withdrawal-issuer", "lib/bounded_authority_protocol/delegation.ex",
   "attestor: attestor,\n             issuer: expected.issuer,",
   "attestor: attestor,\n             issuer: assertion.iss,"},
  {"root-freshness", "lib/bounded_authority_protocol/delegation.ex",
   "            limits\n\n          _ ->", "            nil\n\n          _ ->"},
  {"leaf-freshness", "lib/bounded_authority_protocol/delegation.ex", "            value.limits",
   "            nil"},
  {"budget-headroom", "lib/bounded_authority_protocol/budget_assertion.ex",
   "ca.decoded.cap - ca.decoded.spent <= pa.decoded.cap - pa.decoded.spent", "true"},
  {"root-window", "lib/bounded_authority_protocol/delegation.ex",
   "window?(root_grant.issued_at, key)", "true"},
  {"canonical-header", "lib/bounded_authority_protocol/delegation.ex",
   "{:ok, ^hb} <- Jcs.encode({:object, hm}, bounds)",
   "{:ok, _hb} <- Jcs.encode({:object, hm}, bounds)"},
  {"canonical-payload", "lib/bounded_authority_protocol/delegation.ex",
   "{:ok, ^pb} <- Jcs.encode({:object, pm}, bounds)",
   "{:ok, _pb} <- Jcs.encode({:object, pm}, bounds)"},
  {"parent-digest", "lib/bounded_authority_protocol/delegation.ex",
   "FixedBytes.equal?(child.parent_digest, :crypto.hash(:sha256, parent))", "true"},
  {"holder-binding", "lib/bounded_authority_protocol/delegation.ex",
   "FixedBytes.equal?(thumb, grant.holder_thumbprint)", "true"},
  {"link-signature", "lib/bounded_authority_protocol/delegation.ex",
   "signature?(compact, child.signer_public_key, bounds)", "true"},
  {"root-signature", "lib/bounded_authority_protocol/delegation.ex",
   ":ok <- root_signature(root, root_grant, root_limits, key, expected, bounds)", ":ok <- :ok"},
  {"operations", "lib/bounded_authority_protocol/delegation.ex",
   "true <- attenuates_operations?(parent, compact, bounds)", "true <- true"},
  {"audience-subset", "lib/bounded_authority_protocol/delegation.ex",
   "Enum.all?(child.grant.audiences, &(&1 in grant.audiences))", "true"},
  {"remaining-depth", "lib/bounded_authority_protocol/delegation.ex", "child.depth <= depth - 1",
   "true"},
  {"offline-attenuation", "lib/bounded_authority_protocol/delegation.ex",
   "true <- attenuates_offline?(limits, child.limits)", "true <- true"},
  {"time-attenuation", "lib/bounded_authority_protocol/delegation.ex",
   "child.grant.not_before >= grant.not_before and\n             child.grant.expires_at <= grant.expires_at",
   "true"},
  {"fresh-withdrawal", "lib/bounded_authority_protocol/delegation.ex",
   "expected.evaluation_time - assertion.iat <= fresh", "true"},
  {"withdrawal-root", "lib/bounded_authority_protocol/delegation.ex",
   "FixedBytes.equal?(digest, :crypto.hash(:sha256, root))", "true"},
  {"withdrawal-order", "lib/bounded_authority_protocol/delegation.ex",
   "true <- ordered?(withdrawn)", "true <- true"},
  {"withdrawn-grant", "lib/bounded_authority_protocol/delegation.ex",
   "not Enum.any?(content, &FixedBytes.equal?(&1, :crypto.hash(:sha256, compact)))", "true"},
  {"holder-not-root", "lib/bounded_authority_protocol/delegation.ex",
   "not Enum.any?(\n             expected.root_keys,\n             &FixedBytes.equal?(&1.public_key, child.signer_public_key)\n           )",
   "true"},
  {"budget-floor", "lib/bounded_authority_protocol/budget_assertion.ex",
   "expected.child_min_seq >= expected.parent_min_seq", "true"},
  {"budget-window", "lib/bounded_authority_protocol/budget_assertion.ex",
   "ca.decoded.window_start >= pa.decoded.window_start and\n             ca.decoded.window_end <= pa.decoded.window_end",
   "true"},
  {"budget-cap-currency", "lib/bounded_authority_protocol/budget_assertion.ex",
   "ca.decoded.cap <= pa.decoded.cap and ca.decoded.currency == pa.decoded.currency", "true"}
]

run = fn source, expected, label ->
  code = """
  Code.compiler_options(ignore_module_conflict: true)
  Code.compile_string(#{inspect(source, limit: :infinity, printable_limit: :infinity)})
  ExUnit.start(autorun: false, seed: 42)
  Code.require_file("test/bounded_authority_protocol/delegation_test.exs")
  Code.require_file("test/conformance/delegated_grant_corpus_test.exs")
  Code.require_file("test/bounded_authority_protocol/budget_assertion_test.exs")
  result = ExUnit.run()
  IO.puts("DELEGATION_MUTATION total=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(if result.total == 24 and result.failures > 0, do: 42, else: if(result.total == 24 and result.failures == 0, do: 0, else: 1))
  """

  {output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)

  unless status == expected and
           String.contains?(output, "DELEGATION_MUTATION total=24 failures="),
         do: raise(label <> ": " <> output)

  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(File.read!("lib/bounded_authority_protocol/delegation.ex"), 0, "unmodified")

for {name, path, needle, replacement} <- mutations do
  source = File.read!(path)
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous mutation " <> name)
  run.(String.replace(source, needle, replacement, global: false), 42, name)
end
