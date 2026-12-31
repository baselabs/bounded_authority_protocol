# Run the actual pinned query corpus in a fresh VM, independent of the Mix test process.
args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

code = """
ExUnit.start(autorun: false, seed: 42)
Code.require_file("test/conformance/query_projection_corpus_test.exs")
result = ExUnit.run()
IO.puts("QUERY_CORPUS_VM tests=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
System.halt(if result.total == 2 and result.failures == 0, do: 0, else: 1)
"""

{output, status} =
  System.cmd(
    "python3",
    ["scripts/run_with_deadline.py", "120", "elixir"] ++ args ++ ["-e", code],
    stderr_to_stdout: true
  )

IO.write(output)

unless status == 0 and String.contains?(output, "QUERY_CORPUS_VM tests=2 failures=0") and
         String.contains?(output, ~s("rows":152)) and String.contains?(output, ~s("relations":31)) and
         String.contains?(output, ~s("engine_origin":8)),
       do: raise("query corpus failed execution/census contract: exit=#{status}")
