# Run the actual pinned corpus through the public constructor in a fresh VM.
test_file = "test/conformance/tool_call_artifact_corpus_test.exs"
args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

code = """
ExUnit.start(autorun: false, seed: 42)
Code.require_file(#{inspect(test_file)})
result = ExUnit.run()
IO.puts("TOOL_CALL_CORPUS_VM tests=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
System.halt(if result.total == 1 and result.failures == 0, do: 0, else: 1)
"""

{output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)
IO.write(output)

unless status == 0 and
         String.contains?(output, "TOOL_CALL_CORPUS cases=745 valid=111 invalid=634") and
         String.contains?(output, "TOOL_CALL_CORPUS_VM tests=1 failures=0"),
       do: raise("tool-call corpus failed execution/census contract: exit=#{status}")
