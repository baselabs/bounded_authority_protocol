# SPDX-License-Identifier: Apache-2.0

# Replay the evidence archive corpus in standalone ExUnit.
args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

code = """
ExUnit.start(autorun: false, seed: 42)
Code.require_file("test/conformance/evidence_archive_corpus_test.exs")
result = ExUnit.run()
System.halt(if result.total == 12 and result.failures == 0, do: 0, else: 1)
"""

{output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)
IO.write(output)

unless status == 0, do: raise("evidence archive corpus failed: exit=#{status}")
