# Replay both pinned profiles with the same standalone ExUnit path as the tool-call corpus.
args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

code = """
ExUnit.start(autorun: false, seed: 42)
Code.require_file("test/conformance/host_request_profiles_test.exs")
result = ExUnit.run()
System.halt(if result.total == 5 and result.failures == 0, do: 0, else: 1)
"""

{output, status} = System.cmd("elixir", args ++ ["-e", code], stderr_to_stdout: true)
IO.write(output)

unless status == 0, do: raise("host request profile corpus failed: exit=#{status}")
