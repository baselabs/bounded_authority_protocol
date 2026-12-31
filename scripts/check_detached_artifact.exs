# Execute the actual public CLI on the certified additive corpus. This script is outside lib/.
root = "priv/conformance/application-profiles/detached-artifact"
expected_index = "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3"
index = File.read!(Path.join(root, "index.json"))

unless Base.encode16(:crypto.hash(:sha256, index), case: :lower) == expected_index,
  do: raise("detached artifact certified index changed")

{output, status} =
  System.cmd("escript", [Path.expand("bounded_authority_conformance"), "--corpus", root],
    stderr_to_stdout: true
  )

if status != 0 do
  IO.write(output)
  System.halt(1)
end

{:ok, {:object, members}} = BoundedAuthorityProtocol.V1.Json.decode(output, %{})
report = Map.new(members)

unless report["format"] ==
         {:string, "bounded-authority-protocol-detached-artifact-conformance-report"} and
         report["agreement"] == {:boolean, true} and report["exit_status"] == {:integer, 0} and
         report["total"] == {:integer, 118} and report["agreed"] == {:integer, 118} and
         report["disagreed"] == {:integer, 0} and
         report["index_sha256_base64url"] ==
           {:string, Base.url_encode64(:crypto.hash(:sha256, index), padding: false)},
       do:
         raise("detached artifact executable report did not match the certified complete result")

IO.write(output)

# A fresh VM executes both saved digest families; ExUnit run state is never reused.
digest_test =
  "test/bounded_authority_protocol/application_profile/detached_artifact_digest_corpus_test.exs"

# A fixed census rejects an empty or incomplete corpus test run.
digest_test_count = 5

ingestion_test =
  "test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_corpus_test.exs"

code = """
ExUnit.start(autorun: false, seed: 42)
Code.require_file(#{inspect(digest_test)})
Code.require_file(#{inspect(ingestion_test)})
result = ExUnit.run()
unless result.total == #{digest_test_count} and result.failures == 0 do
  IO.puts(:stderr, "artifact digest corpus execution failed: expected=#{digest_test_count} tests=" <> Integer.to_string(result.total) <> " failures=" <> Integer.to_string(result.failures))
  System.halt(1)
end
"""

{digest_output, digest_status} =
  System.cmd("elixir", ["-pa", Mix.Project.compile_path(), "-e", code], stderr_to_stdout: true)

IO.write(digest_output)
if digest_status != 0, do: System.halt(1)
