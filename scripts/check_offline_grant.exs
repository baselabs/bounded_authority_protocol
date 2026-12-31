{output, status} =
  System.cmd(
    "mix",
    [
      "test",
      "test/bounded_authority_protocol/offline_grant_test.exs",
      "test/conformance/offline_grant_corpus_test.exs",
      "--seed",
      "42"
    ],
    stderr_to_stdout: true
  )

IO.write(output)
if status != 0, do: System.halt(1)
