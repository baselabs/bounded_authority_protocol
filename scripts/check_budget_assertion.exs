{output, status} =
  System.cmd(
    "mix",
    [
      "test",
      "test/bounded_authority_protocol/budget_assertion_test.exs",
      "test/conformance/budget_assertion_corpus_test.exs",
      "--seed",
      "42"
    ],
    stderr_to_stdout: true
  )

IO.write(output)
if status != 0, do: System.halt(1)
