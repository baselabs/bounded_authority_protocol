{output, status} =
  System.cmd(
    "mix",
    [
      "test",
      "test/bounded_authority_protocol/consumption_record_test.exs",
      "test/conformance/consumption_record_corpus_test.exs",
      "--seed",
      "42"
    ],
    stderr_to_stdout: true
  )

IO.write(output)
if status != 0, do: System.halt(1)
