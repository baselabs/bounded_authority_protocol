{output, status} =
  System.cmd("mix", ["test", "test/conformance/cross_surface_corpus_test.exs", "--seed", "42"],
    stderr_to_stdout: true
  )

IO.write(output)
if status != 0, do: System.halt(1)
