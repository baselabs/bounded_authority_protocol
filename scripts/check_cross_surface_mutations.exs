source = File.read!("test/conformance/cross_surface_corpus_test.exs")
args = Enum.flat_map(Path.wildcard("_build/test/lib/*/ebin"), &["-pa", &1])

run = fn code, expected, label ->
  script =
    "ExUnit.start(autorun: false,seed: 42)\n" <>
      code <>
      "\nresult=ExUnit.run()\nSystem.halt(if result.total==1 and result.failures==0,do: 0,else: if(result.total==1 and result.failures>0,do: 42,else: 1))"

  {output, status} = System.cmd("elixir", args ++ ["-e", script], stderr_to_stdout: true)
  unless status == expected, do: raise(label <> ": " <> output)
  IO.puts(label <> if(status == 0, do: ": control passed", else: ": mutation killed"))
end

run.(source, 0, "unmodified")

for {label, needle, replacement} <- [
      {"route", "body[\"fields\"]", "body[\"document\"]"},
      {"tool", "assert sort(prepared.cast_arguments) == sort(expected)",
       "assert sort({:object, []}) == sort(expected)"},
      {"registered", "name = row[\"registered_document\"][\"argument\"]", "name = \"minimum\""}
    ] do
  unless length(:binary.matches(source, needle)) == 1, do: raise("ambiguous " <> label)
  run.(String.replace(source, needle, replacement, global: false), 42, label)
end
