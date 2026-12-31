defmodule BoundedAuthorityProtocol.ArtifactLivebookTest do
  use ExUnit.Case, async: true

  @notebook Path.expand("../documentation/tutorials/notebooks/artifact-workflows.livemd", __DIR__)
  @output_marker ~s(<!-- livebook:{"output":true} -->)

  test "the artifact notebook runs every cell and displays the actual result" do
    source = File.read!(@notebook)

    [setup | cells] =
      Regex.scan(~r/^```elixir\n(.*?)^```(.*?)(?=^```elixir|\z)/ms, source,
        capture: :all_but_first
      )

    assert [setup_code, _] = setup
    assert setup_code =~ "Mix.install("
    assert setup_code =~ ~s({:bounded_authority_protocol, "== )
    assert length(cells) == 5
    assert length(String.split(source, @output_marker)) - 1 == length(cells) + 1

    Enum.reduce(cells, {[], Code.env_for_eval(file: @notebook)}, fn [code, prose],
                                                                    {binding, env} ->
      quoted = Code.string_to_quoted!(code, file: @notebook)
      {value, binding, env} = Code.eval_quoted_with_env(quoted, binding, env)
      [_, expected] = Regex.run(~r/<!-- livebook:\{"output":true\} -->\s*```\n(.*?)\n```/s, prose)
      assert inspect(value, pretty: true, width: 100) == expected
      assert IO.iodata_to_binary(Code.format_string!(code)) == String.trim(code)
      {binding, env}
    end)
  end
end
