Code.require_file("../../tools/quality_exit_guard.exs", __DIR__)

defmodule BoundedAuthorityProtocol.QueryProjectionGateTest do
  use ExUnit.Case, async: false

  import BoundedAuthorityProtocol.QualityExitGuard,
    only: [quality_scripts: 3, assert_no_success_exit!: 2]

  test "portable command deadlines preserve output, failures, and descendant cleanup" do
    {output, status} =
      System.cmd("python3", ["scripts/test_run_with_deadline.py"], stderr_to_stdout: true)

    assert status == 0, output
    assert String.contains?(output, "Ran 3 tests"), output
  end

  test "every script running inside quality preserves the parent VM on success" do
    aliases =
      Map.new(Mix.Project.config()[:aliases], fn {name, commands} ->
        {Atom.to_string(name), commands}
      end)

    paths = quality_scripts("quality", aliases, MapSet.new()) |> Enum.uniq()
    assert "scripts/check_query_projection_mutations.exs" in paths
    assert "scripts/check_query_projection.exs" in paths
    assert "scripts/check_ingestion_mutations.exs" in paths

    for path <- paths do
      assert_no_success_exit!(Code.string_to_quoted!(File.read!(path)), path)
    end
  end

  test "the quality guard refuses a successful halt at every top-level position" do
    path = "scripts/check_query_projection_mutations.exs"
    {:__block__, metadata, forms} = Code.string_to_quoted!(File.read!(path))
    halt = Code.string_to_quoted!("System.halt(0)")

    for position <- [0, div(length(forms), 2), length(forms)] do
      changed = {:__block__, metadata, List.insert_at(forms, position, halt)}
      error = assert_raise RuntimeError, fn -> assert_no_success_exit!(changed, path) end
      assert Exception.message(error) =~ "System.halt(0)"
    end

    for code <- [
          "System.halt()",
          "System.halt(if true, do: 0, else: 1)",
          ":erlang.halt(0)",
          "Other.halt(System.halt(0))",
          "if status != 0, do: System.halt(status)"
        ] do
      assert_raise RuntimeError, fn ->
        assert_no_success_exit!(Code.string_to_quoted!(code), path)
      end
    end
  end

  test "the quality guard distinguishes failure exits and child source data" do
    for code <- [
          "unless valid, do: System.halt(1)",
          "if status != 0, do: System.halt(1)",
          ~S|code = "System.halt(0)"|,
          "defmodule Child do; def main, do: System.halt(1); end",
          "def main, do: exit({:shutdown, 2})",
          "def main, do: Kernel.exit({:shutdown, 2})",
          "quote do: System.halt(0)"
        ] do
      assert_no_success_exit!(Code.string_to_quoted!(code), "control.exs")
    end
  end

  for {code, index} <-
        Enum.with_index([
          "def main, do: System.halt(0)",
          "System.halt(0).next()",
          "alias Elixir.{System}; def main, do: System.halt(0)",
          "defp main, do: System.halt()",
          "defmacro main, do: System.halt(0)",
          "defmacrop main, do: :init.stop()",
          "def main, do: exit(:normal)",
          "def main, do: exit({:shutdown, 0})",
          "def main, do: Kernel.exit(:normal)",
          "def main, do: :erlang.exit(:normal)",
          "def main, do: exit(reason)",
          "alias System, as: Machine; def main, do: Machine.halt(0)",
          "alias Kernel, as: K; def main, do: K.exit(:normal)",
          "defmodule Child do; alias System, as: Machine; def main, do: Machine.halt(0); end",
          "apply(System, :halt, [0])",
          "Kernel.apply(System, :halt, [0])",
          ":erlang.apply(:init, :stop, [0])",
          "alias System, as: Machine; apply(Machine, :halt, [0])",
          "def main, do: apply(:erlang, :halt, [0])",
          "apply(Kernel, :exit, [:normal])",
          "Kernel.apply(:erlang, :exit, [{:shutdown, 0}])"
        ]) do
    test "the quality guard refuses exit variant #{index}" do
      assert_raise RuntimeError, fn ->
        assert_no_success_exit!(Code.string_to_quoted!(unquote(code)), "tampered.exs")
      end
    end
  end

  test "quoted source and unrelated aliases do not count as process exits" do
    for code <- [
          "quote do; def main, do: System.halt(0); end",
          ~S|source = "def main, do: System.halt(0)"|,
          "alias Unrelated.System, as: System; System.halt(0)"
        ] do
      assert_no_success_exit!(Code.string_to_quoted!(code), "control.exs")
    end
  end

  test "the real WasmVerifierCheck main body cannot terminate quality successfully" do
    path = "scripts/check_wasm_verifier.exs"
    source = File.read!(path)
    assert String.contains?(source, "def main(arguments) do")

    mutated =
      String.replace(
        source,
        "def main(arguments) do",
        "def main(arguments) do\n    System.halt(0)",
        global: false
      )

    refute source == mutated

    assert_raise RuntimeError, fn ->
      assert_no_success_exit!(Code.string_to_quoted!(mutated), path)
    end
  end

  test "each standalone quality alias guards its scripts before any other task" do
    aliases = Mix.Project.config()[:aliases]

    scripts = %{
      "quality.checks" => "scripts/check_architecture.exs",
      "quality.corpus" => "scripts/regen_verdict_digests.exs",
      "quality.tests" => "scripts/check_verification_performance.exs",
      "quality.mutations" => "scripts/check_spec_facts_mutations.exs",
      "quality.package" => "scripts/check_wasm_verifier.exs",
      "quality.conformance" => "scripts/check_conformance_mutations.exs",
      "quality.profiles" => "scripts/check_query_projection_mutations.exs"
    }

    assert Enum.sort(Map.keys(scripts)) == Enum.sort(Keyword.fetch!(aliases, :quality))

    source_root = File.cwd!()
    root = Path.join(System.tmp_dir!(), "bap-quality-entry-#{System.unique_integer([:positive])}")
    File.mkdir_p!(root)

    try do
      for directory <- ["scripts", "tools", "spec"],
          do: File.cp_r!(Path.join(source_root, directory), Path.join(root, directory))

      File.cd!(root, fn ->
        for {section, path} <- scripts do
          [guard | _tasks] = Keyword.fetch!(aliases, String.to_existing_atom(section))
          assert is_function(guard, 1), "#{section} must check parent-VM exits before its tasks"
          assert guard.([]) == :ok

          File.write!(path, "System.halt(0)\n" <> File.read!(path))
          error = assert_raise RuntimeError, ~r/successful parent-VM exit/, fn -> guard.([]) end
          assert Exception.message(error) =~ path
        end
      end)
    after
      File.rm_rf!(root)
    end
  end

  test "literal require and eval paths are followed recursively with cycle protection" do
    root = Path.join(System.tmp_dir!(), "bap-quality-exit-#{System.unique_integer([:positive])}")
    File.mkdir_p!(root)

    try do
      main = Path.join(root, "main.exs")
      first = Path.join(root, "first.exs")
      second = Path.join(root, "second.exs")
      File.write!(main, ~S|alias Code, as: Loader; Loader.require_file("first.exs", __DIR__)|)

      File.write!(
        first,
        ~S|alias Code, as: Loader; Loader.eval_file(Path.join(__DIR__, "second.exs"))|
      )

      File.write!(
        second,
        ~S|Code.require_file("main.exs", __DIR__); def main, do: System.halt(0)|
      )

      paths = quality_scripts("run --no-start #{main}", %{}, MapSet.new()) |> Enum.uniq()
      assert paths |> Enum.map(&Path.expand/1) |> Enum.sort() == Enum.sort([main, first, second])

      assert_raise RuntimeError, fn ->
        Enum.each(paths, &assert_no_success_exit!(Code.string_to_quoted!(File.read!(&1)), &1))
      end
    after
      File.rm_rf!(root)
    end
  end
end
