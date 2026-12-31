defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCallErrorBoundaryTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall

  # Targeted runs do not load OTP's optional coverage tool. The coverage run
  # imports the actual child VM's data only while its cover_server is running.
  @compile {:no_warn_undefined,
            [{:cover, :is_compiled, 1}, {:cover, :import, 1}, {:cover, :analyse, 3}]}

  @root Path.expand("../../..", __DIR__)
  @moduletag timeout: 120_000

  test "a real unavailable codec is contained and the actual code is restored" do
    {output, status} = run_probe(:intact)
    IO.puts(output)
    assert status == 0, output
    assert output =~ "CODEC_UNAVAILABLE_CLOSED"
    assert output =~ "RESTORED_BASELINE_OK"
  end

  # Public only within this test module so the one-off non-vacuity proof uses
  # exactly the same fresh-VM probe, without adding work to each mutation case.
  def run_probe(mode) when mode in [:intact, :without_boundary] do
    directory =
      Path.join(System.tmp_dir!(), "tool-call-codec-#{System.unique_integer([:positive])}")

    File.mkdir!(directory)
    beam = Path.join(Mix.Project.compile_path(), Atom.to_string(ToolCall) <> ".beam")
    expected_sha = sha(File.read!(beam))
    cover_file = Path.join(directory, "actual.coverdata")

    try do
      {output, status} =
        System.cmd(
          "python3",
          [
            "scripts/run_with_deadline.py",
            "110",
            "elixir",
            "-pa",
            Mix.Project.compile_path(),
            "-e",
            child_code(),
            "--",
            @root,
            Path.expand(beam),
            Atom.to_string(mode),
            cover_file
          ],
          cd: @root,
          stderr_to_stdout: true
        )

      assert output =~ "TOOL_CALL_BEAM_SHA=" <> expected_sha
      assert sha(File.read!(beam)) == expected_sha

      import_coverage(mode, status, cover_file, beam)

      {output, status}
    after
      File.rm_rf!(directory)
    end
  end

  defp import_coverage(:intact, 0, cover_file, beam) do
    if Process.whereis(:cover_server) do
      case :cover.is_compiled(ToolCall) do
        {:file, compiled} ->
          assert Path.expand(to_string(compiled)) == Path.expand(beam)
          :ok = :cover.import(String.to_charlist(cover_file))
          {:ok, calls} = :cover.analyse(ToolCall, :calls, :line)
          line = rescue_line()
          assert {{ToolCall, line}, count} = List.keyfind(calls, {ToolCall, line}, 0)
          assert count > 0
          IO.puts("PARENT_RESCUE_COVERAGE line=#{line} calls=#{count}")

        false ->
          :ok
      end
    end
  end

  defp import_coverage(_mode, _status, _cover_file, _beam), do: :ok

  defp rescue_line do
    @root
    |> Path.join(
      "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex"
    )
    |> File.read!()
    |> String.split("\n")
    |> Enum.with_index(1)
    |> Enum.find_value(fn {text, line} ->
      if String.trim(text) == "_error -> {:error, :invalid}", do: line
    end)
  end

  defp sha(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)

  defp child_code do
    ~S"""
    alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
    alias BoundedAuthorityProtocol.V1.Jcs
    [root, beam, mode, cover_file] = System.argv()
    original_beam = File.read!(beam)
    hash = fn bytes -> Base.encode16(:crypto.hash(:sha256, bytes), case: :lower) end
    IO.puts("TOOL_CALL_BEAM_SHA=" <> hash.(original_beam))
    source_path = Path.join(root, "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex")
    source = File.read!(source_path)
    directory = Path.join(root, "priv/conformance/application-profiles/tool-call-artifact")
    index_raw = File.read!(Path.join(directory, "index.json"))
    true = hash.(index_raw) == "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5"
    index = :json.decode(index_raw)
    files = Map.new(index["files"], fn entry ->
      bytes = File.read!(Path.join(directory, entry["path"]))
      true = hash.(bytes) == entry["sha256"]
      {entry["path"], bytes}
    end)
    row = Enum.find(:json.decode(files["cases.json"])["cases"], &(&1["id"] == "CallToolRequestParams-positive"))
    true = row["expected"]["verdict"] == "valid"
    raw = binary_part(files["raw-frames.bin"], row["raw_offset"], row["raw_bytes"])
    context = struct!(Module.concat(ToolCall, ToolCallContext),
      artifact_format: row["context"]["artifact_format"], operation: row["context"]["operation"],
      required_capabilities: row["context"]["required_capabilities"],
      transit_metadata_keys: row["context"]["transit_metadata_keys"])
    limits = Map.new(row["bounds"], fn {key, value} -> {String.to_existing_atom(key), value} end)
    if mode == "intact" do
      {:ok, _} = :cover.start()
      {:ok, ToolCall} = :cover.compile_beam(String.to_charlist(beam))
    else
      {ast, 1} = Macro.postwalk(Code.string_to_quoted!(source), 0, fn
        {:fixed, _, [{:fn, _, [{:->, _, [[], body]}]}]}, count -> {body, count + 1}
        node, count -> {node, count}
      end)
      Code.compile_quoted(ast, source_path)
    end
    expected = Base.url_decode64!(row["expected"]["artifact_base64url"], padding: false)
    baseline = fn ->
      {:ok, prepared} = ToolCall.prepare(raw, context, limits)
      true = prepared.artifact == expected
      true = prepared.credentials.grant == row["expected"]["grant"]
      true = prepared.credentials.proof == row["expected"]["proof"]
    end
    baseline.()
    {Jcs, codec_binary, codec_file} = :code.get_object_code(Jcs)
    ebin = Path.dirname(beam) |> String.to_charlist()
    true = :code.del_path(ebin)
    :code.purge(Jcs)
    true = :code.delete(Jcs)
    :code.purge(Jcs)
    false = :code.is_loaded(Jcs)
    :non_existing = :code.which(Jcs)
    outcome = try do
      ToolCall.prepare(raw, context, limits)
    rescue
      error in UndefinedFunctionError -> {:undefined_codec, error.module, error.function, error.arity}
    after
      true = :code.add_patha(ebin)
      {:module, Jcs} = :code.load_binary(Jcs, codec_file, codec_binary)
      if mode == "without_boundary" do
        :code.purge(ToolCall)
        {:module, ToolCall} = :code.load_binary(ToolCall, String.to_charlist(beam), original_beam)
        :code.purge(ToolCall)
      end
    end
    baseline.()
    IO.puts("RESTORED_BASELINE_OK")
    if mode == "intact" do
      {:error, :invalid} = outcome
      :ok = :cover.export(String.to_charlist(cover_file), ToolCall)
      IO.puts("CODEC_UNAVAILABLE_CLOSED")
    else
      {:undefined_codec, Jcs, :encode, 2} = outcome
      IO.puts("ACTUAL_UNDEFINED_FUNCTION_ERROR codec=Jcs function=encode arity=2")
      System.halt(1)
    end
    """
  end
end
