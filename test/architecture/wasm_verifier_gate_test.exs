# Offline artifact-gate checks use actual release DATA and creation-scoped mutations.
# Compile the actual standalone module before the test module, without running its CLI.
checker = Path.expand("../../scripts/check_wasm_verifier.exs", __DIR__)
{:__block__, _, [module, entry]} = Code.string_to_quoted!(File.read!(checker))

unless match?({:defmodule, _, _}, module) and
         Macro.to_string(entry) ==
           "BoundedAuthorityProtocol.WasmVerifierCheck.main(System.argv())",
       do: raise("artifact checker must retain its unconditional CLI entry")

Code.eval_quoted(module, [], file: checker)

defmodule BoundedAuthorityProtocol.WasmVerifierGateTest do
  use ExUnit.Case, async: false
  @moduletag timeout: 120_000
  @root Path.expand("../..", __DIR__)
  @checker Path.join(@root, "scripts/check_wasm_verifier.exs")
  @gate BoundedAuthorityProtocol.WasmVerifierCheck
  @mapped %{
    "sdks/rust/conformance/priv/conformance/application-profiles/offline-chain/index.json" =>
      "priv/conformance/application-profiles/offline-chain/index.json",
    "sdks/rust/conformance/priv/conformance/application-profiles/local-loopback-http/v1/index.json" =>
      "priv/conformance/application-profiles/local-loopback-http/v1/index.json",
    "sdks/rust/conformance/priv/conformance/application-profiles/detached-artifact/index.json" =>
      "priv/conformance/application-profiles/detached-artifact/index.json",
    "sdks/rust/conformance/priv/conformance/v1/corpus/index.json" =>
      "priv/conformance/v1/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/v2/corpus/index.json" =>
      "priv/conformance/v2/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/v3/corpus/index.json" =>
      "priv/conformance/v3/corpus/index.json",
    "sdks/rust/conformance/priv/conformance/strict-ed25519/index.json" =>
      "priv/conformance/strict-ed25519/index.json"
  }

  test "artifact alias selects test and preserves quality before package checks" do
    aliases = Mix.Project.config() |> Keyword.fetch!(:aliases)

    assert Keyword.fetch!(aliases, :"wasm_verifier.verify") ==
             ["run --no-start scripts/check_wasm_verifier.exs"]

    project = Mix.Project.get()
    preferred = project.cli() |> Keyword.fetch!(:preferred_envs)
    assert Keyword.fetch!(preferred, :"wasm_verifier.verify") == :test
    assert Keyword.fetch!(preferred, :"quality.package") == :test

    package = Keyword.fetch!(aliases, :"quality.package")
    assert Enum.count(package, &(&1 == "wasm_verifier.verify")) == 1

    assert Enum.find_index(package, &(&1 == "wasm_verifier.verify")) <
             Enum.find_index(package, &(&1 == "package.check"))
  end

  setup_all do
    # Evaluate only the actual script's module AST in this test VM. The CLI entry
    # remains unconditional in its source; no production test-mode bypass exists.
    {:__block__, _, [module, entry]} = Code.string_to_quoted!(File.read!(@checker))
    assert match?({:defmodule, _, _}, module)

    assert Macro.to_string(entry) ==
             "BoundedAuthorityProtocol.WasmVerifierCheck.main(System.argv())"

    assert function_exported?(@gate, :canonical, 1)
    assert function_exported?(@gate, :check!, 2)
    :ok
  end

  @tag :wasm_module_bytes
  test "actual shipped module bytes enforce imports start exports and memory independently" do
    assert function_exported?(@gate, :module_inventory!, 1)
    bytes = File.read!(bundle(@root, "bounded_authority_verifier.wasm"))
    record = json(@root, "build-record.json")
    sections = module_sections(bytes)
    assert encode_module(sections) == bytes

    assert module_inventory!(bytes) ==
             Map.take(record["inventory"], ~w(imports exports memory tables))

    imported = insert_section(sections, 2, <<1, 3, "env", 5, "probe", 0, 0>>)
    assert {2, <<1, _::binary>>} = List.keyfind(module_sections(imported), 2, 0)
    assert_raise RuntimeError, ~r/module import section/, fn -> module_inventory!(imported) end
    # A one-line mutation of the actual parser must break this same refusal assertion.
    # This is byte-inventory evidence; the changed module is never instantiated.
    source = File.read!(@checker)
    needle = ~s|ensure!(id != 2, "module import section")|
    assert length(:binary.matches(source, needle)) == 1
    mutant_source = String.replace(source, needle, "ensure!(true, \"module import section\")")

    {:__block__, _, [{:defmodule, meta, [_name, body]}, _entry]} =
      Code.string_to_quoted!(mutant_source)

    mutant = Module.concat(@gate, ImportControl)

    try do
      Code.eval_quoted({:defmodule, meta, [mutant, body]}, [], file: @checker)

      failure =
        assert_raise ExUnit.AssertionError, fn ->
          assert_raise RuntimeError, ~r/module import section/, fn ->
            mutant.module_inventory!(imported)
          end
        end

      IO.puts("WASM_IMPORT_GUARD_RED " <> Exception.message(failure))
    after
      :code.purge(mutant)
      :code.delete(mutant)
    end

    started = insert_section(sections, 8, <<0>>)
    assert_raise RuntimeError, ~r/module start section/, fn -> module_inventory!(started) end

    assert length(:binary.matches(bytes, "bap_request_ptr")) == 1
    renamed = :binary.replace(bytes, "bap_request_ptr", "bad_request_ptr")
    assert_raise RuntimeError, ~r/module export policy/, fn -> module_inventory!(renamed) end

    {6, globals} = List.keyfind(sections, 6, 0)
    {global_count, _global_entries} = module_u32(globals)
    name = "__heap_base"
    export = encode_u32(byte_size(name)) <> name <> <<3>> <> encode_u32(global_count)

    for {global, valid?} <- [
          {<<127, 0, 65, 0, 11>>, true},
          {<<127, 1, 65, 0, 11>>, false},
          {<<126, 0, 66, 0, 11>>, false}
        ] do
      changed =
        sections
        |> append_vector_entry(6, global)
        |> append_vector_entry(7, export)
        |> encode_module()

      if valid? do
        actual = module_inventory!(changed)

        assert Enum.find(actual["exports"], &(&1["name"] == name)) ==
                 %{
                   "name" => name,
                   "type" => %{"kind" => "global", "type" => "i32", "mutable" => false}
                 }
      else
        assert_raise RuntimeError, ~r/module export policy/, fn -> module_inventory!(changed) end
      end
    end

    {5, memory} = List.keyfind(sections, 5, 0)
    {1, memory} = module_u32(memory)
    {1, memory} = module_u32(memory)
    {initial, memory} = module_u32(memory)
    {maximum, <<>>} = module_u32(memory)
    assert maximum == 1024

    for {payload, cause} <- [
          {<<1, 0>> <> encode_u32(initial), "module memory flags"},
          {<<1, 3>> <> encode_u32(initial) <> encode_u32(maximum), "module memory flags"},
          {<<1, 5>> <> encode_u32(initial) <> encode_u32(maximum), "module memory flags"},
          {<<1, 1>> <> encode_u32(initial) <> encode_u32(1025), "module memory ceiling"},
          {<<1, 1, 128, 128, 128, 128, 16>>, "module u32 overflow"},
          {<<1, 1, 128>>, "module truncated u32"},
          {<<2, 1>> <>
             encode_u32(initial) <>
             encode_u32(maximum) <>
             <<1>> <> encode_u32(initial) <> encode_u32(maximum), "module memory count"}
        ] do
      changed = sections |> List.keyreplace(5, 0, {5, payload}) |> encode_module()
      assert_raise RuntimeError, Regex.compile!(cause), fn -> module_inventory!(changed) end
    end

    truncated = binary_part(bytes, 0, byte_size(bytes) - 1)
    assert_raise RuntimeError, ~r/module section size/, fn -> module_inventory!(truncated) end
  end

  @tag :repository_source_drift
  test "real repository inputs refuse each included root wrapper and lock drift" do
    for {path, cause} <- [
          {"sdks/rust/Cargo.toml", "local retained source bytes"},
          {"sdks/rust/Cargo.lock", "source_tree_sha256 mismatch"},
          {"sdks/rust/src/lib.rs", "source_tree_sha256 mismatch"},
          {"sdks/rust/wasm/rust-toolchain.toml", "source_tree_sha256 mismatch"},
          {"sdks/rust/wasm/guest/src/lib.rs", "source_tree_sha256 mismatch"},
          {"sdks/rust/wasm/build.py", "wrapper_schema_sha256 mismatch"},
          {"sdks/rust/wasm/bundle.py", "bundle generator source digest"},
          {"sdks/rust/wasm/host/Cargo.lock", "host_lock_sha256 mismatch"}
        ] do
      with_repository(fn directory ->
        assert is_map(check!(directory, :repository))
        target = Path.join(directory, path)
        File.write!(target, File.read!(target) <> "\n")
        assert_raise RuntimeError, Regex.compile!(cause), fn -> check!(directory, :repository) end
      end)
    end
  end

  test "real repository and source-free package entries report precise identity scope" do
    {output, status} = cli([])
    assert status == 0, output
    assert output =~ "repository source and artifact identity"
    {explicit, status} = cli(["--repository-root", @root])
    assert status == 0, explicit
    assert explicit =~ "repository source and artifact identity"

    with_package(fn package ->
      refute File.exists?(Path.join(package, "sdks"))
      {output, status} = cli(["--package-root", package])
      assert status == 0, output
      assert output =~ "package artifact identity; source inputs retained as provenance"
      refute output =~ "engine passed"
      refute output =~ "reproducible"
    end)

    {output, status} = cli(["--unknown"])
    assert status == 2
    assert output =~ "unknown arguments"
  end

  test "actual builder canonical bytes include metadata beyond wire ceiling and exact controls" do
    for name <- ["build-record.json", "sbom.cdx.json"] do
      raw = File.read!(Path.join([@root, "priv/wasm-verifier", name]))
      assert canonical(:json.decode(raw)) == raw
    end

    oversized = File.read!(Path.join(@root, "priv/wasm-verifier/sbom.cdx.json"))

    assert byte_size(oversized) > 65_536,
           "refresh actual oversized-artifact control if its dimensions change"

    assert canonical(%{"x" => [true, false, :null, 1, "a\u000b\n\"\\é"]}) ==
             ~S({"x":[true,false,null,1,"a\u000b\n\"\\é"]})

    for bad <- [%{"x" => 1.0}, %{"é" => 1}, %{"x" => 9_007_199_254_740_992}] do
      assert_raise RuntimeError, fn -> canonical(bad) end
    end
  end

  test "complete twelve-key schema canonical spelling and duplicate names refuse" do
    for transform <- [
          fn record -> Map.delete(record, "fuel") end,
          fn record -> Map.put(record, "allocation_instrumentation", %{}) end
        ] do
      with_package(fn package ->
        record = json(package, "build-record.json")
        write_json(package, "build-record.json", transform.(record))
        denied(package, "release record keys")
      end)
    end

    for prefix <- [
          "\n",
          "{\"artifact_sha256\":\"duplicate\",",
          "{\"\\u0061rtifact_sha256\":\"duplicate\","
        ] do
      with_package(fn package ->
        path = bundle(package, "build-record.json")
        raw = File.read!(path)

        corrupted =
          if prefix == "\n",
            do: prefix <> raw,
            else: prefix <> binary_part(raw, 1, byte_size(raw) - 1)

        File.write!(path, corrupted)

        denied(
          package,
          if(prefix == "\n",
            do: "canonical metadata bytes",
            else: "duplicate metadata object key"
          )
        )
      end)
    end
  end

  test "a real module byte and a coherent changed complete record cannot evade bindings" do
    with_package(fn package ->
      path = bundle(package, "bounded_authority_verifier.wasm")
      raw = File.read!(path)
      offset = byte_size(raw) - 1
      <<head::binary-size(^offset), last>> = raw
      File.write!(path, <<head::binary, Bitwise.bxor(last, 1)>>)
      denied(package, "artifact_sha256 mismatch")
    end)

    with_package(fn package ->
      record = json(package, "build-record.json")
      changed = update_in(record, ["fuel", "archive_maximum_consumed"], &(&1 + 1))

      changed =
        put_in(
          changed,
          ["fuel", "archive_budget"],
          changed["fuel"]["archive_maximum_consumed"] * 4
        )

      write_json(package, "build-record.json", changed)
      denied(package, "SBOM complete release binding")
    end)
  end

  test "existing route fuel cannot be increased by a coherent record edit" do
    with_package(fn package ->
      changed = update_in(json(package, "build-record.json"), ["fuel", "budget"], &(&1 + 1))
      write_json(package, "build-record.json", changed)
      denied(package, "frozen existing-route budget")
    end)
  end

  test "actual notice bytes whole roster and symlinks are separately refused" do
    with_package(fn package ->
      sbom = json(package, "sbom.cdx.json")

      entry =
        sbom["components"] |> Enum.flat_map(&files/1) |> Enum.find(&(&1["purpose"] == "license"))

      path = bundle(package, entry["path"])
      raw = File.read!(path)
      assert byte_size(raw) > 0
      <<first, rest::binary>> = raw
      File.write!(path, <<Bitwise.bxor(first, 1), rest::binary>>)
      denied(package, "retained file digest")
    end)

    with_package(fn package ->
      File.write!(bundle(package, "unexpected.txt"), "unexpected actual file")
      denied(package, "unexpected bundle entry")
    end)

    with_package(fn package ->
      path = bundle(package, "THIRD-PARTY-NOTICES")
      original = File.read!(path)
      sibling = Path.join(package, "notice-target")
      File.write!(sibling, original)
      File.rm!(path)
      File.ln_s!(sibling, path)
      denied(package, "nonregular/symlink")
    end)
  end

  test "real SBOM closure duplicate properties graph and content paths are checked" do
    for transform <- [
          fn sbom -> update_in(sbom, ["components"], &tl/1) end,
          fn sbom ->
            update_in(sbom, ["metadata", "properties"], fn props -> props ++ [hd(props)] end)
          end,
          fn sbom ->
            update_in(sbom, ["dependencies"], fn nodes ->
              artifact = sbom["metadata"]["component"]["bom-ref"]

              Enum.map(nodes, fn node ->
                if node["ref"] == artifact, do: %{node | "dependsOn" => []}, else: node
              end)
            end)
          end,
          fn sbom ->
            update_in(sbom, ["components"], fn [first | rest] ->
              props =
                Enum.map(first["properties"], fn p ->
                  if p["name"] == "bap:files" do
                    [entry | entries] = :json.decode(p["value"])
                    modified = [%{entry | "path" => "../outside.txt"} | entries]
                    %{p | "value" => canonical(modified)}
                  else
                    p
                  end
                end)

              [%{first | "properties" => props} | rest]
            end)
          end
        ] do
      with_package(fn package ->
        write_json(package, "sbom.cdx.json", transform.(json(package, "sbom.cdx.json")))
        denied(package, "wasm verifier check failed")
      end)
    end
  end

  test "license selector follows actual declarations OR choice AND completeness and slash spelling" do
    sbom = :json.decode(File.read!(Path.join(@root, "priv/wasm-verifier/sbom.cdx.json")))

    for component <- sbom["components"], component["type"] == "library" do
      props = Map.new(component["properties"], &{&1["name"], &1["value"]})

      assert license_choice!(props["bap:declared_license"], :json.decode(props["bap:source"])) ==
               props["bap:selected_license"]
    end

    assert license_choice!("Apache-2.0", %{"kind" => "path"}) ==
             "Apache-2.0"

    assert_raise RuntimeError, fn -> license_choice!("Apache-2.0", %{"kind" => "path"}) end
    assert_raise RuntimeError, fn -> license_choice!("Apache-2.0") end
    assert license_choice!("GPL-3.0-only OR MIT") == "MIT"
    assert license_choice!("MIT/Apache-2.0") == "MIT"

    assert license_choice!("MIT AND (GPL-3.0-only OR Apache-2.0)") ==
             "MIT AND Apache-2.0"

    for bad <- [
          "MIT AND GPL-3.0-only",
          "GPL-3.0-only",
          "MIT WITH LLVM-exception",
          "MIT AND",
          "(MIT OR Apache-2.0"
        ] do
      assert_raise RuntimeError, fn -> license_choice!(bad) end
    end
  end

  test "repository validation cannot silently downgrade on identical package inputs" do
    with_package(fn package ->
      assert is_map(check!(package, :package))
      assert_raise File.Error, fn -> check!(package, :repository) end
    end)
  end

  # The actual standalone module above is available before this test compiles.
  defp canonical(value) do
    gate = @gate
    gate.canonical(value)
  end

  defp license_choice!(value, source \\ %{"kind" => "registry"}) do
    gate = @gate
    gate.license_choice!(value, source)
  end

  defp check!(root, mode) do
    gate = @gate
    gate.check!(root, mode)
  end

  defp with_package(fun) do
    directory =
      Path.join(
        System.tmp_dir!(),
        "bounded-authority-wasm-data.#{System.unique_integer([:positive])}"
      )

    File.mkdir!(directory)

    try do
      File.mkdir!(Path.join(directory, "priv"))
      # Only the real distribution bundle/corpus bytes are cloned. No SDK, compiler,
      # application source, new workspace or canned module is introduced.
      File.cp_r!(
        Path.join(@root, "priv/wasm-verifier"),
        Path.join(directory, "priv/wasm-verifier")
      )

      record = json(directory, "build-record.json")

      targets =
        record["corpora"]
        |> Map.keys()
        |> Enum.flat_map(fn path ->
          cond do
            Map.has_key?(@mapped, path) -> [@mapped[path]]
            String.starts_with?(path, "priv/conformance/") -> [path]
            true -> []
          end
        end)
        |> Enum.uniq()

      Enum.each(targets, fn path ->
        destination = Path.join(directory, path)
        File.mkdir_p!(Path.dirname(destination))
        File.cp!(Path.join(@root, path), destination)
      end)

      {output, status} = cli(["--package-root", directory])
      assert status == 0, "real package positive control failed: " <> output
      fun.(directory)
    after
      File.rm_rf!(directory)
    end
  end

  defp with_repository(fun) do
    with_package(fn directory ->
      inputs =
        [
          "sdks/rust/Cargo.toml",
          "sdks/rust/Cargo.lock",
          "sdks/rust/LICENSE",
          "sdks/rust/NOTICE",
          "sdks/rust/src",
          "sdks/rust/wasm/rust-toolchain.toml",
          "sdks/rust/wasm/guest",
          "sdks/rust/wasm/host/src",
          "sdks/rust/wasm/host/Cargo.toml",
          "sdks/rust/wasm/host/Cargo.lock",
          "sdks/rust/wasm/host/build.rs",
          "sdks/rust/wasm/build.py",
          "sdks/rust/wasm/bundle.py",
          "sdks/rust/wasm/execution_receipts.py",
          "sdks/rust/wasm/dependency_features.py"
        ] ++ Map.keys(json(directory, "build-record.json")["corpora"])

      inputs
      |> Enum.flat_map(&repository_data_files/1)
      |> Enum.uniq()
      |> Enum.each(fn relative ->
        target = Path.join(directory, relative)
        File.mkdir_p!(Path.dirname(target))
        File.cp!(Path.join(@root, relative), target)
      end)

      refute File.exists?(Path.join(directory, ".git"))
      refute File.exists?(Path.join(directory, "mix.exs"))
      fun.(directory)
    end)
  end

  defp repository_data_files(relative) do
    if "target" in Path.split(relative) do
      []
    else
      case File.lstat!(Path.join(@root, relative)).type do
        :regular ->
          [relative]

        :directory ->
          @root
          |> Path.join(relative)
          |> File.ls!()
          |> Enum.flat_map(&repository_data_files(relative <> "/" <> &1))

        _other ->
          []
      end
    end
  end

  defp module_inventory!(bytes) do
    gate = @gate
    gate.module_inventory!(bytes)
  end

  defp module_sections(<<0, 97, 115, 109, 1, 0, 0, 0, rest::binary>>),
    do: module_sections(rest, [])

  defp module_sections(<<>>, acc), do: Enum.reverse(acc)

  defp module_sections(<<id, rest::binary>>, acc) do
    {size, rest} = module_u32(rest)
    <<body::binary-size(^size), tail::binary>> = rest
    module_sections(tail, [{id, body} | acc])
  end

  defp encode_module(sections),
    do:
      IO.iodata_to_binary([
        <<0, 97, 115, 109, 1, 0, 0, 0>>,
        Enum.map(sections, fn {id, body} -> [<<id>>, encode_u32(byte_size(body)), body] end)
      ])

  defp insert_section(sections, id, body) do
    refute List.keymember?(sections, id, 0)
    {before, after_section} = Enum.split_while(sections, &(elem(&1, 0) < id))
    encode_module(before ++ [{id, body} | after_section])
  end

  defp append_vector_entry(sections, id, entry) do
    {^id, body} = List.keyfind(sections, id, 0)
    {count, entries} = module_u32(body)
    List.keyreplace(sections, id, 0, {id, encode_u32(count + 1) <> entries <> entry})
  end

  defp module_u32(bytes, shift \\ 0, value \\ 0)

  defp module_u32(<<byte, rest::binary>>, shift, value) when shift < 35 do
    value = Bitwise.bor(value, Bitwise.bsl(Bitwise.band(byte, 127), shift))
    if byte < 128, do: {value, rest}, else: module_u32(rest, shift + 7, value)
  end

  defp encode_u32(value) when value < 128, do: <<value>>

  defp encode_u32(value),
    do:
      <<Bitwise.bor(Bitwise.band(value, 127), 128)>> <>
        encode_u32(Bitwise.bsr(value, 7))

  defp bundle(root, name), do: Path.join([root, "priv/wasm-verifier", name])
  defp json(root, name), do: :json.decode(File.read!(bundle(root, name)))

  defp files(c),
    do:
      c["properties"]
      |> Enum.find(&(&1["name"] == "bap:files"))
      |> Map.fetch!("value")
      |> :json.decode()

  defp write_json(root, name, value),
    do: File.write!(bundle(root, name), canonical(value))

  # The test module supplies the finite timeout; the CLI needs only Elixir on Mac/Linux.
  defp cli(args),
    do:
      System.cmd(
        System.find_executable("elixir") || raise("existing Elixir executable required"),
        [@checker | args],
        stderr_to_stdout: true
      )

  defp denied(package, cause) do
    {output, status} = cli(["--package-root", package])
    assert status == 1, output
    assert output =~ cause, output
  end
end
