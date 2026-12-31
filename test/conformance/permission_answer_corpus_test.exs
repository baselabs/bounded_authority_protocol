defmodule BoundedAuthorityProtocol.Conformance.PermissionAnswerCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.Conformance.{Corpus, Report, Runner}
  alias BoundedAuthorityProtocol.V1.{Jcs, Json}

  @root "priv/conformance/application-profiles/permission-answer"
  @index "f4200c7c1ac6e679185a4e4a6a0d04e13f5737cdec0fb793edae74ad5c890095"

  setup do
    assert function_exported?(Code.ensure_loaded!(Corpus), :load_permission_answer, 1),
           "permission-answer corpus loader is not implemented"

    files = Map.new(Path.wildcard(@root <> "/*.json"), &{Path.basename(&1), File.read!(&1)})
    %{files: files}
  end

  test "all certified independent cases execute with exact producer bytes and no skips", %{
    files: files
  } do
    assert Base.encode16(:crypto.hash(:sha256, files["index.json"]), case: :lower) == @index
    {:ok, corpus} = Corpus.load_permission_answer(files)
    results = Runner.run(corpus)
    report = Report.build(corpus, results)
    assert report.total == 115
    assert report.agreed == 115
    assert report.disagreed == 0
    assert report.exit_status == 0
    assert report.agreement
  end

  test "inventory hashes and truncation cannot silently remove cases", %{files: files} do
    for altered <- [
          Map.delete(files, "digest-cases.json"),
          Map.put(files, "extra.json", "[]"),
          Map.put(files, "digest-cases.json", "[]"),
          rewrite_file(files, "digest-cases.json", tl(:json.decode(files["digest-cases.json"]))),
          Map.put(files, "index.json", "{}"),
          Map.put(files, "profile.json", "{broken}")
        ] do
      assert Corpus.load_permission_answer(altered) == {:error, :invalid}
    end
  end

  test "the public key census is recomputed rather than accepted as metadata", %{files: files} do
    index = :json.decode(files["index.json"])
    [first | rest] = index["public_key_fingerprints"]
    altered = Map.put(index, "public_key_fingerprints", [hd(rest) | rest])
    refute first == hd(rest)
    bytes = IO.iodata_to_binary(:json.encode(altered))

    assert Corpus.load_permission_answer(Map.put(files, "index.json", bytes)) ==
             {:error, :invalid}
  end

  test "duplicate case IDs are refused even with an updated file hash", %{files: files} do
    path = "digest-cases.json"
    {:ok, {:array, [first | rest]}} = Json.decode(files[path], %{})
    {:ok, bytes} = Jcs.encode({:array, [first, first | tl(rest)]}, %{})
    {:ok, {:object, members}} = Json.decode(files["index.json"], %{})
    {"files", {:array, entries}} = List.keyfind(members, "files", 0)

    entries =
      Enum.map(entries, fn {:object, fields} = entry ->
        if List.keyfind(fields, "path", 0) == {"path", {:string, path}} do
          {:object,
           List.keyreplace(
             fields,
             "sha256",
             0,
             {"sha256", {:string, Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)}}
           )}
        else
          entry
        end
      end)

    {:ok, index} =
      Jcs.encode(
        {:object, List.keyreplace(members, "files", 0, {"files", {:array, entries}})},
        %{}
      )

    altered = files |> Map.put(path, bytes) |> Map.put("index.json", index)
    assert Corpus.load_permission_answer(altered) == {:error, :invalid}
  end

  test "malformed corpus shapes and incomplete family metadata fail closed", %{files: files} do
    assert Corpus.load_permission_answer(nil) == {:error, :invalid}

    for {path, value} <- [
          {"index.json", nil},
          {"index.json", %{"files" => nil}},
          {"profile.json", nil},
          {"profile.json", %{}},
          {"proof-cases-1.json", nil},
          {"proof-cases-1.json", [nil]},
          {"proof-cases-1.json", [%{"expected_overrides" => nil}]},
          {"digest-cases.json", [nil]}
        ] do
      assert Corpus.load_permission_answer(rewrite_file(files, path, value)) == {:error, :invalid}
    end

    index = :json.decode(files["index.json"])

    for replacement <- [nil, [nil]] do
      bytes = IO.iodata_to_binary(:json.encode(Map.put(index, "files", replacement)))

      assert Corpus.load_permission_answer(Map.put(files, "index.json", bytes)) ==
               {:error, :invalid}
    end

    [first | rest] = :json.decode(files["proof-cases-1.json"])

    for row <- [
          Map.put(first, "expected_overrides", nil),
          Map.put(first, "expected", nil),
          Map.delete(first, "compact")
        ] do
      assert Corpus.load_permission_answer(
               rewrite_file(files, "proof-cases-1.json", [row | rest])
             ) == {:error, :invalid}
    end

    assert Corpus.load_permission_answer(rewrite_file(files, "proof-cases-1.json", rest)) ==
             {:error, :invalid}
  end

  test "runner reports disagreement for damaged expected context and invalid producer controls",
       %{files: files} do
    {:ok, corpus} = Corpus.load_permission_answer(files)
    profile = :json.decode(files["profile.json"])
    [row | _] = :json.decode(files["proof-cases-1.json"])
    damaged = Map.put(row, "expected_overrides", %{"request" => nil})

    invalid_producer =
      row
      |> Map.put("compact", "invalid")
      |> Map.put("expected", %{"decode" => "invalid", "verify" => "invalid"})
      |> Map.put("producer", true)

    wrong_decode = Map.put(row, "expected", %{"decode" => "invalid", "verify" => "valid"})
    malformed_request = Map.put(row, "expected_overrides", %{"request" => 1})

    for changed <- [damaged, invalid_producer, wrong_decode, malformed_request] do
      results = Runner.run(%{corpus | cases: [{"proof-cases-1.json", [changed]}]})
      assert [{_, [%{agree: false}]}] = results
    end

    {:ok, digest_rows} = Json.decode(files["digest-cases.json"], %{})
    assert match?({:array, [_ | _]}, digest_rows)
    # A correct decode verdict with a wrong verification expectation is disagreement.
    row = Map.put(row, "expected", %{"decode" => "valid", "verify" => "invalid"})

    assert [{_, [%{agree: false}]}] =
             Runner.run(%{corpus | cases: [{"proof-cases-1.json", [row]}]})

    assert is_map(profile)
  end

  defp rewrite_file(files, "index.json", value),
    do: Map.put(files, "index.json", IO.iodata_to_binary(:json.encode(value)))

  defp rewrite_file(files, path, value) do
    bytes = IO.iodata_to_binary(:json.encode(value))
    index = :json.decode(files["index.json"])

    entries =
      Enum.map(index["files"], fn entry ->
        if entry["path"] == path,
          do: Map.put(entry, "sha256", Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)),
          else: entry
      end)

    files
    |> Map.put(path, bytes)
    |> Map.put("index.json", IO.iodata_to_binary(:json.encode(Map.put(index, "files", entries))))
  end
end
