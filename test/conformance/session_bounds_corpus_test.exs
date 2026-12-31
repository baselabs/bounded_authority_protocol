defmodule BoundedAuthorityProtocol.Conformance.SessionBoundsCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.Conformance.{Corpus, Report, Runner}

  @root "priv/conformance/attestation-profiles/session-bounds"
  @index "5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382"
  @count 287

  setup do
    assert function_exported?(Code.ensure_loaded!(Corpus), :load_session_bounds, 1),
           "session-bounds corpus loader is not implemented"

    files = Map.new(Path.wildcard(@root <> "/*.json"), &{Path.basename(&1), File.read!(&1)})
    %{files: files}
  end

  test "every independent indexed case and exact producer byte sequence agrees", %{files: files} do
    assert Base.encode16(:crypto.hash(:sha256, files["index.json"]), case: :lower) == @index
    {:ok, corpus} = Corpus.load_session_bounds(files)
    report = Report.build(corpus, Runner.run(corpus))
    assert report.total == @count
    assert report.agreed == @count
    assert report.disagreed == 0
    assert report.exit_status == 0
    assert report.agreement
  end

  test "missing extra corrupt and truncated indexed files cannot remove coverage", %{files: files} do
    [first | rest] = :json.decode(files["cases-1.json"])

    for altered <- [
          Map.delete(files, "cases-1.json"),
          Map.put(files, "extra.json", "[]"),
          Map.put(files, "cases-1.json", "[]"),
          Map.put(files, "index.json", "{}"),
          Map.put(files, "profile.json", "{broken}"),
          rewrite_file(files, "cases-1.json", rest),
          rewrite_file(files, "cases-1.json", [first, first | tl(rest)]),
          rewrite_file(files, "cases-1.json", [Map.put(first, "id", "") | rest])
        ] do
      assert Corpus.load_session_bounds(altered) == {:error, :invalid}
    end
  end

  test "the key and family census is independently recomputed", %{files: files} do
    index = :json.decode(files["index.json"])
    [first | rest] = index["public_key_fingerprints"]
    refute first == hd(rest)

    for changed <- [
          Map.put(index, "public_key_fingerprints", [hd(rest) | rest]),
          Map.put(index, "family_counts", %{}),
          Map.put(index, "case_count", @count - 1),
          Map.put(index, "private_material_tracked", true),
          Map.put(index, "files", nil),
          Map.put(index, "files", [nil])
        ] do
      assert Corpus.load_session_bounds(rewrite_file(files, "index.json", changed)) ==
               {:error, :invalid}
    end

    profile = :json.decode(files["profile.json"])

    assert Corpus.load_session_bounds(
             rewrite_file(files, "profile.json", %{
               profile
               | "verification_keys" => List.replace_at(profile["verification_keys"], 0, %{})
             })
           ) == {:error, :invalid}
  end

  test "malformed metadata and unknown kinds fail closed before execution", %{files: files} do
    assert Corpus.load_session_bounds(nil) == {:error, :invalid}
    [first | rest] = :json.decode(files["cases-1.json"])

    for {path, value} <- [
          {"index.json", nil},
          {"profile.json", nil},
          {"profile.json", %{}},
          {"cases-1.json", nil},
          {"cases-1.json", [nil]},
          {"cases-1.json", [Map.put(first, "kind", "unknown") | rest]},
          {"cases-1.json", [Map.put(first, "expected", nil) | rest]},
          {"cases-1.json", [Map.put(first, "bounds", nil) | rest]}
        ] do
      assert Corpus.load_session_bounds(rewrite_file(files, path, value)) == {:error, :invalid}
    end

    {path, rows} =
      Enum.find_value(files, fn {path, bytes} ->
        if String.starts_with?(path, "cases-") do
          rows = :json.decode(bytes)
          if Enum.any?(rows, &(&1["kind"] == "containment")), do: {path, rows}
        end
      end)

    damaged =
      Enum.map(rows, fn row ->
        if row["kind"] == "containment", do: Map.put(row, "context", nil), else: row
      end)

    assert Corpus.load_session_bounds(rewrite_file(files, path, damaged)) == {:error, :invalid}

    incomplete =
      Enum.map(rows, fn row ->
        if row["kind"] == "containment", do: Map.delete(row, "context"), else: row
      end)

    assert Corpus.load_session_bounds(rewrite_file(files, path, incomplete)) == {:error, :invalid}
  end

  test "damaged runtime expectations are disagreements rather than skipped rows", %{files: files} do
    {:ok, corpus} = Corpus.load_session_bounds(files)
    rows = Enum.flat_map(corpus.cases, &elem(&1, 1))
    canonical = Enum.find(rows, &(&1["kind"] == "canonical" and &1["expected"] == "valid"))

    statement =
      Enum.find(rows, &(&1["kind"] == "statement" and &1["expected"]["verify"] == "valid"))

    acknowledgment =
      Enum.find(rows, &(&1["kind"] == "acknowledgment" and &1["expected"]["verify"] == "valid"))

    session = Enum.find(rows, &(&1["kind"] == "session" and &1["expected"]["verify"] == "valid"))

    for changed <- [
          Map.put(canonical, "digest", Base.url_encode64(<<0::256>>, padding: false)),
          Map.put(statement, "compact", "invalid"),
          Map.put(acknowledgment, "context", nil),
          Map.put(session, "grant_compact", "invalid"),
          Map.put(canonical, "recipe", %{"name" => "unknown"}),
          Map.put(statement, "expected", %{"decode" => "invalid", "verify" => "valid"}),
          Map.put(statement, "expected", %{"decode" => "valid", "verify" => "invalid"}),
          session
          |> put_in(
            ["context", "intent", "bounds_digest"],
            Base.url_encode64(<<0::256>>, padding: false)
          )
          |> Map.put("expected", %{"verify" => "invalid"})
          |> Map.put("producer", true)
        ] do
      assert [{_, [%{agree: false}]}] =
               Runner.run(%{corpus | cases: [{"cases-1.json", [changed]}]})
    end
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
