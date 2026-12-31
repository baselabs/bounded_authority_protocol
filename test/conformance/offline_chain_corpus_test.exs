defmodule BoundedAuthorityProtocol.OfflineChainCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.V1
  @folder "priv/conformance/application-profiles/offline-chain"
  @index "1daa107f2dd8e959a508925e78c555b1a689f5989c696264f6d3a792111dbe33"

  defp bytes(v), do: Base.url_decode64!(v, padding: false)

  defp build(module, value, raw_fields) do
    fields = Map.keys(module.__struct__()) -- [:__struct__]

    struct!(
      module,
      Map.new(fields, fn field ->
        v = value[Atom.to_string(field)]

        {field,
         cond do
           field == :bounds -> %{}
           field in raw_fields -> bytes(v)
           v == "unbounded" -> :unbounded
           true -> v
         end}
      end)
    )
  end

  test "independently signed mixed archives preserve every expected verdict and count" do
    index = File.read!(Path.join(@folder, "index.json"))
    assert Base.encode16(:crypto.hash(:sha256, index), case: :lower) == @index

    for entry <- :json.decode(index)["files"] do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@folder, entry["path"]))),
               case: :lower
             ) == entry["sha256"]
    end

    for row <- :json.decode(File.read!(Path.join(@folder, "cases.json"))) do
      input = row["input"]
      exp = input["expected"]

      archived = %V1.ArchivedObject{
        chunks: Enum.map(input["chunks"], &bytes/1),
        version: input["version"]
      }

      keys = %V1.HistoricalKeyChain{
        keys: Enum.map(input["keys"], &build(V1.HistoricalPublicKey, &1, [:public_key]))
      }

      chain = build(V1.ExpectedChain, exp["chain"], [:previous_hash, :last_hash])

      start_anchor =
        build(V1.ExpectedAnchor, exp["start_anchor"], [:chain_hash, :key_fingerprint])

      end_anchor = build(V1.ExpectedAnchor, exp["end_anchor"], [:chain_hash, :key_fingerprint])

      transitions =
        Enum.map(
          exp["transitions"],
          &build(V1.ExpectedKeyTransition, &1, [:current_key_fingerprint, :next_key_fingerprint])
        )

      expected = %V1.ExpectedAnchoredExport{
        chain: chain,
        start_anchor: start_anchor,
        end_anchor: end_anchor,
        transitions: transitions,
        digest: bytes(exp["digest"]),
        object_version: exp["object_version"],
        bounds: %{}
      }

      result = V1.verify_offline_anchored_export(archived, keys, expected)

      if row["expected"]["verdict"] == "valid" do
        assert {:ok, facts, count} = result
        assert count == row["expected"]["offline_count"]
        assert {:ok, ^facts, ^count} = V1.count_offline_entries(archived, keys, %{})

        assert match?({:ok, _}, V1.verify_anchored_export(archived, keys, expected)) ==
                 (count == 0)

        assert {:ok, encoded} =
                 V1.encode_offline_anchored_export(
                   %V1.AnchoredExportInput{
                     rows: Enum.map(input["rows"], &bytes/1),
                     start_anchor: input["start_anchor"],
                     end_anchor: input["end_anchor"],
                     transitions: input["transitions"]
                   },
                   %V1.ExpectedExport{
                     chain: chain,
                     start_anchor: start_anchor,
                     end_anchor: end_anchor,
                     transitions: transitions,
                     bounds: %{}
                   }
                 )

        assert IO.iodata_to_binary(encoded.chunks) == IO.iodata_to_binary(archived.chunks)
      else
        assert {:error, :invalid} = result, row["id"]
        assert {:error, :invalid} = V1.count_offline_entries(archived, keys, %{}), row["id"]
      end
    end
  end
end
