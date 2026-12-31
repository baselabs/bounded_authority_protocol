defmodule BoundedAuthorityProtocol.ConsumptionRecordCorpusTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord, as: Record

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected,
    as: RecordExpected

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact
  alias BoundedAuthorityProtocol.V1.{Credentials, TrustedIssuer}
  @folder "priv/conformance/application-profiles/consumption-record"
  test "independent signed records bind both grant profiles and every journal field" do
    index = File.read!(Path.join(@folder, "index.json"))

    assert Base.encode16(:crypto.hash(:sha256, index), case: :lower) ==
             "cbf55444d0ece83365a2f4547c25a81d5d29d00005ac8c74ded23edaf7b54e34"

    for entry <- :json.decode(index)["files"] do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@folder, entry["path"]))),
               case: :lower
             ) == entry["sha256"]
    end

    profile = :json.decode(File.read!(Path.join(@folder, "profile.json")))

    for row <- :json.decode(File.read!(Path.join(@folder, "cases.json"))) do
      record =
        struct!(Record, attrs(Record, row["record"]))

      expected =
        struct!(RecordExpected,
          record: record,
          trusted_issuer: %TrustedIssuer{
            key_id: "root",
            public_key: Base.url_decode64!(profile["public_key"], padding: false)
          },
          issuer: "issuer",
          audience: "A",
          cast_arguments: {:object, []},
          evaluation_time: 150,
          clock_skew: 0,
          proof_max_age: 60,
          nonce: :not_required,
          bounds: %{}
        )

      assert match?({:ok, _}, Record.decode(row["artifact"], %{})) == row["decode"], row["id"]
      credentials = %Credentials{grant: row["grant"], proof: row["proof"]}
      result = Record.check(credentials, row["artifact"], expected)
      assert match?({:ok, _}, result) == row["check"], row["id"]

      if row["id"] == "offline" do
        {:ok, digest} =
          Artifact.artifact_digest(
            row["artifact"],
            %{}
          )

        old =
          struct!(
            ExpectedArtifact,
            Map.merge(Map.delete(Map.from_struct(expected), :record), %{
              invocation_id: record.invocation_id,
              operation: record.operation,
              artifact_digest: digest,
              artifact_format: "io.bounded-authority/consumption-record"
            })
          )

        assert {:error, :invalid} =
                 Artifact.check_envelope(
                   credentials,
                   old
                 )
      end
    end
  end

  defp attrs(module, values) do
    keys = Map.new(Map.keys(module.__struct__()), &{Atom.to_string(&1), &1})
    Map.new(values, fn {key, value} -> {Map.fetch!(keys, key), value} end)
  end
end
