defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactCorpusTest do
  use ExUnit.Case, async: false
  alias BoundedAuthorityProtocol.Conformance.{Cli, Corpus, Report, Runner}
  @root "priv/conformance/application-profiles/detached-artifact"
  @index_sha256 "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3"

  test "independent artifact corpus pins every indexed byte and its three public keys" do
    bytes = File.read!(Path.join(@root, "index.json"))
    assert hex(bytes) == @index_sha256
    index = :json.decode(bytes)
    assert index["proof_cases"] == 112
    assert index["digest_cases"] == 6
    assert length(index["public_key_fingerprints"]) == 3

    for file <- index["files"] do
      raw = File.read!(Path.join(@root, file["path"]))
      assert byte_size(raw) <= 65_536
      assert hex(raw) == file["sha256"]
    end
  end

  test "the public corpus loader and runner execute every independent artifact verdict" do
    assert Code.ensure_loaded?(Corpus)

    assert function_exported?(Corpus, :load_detached_artifact, 1),
           "detached artifact CLI loader is not implemented"

    assert {:ok, corpus} = Corpus.load_detached_artifact(files())
    assert corpus.major == :detached_artifact
    assert corpus.raws["profile.json"] == files()["profile.json"]
    results = Runner.run(corpus)
    report = Report.build(corpus, results)

    for {path, entries} <- results, entry <- entries do
      assert entry.agree, path <> " " <> entry.case_id
    end

    assert report.agreement
    assert report.total == 118
    assert {:ok, bytes} = Report.to_bytes(corpus, results)

    assert :json.decode(bytes)["format"] ==
             "bounded-authority-protocol-detached-artifact-conformance-report"
  end

  test "the artifact loader refuses file drift, unknown files, missing files, and invalid input" do
    assert Code.ensure_loaded?(Corpus)

    assert function_exported?(Corpus, :load_detached_artifact, 1),
           "detached artifact CLI loader is not implemented"

    originals = files()

    for changed <- [
          Map.put(originals, "extra.json", "{}"),
          Map.delete(originals, "proof-cases.json"),
          Map.put(originals, "profile.json", "{}"),
          nil,
          %{}
        ] do
      assert {:error, :invalid} = Corpus.load_detached_artifact(changed)
    end
  end

  test "integrity checks counts, duplicate ids, closed metadata, key census, and JSON limits" do
    originals = files()
    index = :json.decode(originals["index.json"])
    first = hd(:json.decode(originals["proof-cases.json"]))["id"]
    edge = :json.decode(originals["proof-edge-cases.json"])

    duplicate =
      put_case_file(originals, "proof-edge-cases.json", [
        Map.put(hd(edge), "id", first) | tl(edge)
      ])

    long =
      Map.put(
        originals,
        "profile.json",
        originals["profile.json"] <> String.duplicate(" ", 65_536)
      )
      |> rehash("profile.json")

    for changed <- [
          Map.put(originals, "index.json", encode(Map.put(index, "proof_cases", 102))),
          Map.put(originals, "index.json", encode(Map.put(index, "digest_cases", 5))),
          Map.put(originals, "index.json", encode(Map.put(index, "extra", true))),
          Map.put(originals, "index.json", encode(Map.put(index, "profile", "other-profile"))),
          Map.put(originals, "index.json", encode(Map.put(index, "revision", 2))),
          Map.put(
            originals,
            "index.json",
            encode(Map.put(index, "private_material_tracked", true))
          ),
          Map.put(
            originals,
            "index.json",
            encode(
              Map.put(index, "public_key_fingerprints", tl(index["public_key_fingerprints"]))
            )
          ),
          Map.put(
            originals,
            "index.json",
            encode(Map.put(index, "files", [hd(index["files"]) | tl(tl(index["files"]))]))
          ),
          Map.put(originals, "proof-cases.json", originals["proof-cases.json"] <> " "),
          Map.put(
            originals,
            "index.json",
            encode(Map.put(index, "files", [nil | tl(index["files"])]))
          ),
          duplicate,
          long
        ] do
      assert {:error, :invalid} = Corpus.load_detached_artifact(changed)
    end
  end

  test "closed corpus shapes refuse malformed profile, proof, digest, and verdict values" do
    originals = files()
    profile = :json.decode(originals["profile.json"])
    [proof | proofs] = :json.decode(originals["proof-cases.json"])
    digests = :json.decode(originals["digest-cases.json"])
    digest = Enum.find(digests, &(&1["expected"]["verdict"] == "valid"))

    malformed_profile =
      originals
      |> Map.put("profile.json", encode(update_in(profile["expected"], &Map.delete(&1, "nonce"))))
      |> rehash("profile.json")

    malformed_digest =
      Enum.map(digests, fn entry ->
        if entry["id"] == digest["id"],
          do: put_in(entry, ["expected", "digest"], "="),
          else: entry
      end)

    for changed <- [
          Map.put(originals, "index.json", nil),
          originals |> Map.put("profile.json", "{}") |> rehash("profile.json"),
          malformed_profile,
          put_case_file(originals, "proof-cases.json", [nil | proofs]),
          put_case_file(originals, "proof-cases.json", [Map.put(proof, "expected", %{}) | proofs]),
          put_case_file(originals, "proof-cases.json", [
            put_in(proof, ["expected", "decode"], "unknown") | proofs
          ]),
          put_case_file(originals, "digest-cases.json", malformed_digest)
        ] do
      assert {:error, :invalid} = Corpus.load_detached_artifact(changed)
    end
  end

  test "the runner maps malformed bounds, artifact encodings, and trusted context to invalid" do
    assert {:ok, corpus} = Corpus.load_detached_artifact(files())
    proof = valid_proof_case(corpus)
    digest = valid_digest_case(corpus)
    assert case_agrees?(corpus, "proof-cases.json", proof)
    assert case_agrees?(corpus, "digest-cases.json", digest)

    invalid_proof = Map.put(proof, "expected", %{"decode" => "invalid", "verify" => "invalid"})
    invalid_digest = Map.put(digest, "expected", %{"verdict" => "invalid"})

    for bounds <- [%{"unknown_bound" => 1}, %{"artifact_bytes" => 0}] do
      assert case_agrees?(corpus, "proof-cases.json", Map.put(invalid_proof, "bounds", bounds))

      assert case_agrees?(
               corpus,
               "digest-cases.json",
               put_in(invalid_digest, ["input", "bounds"], bounds)
             )
    end

    assert case_agrees?(
             corpus,
             "digest-cases.json",
             put_in(invalid_digest, ["input", "artifact_base64"], "=")
           )

    invalid_context =
      proof
      |> Map.put("expected_overrides", %{"artifact_digest" => "="})
      |> put_in(["expected", "verify"], "invalid")

    assert case_agrees?(corpus, "proof-cases.json", invalid_context)
  end

  test "computed verdicts reject invalid bounds, artifact encodings, and context" do
    assert {:ok, corpus} = Corpus.load_detached_artifact(files())
    proof = valid_proof_case(corpus)
    invalid_bounds = Map.put(proof, "bounds", %{"artifact_bytes" => 0})
    digest = put_in(valid_digest_case(corpus), ["input", "artifact_base64"], "=")

    invalid_context =
      proof
      |> Map.put("id", "invalid-context")
      |> Map.put("expected_overrides", %{"artifact_digest" => "="})

    cases = [
      {"proof-cases.json", [invalid_bounds, invalid_context]},
      {"digest-cases.json", [digest]}
    ]

    assert Runner.computed(%{corpus | cases: cases}) == [
             {proof["id"], "proof-cases.json", %{"decode" => "invalid", "verify" => "invalid"}},
             {"invalid-context", "proof-cases.json",
              %{"decode" => "valid", "verify" => "invalid"}},
             {digest["id"], "digest-cases.json", %{"verdict" => "invalid"}}
           ]
  end

  test "the runner detects disagreement in decoding and digest verdicts" do
    assert {:ok, corpus} = Corpus.load_detached_artifact(files())
    proof = valid_proof_case(corpus)
    digest = valid_digest_case(corpus)
    assert case_agrees?(corpus, "proof-cases.json", proof)
    assert case_agrees?(corpus, "digest-cases.json", digest)

    refute case_agrees?(
             corpus,
             "proof-cases.json",
             put_in(proof, ["expected", "decode"], "invalid")
           )

    refute case_agrees?(
             corpus,
             "digest-cases.json",
             put_in(digest, ["input", "artifact_base64"], "")
           )
  end

  test "case execution detects an isolated changed verdict" do
    originals = files()
    [first | rest] = :json.decode(originals["proof-cases.json"])

    changed =
      put_case_file(originals, "proof-cases.json", [
        put_in(first, ["expected", "verify"], "invalid") | rest
      ])

    assert {:ok, corpus} = Corpus.load_detached_artifact(changed)
    report = Report.build(corpus, Runner.run(corpus))
    refute report.agreement
    assert report.disagreed == 1
  end

  test "the CLI executes the certified corpus and writes its exact report identity" do
    dir = temporary("certified")
    path = Path.join(dir, "report.json")
    assert Cli.run(["--corpus", @root, "--report", path]) == 0
    report = :json.decode(File.read!(path))
    assert report["agreement"]
    assert report["total"] == 118
    assert report["disagreed"] == 0
    assert report["format"] == "bounded-authority-protocol-detached-artifact-conformance-report"
    assert report["index_sha256_base64url"] == Report.index_identity(files()["index.json"])
  end

  test "a whitespace-only certification change loads and agrees but the actual CLI refuses it" do
    dir = temporary("uncertified")
    File.cp_r!(@root, Path.join(dir, "corpus"))
    root = Path.join(dir, "corpus")
    File.write!(Path.join(root, "index.json"), files()["index.json"] <> "\n")
    changed = files() |> Map.update!("index.json", &(&1 <> "\n"))
    assert {:ok, corpus} = Corpus.load_detached_artifact(changed)
    assert Report.build(corpus, Runner.run(corpus)).agreement
    assert Cli.run(["--corpus", root, "--report", Path.join(dir, "report.json")]) == 1
    refute File.exists?(Path.join(dir, "report.json"))
  end

  test "the CLI refuses actual missing and changed corpus files" do
    dir = temporary("drift")
    root = Path.join(dir, "corpus")
    File.cp_r!(@root, root)
    File.rm!(Path.join(root, "proof-edge-cases.json"))
    assert Cli.run(["--corpus", root, "--report", Path.join(dir, "report.json")]) == 1
    File.write!(Path.join(root, "proof-edge-cases.json"), files()["proof-edge-cases.json"])
    File.write!(Path.join(root, "profile.json"), "{}")
    assert Cli.run(["--corpus", root, "--report", Path.join(dir, "report.json")]) == 1
  end

  test "the runner independently requires canonical producer bytes after real signature verification" do
    alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
    alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, Proof}
    alias BoundedAuthorityProtocol.V1.{Credentials, Jwk, TrustedIssuer}
    alias BoundedAuthorityProtocol.V2
    alias BoundedAuthorityProtocol.V2.{Grant, Operation}
    {issuer_public, issuer_secret} = :crypto.generate_key(:eddsa, :ed25519)
    {holder_public, holder_secret} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, holder_thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})
    profile = :json.decode(files()["profile.json"])

    profile =
      put_in(profile, ["expected", "cast_arguments"], %{
        "record_id" => "record-1",
        "values" => [7, 1.0, true, :null, %{"nested" => false}]
      })

    e = profile["expected"]

    grant = %Grant{
      key_id: "issuer-artifact",
      issuer: e["issuer"],
      grant_id: "grant",
      audiences: [e["audience"]],
      issued_at: 0,
      not_before: 0,
      expires_at: 2000,
      holder_thumbprint: holder_thumbprint,
      operations: [%Operation{name: e["operation"], selectors: [:all]}]
    }

    assert {:ok, grant_input} = V2.grant_signing_input(grant, %{})
    grant_signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_secret, :ed25519])
    assert {:ok, compact_grant} = V2.assemble_compact(grant_input, grant_signature, %{})
    digest = Base.url_decode64!(e["artifact_digest"], padding: false)

    arguments =
      {:object,
       [
         {"record_id", {:string, "record-1"}},
         {"values",
          {:array,
           [
             {:integer, 7},
             {:float, 1.0},
             {:boolean, true},
             :null,
             {:object, [{"nested", {:boolean, false}}]}
           ]}}
       ]}

    proof = %Proof{
      holder_public_key: holder_public,
      proof_id: "proof",
      issued_at: 1000,
      nonce: nil,
      invocation_id: e["invocation_id"],
      operation: e["operation"],
      grant_compact: compact_grant,
      cast_arguments: arguments,
      artifact_digest: digest,
      artifact_format: e["artifact_format"]
    }

    assert {:ok, input} = Artifact.proof_signing_input(proof, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [holder_secret, :ed25519])
    assert {:ok, canonical} = Artifact.assemble_compact(input, signature, %{})
    noncanonical_payload = Base.url_decode64!(input.payload_segment, padding: false) <> " "

    message =
      input.protected_segment <> "." <> Base.url_encode64(noncanonical_payload, padding: false)

    noncanonical =
      message <>
        "." <>
        Base.url_encode64(:crypto.sign(:eddsa, :none, message, [holder_secret, :ed25519]),
          padding: false
        )

    expected = %ExpectedArtifact{
      trusted_issuer: %TrustedIssuer{key_id: "issuer-artifact", public_key: issuer_public},
      issuer: e["issuer"],
      audience: e["audience"],
      invocation_id: e["invocation_id"],
      operation: e["operation"],
      cast_arguments: arguments,
      artifact_digest: digest,
      artifact_format: e["artifact_format"],
      evaluation_time: 1000,
      clock_skew: 0,
      proof_max_age: 300,
      nonce: :not_required,
      bounds: %{}
    }

    assert {:ok, _} = Artifact.decode_proof(noncanonical, %{})

    assert {:ok, _} =
             Artifact.check_envelope(
               %Credentials{grant: compact_grant, proof: noncanonical},
               expected
             )

    profile = %{
      profile
      | "issuer" => %{
          "key_id" => "issuer-artifact",
          "public_key" => Base.url_encode64(issuer_public, padding: false)
        },
        "holder_public_key" => Base.url_encode64(holder_public, padding: false),
        "grant_compact" => compact_grant
    }

    assert {:ok, corpus} = Corpus.load_detached_artifact(files())

    one = fn compact ->
      %{
        corpus
        | total_cases: 1,
          case_ids: MapSet.new(["real-signature"]),
          cases: [
            {"proof-cases.json",
             [
               %{
                 "id" => "real-signature",
                 "compact" => compact,
                 "expected" => %{"decode" => "valid", "verify" => "valid"}
               }
             ]}
          ],
          raws: %{"profile.json" => encode(profile)}
      }
    end

    control = one.(canonical)
    assert Report.build(control, Runner.run(control)).agreement
    altered = one.(noncanonical)
    assert Report.build(altered, Runner.run(altered)).disagreed == 1
  end

  defp valid_proof_case(corpus) do
    corpus.cases
    |> Map.new()
    |> Map.fetch!("proof-cases.json")
    |> Enum.find(&(&1["expected"] == %{"decode" => "valid", "verify" => "valid"}))
  end

  defp valid_digest_case(corpus) do
    corpus.cases
    |> Map.new()
    |> Map.fetch!("digest-cases.json")
    |> Enum.find(&(&1["expected"]["verdict"] == "valid"))
  end

  defp case_agrees?(corpus, path, entry) do
    [{^path, [%{case_id: id, agree: agree}]}] =
      Runner.run(%{corpus | cases: [{path, [entry]}]})

    assert id == entry["id"]
    agree
  end

  defp files,
    do: Map.new(File.ls!(@root), fn name -> {name, File.read!(Path.join(@root, name))} end)

  defp hex(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
  defp encode(value), do: value |> :json.encode() |> IO.iodata_to_binary()

  defp put_case_file(files, name, cases),
    do: files |> Map.put(name, encode(cases)) |> rehash(name)

  defp rehash(files, name) do
    index = :json.decode(files["index.json"])

    entries =
      Enum.map(index["files"], fn entry ->
        if entry["path"] == name, do: Map.put(entry, "sha256", hex(files[name])), else: entry
      end)

    Map.put(files, "index.json", encode(Map.put(index, "files", entries)))
  end

  defp temporary(name) do
    path =
      Path.join(System.tmp_dir!(), "bap-artifact-#{name}-#{System.unique_integer([:positive])}")

    File.mkdir_p!(path)
    on_exit(fn -> File.rm_rf!(path) end)
    path
  end
end
