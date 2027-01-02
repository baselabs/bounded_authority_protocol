Code.require_file("../../test_support/portable.ex", __DIR__)

defmodule BoundedAuthorityProtocol.Conformance.CorpusIndependentTest do
  @moduledoc """
  Drives the independent Node second-implementation runner (`corpus_independent.mjs`) against the
  shipped corpus and tampered copies. The runner recomputes every corpus verdict from scratch
  (node:* only) and checks agreement with the case-declared expectations; this is what makes the
  corpus *normative* (a value that only round-trips the official Elixir implementation is not
  normative until an independent runner agrees; design note `conformance-contract.md:38-48`).
  """

  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.TestSupport.Portable

  @root Path.expand("../..", __DIR__)
  @script Path.join(@root, "conformance/corpus_independent.mjs")
  @corpus Path.join(@root, "priv/conformance/v1/corpus")
  @manifest Path.join(@root, "priv/conformance/v1/vectors/manifest.json")

  test "independent runner agrees on every shipped corpus case (repo mode)" do
    {output, 0} = run_node([@corpus, "--manifest", @manifest])

    assert output =~ "corpus_independent: agreed=283 disagreed=0 total=283"
    assert output =~ "census_keys=11 declared=11 partition=wired"
  end

  test "independent runner agrees in published mode (no --manifest; index self-census)" do
    {output, 0} = run_node([@corpus])

    assert output =~ "corpus_independent: agreed=283 disagreed=0 total=283"
    assert output =~ "census_keys=11 declared=11"
  end

  test "published-set sufficiency: a tree containing ONLY the published corpus agrees" do
    # Copy the corpus alone into an isolated tree and run the runner from there, proving the
    # published corpus set is self-sufficient (no vectors dir, no schemas, no conformance/ source
    # needed at verify time). The corpus index references only its own cases + .raw sidecars.
    dir =
      Path.join(
        System.tmp_dir!(),
        "bap-corpus-ind-#{System.unique_integer([:positive, :monotonic])}"
      )

    File.cp_r!(@corpus, dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    {output, 0} = run_node([dir])

    assert output =~ "corpus_independent: agreed=283 disagreed=0 total=283"
  end

  test "exit 1 on a byte-flipped case file (integrity failure)" do
    dir = corpus_copy([&flip_one_case_byte/1])
    on_exit(fn -> File.rm_rf!(dir) end)

    {output, 1} = run_node([dir])
    # A byte flip trips either the SHA-256 check or a verdict disagreement.
    assert output =~ "corpus_independent: error:"
  end

  test "exit 1 on a dropped case file (set mismatch)" do
    dir = corpus_copy([&drop_one_case_file/1])
    on_exit(fn -> File.rm_rf!(dir) end)

    {output, 1} = run_node([dir])
    assert output =~ "corpus_independent: error:"
  end

  test "exit 1 on a tampered index count (count mismatch)" do
    dir = corpus_copy([&decrement_index_count/1])
    on_exit(fn -> File.rm_rf!(dir) end)

    {output, 1} = run_node([dir])
    assert output =~ "corpus_independent: error:"
  end

  test "exit 1 when a tamper case's verbatim disagrees with the re-derived bytes (tamper audit)" do
    # Corrupt an existing tamper case's verbatim so it no longer equals base-with-one-flip, and
    # re-sync the index hash so the per-file SHA-256 check passes and the tamper audit is what
    # reds. This is the independent (Node) second implementation of the verbatim-vs-derived
    # check DISAGREEING on a known-bad input.
    dir = corpus_copy([&corrupt_tamper_verbatim/1])
    on_exit(fn -> File.rm_rf!(dir) end)

    {output, 1} = run_node([dir])
    assert output =~ "tamper verbatim != derived"
  end

  # --- strict-Ed25519 corpus (documentation/topics/project/errata.md erratum 2) -------------------------------------

  @strict_corpus Path.join(@root, "priv/conformance/strict-ed25519")
  @strict_index_sha256 "732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9"
  @independent_runners [
    "conformance/corpus_independent.mjs",
    "conformance/grant_proof_independent.mjs",
    "conformance/chain_archive_independent.mjs"
  ]

  test "independent runner agrees on the strict-Ed25519 corpus (strict mode)" do
    {output, 0} = run_node(["--strict", @strict_corpus])

    # The runner implements contract-major 1: it decides every primitive, key-acceptance, JWK,
    # differential, taming and major-1 case, and counts the major-2 and sibling-profile cases as
    # not covered (never as agreement).
    assert output =~
             "corpus_independent: strict agreed=2017 disagreed=0 total=2410 not_covered=393"

    assert output =~ "index_sha256=#{@strict_index_sha256}"
  end

  test "independent runner agrees on the selector float-zero corpus (erratum 6)" do
    {output, 0} =
      run_node([
        "--selector-float-zero",
        Path.join(@root, "priv/conformance/selector-float-zero")
      ])

    # Contract-major 1 only, as in strict mode: the major-2 and major-3 cases are not covered.
    assert output =~
             "selector-float-zero agreed=43 disagreed=0 total=161 not_covered=118"

    assert output =~
             "index_sha256=97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003"
  end

  test "independent runner agrees on the major 1 selector nesting envelopes" do
    {output, 0} =
      run_node([
        "--selector-nesting",
        Path.join(@root, "priv/conformance/selector-nesting")
      ])

    assert output =~ "selector-nesting agreed=9 disagreed=0 total=27 not_covered=18"

    assert output =~
             "index_sha256=36eba95a04e98d88ecd243a949d5840b28c9c64cf70ebf599e3dc4b15afebe17"
  end

  test "a non-JCS grant payload over the JSON node maximum is rejected (as the reference does)" do
    # Grant payloads are decoded as received (no JCS requirement), so every structural maximum
    # must still bind them: 17 arrays of 240 nulls is 4,117 nodes, over the 4,096 maximum, while
    # staying inside the byte and per-array limits.
    big =
      "[" <>
        Enum.map_join(1..17, ",", fn _ ->
          "[" <> Enum.join(List.duplicate("null", 240), ",") <> "]"
        end) <> "]"

    payload =
      ~s( {"aud":["https://resource.example.test"],"cnf":{"jkt":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"},) <>
        ~s("exp":2000,"iat":1000,"iss":"https://issuer.example.test","jti":"urn:example:grant:nodes","nbf":1000,) <>
        ~s("operations":[{"name":"transfer","selectors":[{"kind":"equals","path":["x"],"value":#{big}}]}],"v":1})

    b64 = &Base.url_encode64(&1, padding: false)

    compact =
      b64.(~s({"alg":"EdDSA","kid":"issuer","typ":"ba+cap"})) <>
        "." <> b64.(payload) <> "." <> b64.(:binary.copy(<<0x11>>, 64))

    assert {:error, :invalid} = BoundedAuthorityProtocol.V1.decode_grant(compact, %{})

    dir = Path.join(System.tmp_dir!(), "bap-node-bound-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    source = File.read!(@script)
    [runner, _main] = String.split(source, "\ntry {\n  main();", parts: 2)
    File.write!(Path.join(dir, "runner.mjs"), runner <> "\nexport { dispatchDecodeGrant };\n")

    File.write!(Path.join(dir, "probe.mjs"), """
    import { dispatchDecodeGrant } from "./runner.mjs";
    try { dispatchDecodeGrant({ compact: process.argv[2] }); console.log("ACCEPT"); }
    catch (error) { console.log("REJECT " + error.message); }
    """)

    {output, 0} =
      System.cmd("node", [Path.join(dir, "probe.mjs"), compact], stderr_to_stdout: true)

    assert output =~ "REJECT"
    assert output =~ "node bound"
  end

  test "a strict-corpus case byte flip is rejected by the strict loader" do
    dir =
      Path.join(
        System.tmp_dir!(),
        "bap-strict-ind-#{System.unique_integer([:positive, :monotonic])}"
      )

    File.cp_r!(@strict_corpus, dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    path = Path.join(dir, "cases/taming/speccheck.json")
    bytes = File.read!(path)
    [{offset, _}] = :binary.matches(bytes, ~s("taming-speccheck-00"))
    # Flip one bit of the first byte of the case id (just past its opening quote).
    index = offset + 1
    head = binary_part(bytes, 0, index)
    byte = :binary.at(bytes, index)
    rest = binary_part(bytes, index + 1, byte_size(bytes) - index - 1)
    File.write!(path, <<head::binary, Bitwise.bxor(byte, 1), rest::binary>>)

    {output, 1} = run_node(["--strict", dir])
    assert output =~ "speccheck.json: sha256"
  end

  # --- producer signature canonicality (erratum 3) --------------------------

  @producer_corpus Path.join(@root, "priv/conformance/producer-canonicality")
  @producer_index_sha256 "99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601"

  test "independent runner agrees on every producer-canonicality case" do
    {output, 0} = run_node(["--producer-canonicality", @producer_corpus])

    assert output =~ "producer-canonicality agreed=75 disagreed=0 total=75 not_covered=0"
    assert output =~ ~s(families={"ed25519-assemble":44,"ed25519-export-encode":4)
    assert output =~ ~s("es256-assemble":24,"es256-export-encode":3})
    assert output =~ "index_sha256=#{@producer_index_sha256}"
  end

  test "producer mode rejects a case byte flip" do
    {dir, script} = producer_copy()
    path = Path.join(dir, "cases/ed25519-assemble/assemble.json")
    File.write!(path, String.replace(File.read!(path), "S = L", "S = M", global: false))

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "cases/ed25519-assemble/assemble.json: sha256"
  end

  test "producer mode rejects a changed index digest" do
    {dir, script} = producer_copy()
    path = Path.join(dir, "index.json")
    index = :json.decode(File.read!(path))
    [first | rest] = index["files"]
    # Reordering entries preserves the closed index, file set and every count. Only the pin
    # rejects this otherwise internally consistent index (not a malformed-JSON failure).
    write_canonical_json(path, Map.put(index, "files", rest ++ [first]))

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "producer index sha256 pin"
  end

  test "producer mode rejects an unknown index member" do
    {dir, script} = producer_copy()
    path = Path.join(dir, "index.json")
    write_canonical_json(path, Map.put(:json.decode(File.read!(path)), "unknown", true))
    repin_producer(script, dir)

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "producer index: closed members"
  end

  test "producer mode rejects an extra corpus file" do
    {dir, script} = producer_copy()
    File.write!(Path.join(dir, "extra.json"), "{}")

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "producer file set"
  end

  test "producer mode rejects changed family counts" do
    {dir, script} = producer_copy()
    path = Path.join(dir, "index.json")
    index = :json.decode(File.read!(path))
    families = Map.put(index["families"], "ed25519-assemble", 43)
    write_canonical_json(path, Map.put(index, "families", families))
    repin_producer(script, dir)

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "producer family counts"
  end

  test "producer mode independently rejects flipped expectations after integrity is rebound" do
    {dir, script} = producer_copy()

    change_producer_case(dir, fn first ->
      # The first case has S = L. Mark it as an accepted boundary case and supply the exact
      # would-be output; the signature predicate must still disagree after all hashes match.
      input = first["input"]

      first
      |> Map.put("class", "exact_bound")
      |> Map.put("expected", %{
        "verdict" => "valid",
        "compact" =>
          "#{input["protected_segment"]}.#{input["payload_segment"]}.#{input["signature"]}"
      })
    end)

    repin_producer(script, dir)
    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "producer-canonicality agreed=74 disagreed=1 total=75"
    assert output =~ "disagreements: assemble-v1-grant-s-equals-l"
  end

  test "producer mode refuses an unknown surface before interpreting its invalid verdict" do
    {dir, script} = producer_copy()
    change_producer_case(dir, &Map.put(&1, "surface", "unknown"))
    repin_producer(script, dir)

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "assemble-v1-grant-s-equals-l: surface"
    refute output =~ "agreed="
  end

  test "producer mode refuses a runner bug instead of counting a protocol rejection" do
    {dir, script} = producer_copy()
    source = File.read!(script)
    anchor = "function producerSignatureCanonical(signature, major) {"
    assert length(:binary.matches(source, anchor)) == 1

    File.write!(
      script,
      String.replace(source, anchor, anchor <> "\n  throw new Error(\"producer bug\");")
    )

    {output, 1} = run_node_script(script, ["--producer-canonicality", dir])
    assert output =~ "corpus_independent: error: producer bug"
    refute output =~ "agreed="
  end

  test "producer mode refuses mixed corpus arguments" do
    for extra <- [["--strict"], ["--manifest", @manifest], ["--scan", @manifest]] do
      {output, 1} = run_node(["--producer-canonicality", @producer_corpus | extra])
      assert output =~ "usage: corpus modes are exclusive"
    end
  end

  test "every independent runner carries the same S1 block and gates its verify site" do
    blocks =
      for path <- @independent_runners do
        source = File.read!(Path.join(@root, path))

        [_, rest] = String.split(source, "// --- strict Ed25519 rule S1 ", parts: 2)
        [block, _] = String.split(rest, "\nfunction s1AcceptablePublicKey", parts: 2)

        assert source =~ "s1Gate("
        assert source =~ "s1AcceptablePublicKey("
        block
      end

    assert length(Enum.uniq(blocks)) == 1

    assert File.read!(Path.join(@root, "conformance/corpus_independent.mjs")) =~
             "if (!s1Gate(raw, signature)) return false;"

    assert File.read!(Path.join(@root, "conformance/grant_proof_independent.mjs")) =~
             "if (!s1AcceptablePublicKey(raw) || !s1Gate(raw, signature)) return false;"

    assert File.read!(Path.join(@root, "conformance/chain_archive_independent.mjs")) =~
             "s1Gate(publicKey, signature) && verifySignature(null, message, nodePublicKey(publicKey), signature)"
  end

  test "independent runner imports no project code (node:* only)" do
    source = File.read!(@script)

    refute source =~ "BoundedAuthorityProtocol"
    refute source =~ ~r/from\s+["'][^"']*lib\//
    refute source =~ ~r/import\s+["'][^"']*mix/
    assert source =~ ~s(from "node:crypto")
  end

  test "invalid arguments exit nonzero with a usage line" do
    {output, code} = run_node([])

    assert code != 0
    assert output =~ "usage" or output =~ "corpus_independent: error"
  end

  # --- helpers --------------------------------------------------------------

  defp run_node(arguments) do
    run_node_script(@script, arguments)
  end

  defp run_node_script(script, arguments) do
    System.cmd("node", [script | arguments], stderr_to_stdout: true)
  end

  defp producer_copy do
    root =
      Path.join(
        System.tmp_dir!(),
        "bap-producer-ind-#{System.unique_integer([:positive, :monotonic])}"
      )

    on_exit(fn -> File.rm_rf!(root) end)
    File.mkdir_p!(root)
    dir = Path.join(root, "corpus")
    script = Path.join(root, "runner.mjs")
    File.cp_r!(@producer_corpus, dir)
    File.cp!(@script, script)
    {dir, script}
  end

  defp repin_producer(script, dir) do
    digest =
      :crypto.hash(:sha256, File.read!(Path.join(dir, "index.json")))
      |> Base.encode16(case: :lower)

    File.write!(script, String.replace(File.read!(script), @producer_index_sha256, digest))
  end

  defp change_producer_case(dir, change) do
    relative = "cases/ed25519-assemble/assemble.json"
    path = Path.join(dir, relative)
    doc = :json.decode(File.read!(path))
    [first | rest] = doc["cases"]
    write_canonical_json(path, Map.put(doc, "cases", [change.(first) | rest]))
    digest = :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)
    index_path = Path.join(dir, "index.json")
    index = :json.decode(File.read!(index_path))

    files =
      Enum.map(index["files"], fn file ->
        if file["path"] == relative, do: Map.put(file, "sha256", digest), else: file
      end)

    write_canonical_json(index_path, Map.put(index, "files", files))
  end

  defp write_canonical_json(path, value) do
    File.write!(path, canonical_json(value))
  end

  # Fixture metadata uses ASCII strings and integer counts. Keep test-copy hash rebinding
  # independent of the runtime JCS implementation that the Node runner must never import.
  defp canonical_json(value) when is_map(value) do
    members =
      value
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {k, v} -> [canonical_json(k), ":", canonical_json(v)] end)

    ["{", Enum.intersperse(members, ","), "}"]
  end

  defp canonical_json(value) when is_list(value),
    do: ["[", Enum.intersperse(Enum.map(value, &canonical_json/1), ","), "]"]

  defp canonical_json(value), do: :json.encode(value)

  defp corpus_copy(tampers) do
    dir =
      Path.join(
        System.tmp_dir!(),
        "bap-corpus-ind-#{System.unique_integer([:positive, :monotonic])}"
      )

    File.cp_r!(@corpus, dir)

    for tamper <- tampers, do: tamper.(dir)

    dir
  end

  defp flip_one_case_byte(dir) do
    case_file =
      Portable.ls_r(dir)
      |> Enum.filter(&String.ends_with?(&1, ".json"))
      |> Enum.sort()
      |> List.first()

    bytes = File.read!(case_file)
    pos = div(byte_size(bytes), 2)
    <<pre::binary-size(^pos), byte, rest::binary>> = bytes
    File.write!(case_file, <<pre::binary, Bitwise.bxor(byte, 0x01), rest::binary>>)
  end

  defp drop_one_case_file(dir) do
    case_file =
      Portable.ls_r(dir)
      |> Enum.filter(&String.ends_with?(&1, ".json"))
      |> Enum.sort()
      |> List.first()

    File.rm!(case_file)
  end

  # Flip a SECOND byte of the uri.normalize tamper case's verbatim ("ittps..." -> "iutps...") so
  # it no longer equals the base with the single documented flip, then update the file's index
  # hash so the tamper audit (not the SHA-256 gate) is the check that reds.
  defp corrupt_tamper_verbatim(dir) do
    case_path = Path.join(dir, "cases/uri/normalize.json")
    index_path = Path.join(dir, "index.json")

    original = File.read!(case_path)

    corrupted =
      String.replace(original, "ittps://example.com/a", "iutps://example.com/a", global: false)

    File.write!(case_path, corrupted)

    index = File.read!(index_path)
    File.write!(index_path, String.replace(index, sha256_b64(original), sha256_b64(corrupted)))
  end

  defp sha256_b64(bytes), do: Base.url_encode64(:crypto.hash(:sha256, bytes), padding: false)

  defp decrement_index_count(dir) do
    index_path = Path.join(dir, "index.json")
    bytes = File.read!(index_path)

    tampered =
      String.replace(
        bytes,
        ~r/"total_cases":\s*(\d+)/,
        fn full ->
          [_, n] = Regex.run(~r/"total_cases":\s*(\d+)/, full)
          ~s("total_cases": #{String.to_integer(n) - 1})
        end,
        global: false
      )

    File.write!(index_path, tampered)
  end
end
