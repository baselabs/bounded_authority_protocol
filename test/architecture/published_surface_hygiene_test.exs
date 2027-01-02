Code.require_file("../../test_support/portable.ex", __DIR__)

defmodule BoundedAuthorityProtocol.PublishedSurfaceHygieneTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.TestSupport.Portable

  # Published-surface hygiene gate (2026-09-14): the Hex package and its rendered docs must
  # carry no internal authoring-tooling vocabulary. The class escaped once (the changelog and
  # four internal design documents shipped naming local harness paths and AI-vendor peers) and was
  # neutralized before the next release; this gate makes the class red-capable instead of a
  # one-time sweep. The scanned set mirrors the mix.exs package `files` boundary (ROADMAP is outside that
  # boundary and is asserted absent from the scan). Explicit authoring-tool names are banned.
  @banned [
    ~r/\bcodex\b/i,
    ~r/\bclaude\b/i,
    ~r/\bglm\b/i,
    ~r/\bzcode\b/i,
    ~r/\bsubagent\b/i
  ]

  @roots [
    "conformance/generators/cross-surface-engine-observations.json",
    "documentation/topics/implementers/budget-assertion-requirement-map.md",
    "documentation/topics/implementers/consumption-record-requirement-map.md",
    "documentation/topics/implementers/cross-surface-requirement-map.md",
    "documentation/topics/implementers/delegated-grant-requirement-map.md",
    "documentation/topics/implementers/offline-chain-requirement-map.md",
    "documentation/topics/implementers/offline-grant-requirement-map.md",
    "documentation/how-to/budget-assertion.md",
    "documentation/how-to/delegation.md",
    "documentation/how-to/offline-chain.md",
    "documentation/how-to/offline-grant.md",
    "priv/conformance/application-profiles/consumption-record",
    "priv/conformance/application-profiles/cross-surface",
    "priv/conformance/application-profiles/delegated-grant",
    "priv/conformance/application-profiles/offline-chain",
    "priv/conformance/application-profiles/offline-grant",
    "priv/conformance/attestation-profiles/budget-assertion",
    "priv/conformance/attestation-profiles/session-bounds",
    "priv/conformance/attestation-profiles/session-bounds.README.md",
    "documentation/how-to/session-bounds.md",
    "documentation/topics/implementers/session-bounds-requirement-map.md",
    "priv/conformance/application-profiles/permission-answer",
    "documentation/how-to/permission-answer.md",
    "documentation/topics/implementers/permission-answer-requirement-map.md",
    "lib",
    "spec",
    "priv/conformance/authenticated-operations",
    "priv/conformance/verdict-digests.json",
    "priv/conformance/v1/corpus",
    "priv/conformance/v1/schemas",
    "priv/conformance/v1/vectors",
    "priv/conformance/v2/corpus",
    "priv/conformance/v3/corpus",
    "priv/conformance/application-profiles/local-loopback-http/v1",
    "priv/conformance/application-profiles/detached-artifact",
    "priv/conformance/application-profiles/detached-artifact-boundaries.json",
    "priv/conformance/application-profiles/detached-artifact.README.md",
    "priv/conformance/application-profiles/detached-artifact-digests",
    "priv/conformance/application-profiles/detached-artifact-digests.README.md",
    "priv/conformance/application-profiles/tool-call-artifact",
    "priv/conformance/application-profiles/tool-call-artifact.README.md",
    "priv/conformance/application-profiles/holder-admission",
    "priv/conformance/application-profiles/host-projection",
    "documentation/how-to/verify-a-holder.md",
    "documentation/topics/implementers/approval-document-requirement-map.md",
    "documentation/how-to/approve-a-grant-with-a-passkey.md",
    "documentation/how-to/approve-a-grant-with-host-terms.md",
    "priv/conformance/application-profiles/approval-document",
    "priv/conformance/application-profiles/approval-document-v2",
    "priv/conformance/application-profiles/effect-statement",
    "documentation/topics/implementers/evidence-archive-requirement-map.md",
    "documentation/how-to/verify-an-evidence-archive.md",
    "priv/conformance/application-profiles/evidence-archive",
    "priv/conformance/application-profiles/query-projection",
    "priv/conformance/application-profiles/query-projection.README.md",
    "priv/conformance/attestation-profiles/role-attestation/v1",
    "priv/conformance/attestation-profiles/role-attestation-es256/v1",
    "priv/conformance/attestation-profiles/content-assertion/v1",
    "priv/conformance/attestation-profiles/content-assertion-es256/v1",
    "priv/conformance/attestation-profiles/holder-custody-attestation/v1",
    "priv/conformance/content-profiles/action-approval/v1",
    "priv/conformance/attestation-profiles/signed-response-http/v1",
    "priv/conformance/attestation-profiles/budget-window/v1",
    "priv/conformance/strict-ed25519",
    "priv/conformance/producer-canonicality",
    "priv/wasm-verifier",
    "priv/conformance/selector-float-zero",
    "priv/conformance/selector-nesting",
    "priv/conformance/string-or-uri",
    ".formatter.exs",
    "mix.exs",
    "README.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "IPR.md",
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "TRADEMARKS.md",
    "usage-rules.md",
    "docs/protocol-v1.md",
    "documentation/topics/project/errata.md",
    "documentation/topics/project/governance.md",
    "documentation/tutorials/getting-started.md",
    "documentation/topics/profiles/choosing-a-profile.md",
    "documentation/how-to/recipes.md",
    "documentation/topics/concepts/evidence.md",
    "documentation/how-to/troubleshooting.md",
    "documentation/topics/reference/api-stability.md",
    "documentation/topics/reference/compatibility.md",
    "documentation/how-to/verify-action-approval.md",
    "documentation/how-to/upgrading.md",
    "documentation/topics/implementers/implementers-guide.md",
    "documentation/topics/sdks/other-languages.md",
    "documentation/topics/reference/glossary.md",
    "documentation/topics/reference/faq.md",
    "documentation/topics/reference/cheatsheet.cheatmd",
    "documentation/tutorials/notebooks/bap-walkthrough.livemd",
    "documentation/tutorials/notebooks/service-integration.livemd",
    "documentation/tutorials/notebooks/chains-and-archives.livemd",
    "documentation/topics/implementers/conformance-contract.md",
    "documentation/topics/implementers/corpus-verdict-digests.md",
    "documentation/topics/implementers/interoperability-report.md",
    "documentation/topics/project/protocol-charter.md",
    "documentation/topics/implementers/registries.md",
    "documentation/topics/implementers/requirement-map.md",
    "documentation/topics/implementers/local-loopback-http-requirement-map.md",
    "documentation/topics/implementers/role-attestation-requirement-map.md",
    "documentation/topics/implementers/role-attestation-es256-requirement-map.md",
    "documentation/topics/implementers/holder-custody-attestation-requirement-map.md",
    "documentation/topics/implementers/content-assertion-requirement-map.md",
    "documentation/topics/project/protocol-versions.md",
    "documentation/topics/concepts/threat-model.md",
    "documentation/tutorials/notebooks.md",
    "documentation/topics/concepts/grants-and-holder-proofs.md",
    "documentation/topics/concepts/trusted-keys-and-rotation.md",
    "documentation/topics/concepts/tagged-arguments-and-selectors.md",
    "documentation/topics/concepts/nonce-and-time-policy.md",
    "documentation/topics/concepts/facts-and-authorization.md",
    "documentation/how-to/framework-integration.md",
    "documentation/how-to/integration-security.md",
    "documentation/how-to/operations.md",
    "documentation/how-to/observability.md",
    "documentation/topics/reference/errors.md",
    "documentation/how-to/testing-your-integration.md",
    "documentation/tutorials/notebooks/content-lineage.livemd",
    "documentation/tutorials/notebooks/local-loopback.livemd",
    "documentation/tutorials/notebooks/role-attestations.livemd",
    "documentation/tutorials/notebooks/strict-crypto.livemd",
    "documentation/tutorials/notebooks/range-selectors.livemd",
    "documentation/tutorials/notebooks/es256-signing.livemd",
    "documentation/how-to/go-sdk.md",
    "documentation/how-to/python-sdk.md",
    "documentation/how-to/rust-sdk.md",
    "documentation/how-to/typescript-sdk.md",
    "documentation/how-to/detached-artifact.md",
    "documentation/how-to/tool-call-artifact.md",
    "documentation/how-to/query-projection.md",
    "documentation/how-to/sandboxed-verifier.md",
    "documentation/tutorials/notebooks/artifact-workflows.livemd",
    "documentation/tutorials/notebooks/delegation-and-budgets.livemd",
    "documentation/topics/implementers/detached-artifact-requirement-map.md",
    "documentation/topics/implementers/tool-call-artifact-requirement-map.md",
    "documentation/topics/implementers/query-reprojection.md",
    "documentation/topics/implementers/query-projection-requirement-map.md",
    "documentation/topics/implementers/sandbox-verifier-requirement-map.md",
    "documentation/topics/implementers/signed-response-requirement-map.md",
    "documentation/topics/implementers/budget-window-requirement-map.md",
    "documentation/tutorials/notebooks/evidence-archives.livemd",
    "spec/bap-content-assertion-v1.md",
    "spec/bap-local-loopback-http-v1.md",
    "spec/bap-role-attestation-v1.md",
    "spec/bap-role-attestation-es256-v1.md",
    "spec/bap-v1.md",
    "spec/bap-v2.md",
    "spec/bap-v3.md",
    "spec/diagnostic-rendering.md",
    "documentation/topics/implementers/iana/README.md",
    "documentation/topics/implementers/iana/jwt-claims.md",
    "documentation/topics/implementers/iana/media-types.md",
    "documentation/topics/implementers/iana/jwt-claims.json",
    "documentation/topics/implementers/iana/media-types.json",
    "documentation/tutorials/notebooks/registry.json"
  ]

  test "the published package surface carries no internal authoring-tooling vocabulary" do
    violations =
      for root <- @roots,
          path <- wildcard(root),
          file = File.read!(path),
          banned <- @banned,
          match = Regex.run(banned, file),
          uniq: true,
          do: "#{path}: #{inspect(banned.source)} matched #{inspect(hd(match))}"

    assert violations == [],
           "internal tooling vocabulary in the published surface:\n#{Enum.join(violations, "\n")}"
  end

  test "the banned set is red-capable (a planted term is caught on every pattern)" do
    planted = [
      "codex reviewed",
      "claude reviewed",
      "glm lens",
      "zcode host",
      "a subagent dispatch"
    ]

    for text <- planted do
      assert Enum.any?(@banned, &Regex.match?(&1, text)),
             "planted text not caught by any banned pattern: #{inspect(text)}"
    end

    # The legitimate cryptographic vocabulary must NOT match.
    refute Enum.any?(@banned, &Regex.match?(&1, "an attacker forges every message"))
    refute Enum.any?(@banned, &Regex.match?(&1, "the forge of the signature"))
  end

  test "scan roots match the package declaration and exclude the unshipped roadmap" do
    assert MapSet.new(@roots) == MapSet.new(Mix.Project.config()[:package][:files])
    refute Enum.any?(Enum.flat_map(@roots, &wildcard/1), &(Path.basename(&1) == "ROADMAP.md"))
  end

  test "hidden files under a package root are scanned" do
    root = Path.join(System.tmp_dir!(), "bap-hygiene-#{System.unique_integer([:positive])}")
    File.mkdir_p!(root)
    on_exit(fn -> File.rm_rf!(root) end)
    path = Path.join(root, ".hidden.md")
    File.write!(path, "codex reviewed")
    assert path in wildcard(root)
    assert Enum.any?(@banned, &Regex.match?(&1, File.read!(path)))
  end

  # Public text states each rule itself or links a tracked specification. Scan all tracked
  # text, including SDK sources, tests, hidden configuration, scripts, and site files.
  # Split spellings keep the checker and its positive examples inside their own scan.
  @unpublished_reference ~r/\bA[D]Rs?(?:\b|\d{4}\b)|\b(?:architecture[ -]+)?decision[ -]+records?\b/i

  test "no tracked public text depends on unpublished design references" do
    violations = unpublished_references(tracked_public_files())

    assert violations == [],
           "unpublished design references in public text:\n#{Enum.join(violations, "\n")}"
  end

  test "the unpublished-reference check rejects numbered, plural, and general forms" do
    abbreviation = "A" <> "DR"
    full_name = "decision" <> " record"

    for text <- [
          "see #{abbreviation} 0014",
          "(#{abbreviation}-0014)",
          "#{abbreviation}0014",
          "#{abbreviation}s",
          "#{abbreviation}",
          "#{full_name} 0014",
          "#{full_name}s",
          "architecture-#{String.replace(full_name, " ", "-")}"
        ] do
      assert Regex.match?(@unpublished_reference, text), text
      assert Regex.match?(@unpublished_reference, String.downcase(text)), text
    end

    refute Regex.match?(@unpublished_reference, "a GRADR 01 token")
    refute Regex.match?(@unpublished_reference, "spec/bap-v1.md §15")
  end

  test "the tracked scan covers SDKs and catches a citation planted in a source file" do
    paths = tracked_public_files()

    for path <- [
          "sdks/go/archive.go",
          "sdks/python/tests/test_permissiveness.py",
          "sdks/rust/src/facts.rs",
          "sdks/rust/.config/nextest.toml",
          ".github/workflows/ci.yml",
          "scripts/check_sdk_publish_infra.sh",
          "site/index.html",
          "test/architecture/published_surface_hygiene_test.exs"
        ] do
      assert path in paths, path
    end

    root = Path.join(System.tmp_dir!(), "bap-public-text-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(root) end)
    path = Path.join(root, "sdks/go/archive.go")
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, "// Canonical archive framing (spec/bap-v1.md §15).\n")
    assert unpublished_references([path]) == []
    File.write!(path, "// See A" <> "DR 0014.\n")
    assert [violation] = unpublished_references([path])
    assert String.starts_with?(violation, "#{path}:1:")
  end

  test "tracked narrative text uses punctuation without long dashes" do
    dash = <<0x2014::utf8>>

    violations =
      for path <- tracked_public_files(),
          not corpus_data?(path),
          {line, number} <- path |> File.read!() |> String.split("\n") |> Enum.with_index(1),
          String.contains?(line, dash),
          do: "#{path}:#{number}: #{String.trim(line)}"

    assert violations == [], "rewrite narrative punctuation:\n#{Enum.join(violations, "\n")}"
    assert String.contains?("A rule" <> dash <> "an explanation", dash)
    refute String.contains?("A rule: an explanation", dash)
  end

  test "no HexDocs page starts with YAML front matter" do
    violations = for path <- extras(), front_matter?(File.read!(path)), do: path
    assert violations == [], "front matter renders as text on HexDocs: #{inspect(violations)}"
    assert front_matter?("---\ntitle: x\n---\n# Heading\n")
    refute front_matter?("# Heading\n\n---\n")
  end

  # Prose names the wire contract "contract-major N" and the package "package 1.x" or a release
  # number. A bare "v1" in guide prose is ambiguous between the two, so it is refused outside
  # code, inline code, and link targets.
  @guide_prose [
    "README.md",
    "usage-rules.md",
    "documentation/tutorials",
    "documentation/how-to",
    "documentation/topics/concepts",
    "documentation/topics/profiles",
    "documentation/topics/reference"
  ]

  test "guide prose never says a bare v1, v2, or v3" do
    violations =
      for root <- @guide_prose,
          path <- wildcard(root),
          Path.extname(path) in [".md", ".cheatmd", ".livemd"],
          {line, number} <- path |> File.read!() |> prose_lines(),
          [token] <- Regex.scan(~r/\b[vV][1-9]\b/, line),
          do: "#{path}:#{number}: #{token} in #{inspect(String.trim(line))}"

    assert violations == [],
           ~s{say "contract-major N" (wire) or "package 1.x" (Hex), not a bare major:\n} <>
             Enum.join(violations, "\n")
  end

  test "the bare-major prose check is red-capable and skips code" do
    markdown = """
    The v1 envelope verifies.

    ```elixir
    alias BoundedAuthorityProtocol.V1
    ```

    Call `V1.verify_grant/3` or read [the spec](spec/bap-v1.md) for contract-major 1.
    """

    assert [{"The v1 envelope verifies.", 1}] =
             markdown |> prose_lines() |> Enum.filter(&(elem(&1, 0) =~ ~r/\b[vV][1-9]\b/))
  end

  defp extras do
    for extra <- Mix.Project.config()[:docs][:extras] do
      case extra do
        {path, _options} -> path
        path -> path
      end
    end
  end

  defp tracked_public_files do
    {files, 0} = System.cmd("git", ["ls-files", "-z"])

    files
    |> String.split(<<0>>, trim: true)
    |> Enum.filter(&(File.regular?(&1) and String.valid?(File.read!(&1))))
  end

  defp unpublished_references(paths) do
    for path <- paths,
        {line, number} <- path |> File.read!() |> String.split("\n") |> Enum.with_index(1),
        Regex.match?(@unpublished_reference, line),
        do: "#{path}:#{number}: #{String.trim(line)}"
  end

  # Certified corpus bytes, the vendored MCP schema that a corpus hashes, and the license texts
  # reproduced for the WebAssembly bundle are data. Never rewrite them, and never
  # exempt authored SDK sources or tests beside the vendored snapshots.
  defp corpus_data?(path) do
    String.starts_with?(path, ["priv/conformance/", "priv/wasm-verifier/licenses/"]) or
      path == "conformance/generators/mcp-tool-call-schema.json" or
      Regex.match?(~r{^sdks/[^/]+/conformance/priv/conformance/}, path)
  end

  defp front_matter?(source), do: String.starts_with?(source, "---\n")

  # Lines of prose with fenced blocks, HTML comments, inline code, link targets, and URLs removed.
  defp prose_lines(markdown) do
    {lines, _fenced?} =
      markdown
      |> String.split("\n")
      |> Enum.with_index(1)
      |> Enum.map_reduce(false, fn {line, number}, fenced? ->
        cond do
          String.starts_with?(String.trim_leading(line), "```") -> {nil, not fenced?}
          fenced? -> {nil, fenced?}
          true -> {{strip_code_and_links(line), number}, fenced?}
        end
      end)

    Enum.reject(lines, &is_nil/1)
  end

  defp strip_code_and_links(line) do
    line
    |> String.replace(~r/<!--.*?-->/, "")
    |> String.replace(~r/`[^`]*`/, "")
    |> String.replace(~r/\]\([^)]*\)/, "]")
    |> String.replace(~r/https?:\/\/\S+/, "")
  end

  defp wildcard(root) do
    case File.stat(root) do
      {:ok, %{type: :directory}} ->
        Portable.ls_r(root) |> Enum.filter(&File.regular?/1)

      {:ok, %{type: :regular}} ->
        [root]

      _ ->
        []
    end
  end
end
