defmodule BoundedAuthorityProtocol.MixProject do
  use Mix.Project

  @version "2.2.0"
  @source_url "https://github.com/baselabs/bounded_authority_protocol"

  def project do
    [
      app: :bounded_authority_protocol,
      version: @version,
      # Lockstep rule: this range, config/config.exs's supported-OTP set,
      # .tool-versions, and the CI compatibility lanes in .github/workflows/ci.yml
      # move together in ONE commit. The range admits Elixir 1.18-1.20; Mix refuses
      # anything outside it at compile. The supported-OTP set ({27, 28, 29}) is
      # floor-limited by the stdlib :json module (OTP 27+), not by Elixir builds.
      elixir: "~> 1.18",
      deps: deps(),
      package: package(),
      docs: docs(),
      aliases: aliases(),
      escript: [
        main_module: BoundedAuthorityProtocol.Conformance.Cli.Main,
        name: "bounded_authority_conformance"
      ],
      name: "Bounded Authority Protocol",
      description:
        "Deterministic protocol verification for cryptographically bounded " <>
          "proof-of-possession authority.",
      source_url: @source_url,
      homepage_url: @source_url,
      # Files under test/fixtures/ belong to generated consumer projects, not this suite.
      test_ignore_filters: [&String.starts_with?(&1, "test/fixtures/")],
      test_coverage: [
        summary: [threshold: 100],
        ignore_modules: [BoundedAuthorityProtocol.Conformance.Cli.Main]
      ],
      dialyzer: [
        plt_core_path: "_build/plts",
        plt_local_path: "_build/plts"
      ]
    ]
  end

  def cli do
    [
      preferred_envs: [
        architecture: :test,
        audit: :test,
        "verification.performance": :test,
        "permission_answer.verify": :test,
        "permission_answer.mutations": :test,
        "session_bounds.verify": :test,
        "session_bounds.mutations": :test,
        "detached_artifact.verify": :test,
        "detached_artifact.mutations": :test,
        "tool_call_artifact.verify": :test,
        "tool_call_artifact.mutations": :test,
        "host_request_profiles.verify": :test,
        "approval_document.verify": :test,
        "evidence_archive.verify": :test,
        "query_projection.verify": :test,
        "query_projection.mutations": :test,
        "signed_response.verify": :test,
        "signed_response.mutations": :test,
        "cross_surface.verify": :test,
        "cross_surface.mutations": :test,
        "delegated_grant.verify": :test,
        "delegated_grant.mutations": :test,
        "consumption_record.verify": :test,
        "consumption_record.mutations": :test,
        "budget_assertion.verify": :test,
        "budget_assertion.mutations": :test,
        "offline_chain.verify": :test,
        "offline_chain.mutations": :test,
        "offline_grant.verify": :test,
        "offline_grant.mutations": :test,
        "budget_window.verify": :test,
        "budget_window.mutations": :test,
        "wasm_verifier.verify": :test,
        "chain_archive.performance": :test,
        "chain_archive.mutations": :test,
        "conformance.mutations": :test,
        "conformance.verify": :test,
        "corpus.verdicts": :test,
        "corpus.distribution.mutations": :test,
        "license.check": :test,
        "package.check": :test,
        quality: :test,
        "quality.source": :test,
        "quality.corpus": :test,
        "quality.tests": :test,
        "quality.conformance": :test,
        "quality.conformance.profiles": :test,
        "quality.mutations": :test,
        "quality.profiles": :test,
        "quality.package": :test,
        "privacy.hooks": :test,
        "release.candidate": :test,
        secrets: :test,
        "sbom.check": :test,
        "sbom.generate": :test
      ]
    ]
  end

  def application do
    [extra_applications: [:crypto]]
  end

  defp deps do
    [
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40.3", only: [:dev, :test], runtime: false},
      # Pre-1.0: a minor release can change validation, so take minors one Dependabot PR at
      # a time and let the corpus schema gates decide.
      {:jsonschex, "~> 0.12.0", only: [:dev, :test], runtime: false},
      {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false},
      # scripts/generate_sbom.exs runs through mix run --no-start and calls SBoM.CLI
      # after explicit startup; hex_core stays code-only so its :ssh dependency
      # is never started on the ubuntu-24.04 supply-chain runners.
      {:sbom, "~> 0.12.1", only: [:dev, :test], runtime: false},
      {:stream_data, "~> 1.1", only: [:dev, :test], runtime: false}
    ]
  end

  defp package do
    [
      maintainers: ["rjpalermo"],
      files: [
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
        "priv/conformance/attestation-profiles/role-attestation-es256/v1",
        "priv/conformance/attestation-profiles/role-attestation/v1",
        "priv/conformance/attestation-profiles/content-assertion/v1",
        "priv/conformance/attestation-profiles/content-assertion-es256/v1",
        "priv/conformance/attestation-profiles/holder-custody-attestation/v1",
        "priv/conformance/content-profiles/action-approval/v1",
        "priv/conformance/application-profiles/approval-document",
        "priv/conformance/application-profiles/approval-document-v2",
        "priv/conformance/application-profiles/consumption-record",
        "priv/conformance/application-profiles/cross-surface",
        "priv/conformance/application-profiles/delegated-grant",
        "priv/conformance/application-profiles/detached-artifact",
        "priv/conformance/application-profiles/detached-artifact-boundaries.json",
        "priv/conformance/application-profiles/detached-artifact.README.md",
        "priv/conformance/application-profiles/detached-artifact-digests",
        "priv/conformance/application-profiles/detached-artifact-digests.README.md",
        "priv/conformance/application-profiles/effect-statement",
        "priv/conformance/application-profiles/evidence-archive",
        "priv/conformance/application-profiles/holder-admission",
        "priv/conformance/application-profiles/host-projection",
        "priv/conformance/application-profiles/offline-chain",
        "priv/conformance/application-profiles/offline-grant",
        "priv/conformance/application-profiles/permission-answer",
        "priv/conformance/application-profiles/query-projection",
        "priv/conformance/application-profiles/query-projection.README.md",
        "priv/conformance/application-profiles/tool-call-artifact",
        "priv/conformance/application-profiles/tool-call-artifact.README.md",
        "priv/conformance/attestation-profiles/budget-assertion",
        "priv/conformance/attestation-profiles/budget-window/v1",
        "priv/conformance/attestation-profiles/session-bounds",
        "priv/conformance/attestation-profiles/session-bounds.README.md",
        "priv/conformance/attestation-profiles/signed-response-http/v1",
        "priv/wasm-verifier",
        "conformance/generators/cross-surface-engine-observations.json",
        "priv/conformance/strict-ed25519",
        "priv/conformance/producer-canonicality",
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
        "TRADEMARKS.md",
        "LICENSE",
        "NOTICE",
        "SECURITY.md",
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
        "documentation/how-to/verify-a-holder.md",
        "documentation/how-to/permission-answer.md",
        "documentation/how-to/session-bounds.md",
        "documentation/how-to/detached-artifact.md",
        "documentation/how-to/tool-call-artifact.md",
        "documentation/how-to/query-projection.md",
        "documentation/how-to/delegation.md",
        "documentation/how-to/offline-grant.md",
        "documentation/how-to/offline-chain.md",
        "documentation/how-to/budget-assertion.md",
        "documentation/how-to/approve-a-grant-with-a-passkey.md",
        "documentation/how-to/approve-a-grant-with-host-terms.md",
        "documentation/how-to/verify-an-evidence-archive.md",
        "documentation/how-to/sandboxed-verifier.md",
        "documentation/topics/implementers/approval-document-requirement-map.md",
        "documentation/topics/implementers/budget-assertion-requirement-map.md",
        "documentation/topics/implementers/budget-window-requirement-map.md",
        "documentation/topics/implementers/consumption-record-requirement-map.md",
        "documentation/topics/implementers/cross-surface-requirement-map.md",
        "documentation/topics/implementers/delegated-grant-requirement-map.md",
        "documentation/topics/implementers/detached-artifact-requirement-map.md",
        "documentation/topics/implementers/evidence-archive-requirement-map.md",
        "documentation/topics/implementers/offline-chain-requirement-map.md",
        "documentation/topics/implementers/offline-grant-requirement-map.md",
        "documentation/topics/implementers/permission-answer-requirement-map.md",
        "documentation/topics/implementers/query-projection-requirement-map.md",
        "documentation/topics/implementers/sandbox-verifier-requirement-map.md",
        "documentation/topics/implementers/session-bounds-requirement-map.md",
        "documentation/topics/implementers/signed-response-requirement-map.md",
        "documentation/topics/implementers/tool-call-artifact-requirement-map.md",
        "documentation/topics/implementers/query-reprojection.md",
        "documentation/tutorials/notebooks/artifact-workflows.livemd",
        "documentation/tutorials/notebooks/delegation-and-budgets.livemd",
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
      ],
      licenses: ["Apache-2.0"],
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md",
        "Security policy" => "#{@source_url}/blob/main/SECURITY.md"
      }
    ]
  end

  # HexDocs reading path: start here, then guides, then reference, then the normative specs.
  # The extras order is the sidebar order inside each group.
  defp docs do
    [
      main: "readme",
      assets: %{"spec/profiles" => "profiles"},
      source_ref: "baselabs_bounded_authority_protocol-v#{@version}",
      # The Markdown formatter emits llms.txt beside the HTML.
      formatters: ["html", "markdown"],
      source_url: @source_url,
      # The API stability page names the excluded internals; they are hidden, so never link them.
      skip_code_autolink_to: [
        "BoundedAuthorityProtocol.DiagnosticRendering",
        "BoundedAuthorityProtocol.V1.Runtime",
        "BoundedAuthorityProtocol.V2.Runtime",
        "BoundedAuthorityProtocol.V3.Runtime",
        "BoundedAuthorityProtocol.Conformance.Corpus",
        "BoundedAuthorityProtocol.Conformance.Runner",
        "BoundedAuthorityProtocol.Conformance.Report",
        "BoundedAuthorityProtocol.Conformance.ProfileRunner",
        "BoundedAuthorityProtocol.Conformance.Cli.Main",
        "BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec",
        "BoundedAuthorityProtocol.V1.Jwk.thumbprint_digest_unchecked/1",
        "BoundedAuthorityProtocol.HolderAdmission.context/3",
        "BoundedAuthorityProtocol.HolderAdmission.new/7",
        "BoundedAuthorityProtocol.V1.Json.decode_approval_record/3",
        "BoundedAuthorityProtocol.V1.Jcs.encode_approval_record/4",
        "BoundedAuthorityProtocol.V1.Jcs.escaped_string_bytes/2",
        "BoundedAuthorityProtocol.Ed25519.signature_gate?/1",
        "BoundedAuthorityProtocol.Ed25519.strict_gate?/2",
        "BoundedAuthorityProtocol.V1.Selector.float_zero_free?/1",
        "BoundedAuthorityProtocol.V1.Selector.integral_float_free?/1",
        "BoundedAuthorityProtocol.V1.Selector.classify/3",
        "BoundedAuthorityProtocol.V1.Selector.match_all/3",
        "BoundedAuthorityProtocol.V1.Selector.semantic_equal?/2",
        "BoundedAuthorityProtocol.V2.Selector.float_zero_free?/1",
        "BoundedAuthorityProtocol.V2.Selector.integral_float_free?/1",
        "BoundedAuthorityProtocol.V2.Selector.classify/3",
        "BoundedAuthorityProtocol.V2.Selector.match_all/3",
        "BoundedAuthorityProtocol.V2.Selector.semantic_equal?/2",
        "BoundedAuthorityProtocol.V3.Selector.float_zero_free?/1",
        "BoundedAuthorityProtocol.V3.Selector.integral_float_free?/1",
        "BoundedAuthorityProtocol.V3.Selector.classify/3",
        "BoundedAuthorityProtocol.V3.Selector.match_all/3",
        "BoundedAuthorityProtocol.V3.Selector.semantic_equal?/2"
      ],
      extras: [
        {"README.md", title: "Home"},
        "documentation/tutorials/getting-started.md",
        "documentation/tutorials/notebooks.md",
        "documentation/tutorials/notebooks/bap-walkthrough.livemd",
        "documentation/tutorials/notebooks/chains-and-archives.livemd",
        "documentation/tutorials/notebooks/content-lineage.livemd",
        "documentation/tutorials/notebooks/artifact-workflows.livemd",
        "documentation/tutorials/notebooks/delegation-and-budgets.livemd",
        "documentation/tutorials/notebooks/evidence-archives.livemd",
        "documentation/tutorials/notebooks/local-loopback.livemd",
        "documentation/tutorials/notebooks/role-attestations.livemd",
        "documentation/tutorials/notebooks/service-integration.livemd",
        "documentation/tutorials/notebooks/strict-crypto.livemd",
        "documentation/tutorials/notebooks/range-selectors.livemd",
        "documentation/tutorials/notebooks/es256-signing.livemd",
        "documentation/topics/profiles/choosing-a-profile.md",
        "documentation/topics/concepts/grants-and-holder-proofs.md",
        "documentation/topics/concepts/trusted-keys-and-rotation.md",
        "documentation/topics/concepts/tagged-arguments-and-selectors.md",
        "documentation/topics/concepts/nonce-and-time-policy.md",
        "documentation/topics/concepts/facts-and-authorization.md",
        "documentation/topics/concepts/evidence.md",
        "documentation/topics/sdks/other-languages.md",
        "documentation/topics/concepts/threat-model.md",
        "documentation/how-to/framework-integration.md",
        "documentation/how-to/verify-action-approval.md",
        "documentation/how-to/verify-a-holder.md",
        "documentation/how-to/permission-answer.md",
        "documentation/how-to/session-bounds.md",
        "documentation/how-to/detached-artifact.md",
        "documentation/how-to/tool-call-artifact.md",
        "documentation/how-to/query-projection.md",
        "documentation/how-to/delegation.md",
        "documentation/how-to/offline-grant.md",
        "documentation/how-to/offline-chain.md",
        "documentation/how-to/budget-assertion.md",
        "documentation/how-to/approve-a-grant-with-a-passkey.md",
        "documentation/how-to/approve-a-grant-with-host-terms.md",
        "documentation/how-to/verify-an-evidence-archive.md",
        "documentation/how-to/sandboxed-verifier.md",
        "documentation/how-to/integration-security.md",
        "documentation/how-to/operations.md",
        "documentation/how-to/observability.md",
        "documentation/how-to/recipes.md",
        "documentation/how-to/testing-your-integration.md",
        "documentation/how-to/troubleshooting.md",
        "documentation/how-to/upgrading.md",
        "documentation/how-to/go-sdk.md",
        "documentation/how-to/python-sdk.md",
        "documentation/how-to/rust-sdk.md",
        "documentation/how-to/typescript-sdk.md",
        "documentation/topics/reference/compatibility.md",
        "documentation/topics/reference/errors.md",
        "documentation/topics/reference/cheatsheet.cheatmd",
        "documentation/topics/reference/api-stability.md",
        "documentation/topics/reference/glossary.md",
        "documentation/topics/reference/faq.md",
        "usage-rules.md",
        "documentation/topics/implementers/implementers-guide.md",
        "spec/bap-content-assertion-v1.md",
        "spec/bap-content-assertion-es256-v1.md",
        "spec/bap-action-approval-v1.md",
        "spec/bap-local-loopback-http-v1.md",
        "spec/bap-role-attestation-v1.md",
        "spec/bap-role-attestation-es256-v1.md",
        "spec/bap-holder-custody-attestation-v1.md",
        "spec/bap-approval-document.md",
        "spec/bap-budget-assertion.md",
        "spec/bap-budget-window-v1.md",
        "spec/bap-consumption-record.md",
        "spec/bap-cross-surface.md",
        "spec/bap-delegated-grant.md",
        "spec/bap-detached-artifact.md",
        "spec/bap-effect-statement.md",
        "spec/bap-evidence-archive.md",
        "spec/bap-holder-admission.md",
        "spec/bap-host-projection.md",
        "spec/bap-offline-chain.md",
        "spec/bap-offline-grant.md",
        "spec/bap-permission-answer.md",
        "spec/bap-session-bounds.md",
        "spec/bap-signed-response-http-v1.md",
        "spec/bap-tool-call-artifact.md",
        "spec/bap-v1.md",
        "spec/bap-v2.md",
        "spec/bap-v3.md",
        "spec/diagnostic-rendering.md",
        "documentation/topics/implementers/conformance-contract.md",
        "documentation/topics/implementers/content-assertion-requirement-map.md",
        "documentation/topics/implementers/corpus-verdict-digests.md",
        {"documentation/topics/implementers/iana/README.md", filename: "iana-registrations"},
        "documentation/topics/implementers/iana/jwt-claims.md",
        "documentation/topics/implementers/iana/media-types.md",
        "documentation/topics/implementers/interoperability-report.md",
        "documentation/topics/implementers/local-loopback-http-requirement-map.md",
        "documentation/topics/implementers/registries.md",
        "documentation/topics/implementers/requirement-map.md",
        "documentation/topics/implementers/role-attestation-requirement-map.md",
        "documentation/topics/implementers/role-attestation-es256-requirement-map.md",
        "documentation/topics/implementers/holder-custody-attestation-requirement-map.md",
        "documentation/topics/implementers/approval-document-requirement-map.md",
        "documentation/topics/implementers/budget-assertion-requirement-map.md",
        "documentation/topics/implementers/budget-window-requirement-map.md",
        "documentation/topics/implementers/consumption-record-requirement-map.md",
        "documentation/topics/implementers/cross-surface-requirement-map.md",
        "documentation/topics/implementers/delegated-grant-requirement-map.md",
        "documentation/topics/implementers/detached-artifact-requirement-map.md",
        "documentation/topics/implementers/evidence-archive-requirement-map.md",
        "documentation/topics/implementers/offline-chain-requirement-map.md",
        "documentation/topics/implementers/offline-grant-requirement-map.md",
        "documentation/topics/implementers/permission-answer-requirement-map.md",
        "documentation/topics/implementers/query-projection-requirement-map.md",
        "documentation/topics/implementers/sandbox-verifier-requirement-map.md",
        "documentation/topics/implementers/session-bounds-requirement-map.md",
        "documentation/topics/implementers/signed-response-requirement-map.md",
        "documentation/topics/implementers/tool-call-artifact-requirement-map.md",
        "documentation/topics/implementers/query-reprojection.md",
        "documentation/topics/project/protocol-versions.md",
        "documentation/topics/project/protocol-charter.md",
        "documentation/topics/project/governance.md",
        "documentation/topics/project/errata.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "IPR.md",
        "TRADEMARKS.md",
        "CODE_OF_CONDUCT.md",
        "LICENSE",
        "NOTICE"
      ],
      groups_for_extras: [
        Tutorials: [
          "README.md",
          "documentation/tutorials/getting-started.md",
          "documentation/tutorials/notebooks.md",
          "documentation/tutorials/notebooks/bap-walkthrough.livemd",
          "documentation/tutorials/notebooks/chains-and-archives.livemd",
          "documentation/tutorials/notebooks/content-lineage.livemd",
          "documentation/tutorials/notebooks/artifact-workflows.livemd",
          "documentation/tutorials/notebooks/delegation-and-budgets.livemd",
          "documentation/tutorials/notebooks/evidence-archives.livemd",
          "documentation/tutorials/notebooks/local-loopback.livemd",
          "documentation/tutorials/notebooks/role-attestations.livemd",
          "documentation/tutorials/notebooks/service-integration.livemd",
          "documentation/tutorials/notebooks/strict-crypto.livemd",
          "documentation/tutorials/notebooks/range-selectors.livemd",
          "documentation/tutorials/notebooks/es256-signing.livemd"
        ],
        Topics: [
          "documentation/topics/profiles/choosing-a-profile.md",
          "documentation/topics/concepts/grants-and-holder-proofs.md",
          "documentation/topics/concepts/trusted-keys-and-rotation.md",
          "documentation/topics/concepts/tagged-arguments-and-selectors.md",
          "documentation/topics/concepts/nonce-and-time-policy.md",
          "documentation/topics/concepts/facts-and-authorization.md",
          "documentation/topics/concepts/evidence.md",
          "documentation/topics/sdks/other-languages.md",
          "documentation/topics/concepts/threat-model.md"
        ],
        "How-to": [
          "documentation/how-to/framework-integration.md",
          "documentation/how-to/verify-action-approval.md",
          "documentation/how-to/verify-a-holder.md",
          "documentation/how-to/permission-answer.md",
          "documentation/how-to/session-bounds.md",
          "documentation/how-to/detached-artifact.md",
          "documentation/how-to/tool-call-artifact.md",
          "documentation/how-to/query-projection.md",
          "documentation/how-to/delegation.md",
          "documentation/how-to/offline-grant.md",
          "documentation/how-to/offline-chain.md",
          "documentation/how-to/budget-assertion.md",
          "documentation/how-to/approve-a-grant-with-a-passkey.md",
          "documentation/how-to/approve-a-grant-with-host-terms.md",
          "documentation/how-to/verify-an-evidence-archive.md",
          "documentation/how-to/sandboxed-verifier.md",
          "documentation/how-to/integration-security.md",
          "documentation/how-to/operations.md",
          "documentation/how-to/observability.md",
          "documentation/how-to/recipes.md",
          "documentation/how-to/testing-your-integration.md",
          "documentation/how-to/troubleshooting.md",
          "documentation/how-to/upgrading.md",
          "documentation/how-to/go-sdk.md",
          "documentation/how-to/python-sdk.md",
          "documentation/how-to/rust-sdk.md",
          "documentation/how-to/typescript-sdk.md"
        ],
        Reference: [
          "documentation/topics/reference/compatibility.md",
          "documentation/topics/reference/errors.md",
          "documentation/topics/reference/cheatsheet.cheatmd",
          "documentation/topics/reference/api-stability.md",
          "documentation/topics/reference/glossary.md",
          "documentation/topics/reference/faq.md",
          "usage-rules.md"
        ],
        Implementers: [
          "documentation/topics/implementers/implementers-guide.md",
          "spec/bap-content-assertion-v1.md",
          "spec/bap-content-assertion-es256-v1.md",
          "spec/bap-action-approval-v1.md",
          "spec/bap-local-loopback-http-v1.md",
          "spec/bap-role-attestation-v1.md",
          "spec/bap-role-attestation-es256-v1.md",
          "spec/bap-holder-custody-attestation-v1.md",
          "spec/bap-approval-document.md",
          "spec/bap-budget-assertion.md",
          "spec/bap-budget-window-v1.md",
          "spec/bap-consumption-record.md",
          "spec/bap-cross-surface.md",
          "spec/bap-delegated-grant.md",
          "spec/bap-detached-artifact.md",
          "spec/bap-effect-statement.md",
          "spec/bap-evidence-archive.md",
          "spec/bap-holder-admission.md",
          "spec/bap-host-projection.md",
          "spec/bap-offline-chain.md",
          "spec/bap-offline-grant.md",
          "spec/bap-permission-answer.md",
          "spec/bap-session-bounds.md",
          "spec/bap-signed-response-http-v1.md",
          "spec/bap-tool-call-artifact.md",
          "spec/bap-v1.md",
          "spec/bap-v2.md",
          "spec/bap-v3.md",
          "spec/diagnostic-rendering.md",
          "documentation/topics/implementers/conformance-contract.md",
          "documentation/topics/implementers/content-assertion-requirement-map.md",
          "documentation/topics/implementers/corpus-verdict-digests.md",
          "documentation/topics/implementers/iana/README.md",
          "documentation/topics/implementers/iana/jwt-claims.md",
          "documentation/topics/implementers/iana/media-types.md",
          "documentation/topics/implementers/interoperability-report.md",
          "documentation/topics/implementers/local-loopback-http-requirement-map.md",
          "documentation/topics/implementers/registries.md",
          "documentation/topics/implementers/requirement-map.md",
          "documentation/topics/implementers/role-attestation-requirement-map.md",
          "documentation/topics/implementers/role-attestation-es256-requirement-map.md",
          "documentation/topics/implementers/holder-custody-attestation-requirement-map.md",
          "documentation/topics/implementers/approval-document-requirement-map.md",
          "documentation/topics/implementers/budget-assertion-requirement-map.md",
          "documentation/topics/implementers/budget-window-requirement-map.md",
          "documentation/topics/implementers/consumption-record-requirement-map.md",
          "documentation/topics/implementers/cross-surface-requirement-map.md",
          "documentation/topics/implementers/delegated-grant-requirement-map.md",
          "documentation/topics/implementers/detached-artifact-requirement-map.md",
          "documentation/topics/implementers/evidence-archive-requirement-map.md",
          "documentation/topics/implementers/offline-chain-requirement-map.md",
          "documentation/topics/implementers/offline-grant-requirement-map.md",
          "documentation/topics/implementers/permission-answer-requirement-map.md",
          "documentation/topics/implementers/query-projection-requirement-map.md",
          "documentation/topics/implementers/sandbox-verifier-requirement-map.md",
          "documentation/topics/implementers/session-bounds-requirement-map.md",
          "documentation/topics/implementers/signed-response-requirement-map.md",
          "documentation/topics/implementers/tool-call-artifact-requirement-map.md",
          "documentation/topics/implementers/query-reprojection.md",
          "documentation/topics/project/protocol-versions.md"
        ],
        Project: [
          "documentation/topics/project/protocol-charter.md",
          "documentation/topics/project/governance.md",
          "documentation/topics/project/errata.md",
          "CHANGELOG.md",
          "SECURITY.md",
          "CONTRIBUTING.md",
          "IPR.md",
          "TRADEMARKS.md",
          "CODE_OF_CONDUCT.md",
          "LICENSE",
          "NOTICE"
        ]
      ],
      groups_for_modules: [
        "Protocol overview": ~r"^BoundedAuthorityProtocol$",
        "Shared types": ~r"^BoundedAuthorityProtocol\.V1\.(Json|Jcs|Base64Url|Jwk|Uri|Bounds)$",
        "Contract-major 1": ~r"^BoundedAuthorityProtocol\.V1(\.|$)",
        "Contract-major 2": ~r"^BoundedAuthorityProtocol\.V2(\.|$)",
        "Contract-major 3": ~r"^BoundedAuthorityProtocol\.V3(\.|$)",
        "Signature suites": ~r"^BoundedAuthorityProtocol\.(Ed25519|Es256)$",
        "Application and evidence profiles": [
          ~r"^BoundedAuthorityProtocol\.ApplicationProfile\.",
          ~r"^BoundedAuthorityProtocol\.RoleAttestation\.",
          ~r"^BoundedAuthorityProtocol\.HolderCustodyAttestation\.",
          ~r"^BoundedAuthorityProtocol\.ContentAssertion\.",
          ~r"^BoundedAuthorityProtocol\.ActionApproval\.",
          ~r"^BoundedAuthorityProtocol\.(ApprovalDocument|EffectStatement|EvidenceArchive)(\.|$)",
          ~r"^BoundedAuthorityProtocol\.(BudgetAssertion|BudgetWindow)(\.|$)",
          ~r"^BoundedAuthorityProtocol\.(Delegation|OfflineGrant|SessionBounds|SignedResponse)(\.|$)",
          ~r"^BoundedAuthorityProtocol\.(HolderAdmission|HostProjection|QueryProjection)$"
        ],
        Conformance: ~r"^BoundedAuthorityProtocol\.Conformance(\.|$)"
      ],
      groups_for_docs: [
        Producers: &(facade_group(&1) == :producers),
        Decoders: &(facade_group(&1) == :decoders),
        Verifiers: &(facade_group(&1) == :verifiers)
      ]
    ]
  end

  # The contract-major and sibling-profile facades group their functions by role on HexDocs.
  defp facade_group(%{module: module, kind: :function, name: name}) do
    name = Atom.to_string(name)

    cond do
      not facade?(inspect(module)) -> nil
      String.starts_with?(name, ["verify_", "check_"]) -> :verifiers
      String.starts_with?(name, ["decode_", "untrusted_"]) -> :decoders
      true -> :producers
    end
  end

  defp facade_group(_metadata), do: nil

  defp facade?(module),
    do:
      module =~
        ~r"^BoundedAuthorityProtocol\.((ApplicationProfile\.LocalLoopbackHttp|RoleAttestation(\.ES256)?|HolderCustodyAttestation|ContentAssertion(\.ES256)?|ActionApproval)\.)?V\d$"

  defp aliases do
    [
      architecture: [
        "compile --warnings-as-errors",
        "run --no-start scripts/check_architecture.exs"
      ],
      audit: [
        "hex.audit",
        "deps.audit",
        "sbom.generate",
        "license.check",
        "sbom.check"
      ],
      "verification.performance": [
        "run --no-start scripts/check_verification_performance.exs"
      ],
      "chain_archive.performance": [
        "run --no-start scripts/check_chain_archive_performance.exs"
      ],
      "chain_archive.mutations": [
        "run --no-start scripts/check_chain_archive_mutations.exs"
      ],
      "conformance.mutations": [
        "run --no-start scripts/check_conformance_mutations.exs"
      ],
      "conformance.verify": [
        "escript.build",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/v1/corpus",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/v2/corpus",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/v3/corpus",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/strict-ed25519",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/producer-canonicality",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/selector-float-zero",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/selector-nesting",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/authenticated-operations",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/string-or-uri",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/application-profiles/local-loopback-http/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/role-attestation-es256/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/role-attestation/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/content-assertion/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/content-assertion-es256/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/holder-custody-attestation/v1",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/content-profiles/action-approval/v1"
      ],
      "local_loopback_http.verify": [
        "run scripts/check_local_loopback_http.exs",
        "run --no-start scripts/check_local_loopback_http_mutations.exs"
      ],
      "permission_answer.verify": [
        "escript.build",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/application-profiles/permission-answer"
      ],
      "session_bounds.verify": [
        "escript.build",
        "cmd ./bounded_authority_conformance --corpus priv/conformance/attestation-profiles/session-bounds"
      ],
      "detached_artifact.verify": [
        "escript.build",
        "run --no-start scripts/check_detached_artifact.exs",
        "run --no-start scripts/check_detached_artifact_transport.exs"
      ],
      "tool_call_artifact.verify": [
        "run --no-start scripts/check_tool_call_artifact.exs",
        "run --no-start scripts/check_tool_call_artifact_transport.exs"
      ],
      "host_request_profiles.verify": ["run --no-start scripts/check_host_request_profiles.exs"],
      "approval_document.verify": ["run --no-start scripts/check_approval_document.exs"],
      "evidence_archive.verify": ["run --no-start scripts/check_evidence_archive.exs"],
      "query_projection.verify": ["run --no-start scripts/check_query_projection.exs"],
      "signed_response.verify": ["run --no-start scripts/check_signed_response.exs"],
      "cross_surface.verify": ["run --no-start scripts/check_cross_surface.exs"],
      "delegated_grant.verify": ["run --no-start scripts/check_delegated_grant.exs"],
      "consumption_record.verify": ["run --no-start scripts/check_consumption_record.exs"],
      "budget_assertion.verify": ["run --no-start scripts/check_budget_assertion.exs"],
      "offline_chain.verify": ["run --no-start scripts/check_offline_chain.exs"],
      "offline_grant.verify": ["run --no-start scripts/check_offline_grant.exs"],
      "budget_window.verify": ["run --no-start scripts/check_budget_window.exs"],
      "permission_answer.mutations": [
        "run --no-start scripts/check_permission_answer_mutations.exs"
      ],
      "session_bounds.mutations": ["run --no-start scripts/check_session_bounds_mutations.exs"],
      "detached_artifact.mutations": [
        "run --no-start scripts/check_detached_artifact_mutations.exs"
      ],
      "tool_call_artifact.mutations": [
        "run --no-start scripts/check_tool_call_artifact_mutations.exs"
      ],
      "query_projection.mutations": [
        "run --no-start scripts/check_query_projection_mutations.exs"
      ],
      "signed_response.mutations": ["run --no-start scripts/check_signed_response_mutations.exs"],
      "cross_surface.mutations": ["run --no-start scripts/check_cross_surface_mutations.exs"],
      "delegated_grant.mutations": ["run --no-start scripts/check_delegated_grant_mutations.exs"],
      "consumption_record.mutations": [
        "run --no-start scripts/check_consumption_record_mutations.exs"
      ],
      "budget_assertion.mutations": [
        "run --no-start scripts/check_budget_assertion_mutations.exs"
      ],
      "offline_chain.mutations": ["run --no-start scripts/check_offline_chain_mutations.exs"],
      "offline_grant.mutations": ["run --no-start scripts/check_offline_grant_mutations.exs"],
      "budget_window.mutations": ["run --no-start scripts/check_budget_window_mutations.exs"],
      "wasm_verifier.verify": ["run --no-start scripts/check_wasm_verifier.exs"],
      "content_assertion.mutations": [
        "run --no-start scripts/check_content_assertion_mutations.exs"
      ],
      "content_assertion.verify": ["run --no-start scripts/check_content_assertion.exs"],
      "role_attestation.verify": ["run scripts/check_role_attestation.exs"],
      "corpus.digests": ["run --no-start scripts/regen_corpus_digests.exs"],
      "corpus.verdicts": [
        "run --no-start scripts/regen_verdict_digests.exs",
        "cmd mix test test/conformance/verdict_digests_test.exs test/conformance/verdict_digest_gate_test.exs"
      ],
      "corpus.generators": [
        "cmd node conformance/generators/build_corpus.mjs --verify --major 1",
        "cmd node conformance/generators/build_corpus.mjs --verify --major 2",
        "cmd node conformance/generators/build_corpus.mjs --verify --major 3",
        "cmd node conformance/generators/build_strict_ed25519.mjs --verify",
        "cmd node conformance/generators/build_producer_canonicality.mjs --verify",
        "cmd node conformance/generators/build_selector_float_zero.mjs --verify",
        "cmd python3 scripts/build_content_assertion_corpus.py --verify",
        "cmd uv sync --project sdks/python --locked --no-dev --no-install-project",
        "cmd uv run --project sdks/python --no-sync python scripts/build_approval_corpora.py --verify",
        "cmd uv run --project sdks/python --no-sync python -B scripts/build_selector_nesting_corpus.py --check",
        "cmd uv run --project sdks/python --no-sync python -B scripts/build_authenticated_operations_corpus.py --verify",
        "cmd uv run --project sdks/python --no-sync python -B scripts/build_holder_custody_corpus.py --verify",
        "cmd uv run --project sdks/python --no-sync python -B scripts/build_role_attestation_es256_corpus.py --verify"
      ],
      "corpus.distribution.mutations": [
        "cmd mix test test/corpus_tooling_test.exs",
        "cmd python3 scripts/check_corpus_distribution_mutations.py"
      ],
      "corpus.sync": ["run --no-start scripts/check_corpus_sync.exs"],
      "spec.facts": ["run --no-start scripts/check_spec_facts.exs"],
      "docs.links": ["run --no-start scripts/check_doc_links.exs"],
      "spec.examples": ["run --no-start spec/tools/build_examples.exs"],
      "spec.render": ["run --no-start spec/tools/render_derived.exs"],
      secrets: ["cmd scripts/secret_scan.sh"],
      "privacy.hooks": ["cmd python3 scripts/test_private_identifier_guard.py"],
      formal: ["cmd env BAP_FORMAL_OPTIONAL=1 scripts/run_formal.sh"],
      "spec_facts.mutations": ["run --no-start scripts/check_spec_facts_mutations.exs"],
      "license.check": [
        "cmd elixir scripts/check_dependency_licenses.exs artifacts/tooling.cdx.json"
      ],
      "package.check": ["run --no-start scripts/check_package.exs"],
      "release.candidate": ["run --no-start scripts/check_release_candidate.exs"],
      "sbom.generate": [
        &prepare_artifacts/1,
        "cmd mix run --no-start scripts/generate_sbom.exs --only prod --exclude-system-dependencies --classification library --schema 1.6 --format json --output artifacts/release.cdx.json --force",
        "cmd elixir scripts/prune_release_sbom.exs artifacts/release.cdx.json",
        "cmd mix run --no-start scripts/generate_sbom.exs --exclude-system-dependencies --classification library --schema 1.6 --format json --output artifacts/tooling.cdx.json --force"
      ],
      "sbom.check": [
        "cmd elixir scripts/check_sbom.exs artifacts/release.cdx.json artifacts/tooling.cdx.json"
      ],
      "quality.source": [
        "compile --warnings-as-errors",
        "run --no-start scripts/check_architecture.exs --compiled-only",
        "spec.facts",
        "spec.examples",
        "dialyzer",
        "docs --warnings-as-errors",
        "docs.links"
      ],
      "quality.corpus": [
        "corpus.sync",
        "corpus.verdicts",
        "corpus.distribution.mutations"
      ],
      "quality.tests": [
        "verification.performance",
        "chain_archive.performance",
        "test --cover --seed 42"
      ],
      "quality.conformance": [
        "quality.conformance.profiles",
        "conformance.mutations"
      ],
      "quality.conformance.profiles": [
        "conformance.verify",
        "local_loopback_http.verify",
        "role_attestation.verify",
        "content_assertion.verify",
        "permission_answer.verify",
        "session_bounds.verify",
        "detached_artifact.verify",
        "tool_call_artifact.verify",
        "host_request_profiles.verify",
        "approval_document.verify",
        "evidence_archive.verify",
        "query_projection.verify",
        "signed_response.verify",
        "cross_surface.verify",
        "delegated_grant.verify",
        "consumption_record.verify",
        "budget_assertion.verify",
        "offline_chain.verify",
        "offline_grant.verify",
        "budget_window.verify",
        "cmd mix test test/bounded_authority_protocol/action_approval/corpus_test.exs --seed 42"
      ],
      "quality.mutations": [
        "chain_archive.mutations",
        "content_assertion.mutations",
        "run --no-start scripts/check_approval_mutations.exs",
        "spec_facts.mutations"
      ],
      "quality.profiles": [
        "permission_answer.mutations",
        "session_bounds.mutations",
        "detached_artifact.mutations",
        "tool_call_artifact.mutations",
        "query_projection.mutations",
        "signed_response.mutations",
        "cross_surface.mutations",
        "delegated_grant.mutations",
        "consumption_record.mutations",
        "budget_assertion.mutations",
        "offline_chain.mutations",
        "offline_grant.mutations",
        "budget_window.mutations"
      ],
      "quality.package": [
        "audit",
        "wasm_verifier.verify",
        "package.check",
        "release.candidate"
      ],
      quality: ["cmd bash scripts/quality.sh"]
    ]
  end

  defp prepare_artifacts(_args), do: File.mkdir_p!("artifacts")
end
