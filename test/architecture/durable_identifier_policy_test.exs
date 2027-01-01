Code.require_file("../../test_support/durable_identifier_policy.ex", __DIR__)

defmodule BoundedAuthorityProtocol.Architecture.DurableIdentifierPolicyTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.TestSupport.DurableIdentifierPolicy

  test "enumerated package and wire identities are accepted" do
    for fixture <- [
          %{
            path: "sdks/python/conformance/priv/conformance/v1/corpus/index.json",
            kind: :path,
            name: "v1"
          },
          %{
            path: "sdks/rust/conformance/priv/conformance/v2/corpus/index.json",
            kind: :path,
            name: "v2"
          },
          %{
            path: "sdks/go/conformance/priv/conformance/v3/corpus/index.json",
            kind: :path,
            name: "v3"
          },
          %{path: "lib/bounded_authority_protocol/v1.ex", kind: :path, name: "v1"},
          %{
            path: "lib/bounded_authority_protocol/v1/grant.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.V1.Grant"
          },
          %{path: "docs/protocol-v1.md", kind: :path, name: "protocol-v1"},
          %{
            path: "mix.exs",
            kind: :package_source_ref,
            name: ~s(source_ref: "baselabs_bounded_authority_protocol-v\#{@version}")
          },
          %{path: "docs/protocol-v1.md", kind: :wire_suite, name: "BAP1-Ed25519-SHA256"},
          %{
            path: "lib/bounded_authority_protocol/v1/grant.ex",
            kind: :wire_domain,
            name: "BAP1-GRANT"
          },
          %{
            path: "docs/protocol-v1.md",
            kind: :requirement_id,
            name: "REQ1-HEADER-issuer-fingerprint"
          },
          %{path: "priv/conformance/v1/corpus/index.json", kind: :wire_field, name: ~s("v": 1)},
          %{
            path: "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1"
          },
          %{
            path: "priv/conformance/application-profiles/local-loopback-http/v1/index.json",
            kind: :path,
            name: "v1"
          },
          %{path: "lib/bounded_authority_protocol/v2.ex", kind: :path, name: "v2"},
          %{
            path: "lib/bounded_authority_protocol/v2/grant.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.V2.Grant"
          },
          %{path: "spec/bap-v2.md", kind: :path, name: "bap-v2"},
          %{path: "docs/protocol-v1.md", kind: :wire_suite, name: "BAP2-Ed25519-SHA256"},
          %{
            path: "lib/bounded_authority_protocol/v2/consumption_chain.ex",
            kind: :wire_domain,
            name: "BAP2-CHAIN"
          },
          %{
            path: "documentation/topics/implementers/requirement-map.md",
            kind: :requirement_id,
            name: "REQ1-HEADER-issuer-fingerprint"
          },
          %{path: "priv/conformance/v2/corpus/index.json", kind: :wire_field, name: ~s("v": 2)},
          %{path: "lib/bounded_authority_protocol/v3.ex", kind: :path, name: "v3"},
          %{
            path: "lib/bounded_authority_protocol/v3/grant.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.V3.Grant"
          },
          %{path: "spec/bap-v3.md", kind: :path, name: "bap-v3"},
          %{path: "spec/bap-v3.md", kind: :wire_suite, name: "BAP3-ES256-SHA256"},
          %{
            path: "lib/bounded_authority_protocol/v3/consumption_chain.ex",
            kind: :wire_domain,
            name: "BAP3-CHAIN"
          },
          %{
            path: "spec/bap-v3.md",
            kind: :requirement_id,
            name: "REQ3-KEY-uncompressed-sec1"
          },
          %{path: "priv/conformance/v3/corpus/index.json", kind: :wire_field, name: ~s("v": 3)}
        ] do
      assert :ok = DurableIdentifierPolicy.check(fixture)
    end
  end

  test "implementation genealogy and unaccepted contract majors are rejected" do
    for fixture <- [
          %{path: "lib/bounded_authority_protocol/v4.ex", kind: :path, name: "v4"},
          %{
            path: "lib/bounded_authority_protocol/v4/grant.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.V4.Grant"
          },
          %{
            path: "lib/bounded_authority_protocol/v2/grant.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.V20.Grant"
          },
          %{path: "lib/bounded_authority_protocol/worker.ex", kind: :function, name: "decode_v2"},
          %{path: "docs/protocol-v2.md", kind: :path, name: "protocol-v2"},
          %{path: "docs/protocol-v1.md", kind: :wire_domain, name: "BAP2-GRANT"},
          %{path: "docs/example.md", kind: :wire_domain, name: "BAP1-GRANT"},
          %{
            path: "lib/bounded_authority_protocol/example.ex",
            kind: :external_wire_module,
            name: "BoundedAuthorityProtocol.V1"
          },
          %{
            path: "docs/protocol-v1.md",
            kind: :requirement_id,
            name: "REQ1-UNKNOWN-example"
          },
          %{
            path: "docs/protocol-v1.md",
            kind: :requirement_id,
            name: "REQ1-HEADER-task-" <> "4"
          },
          %{
            path: "docs/example.md",
            kind: :package_source_ref,
            name: ~s(source_ref: "baselabs_bounded_authority_protocol-v\#{@version}")
          },
          %{
            path: "lib/bounded_authority_protocol/application_profile/local_loopback_http/v2.ex",
            kind: :module,
            name: "BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V2"
          }
        ] do
      assert {:error, :implementation_lifecycle_identifier} =
               DurableIdentifierPolicy.check(fixture)
    end
  end

  test "artifact profile dependencies name only the existing contract namespaces" do
    for {path, namespaces} <- [
          {"lib/bounded_authority_protocol/application_profile/detached_artifact.ex",
           ["BoundedAuthorityProtocol.V2"]},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_context.ex",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_members.ex",
           ["BoundedAuthorityProtocol.V1"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_digest_corpus_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_recovery_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_corpus_test.exs",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact.ex",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/proof.ex",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/conformance/detached_artifact.ex",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"scripts/check_detached_artifact.exs", ["BoundedAuthorityProtocol.V1"]},
          {"scripts/check_detached_artifact_transport.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_corpus_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_cross_profile_test.exs",
           ["BoundedAuthorityProtocol.V1"]},
          {"test/bounded_authority_protocol/application_profile/detached_artifact_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]}
        ],
        namespace <- namespaces do
      assert :ok ==
               DurableIdentifierPolicy.check(%{
                 path: path,
                 kind: :external_wire_module,
                 name: namespace
               })
    end

    assert :ok ==
             DurableIdentifierPolicy.check(%{
               path: "lib/bounded_authority_protocol/application_profile/detached_artifact.ex",
               kind: :external_wire_module,
               name: "BoundedAuthorityProtocol.V1"
             })

    for namespace <- [
          "BoundedAuthorityProtocol.V3",
          "BoundedAuthorityProtocol.V4"
        ] do
      assert {:error, :implementation_lifecycle_identifier} ==
               DurableIdentifierPolicy.check(%{
                 path: "lib/bounded_authority_protocol/application_profile/detached_artifact.ex",
                 kind: :external_wire_module,
                 name: namespace
               })
    end
  end

  test "tool-call dependencies are admitted by exact source path and namespace" do
    for {path, source} <- [
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
           "alias BoundedAuthorityProtocol.V1.{Bounds, CompactJws, Credentials, Jcs, Json}\nalias BoundedAuthorityProtocol.V2.RequestDigest"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
           "alias BoundedAuthorityProtocol.V1.Json"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/prepared_tool_call.ex",
           "alias BoundedAuthorityProtocol.V1.{Credentials, Json}"},
          {"test/bounded_authority_protocol/application_profile/tool_call_test.exs",
           "alias BoundedAuthorityProtocol.V1.{Credentials, Json, Jwk, TrustedIssuer}\nalias BoundedAuthorityProtocol.V2.{Grant, Operation}"},
          {"scripts/check_tool_call_artifact_transport.exs",
           "alias BoundedAuthorityProtocol.V1.{Jwk, TrustedIssuer}\nalias BoundedAuthorityProtocol.V2.{Grant, Operation}"}
        ] do
      assert :ok == DurableIdentifierPolicy.check_source(path, source)
    end

    for {path, namespace} <- [
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
           "BoundedAuthorityProtocol.V3"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
           "BoundedAuthorityProtocol.V2"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/prepared_tool_call.ex",
           "BoundedAuthorityProtocol.V2"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/tool_call_context.ex",
           "BoundedAuthorityProtocol.V1"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/neighbor.ex",
           "BoundedAuthorityProtocol.V1"},
          {"lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex.bak",
           "BoundedAuthorityProtocol.V2"},
          {"test/bounded_authority_protocol/application_profile/tool_call_test.exs",
           "BoundedAuthorityProtocol.V3"},
          {"scripts/check_tool_call_artifact_transport.exs", "BoundedAuthorityProtocol.V3"}
        ] do
      assert {:error, :implementation_lifecycle_identifier} ==
               DurableIdentifierPolicy.check_source(path, "alias " <> namespace <> ".Json")
    end
  end

  test "profile dependencies are admitted by exact source path and namespace" do
    for {path, namespaces} <- [
          {"lib/bounded_authority_protocol/delegation.ex", ["BoundedAuthorityProtocol.V1"]},
          {"test/bounded_authority_protocol/delegation_test.exs",
           ["BoundedAuthorityProtocol.V1"]},
          {"lib/bounded_authority_protocol/query_projection.ex",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/query_projection_test.exs",
           ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"]},
          {"test/bounded_authority_protocol/query_projection_boundary_test.exs",
           ["BoundedAuthorityProtocol.V2"]},
          {"integration/query_projection_engine/test/query_projection_engine_test.exs",
           ["BoundedAuthorityProtocol.V2"]},
          {"integration/query_projection_engine/test/support/reference_adapter.ex",
           ["BoundedAuthorityProtocol.V2"]}
        ],
        namespace <- namespaces do
      assert :ok == DurableIdentifierPolicy.check_source(path, "alias " <> namespace <> ".Json")
    end

    for {path, namespace} <- [
          {"lib/bounded_authority_protocol/delegation.ex.bak", "BoundedAuthorityProtocol.V1"},
          {"lib/bounded_authority_protocol/delegation/neighbor.ex",
           "BoundedAuthorityProtocol.V1"},
          {"lib/bounded_authority_protocol/delegation.ex", "BoundedAuthorityProtocol.V3"},
          {"test/bounded_authority_protocol/delegation_test.exs", "BoundedAuthorityProtocol.V3"},
          {"lib/bounded_authority_protocol/query_projection.ex", "BoundedAuthorityProtocol.V3"},
          {"lib/bounded_authority_protocol/query_projection.ex.bak",
           "BoundedAuthorityProtocol.V1"},
          {"lib/bounded_authority_protocol/query_projection/neighbor.ex",
           "BoundedAuthorityProtocol.V2"},
          {"test/bounded_authority_protocol/query_projection_boundary_test.exs",
           "BoundedAuthorityProtocol.V1"},
          {"integration/query_projection_engine/test/support/reference_adapter.ex",
           "BoundedAuthorityProtocol.V1"}
        ] do
      assert {:error, :implementation_lifecycle_identifier} ==
               DurableIdentifierPolicy.check_source(path, "alias " <> namespace <> ".Json")
    end
  end

  test "approval document revision 2 is admitted by exact path and name" do
    corpus = "priv/conformance/application-profiles/approval-document-v2/cases.json"
    library = "lib/bounded_authority_protocol/approval_document/v2.ex"
    module = "BoundedAuthorityProtocol.ApprovalDocument.V2"

    accepted = [
      {library, :path, "v2"},
      {library, :module, module},
      {library, :external_wire_module, "BoundedAuthorityProtocol.V1"},
      {"lib/bounded_authority_protocol/approval_document/v2/document.ex", :module,
       module <> ".Document"},
      {corpus, :path, "approval-document-v2"},
      {"sdks/rust/conformance/" <> corpus, :path, "approval-document-v2"},
      {"scripts/build_approval_document_v2_corpus.py", :path,
       "build_approval_document_v2_corpus"},
      {"sdks/go/approval_document_v2.go", :sdk_identifier, "VerifyApprovalAnswerV2"},
      {"sdks/rust/src/lib.rs", :sdk_identifier, "approval_document_v2"}
    ]

    refused = [
      {"lib/bounded_authority_protocol/approval_document/v3.ex", :path, "v3"},
      {"lib/bounded_authority_protocol/approval_document/v2/neighbor.ex", :path, "v2"},
      {library, :module, "BoundedAuthorityProtocol.ApprovalDocument.V20"},
      {library, :module, "BoundedAuthorityProtocol.ApprovalDocument.V3"},
      {library, :external_wire_module, "BoundedAuthorityProtocol.V2"},
      {"lib/bounded_authority_protocol/approval_document.ex", :module, module},
      {"priv/conformance/application-profiles/approval-document-v3/cases.json", :path,
       "approval-document-v3"},
      {"sdks/typescript-browser/" <> corpus, :path, "approval-document-v2"},
      {"sdks/go/approval_document.go", :sdk_identifier, "VerifyApprovalAnswerV2"},
      {"sdks/go/approval_document_v2.go", :sdk_identifier, "VerifyApprovalAnswerV3"}
    ]

    for {path, kind, name} <- accepted do
      assert :ok == DurableIdentifierPolicy.check(%{path: path, kind: kind, name: name})
    end

    for {path, kind, name} <- refused do
      assert {:error, :implementation_lifecycle_identifier} ==
               DurableIdentifierPolicy.check(%{path: path, kind: kind, name: name})
    end
  end

  test "the tracked product tree contains no unaccepted lifecycle identifiers" do
    assert DurableIdentifierPolicy.owned_tree_findings() == []
  end

  test "the tracked scanner observes every contract family and quoted atoms" do
    observations = DurableIdentifierPolicy.contract_observations()

    assert %{
             path: "mix.exs",
             kind: :package_source_ref,
             name: ~S(source_ref: "baselabs_bounded_authority_protocol-v#{@version}")
           } in observations

    for kind <- [
          :wire_suite,
          :wire_domain,
          :wire_field,
          :requirement_id,
          :module
        ] do
      assert Enum.any?(observations, &(&1.kind == kind)), "missing observed #{kind}"
    end

    assert {:error, :implementation_lifecycle_identifier} =
             DurableIdentifierPolicy.check_source("lib/example.ex", ~S(def x, do: :"queue-v2"))
  end

  test "the independent requirement fixture exactly covers the normative map" do
    fixture_ids =
      "test/fixtures/durable_identifier_requirements.txt"
      |> File.read!()
      |> String.split()
      |> MapSet.new()

    map_ids =
      "documentation/topics/implementers/requirement-map.md"
      |> File.read!()
      |> then(&Regex.scan(~r/\bREQ[123]-[A-Z0-9]+-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\b/, &1))
      |> Enum.map(fn [name] -> name end)
      |> MapSet.new()

    assert map_ids == fixture_ids
  end

  # The map<->fixture gate above cannot see the specs: an id cited in a normative
  # spec but absent from the map/fixture (or vice versa after a spec edit) drifted
  # silently. The specs are the
  # upstream of the mapping, so every spec-cited id must be fixture-known.
  test "every requirement id cited in a normative spec is fixture-known" do
    fixture_ids =
      "test/fixtures/durable_identifier_requirements.txt"
      |> File.read!()
      |> String.split()
      |> MapSet.new()

    for spec <- ["spec/bap-v1.md", "spec/bap-v2.md"] do
      spec_ids =
        spec
        |> File.read!()
        |> then(&Regex.scan(~r/\bREQ[12]-[A-Z0-9]+-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\b/, &1))
        |> Enum.map(fn [name] -> name end)
        |> MapSet.new()

      assert MapSet.subset?(spec_ids, fixture_ids),
             "#{spec} cites ids absent from the fixture: #{MapSet.to_list(MapSet.difference(spec_ids, fixture_ids))}"
    end
  end
end
