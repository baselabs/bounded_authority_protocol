defmodule BoundedAuthorityProtocol.TestSupport.DurableIdentifierPolicy do
  @moduledoc false

  @owned_roots ~w(lib priv scripts sdks test test_support docs documentation)
  @requirement_surfaces ~w(B64 BOUNDS CHAIN CLAIM CORE CORPUS DIGEST EVO EXPORT HEADER HOST JSON KEY LOCATOR SCHEMA SELECTOR SIGNING URI VERIFY)
  @wire_domains ~w(BAP1-CONTENT BAP1-RESPONSE-BODY BAP1-ARCHIVE BAP1-CHAIN BAP1-GRANT BAP1-PROOF BAP1-REQUEST BAP2-ARCHIVE BAP2-CHAIN BAP2-REQUEST BAP3-ARCHIVE BAP3-CHAIN BAP3-REQUEST)
  @external_v1_paths MapSet.new([
                       # Shared rendering covers every accepted contract-major.
                       "lib/bounded_authority_protocol/diagnostic_rendering.ex",
                       "test/bounded_authority_protocol/diagnostic_rendering_test.exs",
                       # The host examples select the contract-major 1 API explicitly.
                       "documentation/how-to/examples/action-approval.exs",
                       "documentation/how-to/examples/request-admission.exs",
                       "lib/bounded_authority_protocol/conformance/profile_runner.ex",
                       "lib/bounded_authority_protocol/conformance/corpus.ex",
                       "lib/bounded_authority_protocol/conformance/report.ex",
                       "lib/bounded_authority_protocol/conformance/runner.ex",
                       "scripts/check_chain_archive_performance.exs",
                       "scripts/check_verification_performance.exs",
                       "scripts/check_local_loopback_http.exs",
                       "scripts/check_role_attestation.exs",
                       "scripts/check_content_assertion.exs",
                       "scripts/check_signed_response.exs",
                       "scripts/check_budget_window.exs",
                       "scripts/corpus_verdicts.exs",
                       "scripts/check_spec_facts.exs",
                       "spec/tools/build_examples.exs",
                       "test/architecture/purity_test.exs",
                       # Asserts from compiled code which modules call :crypto.verify/5, so it
                       # names the ES256 suite module and a v1 module as known positives.
                       "test/architecture/ed25519_owner_test.exs",
                       # Names the v1, v2 and v3 modules whose decode paths must not reach a
                       # producer canonicality check (erratum 3).
                       "test/architecture/producer_canonicality_scope_test.exs",
                       # Proves SDK fixture rendering against every accepted contract major.
                       "test/architecture/sdk_rendering_fixtures_test.exs",
                       "test/docs_guides_test.exs",
                       "test/bounded_authority_protocol/application_profile/local_loopback_http/v1_test.exs",
                       "test/bounded_authority_protocol/signature_width_error_shape_test.exs",
                       # Erratum 6 exercises the same selector rule on contract-majors 1, 2 and 3.
                       "test/bounded_authority_protocol/selector_float_zero_test.exs",
                       # Inspect redaction is checked on the proof structs of every contract-major.
                       "test/bounded_authority_protocol/inspect_redaction_test.exs",
                       "test/docs_currency_test.exs",
                       # Executes the reference examples of every public contract-major module.
                       "test/api_examples_test.exs",
                       # Checks each public contract-major module's documented result families.
                       "test/documentation_contract_test.exs",
                       # The documentation consumer invokes the documented contract-major 1 API.
                       "test/fixtures/docs_consumer/middleware_suite.exs",
                       "test/spec_facts_test.exs"
                     ])
  # This unnumbered sibling reuses the existing major-2 verifier and shared major-1
  # primitives. These exact dependency names do not create a numbered profile identity.
  @artifact_external_namespaces %{
    "lib/bounded_authority_protocol/approval_document.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/approval_document/codec.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/approval_document/expected_answer.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/approval_document/grant_terms.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/approval_document/grants.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/approval_document/v2.ex" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/approval_document/v2/expected_answer.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/approval_document/web_authn.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/effect_statement.ex" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/effect_statement/expected.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "test/conformance/approval_document_corpus_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/evidence_archive.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/evidence_archive/chain_pin.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/evidence_archive/codec.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/evidence_archive/expected_generation.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/evidence_archive/segment_facts.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "test/conformance/evidence_archive_corpus_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/holder_admission.ex" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/host_projection.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact_holder.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    # Public input and result types name the existing wire primitives they carry.
    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record/expected.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/budget_assertion/expected.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/budget_assertion/expected_link.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/delegation/decoded_grant.ex" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/delegation/envelope_facts.ex" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/delegation/expected.ex" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/delegation/expected_leaf.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/delegation/grant.ex" => ["BoundedAuthorityProtocol.V2"],
    "lib/bounded_authority_protocol/offline_grant/decoded_grant.ex" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/offline_grant/envelope_facts.ex" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/offline_grant/facts.ex" => ["BoundedAuthorityProtocol.V2"],
    "lib/bounded_authority_protocol/offline_grant/grant.ex" => ["BoundedAuthorityProtocol.V2"],
    "test/bounded_authority_protocol/protocol_input_boundaries_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex" =>
      ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"],
    "lib/bounded_authority_protocol/budget_assertion.ex" => ["BoundedAuthorityProtocol.V1"],
    # The dev/test fixture-key deny-set census fingerprints raw keys through the shared
    # major-1 Ed25519 JWK and major-3 P-256 JWK codecs.
    "test_support/denied_keys_census.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/offline_grant.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/budget_assertion_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/offline_chain_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/offline_grant_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/session_bounds.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/session_bounds/codec.ex" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/conformance/session_bounds.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/session_bounds/expected_acknowledgment.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/session_bounds/expected_bounds_statement.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/session_bounds/expected_session.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/session_bounds/session_context.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "test/bounded_authority_protocol/session_bounds_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "lib/bounded_authority_protocol/application_profile/permission_answer.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/permission_answer/expected_answer.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/application_profile/permission_answer/request.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/application_profile/permission_answer/request_encoding.ex" =>
      ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"],
    "lib/bounded_authority_protocol/conformance/permission_answer.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/conformance/permission_answer_corpus_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/application_profile/permission_answer_test.exs" => [
      "BoundedAuthorityProtocol.SignedResponse.V1",
      "BoundedAuthorityProtocol.BudgetWindow.V1",
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2",
      "BoundedAuthorityProtocol.V3"
    ],
    "test/bounded_authority_protocol/application_profile/signed_native_boundary_corpus_test.exs" =>
      [
        "BoundedAuthorityProtocol.V1",
        "BoundedAuthorityProtocol.V2",
        "BoundedAuthorityProtocol.V3"
      ],
    "lib/bounded_authority_protocol/delegation.ex" => ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/delegation_test.exs" => ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/query_projection.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/query_projection_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/query_projection_boundary_test.exs" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "integration/query_projection_engine/test/query_projection_engine_test.exs" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "integration/query_projection_engine/test/support/reference_adapter.ex" => [
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/prepared_tool_call.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/application_profile/tool_call_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/application_profile/tool_call_error_boundary_test.exs" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "scripts/check_tool_call_artifact_transport.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_corpus_test.exs" =>
      ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/application_profile/detached_artifact_ingestion_test.exs" =>
      ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_context.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_members.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/application_profile/detached_artifact_digest_corpus_test.exs" =>
      ["BoundedAuthorityProtocol.V1", "BoundedAuthorityProtocol.V2"],
    "test/bounded_authority_protocol/application_profile/detached_artifact_recovery_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact.ex" =>
      ["BoundedAuthorityProtocol.V1"],
    "lib/bounded_authority_protocol/application_profile/detached_artifact/proof.ex" => [
      "BoundedAuthorityProtocol.V1"
    ],
    "lib/bounded_authority_protocol/conformance/detached_artifact.ex" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "scripts/check_detached_artifact.exs" => ["BoundedAuthorityProtocol.V1"],
    "scripts/check_detached_artifact_transport.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/application_profile/detached_artifact_corpus_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "test/bounded_authority_protocol/application_profile/detached_artifact_cross_profile_test.exs" =>
      ["BoundedAuthorityProtocol.V1"],
    "test/bounded_authority_protocol/application_profile/detached_artifact_test.exs" => [
      "BoundedAuthorityProtocol.V1",
      "BoundedAuthorityProtocol.V2"
    ],
    "sdks/typescript-browser/test/interop_test.exs" => ["BoundedAuthorityProtocol.V1"]
  }
  @local_loopback_profile_paths MapSet.new([
                                  "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1.ex",
                                  "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1/uri.ex",
                                  "priv/conformance/application-profiles/local-loopback-http/v1/index.json",
                                  "priv/conformance/application-profiles/local-loopback-http/v1/profile.json",
                                  "priv/conformance/application-profiles/local-loopback-http/v1/proof-cases.json"
                                ])
  # The accepted role-attestation sibling-profile family (spec/bap-role-attestation-v1.md): the profile namespace,
  # the attestation corpus, and the profile test.
  @role_attestation_profile_paths MapSet.new([
                                    "lib/bounded_authority_protocol/role_attestation/v1.ex",
                                    "lib/bounded_authority_protocol/role_attestation/v1/attestation_facts.ex",
                                    "lib/bounded_authority_protocol/role_attestation/v1/codec.ex",
                                    "lib/bounded_authority_protocol/role_attestation/v1/decoded_attestation.ex",
                                    "lib/bounded_authority_protocol/role_attestation/v1/expected_attestation.ex",
                                    "lib/bounded_authority_protocol/role_attestation/v1/role_attestation.ex",
                                    "priv/conformance/attestation-profiles/role-attestation/v1/attestation-cases.json",
                                    "priv/conformance/attestation-profiles/role-attestation/v1/index.json",
                                    "priv/conformance/attestation-profiles/role-attestation/v1/profile.json",
                                    "test/bounded_authority_protocol/role_attestation/v1_test.exs"
                                  ])
  @es256_role_attestation_profile_paths MapSet.new([
                                          "lib/bounded_authority_protocol/role_attestation/es256/v1.ex",
                                          "lib/bounded_authority_protocol/role_attestation/es256/v1/attestation_facts.ex",
                                          "lib/bounded_authority_protocol/role_attestation/es256/v1/decoded_attestation.ex",
                                          "lib/bounded_authority_protocol/role_attestation/es256/v1/expected_attestation.ex",
                                          "lib/bounded_authority_protocol/role_attestation/es256/v1/role_attestation.ex",
                                          "priv/conformance/attestation-profiles/role-attestation-es256/v1/attestation-cases.json",
                                          "priv/conformance/attestation-profiles/role-attestation-es256/v1/index.json",
                                          "priv/conformance/attestation-profiles/role-attestation-es256/v1/profile.json",
                                          "test/bounded_authority_protocol/role_attestation/es256/v1_test.exs"
                                        ])
  # The source-candidate holder-custody attestation sibling profile
  # (spec/bap-holder-custody-attestation-v1.md).
  @holder_custody_attestation_profile_paths MapSet.new([
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1.ex",
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1/attestation_facts.ex",
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1/codec.ex",
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1/decoded_attestation.ex",
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1/expected_attestation.ex",
                                              "lib/bounded_authority_protocol/holder_custody_attestation/v1/holder_custody_attestation.ex",
                                              "priv/conformance/attestation-profiles/holder-custody-attestation/v1/attestation-cases.json",
                                              "priv/conformance/attestation-profiles/holder-custody-attestation/v1/custody-separation-cases.json",
                                              "priv/conformance/attestation-profiles/holder-custody-attestation/v1/index.json",
                                              "priv/conformance/attestation-profiles/holder-custody-attestation/v1/profile.json",
                                              "test/bounded_authority_protocol/holder_custody_attestation/v1_test.exs"
                                            ])
  @content_assertion_profile_paths MapSet.new([
                                     "lib/bounded_authority_protocol/content_assertion/v1.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/codec.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/content_assertion.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/content_assertion_facts.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/decoded_content_assertion.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/expected_content_assertion.ex",
                                     "lib/bounded_authority_protocol/content_assertion/v1/succession.ex",
                                     "test/bounded_authority_protocol/content_assertion/v1_test.exs",
                                     "test/bounded_authority_protocol/content_assertion/corpus_test.exs",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/index.json",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/profile.json",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/digest-cases.json",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/assertion-structure-cases.json",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/assertion-verification-cases.json",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/content-base.raw",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/content-maximum.raw",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/content-over-limit.raw",
                                     "priv/conformance/attestation-profiles/content-assertion/v1/successor-cases.json"
                                   ])
  @es256_assertion_profile_paths MapSet.new([
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1.ex",
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion.ex",
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion_facts.ex",
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1/decoded_content_assertion.ex",
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1/expected_content_assertion.ex",
                                   "lib/bounded_authority_protocol/content_assertion/es256/v1/succession.ex",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/assembly-cases.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/assertion-structure-cases.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/assertion-verification-cases.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/digest-cases.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/index.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/profile.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/separation-cases.json",
                                   "priv/conformance/attestation-profiles/content-assertion-es256/v1/successor-cases.json"
                                 ])
  @action_approval_profile_paths MapSet.new([
                                   "lib/bounded_authority_protocol/action_approval/v1.ex",
                                   "lib/bounded_authority_protocol/action_approval/v1/record.ex",
                                   "lib/bounded_authority_protocol/action_approval/v1/record_codec.ex",
                                   "lib/bounded_authority_protocol/action_approval/v1/verified_approval_facts.ex",
                                   "test/bounded_authority_protocol/action_approval/corpus_test.exs",
                                   "priv/conformance/content-profiles/action-approval/v1/approval-cases.json",
                                   "priv/conformance/content-profiles/action-approval/v1/helper-cases.json",
                                   "priv/conformance/content-profiles/action-approval/v1/index.json",
                                   "priv/conformance/content-profiles/action-approval/v1/multi-fault-cases.json",
                                   "priv/conformance/content-profiles/action-approval/v1/profile.json",
                                   "priv/conformance/content-profiles/action-approval/v1/record-cases.json",
                                   "priv/conformance/content-profiles/action-approval/v1/rendering-cases.json"
                                 ])
  @signed_response_profile_paths MapSet.new([
                                   "lib/bounded_authority_protocol/signed_response/v1.ex",
                                   "lib/bounded_authority_protocol/signed_response/v1/codec.ex",
                                   "lib/bounded_authority_protocol/signed_response/v1/decoded_signed_response.ex",
                                   "lib/bounded_authority_protocol/signed_response/v1/expected_signed_response.ex",
                                   "lib/bounded_authority_protocol/signed_response/v1/signed_response.ex",
                                   "lib/bounded_authority_protocol/signed_response/v1/signed_response_facts.ex",
                                   "test/bounded_authority_protocol/signed_response/v1_test.exs",
                                   "test/bounded_authority_protocol/signed_response/corpus_test.exs",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/body-digest-cases.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/content-base.raw",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/index.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/profile.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/response-bound-cases.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/response-claim-cases.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/response-structure-cases.json",
                                   "priv/conformance/attestation-profiles/signed-response-http/v1/response-verification-cases.json"
                                 ])
  @budget_window_profile_paths MapSet.new([
                                 "lib/bounded_authority_protocol/budget_window/v1.ex",
                                 "lib/bounded_authority_protocol/budget_window/v1/budget_window.ex",
                                 "lib/bounded_authority_protocol/budget_window/v1/budget_window_facts.ex",
                                 "lib/bounded_authority_protocol/budget_window/v1/codec.ex",
                                 "lib/bounded_authority_protocol/budget_window/v1/decoded_budget_window.ex",
                                 "lib/bounded_authority_protocol/budget_window/v1/expected_budget_window.ex",
                                 "test/bounded_authority_protocol/budget_window/v1_test.exs",
                                 "test/bounded_authority_protocol/budget_window/corpus_test.exs",
                                 "priv/conformance/attestation-profiles/budget-window/v1/attestation-claim-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/attestation-structure-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/attestation-verification-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/equivocation-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/grant-digest-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/headroom-cases.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/index.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/profile.json",
                                 "priv/conformance/attestation-profiles/budget-window/v1/successor-cases.json"
                               ])
  # Approval document revision 2 (spec/bap-approval-document.md): an application document revision
  # has its own named functions and its own additive corpus beside revision 1.
  @approval_document_revision_paths MapSet.new([
                                      "lib/bounded_authority_protocol/approval_document/v2.ex",
                                      "lib/bounded_authority_protocol/approval_document/v2/answer_facts.ex",
                                      "lib/bounded_authority_protocol/approval_document/v2/document.ex",
                                      "lib/bounded_authority_protocol/approval_document/v2/expected_answer.ex"
                                    ])
  @approval_document_revision_corpus "priv/conformance/application-profiles/approval-document-v2/"
  @requirement_ids "test/fixtures/durable_identifier_requirements.txt"
                   |> File.read!()
                   |> String.split()
                   |> MapSet.new()
  @non_version_hump_stems [
    "B",
    "Base",
    "CRV",
    "Crv",
    "ED",
    "Ed",
    "ES",
    "Es",
    "HEX",
    "HTTP",
    "Hex",
    "Http",
    "IPV",
    "IPv",
    "Ipv",
    "RFC",
    "ROW",
    "RS",
    "Rfc",
    "Rs",
    "P",
    "S",
    "SHA",
    "SIG",
    "TLS",
    "UTF",
    "Tls",
    "Utf",
    "Z"
  ]

  def check(%{path: path, kind: kind, name: name}) do
    if contract_identity?(path, kind, name) do
      :ok
    else
      if lifecycle_bearing?(name),
        do: {:error, :implementation_lifecycle_identifier},
        else: :ok
    end
  end

  def owned_tree_findings do
    tracked = tracked_files()

    path_findings =
      for path <- tracked,
          Enum.any?(@owned_roots, &under_root?(path, &1)),
          segment <- Path.split(path),
          name = Path.rootname(segment),
          {:error, :implementation_lifecycle_identifier} <- [
            check(%{path: path, kind: :path, name: name})
          ],
          do: %{path: path, kind: :path, name: name}

    source_findings =
      for path <- tracked,
          Enum.any?(["lib", "scripts", "test", "test_support"], &under_root?(path, &1)),
          Path.extname(path) in [".ex", ".exs"],
          {kind, name} <- elixir_identifiers(path),
          {:error, :implementation_lifecycle_identifier} <- [
            check(%{path: path, kind: kind, name: name})
          ],
          do: %{path: path, kind: kind, name: name}

    sdk_findings =
      for path <- tracked,
          under_root?(path, "sdks"),
          Path.extname(path) in [".go", ".py", ".rs", ".ts"],
          {kind, name} <- sdk_identifiers(path),
          {:error, :implementation_lifecycle_identifier} <- [
            check(%{path: path, kind: kind, name: name})
          ],
          do: %{path: path, kind: kind, name: name}

    contract_findings =
      for observation <- contract_observations(),
          {:error, :implementation_lifecycle_identifier} <- [check(observation)],
          do: observation

    Enum.uniq(path_findings ++ source_findings ++ sdk_findings ++ contract_findings)
  end

  def contract_observations do
    tracked = tracked_files()

    elixir_modules =
      for path <- tracked,
          Path.extname(path) in [".ex", ".exs"],
          {kind, name} <- elixir_identifiers(path),
          kind in [:module, :external_wire_module],
          String.starts_with?(name, "BoundedAuthorityProtocol.V"),
          do: %{path: path, kind: kind, name: name}

    content =
      tracked
      |> Enum.filter(&contract_content_surface?/1)
      |> Enum.flat_map(fn path ->
        case File.read(path) do
          {:ok, source} -> content_observations(path, source)
          _ -> []
        end
      end)

    Enum.uniq(elixir_modules ++ content)
  end

  def check_source(path, source) do
    source
    |> identifiers_from_source(path)
    |> Enum.find_value(:ok, fn {kind, name} ->
      case check(%{path: path, kind: kind, name: name}) do
        :ok -> false
        error -> error
      end
    end)
  end

  defp tracked_files do
    {output, 0} =
      System.cmd("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])

    output |> String.split(<<0>>, trim: true) |> Enum.filter(&File.regular?/1)
  end

  defp under_root?(path, root), do: path == root or String.starts_with?(path, root <> "/")

  defp contract_identity?(
         "mix.exs",
         :package_source_ref,
         ~S(source_ref: "baselabs_bounded_authority_protocol-v#{@version}")
       ),
       do: true

  defp contract_identity?(path, :wire_suite, suite)
       when suite in ["BAP1-Ed25519-SHA256", "BAP2-Ed25519-SHA256", "BAP3-ES256-SHA256"],
       do: contract_content_surface?(path)

  defp contract_identity?(path, :wire_domain, name),
    do: name in @wire_domains and contract_content_surface?(path)

  defp contract_identity?(path, :wire_field, field)
       when field in [~s("v": 1), ~s("v": 2), ~s("v": 3)],
       do: contract_content_surface?(path)

  defp contract_identity?(path, :external_wire_module, namespace)
       when namespace in [
              "BoundedAuthorityProtocol.V1",
              "BoundedAuthorityProtocol.V2",
              "BoundedAuthorityProtocol.V3"
            ],
       do:
         external_namespace_path?(path) or
           namespace in Map.get(@artifact_external_namespaces, path, [])

  defp contract_identity?("scripts/check_package.exs", :atom, "V1"), do: true

  # The BEAM documentation chunk format (Code.fetch_docs/1), not an implementation lifecycle name.
  defp contract_identity?(_path, :atom, "docs_v1"), do: true

  defp contract_identity?(path, :requirement_id, name) do
    case Regex.run(~r/\AREQ([123])-([A-Z0-9]+)-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/, name) do
      [_, _major, surface] ->
        contract_content_surface?(path) and surface in @requirement_surfaces and
          MapSet.member?(@requirement_ids, name)

      _ ->
        false
    end
  end

  defp contract_identity?(path, :path, name),
    do: current_major_path?(path, name) or approval_document_revision_path?(path, name)

  defp contract_identity?(path, :module, name) do
    ((name == "BoundedAuthorityProtocol.V1" or
        String.starts_with?(name, "BoundedAuthorityProtocol.V1.")) and
       current_major_source_path?(path)) or
      ((name == "BoundedAuthorityProtocol.V2" or
          String.starts_with?(name, "BoundedAuthorityProtocol.V2.")) and
         successor_major_source_path?(path)) or
      ((name == "BoundedAuthorityProtocol.V3" or
          String.starts_with?(name, "BoundedAuthorityProtocol.V3.")) and
         es256_major_source_path?(path)) or
      (String.starts_with?(
         name,
         "BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1"
       ) and local_loopback_profile_source_path?(path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.ContentAssertion.V1") and
         MapSet.member?(@content_assertion_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.ContentAssertion.ES256.V1") and
         MapSet.member?(@es256_assertion_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.ActionApproval.V1") and
         MapSet.member?(@action_approval_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.SignedResponse.V1") and
         MapSet.member?(@signed_response_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.BudgetWindow.V1") and
         MapSet.member?(@budget_window_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.RoleAttestation.V1") and
         MapSet.member?(@role_attestation_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.RoleAttestation.ES256.V1") and
         MapSet.member?(@es256_role_attestation_profile_paths, path)) or
      (String.starts_with?(name, "BoundedAuthorityProtocol.HolderCustodyAttestation.V1") and
         MapSet.member?(@holder_custody_attestation_profile_paths, path)) or
      ((name == "BoundedAuthorityProtocol.ApprovalDocument.V2" or
          String.starts_with?(name, "BoundedAuthorityProtocol.ApprovalDocument.V2.")) and
         MapSet.member?(@approval_document_revision_paths, path)) or
      (name == "BoundedAuthorityProtocol.Conformance.V1SchemaTest" and
         path == "test/conformance/v1_schema_test.exs")
  end

  defp contract_identity?("sdks/rust/src/lib.rs", :sdk_identifier, name)
       when name in ["v1", "v2", "v3", "approval_document_v2"],
       do: true

  # Go has one package namespace, so the revision is part of each exported name.
  defp contract_identity?("sdks/go/approval_document_v2.go", :sdk_identifier, name)
       when name in [
              "ApprovalAnswerFactsV2",
              "ApprovalDocumentDigestV2",
              "ApprovalDocumentV2",
              "ApprovalGrantSigningInputV2",
              "DecodeApprovalDocumentV2",
              "DecodeApprovalGrantV2",
              "EncodeApprovalDocumentV2",
              "ExpectedApprovalAnswerV2",
              "VerifyApprovalAnswerV2",
              "VerifyEffectStatementV2"
            ],
       do: true

  # Shared-module API names that deliberately carry the successor major (the v2 request
  # digest lives beside the unsuffixed v1 one in the same shared module): accepted only on
  # their enumerated files.
  defp contract_identity?(
         path,
         :sdk_identifier,
         name
       )
       when path in [
              "sdks/python/src/bounded_authority_verifier/digest.py",
              "sdks/python/src/bounded_authority_verifier/__init__.py",
              # Private projection controls exercise the accepted major-2 digest explicitly.
              "sdks/python/tests/test_query_projection.py"
            ] and
              name in [
                "REQUEST_PREFIX_V2",
                "request_digest_v2",
                "ROW_PREFIX_V2",
                "ARCHIVE_PREFIX_V2",
                "VERSION_2",
                "REQUEST_PREFIX_V3",
                "request_digest_v3",
                "ROW_PREFIX_V3",
                "ARCHIVE_PREFIX_V3",
                "VERSION_3"
              ],
       do: true

  defp contract_identity?(_path, _kind, _name), do: false

  defp approval_document_revision_path?(path, "v2"),
    do: MapSet.member?(@approval_document_revision_paths, path)

  defp approval_document_revision_path?(path, "approval-document-v2") do
    String.starts_with?(path, [
      @approval_document_revision_corpus,
      "sdks/go/conformance/" <> @approval_document_revision_corpus,
      "sdks/python/conformance/" <> @approval_document_revision_corpus,
      "sdks/rust/conformance/" <> @approval_document_revision_corpus
    ])
  end

  defp approval_document_revision_path?(path, name) do
    {path, name} in [
      {"scripts/build_approval_document_v2_corpus.py", "build_approval_document_v2_corpus"},
      {"sdks/go/approval_document_v2.go", "approval_document_v2"},
      {"sdks/python/src/bounded_authority_verifier/approval_document_v2.py",
       "approval_document_v2"},
      {"sdks/rust/src/approval_document_v2.rs", "approval_document_v2"}
    ]
  end

  # SDK distributions preserve the accepted wire-version paths byte for byte.
  defp current_major_path?("sdks/" <> path, name) when name in ["v1", "v2", "v3"] do
    case String.split(path, "/conformance/priv/", parts: 2) do
      [sdk, corpus_path] when sdk in ["python", "rust", "go"] ->
        current_major_path?("priv/" <> corpus_path, name)

      _ ->
        case name do
          "v1" -> current_major_source_path?("sdks/" <> path)
          "v2" -> successor_major_source_path?("sdks/" <> path)
          "v3" -> es256_major_source_path?("sdks/" <> path)
        end
    end
  end

  defp current_major_path?(path, "v1"),
    do:
      current_major_source_path?(path) or MapSet.member?(@local_loopback_profile_paths, path) or
        MapSet.member?(@role_attestation_profile_paths, path) or
        MapSet.member?(@es256_role_attestation_profile_paths, path) or
        MapSet.member?(@holder_custody_attestation_profile_paths, path) or
        MapSet.member?(@content_assertion_profile_paths, path) or
        MapSet.member?(@es256_assertion_profile_paths, path) or
        MapSet.member?(@action_approval_profile_paths, path) or
        MapSet.member?(@signed_response_profile_paths, path) or
        MapSet.member?(@budget_window_profile_paths, path)

  defp current_major_path?(path, "v2"), do: successor_major_source_path?(path)

  defp current_major_path?(path, "v3"), do: es256_major_source_path?(path)

  defp current_major_path?(path, "run_v3")
       when path in ["sdks/python/tests/conformance/run_v3.py", "sdks/rust/conformance/run_v3.rs"],
       do: true

  defp current_major_path?(path, "v3_test"), do: path == "sdks/go/conformance/v3_test.go"

  defp current_major_path?(path, "v3_permissiveness_internal_test"),
    do: path == "sdks/go/v3_permissiveness_internal_test.go"

  defp current_major_path?(path, "run_v2")
       when path in ["sdks/python/tests/conformance/run_v2.py", "sdks/rust/conformance/run_v2.rs"],
       do: true

  defp current_major_path?(path, "v2_test"), do: path == "sdks/go/conformance/v2_test.go"

  defp current_major_path?(path, name) do
    {path, name} in [
      {"docs/protocol-v1.md", "protocol-v1"},
      {"spec/bap-v2.md", "bap-v2"},
      {"spec/bap-v3.md", "bap-v3"},
      {"test/conformance/v1_schema_test.exs", "v1_schema_test"},
      {"test/bounded_authority_protocol/application_profile/local_loopback_http/v1_test.exs",
       "v1_test"},
      {"test/bounded_authority_protocol/role_attestation/v1_test.exs", "v1_test"},
      {"test/bounded_authority_protocol/role_attestation/es256/v1_test.exs", "v1_test"},
      {"test/bounded_authority_protocol/holder_custody_attestation/v1_test.exs", "v1_test"},
      {"test/bounded_authority_protocol/content_assertion/v1_test.exs", "v1_test"},
      {"test/bounded_authority_protocol/signed_response/v1_test.exs", "v1_test"},
      {"test/bounded_authority_protocol/budget_window/v1_test.exs", "v1_test"}
    ]
  end

  defp local_loopback_profile_source_path?(path) do
    MapSet.member?(@local_loopback_profile_paths, path) or
      path ==
        "test/bounded_authority_protocol/application_profile/local_loopback_http/v1_test.exs"
  end

  defp current_major_source_path?(path) do
    Regex.match?(~r"\Alib/bounded_authority_protocol/v1(?:\.ex|/)", path) or
      String.starts_with?(path, "test/bounded_authority_protocol/v1/") or
      String.starts_with?(path, "priv/conformance/v1/") or
      path in [
        "sdks/go/v1.go",
        "sdks/python/src/bounded_authority_verifier/v1.py",
        "sdks/rust/src/v1.rs"
      ]
  end

  # The accepted successor-major contract families (spec/bap-v2.md activation): the V2 namespace,
  # the v2 corpus, the v2 SDK profiles, and the v2 conformance runners.
  defp successor_major_source_path?(path) do
    Regex.match?(~r"\Alib/bounded_authority_protocol/v2(?:\.ex|/)", path) or
      String.starts_with?(path, "test/bounded_authority_protocol/v2/") or
      String.starts_with?(path, "priv/conformance/v2/") or
      path in [
        "sdks/go/v2.go",
        "sdks/go/conformance/v2_test.go",
        "sdks/python/src/bounded_authority_verifier/v2.py",
        "sdks/python/tests/conformance/run_v2.py",
        "sdks/rust/src/v2.rs",
        "sdks/rust/conformance/run_v2.rs",
        "conformance/generators/build_corpus.mjs",
        "conformance/generators/curated-inputs-v2.json"
      ]
  end

  # The accepted ES256 contract-major families (spec/bap-v3.md activation): the V3 namespace, the
  # v3 corpus, and the v3 SDK profiles/runners.
  defp es256_major_source_path?(path) do
    Regex.match?(~r"\Alib/bounded_authority_protocol/v3(?:\.ex|/)", path) or
      String.starts_with?(path, "test/bounded_authority_protocol/v3/") or
      String.starts_with?(path, "priv/conformance/v3/") or
      path in [
        "sdks/go/v3.go",
        "sdks/go/v3_permissiveness_internal_test.go",
        "sdks/go/conformance/v3_test.go",
        "sdks/python/src/bounded_authority_verifier/v3.py",
        "sdks/python/tests/conformance/run_v3.py",
        "sdks/rust/src/v3.rs",
        "sdks/rust/conformance/run_v3.rs",
        "conformance/generators/build_corpus.mjs",
        "conformance/generators/curated-inputs-v3.json"
      ]
  end

  defp elixir_identifiers(path) do
    source = File.read!(path)
    identifiers_from_source(source, path)
  end

  defp identifiers_from_source(source, path) do
    ast = Code.string_to_quoted!(source, file: path)

    {_ast, acc} =
      ast
      |> strip_docs()
      |> Macro.prewalk([], &collect/2)

    {_ast, atoms} =
      ast
      |> strip_docs()
      |> strip_aliases()
      |> Macro.prewalk([], fn
        atom, names when is_atom(atom) and not is_boolean(atom) and not is_nil(atom) ->
          {atom, [{:atom, Atom.to_string(atom)} | names]}

        node, names ->
          {node, names}
      end)

    Enum.uniq(Enum.reverse(acc) ++ Enum.reverse(atoms))
  end

  defp strip_docs(ast) do
    Macro.prewalk(ast, fn
      {:@, _, [{doc, _, [_body]}]} when doc in [:moduledoc, :doc, :typedoc, :shortdoc] ->
        {:@, [], [{doc, [], [true]}]}

      other ->
        other
    end)
  end

  defp strip_aliases(ast) do
    Macro.prewalk(ast, fn
      {:__aliases__, _, _} -> {:alias_reference, [], []}
      other -> other
    end)
  end

  defp collect({kind, _, [name | _]} = node, acc)
       when kind in [:test, :describe] and is_binary(name),
       do: {node, [{:test_name, name} | acc]}

  defp collect({:defmodule, _, [{:__aliases__, _, segments} | _]} = node, acc)
       when is_list(segments),
       do: {node, [{:module, Enum.map_join(segments, ".", &Atom.to_string/1)} | acc]}

  defp collect({:__aliases__, _, segments} = node, acc) when is_list(segments) do
    if Enum.all?(segments, &is_atom/1) do
      collect_external_alias(node, segments, acc)
    else
      {node, acc}
    end
  end

  defp collect({kind, _, [{name, _, _} | _]} = node, acc)
       when kind in [:def, :defp, :defmacro, :defmacrop] and is_atom(name),
       do: {node, [{:function, Atom.to_string(name)} | acc]}

  defp collect(node, acc), do: {node, acc}

  defp collect_external_alias(node, segments, acc) do
    name = Enum.map_join(segments, ".", &Atom.to_string/1)

    case Regex.run(~r/\A(BoundedAuthorityProtocol\.V\d+)(?:\.|\z)/, name) do
      [_, namespace] -> {node, [{:external_wire_module, namespace} | acc]}
      _ -> {node, acc}
    end
  end

  defp sdk_identifiers(path) do
    source = File.read!(path)

    patterns = [
      ~r/^\s*(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)/m,
      ~r/^\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+)([A-Za-z_][A-Za-z0-9_]*)/m,
      ~r/^\s*(?:pub\s+)?(?:fn|struct|enum|mod|const)\s+([A-Za-z_][A-Za-z0-9_]*)/m,
      ~r/^\s*(?:export\s+)?(?:async\s+)?(?:function|class|interface|type|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)/m,
      ~r/^\s*(?:(?:public|private|protected|static|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^;]*\)\s*(?:\{|:)/m
    ]

    for pattern <- patterns,
        [name] <- Regex.scan(pattern, source, capture: :all_but_first),
        name not in ["if", "for", "while", "switch", "catch"],
        do: {:sdk_identifier, name}
  end

  defp contract_content_surface?(path) do
    path == "mix.exs" or
      path == "usage-rules.md" or
      path == "docs/protocol-v1.md" or
      String.starts_with?(path, [
        "documentation/topics/implementers/",
        "documentation/topics/project/",
        "documentation/topics/concepts/"
      ]) or
      String.starts_with?(path, "spec/") or
      String.starts_with?(path, "lib/") or
      String.starts_with?(path, "priv/conformance/") or
      String.starts_with?(path, "scripts/") or
      String.starts_with?(path, "sdks/")
  end

  defp external_namespace_path?(path) do
    successor_major_source_path?(path) or
      es256_major_source_path?(path) or
      String.starts_with?(path, "test/bounded_authority_protocol/v2/") or
      String.starts_with?(path, "test/bounded_authority_protocol/v3/") or
      String.starts_with?(path, "test/conformance/") or
      current_major_source_path?(path) or
      MapSet.member?(@local_loopback_profile_paths, path) or
      MapSet.member?(@role_attestation_profile_paths, path) or
      MapSet.member?(@es256_role_attestation_profile_paths, path) or
      MapSet.member?(@holder_custody_attestation_profile_paths, path) or
      MapSet.member?(@content_assertion_profile_paths, path) or
      MapSet.member?(@es256_assertion_profile_paths, path) or
      MapSet.member?(@action_approval_profile_paths, path) or
      MapSet.member?(@signed_response_profile_paths, path) or
      MapSet.member?(@budget_window_profile_paths, path) or
      MapSet.member?(@external_v1_paths, path) or
      path == "scripts/check_package.exs" or
      String.starts_with?(path, "test/conformance/") or
      String.starts_with?(path, "test/property/") or
      String.starts_with?(path, "test/fuzz/")
  end

  defp content_observations(path, source) do
    package =
      ~r/source_ref:\s*"(?:baselabs_bounded_authority_protocol-)?v(?:#\{@version\}|\d+)"/
      |> Regex.scan(source)
      |> Enum.map(fn [name] -> %{path: path, kind: :package_source_ref, name: name} end)

    suites =
      Regex.scan(~r/\bBAP\d+-Ed25519-SHA256\b/, source)
      |> Enum.map(fn [name] -> %{path: path, kind: :wire_suite, name: name} end)

    domains =
      Regex.scan(~r/\bBAP\d+-(?:ARCHIVE|CHAIN|GRANT|PROOF|REQUEST)\b/, source)
      |> Enum.map(fn [name] -> %{path: path, kind: :wire_domain, name: name} end)

    requirements =
      Regex.scan(
        ~r/\bREQ\d+-[A-Z0-9]+-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?![a-z0-9-])/,
        source
      )
      |> Enum.map(fn [name] -> %{path: path, kind: :requirement_id, name: name} end)

    wire_fields =
      Regex.scan(~r/"v"\s*:\s*(\d+)/, source, capture: :all_but_first)
      |> Enum.map(fn [major] -> %{path: path, kind: :wire_field, name: ~s("v": #{major})} end)

    package ++ suites ++ domains ++ requirements ++ wire_fields
  end

  defp lifecycle_bearing?(name) do
    Regex.match?(~r/(^|[._\/-])v\d/i, name) or
      Regex.match?(~r/[a-z0-9]V\d/, name) or
      Regex.match?(~r/(^|[^A-Za-z0-9])BAP[-_]?\d+[A-Za-z]?(?=$|[^A-Za-z0-9])/i, name) or
      Regex.match?(
        ~r/(^|[^A-Za-z0-9])(?:phase|task|slice|sprint|step|work[-_ ]?order)[-_ ]?\d+[A-Za-z]?(?=$|[^A-Za-z0-9])/i,
        name
      ) or
      Regex.match?(
        ~r/(^|[^A-Za-z0-9])[TQFCDBNWR]\d+[A-Za-z]?(?:\.\d+[A-Za-z]?)?(?=$|[^A-Za-z0-9])/,
        name
      ) or
      Regex.match?(~r/§\d+/, name) or
      Regex.match?(~r/\bsource_ref\b.*\bv(?:#\{@version\}|\d)/i, name) or
      version_hump_digit?(name)
  end

  defp version_hump_digit?(name) do
    ~r/[A-Z]+[a-z]*\d+/
    |> Regex.scan(name)
    |> Enum.map(fn [word] -> Regex.replace(~r/\d+\z/, word, "") end)
    |> Enum.any?(&(&1 not in @non_version_hump_stems))
  end
end
