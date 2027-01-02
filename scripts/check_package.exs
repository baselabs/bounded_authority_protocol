Code.require_file("../tools/architecture_gate.exs", __DIR__)

defmodule BoundedAuthorityProtocol.PackageCheck do
  @moduledoc false

  @expected_files MapSet.new([
                    ".formatter.exs",
                    "CHANGELOG.md",
                    "CODE_OF_CONDUCT.md",
                    "CONTRIBUTING.md",
                    "IPR.md",
                    "LICENSE",
                    "NOTICE",
                    "README.md",
                    "SECURITY.md",
                    "TRADEMARKS.md",
                    "conformance/generators/cross-surface-engine-observations.json",
                    "docs/protocol-v1.md",
                    "documentation/how-to/approve-a-grant-with-a-passkey.md",
                    "documentation/how-to/approve-a-grant-with-host-terms.md",
                    "documentation/how-to/budget-assertion.md",
                    "documentation/how-to/delegation.md",
                    "documentation/how-to/detached-artifact.md",
                    "documentation/how-to/framework-integration.md",
                    "documentation/how-to/go-sdk.md",
                    "documentation/how-to/integration-security.md",
                    "documentation/how-to/observability.md",
                    "documentation/how-to/offline-chain.md",
                    "documentation/how-to/offline-grant.md",
                    "documentation/how-to/operations.md",
                    "documentation/how-to/permission-answer.md",
                    "documentation/how-to/python-sdk.md",
                    "documentation/how-to/query-projection.md",
                    "documentation/how-to/recipes.md",
                    "documentation/how-to/rust-sdk.md",
                    "documentation/how-to/sandboxed-verifier.md",
                    "documentation/how-to/session-bounds.md",
                    "documentation/how-to/testing-your-integration.md",
                    "documentation/how-to/tool-call-artifact.md",
                    "documentation/how-to/troubleshooting.md",
                    "documentation/how-to/typescript-sdk.md",
                    "documentation/how-to/upgrading.md",
                    "documentation/how-to/verify-a-holder.md",
                    "documentation/how-to/verify-action-approval.md",
                    "documentation/how-to/verify-an-evidence-archive.md",
                    "documentation/topics/concepts/evidence.md",
                    "documentation/topics/concepts/facts-and-authorization.md",
                    "documentation/topics/concepts/grants-and-holder-proofs.md",
                    "documentation/topics/concepts/nonce-and-time-policy.md",
                    "documentation/topics/concepts/tagged-arguments-and-selectors.md",
                    "documentation/topics/concepts/threat-model.md",
                    "documentation/topics/concepts/trusted-keys-and-rotation.md",
                    "documentation/topics/implementers/approval-document-requirement-map.md",
                    "documentation/topics/implementers/budget-assertion-requirement-map.md",
                    "documentation/topics/implementers/budget-window-requirement-map.md",
                    "documentation/topics/implementers/conformance-contract.md",
                    "documentation/topics/implementers/consumption-record-requirement-map.md",
                    "documentation/topics/implementers/content-assertion-requirement-map.md",
                    "documentation/topics/implementers/corpus-verdict-digests.md",
                    "documentation/topics/implementers/cross-surface-requirement-map.md",
                    "documentation/topics/implementers/delegated-grant-requirement-map.md",
                    "documentation/topics/implementers/detached-artifact-requirement-map.md",
                    "documentation/topics/implementers/evidence-archive-requirement-map.md",
                    "documentation/topics/implementers/holder-custody-attestation-requirement-map.md",
                    "documentation/topics/implementers/iana/README.md",
                    "documentation/topics/implementers/iana/jwt-claims.json",
                    "documentation/topics/implementers/iana/jwt-claims.md",
                    "documentation/topics/implementers/iana/media-types.json",
                    "documentation/topics/implementers/iana/media-types.md",
                    "documentation/topics/implementers/implementers-guide.md",
                    "documentation/topics/implementers/interoperability-report.md",
                    "documentation/topics/implementers/local-loopback-http-requirement-map.md",
                    "documentation/topics/implementers/offline-chain-requirement-map.md",
                    "documentation/topics/implementers/offline-grant-requirement-map.md",
                    "documentation/topics/implementers/permission-answer-requirement-map.md",
                    "documentation/topics/implementers/query-projection-requirement-map.md",
                    "documentation/topics/implementers/query-reprojection.md",
                    "documentation/topics/implementers/registries.md",
                    "documentation/topics/implementers/requirement-map.md",
                    "documentation/topics/implementers/role-attestation-es256-requirement-map.md",
                    "documentation/topics/implementers/role-attestation-requirement-map.md",
                    "documentation/topics/implementers/sandbox-verifier-requirement-map.md",
                    "documentation/topics/implementers/session-bounds-requirement-map.md",
                    "documentation/topics/implementers/signed-response-requirement-map.md",
                    "documentation/topics/implementers/tool-call-artifact-requirement-map.md",
                    "documentation/topics/profiles/choosing-a-profile.md",
                    "documentation/topics/project/errata.md",
                    "documentation/topics/project/governance.md",
                    "documentation/topics/project/protocol-charter.md",
                    "documentation/topics/project/protocol-versions.md",
                    "documentation/topics/reference/api-stability.md",
                    "documentation/topics/reference/cheatsheet.cheatmd",
                    "documentation/topics/reference/compatibility.md",
                    "documentation/topics/reference/errors.md",
                    "documentation/topics/reference/faq.md",
                    "documentation/topics/reference/glossary.md",
                    "documentation/topics/sdks/other-languages.md",
                    "documentation/tutorials/getting-started.md",
                    "documentation/tutorials/notebooks.md",
                    "documentation/tutorials/notebooks/artifact-workflows.livemd",
                    "documentation/tutorials/notebooks/bap-walkthrough.livemd",
                    "documentation/tutorials/notebooks/chains-and-archives.livemd",
                    "documentation/tutorials/notebooks/content-lineage.livemd",
                    "documentation/tutorials/notebooks/delegation-and-budgets.livemd",
                    "documentation/tutorials/notebooks/es256-signing.livemd",
                    "documentation/tutorials/notebooks/evidence-archives.livemd",
                    "documentation/tutorials/notebooks/local-loopback.livemd",
                    "documentation/tutorials/notebooks/range-selectors.livemd",
                    "documentation/tutorials/notebooks/registry.json",
                    "documentation/tutorials/notebooks/role-attestations.livemd",
                    "documentation/tutorials/notebooks/service-integration.livemd",
                    "documentation/tutorials/notebooks/strict-crypto.livemd",
                    "hex_metadata.config",
                    "lib/bounded_authority_protocol.ex",
                    "lib/bounded_authority_protocol/action_approval/v1.ex",
                    "lib/bounded_authority_protocol/action_approval/v1/record.ex",
                    "lib/bounded_authority_protocol/action_approval/v1/record_codec.ex",
                    "lib/bounded_authority_protocol/action_approval/v1/verified_approval_facts.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_digest_state.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_facts.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record/expected.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/decoded_proof.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact_holder.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/ingestion_record.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/outside_facts.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/proof.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_context.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_members.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/retained_pointer.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/prepared_tool_call.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
                    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/tool_call_context.ex",
                    "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1.ex",
                    "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1/uri.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/decoded_proof.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/envelope.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/expected_answer.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/permission_answer_facts.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/proof.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/request.ex",
                    "lib/bounded_authority_protocol/application_profile/permission_answer/request_encoding.ex",
                    "lib/bounded_authority_protocol/approval_document.ex",
                    "lib/bounded_authority_protocol/approval_document/answer.ex",
                    "lib/bounded_authority_protocol/approval_document/answer_facts.ex",
                    "lib/bounded_authority_protocol/approval_document/cap.ex",
                    "lib/bounded_authority_protocol/approval_document/challenge.ex",
                    "lib/bounded_authority_protocol/approval_document/codec.ex",
                    "lib/bounded_authority_protocol/approval_document/context.ex",
                    "lib/bounded_authority_protocol/approval_document/credential.ex",
                    "lib/bounded_authority_protocol/approval_document/document.ex",
                    "lib/bounded_authority_protocol/approval_document/expected_answer.ex",
                    "lib/bounded_authority_protocol/approval_document/grant_terms.ex",
                    "lib/bounded_authority_protocol/approval_document/grants.ex",
                    "lib/bounded_authority_protocol/approval_document/v2.ex",
                    "lib/bounded_authority_protocol/approval_document/v2/answer_facts.ex",
                    "lib/bounded_authority_protocol/approval_document/v2/document.ex",
                    "lib/bounded_authority_protocol/approval_document/v2/expected_answer.ex",
                    "lib/bounded_authority_protocol/approval_document/web_authn.ex",
                    "lib/bounded_authority_protocol/budget_assertion.ex",
                    "lib/bounded_authority_protocol/budget_assertion/assertion.ex",
                    "lib/bounded_authority_protocol/budget_assertion/decoded.ex",
                    "lib/bounded_authority_protocol/budget_assertion/expected.ex",
                    "lib/bounded_authority_protocol/budget_assertion/expected_link.ex",
                    "lib/bounded_authority_protocol/budget_assertion/facts.ex",
                    "lib/bounded_authority_protocol/budget_assertion/link.ex",
                    "lib/bounded_authority_protocol/budget_window/v1.ex",
                    "lib/bounded_authority_protocol/budget_window/v1/budget_window.ex",
                    "lib/bounded_authority_protocol/budget_window/v1/budget_window_facts.ex",
                    "lib/bounded_authority_protocol/budget_window/v1/codec.ex",
                    "lib/bounded_authority_protocol/budget_window/v1/decoded_budget_window.ex",
                    "lib/bounded_authority_protocol/budget_window/v1/expected_budget_window.ex",
                    "lib/bounded_authority_protocol/conformance.ex",
                    "lib/bounded_authority_protocol/conformance/cli.ex",
                    "lib/bounded_authority_protocol/conformance/cli/main.ex",
                    "lib/bounded_authority_protocol/conformance/corpus.ex",
                    "lib/bounded_authority_protocol/conformance/detached_artifact.ex",
                    "lib/bounded_authority_protocol/conformance/permission_answer.ex",
                    "lib/bounded_authority_protocol/conformance/profile_runner.ex",
                    "lib/bounded_authority_protocol/conformance/report.ex",
                    "lib/bounded_authority_protocol/conformance/runner.ex",
                    "lib/bounded_authority_protocol/conformance/session_bounds.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion_facts.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1/decoded_content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1/expected_content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/es256/v1/succession.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/codec.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/content_assertion_facts.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/decoded_content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/expected_content_assertion.ex",
                    "lib/bounded_authority_protocol/content_assertion/v1/succession.ex",
                    "lib/bounded_authority_protocol/delegation.ex",
                    "lib/bounded_authority_protocol/delegation/chain.ex",
                    "lib/bounded_authority_protocol/delegation/chain_facts.ex",
                    "lib/bounded_authority_protocol/delegation/decoded_grant.ex",
                    "lib/bounded_authority_protocol/delegation/envelope_facts.ex",
                    "lib/bounded_authority_protocol/delegation/expected.ex",
                    "lib/bounded_authority_protocol/delegation/expected_leaf.ex",
                    "lib/bounded_authority_protocol/delegation/grant.ex",
                    "lib/bounded_authority_protocol/diagnostic_rendering.ex",
                    "lib/bounded_authority_protocol/ed25519.ex",
                    "lib/bounded_authority_protocol/effect_statement.ex",
                    "lib/bounded_authority_protocol/effect_statement/expected.ex",
                    "lib/bounded_authority_protocol/effect_statement/facts.ex",
                    "lib/bounded_authority_protocol/effect_statement/statement.ex",
                    "lib/bounded_authority_protocol/es256.ex",
                    "lib/bounded_authority_protocol/evidence_archive.ex",
                    "lib/bounded_authority_protocol/evidence_archive/chain_pin.ex",
                    "lib/bounded_authority_protocol/evidence_archive/codec.ex",
                    "lib/bounded_authority_protocol/evidence_archive/expected_generation.ex",
                    "lib/bounded_authority_protocol/evidence_archive/generation_facts.ex",
                    "lib/bounded_authority_protocol/evidence_archive/inventory.ex",
                    "lib/bounded_authority_protocol/evidence_archive/part.ex",
                    "lib/bounded_authority_protocol/evidence_archive/record.ex",
                    "lib/bounded_authority_protocol/evidence_archive/segment_facts.ex",
                    "lib/bounded_authority_protocol/holder_admission.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1/attestation_facts.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1/codec.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1/decoded_attestation.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1/expected_attestation.ex",
                    "lib/bounded_authority_protocol/holder_custody_attestation/v1/holder_custody_attestation.ex",
                    "lib/bounded_authority_protocol/host_projection.ex",
                    "lib/bounded_authority_protocol/offline_grant.ex",
                    "lib/bounded_authority_protocol/offline_grant/decoded_grant.ex",
                    "lib/bounded_authority_protocol/offline_grant/envelope_facts.ex",
                    "lib/bounded_authority_protocol/offline_grant/facts.ex",
                    "lib/bounded_authority_protocol/offline_grant/grant.ex",
                    "lib/bounded_authority_protocol/offline_grant/limits.ex",
                    "lib/bounded_authority_protocol/query_projection.ex",
                    "lib/bounded_authority_protocol/role_attestation/es256/v1.ex",
                    "lib/bounded_authority_protocol/role_attestation/es256/v1/attestation_facts.ex",
                    "lib/bounded_authority_protocol/role_attestation/es256/v1/decoded_attestation.ex",
                    "lib/bounded_authority_protocol/role_attestation/es256/v1/expected_attestation.ex",
                    "lib/bounded_authority_protocol/role_attestation/es256/v1/role_attestation.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1/attestation_facts.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1/codec.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1/decoded_attestation.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1/expected_attestation.ex",
                    "lib/bounded_authority_protocol/role_attestation/v1/role_attestation.ex",
                    "lib/bounded_authority_protocol/session_bounds.ex",
                    "lib/bounded_authority_protocol/session_bounds/bounds_statement.ex",
                    "lib/bounded_authority_protocol/session_bounds/bounds_statement_facts.ex",
                    "lib/bounded_authority_protocol/session_bounds/codec.ex",
                    "lib/bounded_authority_protocol/session_bounds/decoded_bounds_statement.ex",
                    "lib/bounded_authority_protocol/session_bounds/decoded_enforcement_acknowledgment.ex",
                    "lib/bounded_authority_protocol/session_bounds/enforcement_acknowledgment.ex",
                    "lib/bounded_authority_protocol/session_bounds/enforcement_acknowledgment_facts.ex",
                    "lib/bounded_authority_protocol/session_bounds/expected_acknowledgment.ex",
                    "lib/bounded_authority_protocol/session_bounds/expected_bounds_statement.ex",
                    "lib/bounded_authority_protocol/session_bounds/expected_session.ex",
                    "lib/bounded_authority_protocol/session_bounds/sandbox_bounds.ex",
                    "lib/bounded_authority_protocol/session_bounds/session_context.ex",
                    "lib/bounded_authority_protocol/session_bounds/session_intent.ex",
                    "lib/bounded_authority_protocol/session_bounds/session_proof.ex",
                    "lib/bounded_authority_protocol/signed_response/v1.ex",
                    "lib/bounded_authority_protocol/signed_response/v1/codec.ex",
                    "lib/bounded_authority_protocol/signed_response/v1/decoded_signed_response.ex",
                    "lib/bounded_authority_protocol/signed_response/v1/expected_signed_response.ex",
                    "lib/bounded_authority_protocol/signed_response/v1/signed_response.ex",
                    "lib/bounded_authority_protocol/signed_response/v1/signed_response_facts.ex",
                    "lib/bounded_authority_protocol/uri_path.ex",
                    "lib/bounded_authority_protocol/v1.ex",
                    "lib/bounded_authority_protocol/v1/anchor_facts.ex",
                    "lib/bounded_authority_protocol/v1/anchored_export_codec.ex",
                    "lib/bounded_authority_protocol/v1/anchored_export_facts.ex",
                    "lib/bounded_authority_protocol/v1/anchored_export_input.ex",
                    "lib/bounded_authority_protocol/v1/archived_object.ex",
                    "lib/bounded_authority_protocol/v1/base64url.ex",
                    "lib/bounded_authority_protocol/v1/boundary_anchor.ex",
                    "lib/bounded_authority_protocol/v1/boundary_anchor_codec.ex",
                    "lib/bounded_authority_protocol/v1/bounds.ex",
                    "lib/bounded_authority_protocol/v1/chain_facts.ex",
                    "lib/bounded_authority_protocol/v1/chain_input.ex",
                    "lib/bounded_authority_protocol/v1/compact_jws.ex",
                    "lib/bounded_authority_protocol/v1/consumption_chain.ex",
                    "lib/bounded_authority_protocol/v1/consumption_entry.ex",
                    "lib/bounded_authority_protocol/v1/context_validation.ex",
                    "lib/bounded_authority_protocol/v1/credentials.ex",
                    "lib/bounded_authority_protocol/v1/decoded_grant.ex",
                    "lib/bounded_authority_protocol/v1/decoded_proof.ex",
                    "lib/bounded_authority_protocol/v1/encoded_anchored_export.ex",
                    "lib/bounded_authority_protocol/v1/encoded_consumption_entry.ex",
                    "lib/bounded_authority_protocol/v1/envelope_facts.ex",
                    "lib/bounded_authority_protocol/v1/expected_anchor.ex",
                    "lib/bounded_authority_protocol/v1/expected_anchored_export.ex",
                    "lib/bounded_authority_protocol/v1/expected_chain.ex",
                    "lib/bounded_authority_protocol/v1/expected_export.ex",
                    "lib/bounded_authority_protocol/v1/expected_grant.ex",
                    "lib/bounded_authority_protocol/v1/expected_holder.ex",
                    "lib/bounded_authority_protocol/v1/expected_invocation.ex",
                    "lib/bounded_authority_protocol/v1/expected_key_transition.ex",
                    "lib/bounded_authority_protocol/v1/expected_request.ex",
                    "lib/bounded_authority_protocol/v1/fixed_bytes.ex",
                    "lib/bounded_authority_protocol/v1/grant.ex",
                    "lib/bounded_authority_protocol/v1/grant_facts.ex",
                    "lib/bounded_authority_protocol/v1/historical_key_chain.ex",
                    "lib/bounded_authority_protocol/v1/historical_public_key.ex",
                    "lib/bounded_authority_protocol/v1/jcs.ex",
                    "lib/bounded_authority_protocol/v1/json.ex",
                    "lib/bounded_authority_protocol/v1/jwk.ex",
                    "lib/bounded_authority_protocol/v1/key_locator.ex",
                    "lib/bounded_authority_protocol/v1/key_transition.ex",
                    "lib/bounded_authority_protocol/v1/key_transition_codec.ex",
                    "lib/bounded_authority_protocol/v1/key_transition_facts.ex",
                    "lib/bounded_authority_protocol/v1/operation.ex",
                    "lib/bounded_authority_protocol/v1/outside_facts.ex",
                    "lib/bounded_authority_protocol/v1/proof.ex",
                    "lib/bounded_authority_protocol/v1/request_digest.ex",
                    "lib/bounded_authority_protocol/v1/runtime.ex",
                    "lib/bounded_authority_protocol/v1/selector.ex",
                    "lib/bounded_authority_protocol/v1/signing_input.ex",
                    "lib/bounded_authority_protocol/v1/string_or_uri.ex",
                    "lib/bounded_authority_protocol/v1/trusted_issuer.ex",
                    "lib/bounded_authority_protocol/v1/uri.ex",
                    "lib/bounded_authority_protocol/v1/violation.ex",
                    "lib/bounded_authority_protocol/v2.ex",
                    "lib/bounded_authority_protocol/v2/anchor_facts.ex",
                    "lib/bounded_authority_protocol/v2/anchored_export_codec.ex",
                    "lib/bounded_authority_protocol/v2/anchored_export_facts.ex",
                    "lib/bounded_authority_protocol/v2/boundary_anchor_codec.ex",
                    "lib/bounded_authority_protocol/v2/chain_facts.ex",
                    "lib/bounded_authority_protocol/v2/consumption_chain.ex",
                    "lib/bounded_authority_protocol/v2/decoded_grant.ex",
                    "lib/bounded_authority_protocol/v2/decoded_proof.ex",
                    "lib/bounded_authority_protocol/v2/envelope_facts.ex",
                    "lib/bounded_authority_protocol/v2/grant.ex",
                    "lib/bounded_authority_protocol/v2/grant_facts.ex",
                    "lib/bounded_authority_protocol/v2/key_transition_codec.ex",
                    "lib/bounded_authority_protocol/v2/key_transition_facts.ex",
                    "lib/bounded_authority_protocol/v2/operation.ex",
                    "lib/bounded_authority_protocol/v2/outside_facts.ex",
                    "lib/bounded_authority_protocol/v2/proof.ex",
                    "lib/bounded_authority_protocol/v2/request_digest.ex",
                    "lib/bounded_authority_protocol/v2/runtime.ex",
                    "lib/bounded_authority_protocol/v2/selector.ex",
                    "lib/bounded_authority_protocol/v3.ex",
                    "lib/bounded_authority_protocol/v3/anchor_facts.ex",
                    "lib/bounded_authority_protocol/v3/anchored_export_codec.ex",
                    "lib/bounded_authority_protocol/v3/anchored_export_facts.ex",
                    "lib/bounded_authority_protocol/v3/boundary_anchor_codec.ex",
                    "lib/bounded_authority_protocol/v3/chain_facts.ex",
                    "lib/bounded_authority_protocol/v3/compact_jws.ex",
                    "lib/bounded_authority_protocol/v3/consumption_chain.ex",
                    "lib/bounded_authority_protocol/v3/context_validation.ex",
                    "lib/bounded_authority_protocol/v3/decoded_grant.ex",
                    "lib/bounded_authority_protocol/v3/decoded_proof.ex",
                    "lib/bounded_authority_protocol/v3/ec_jwk.ex",
                    "lib/bounded_authority_protocol/v3/envelope_facts.ex",
                    "lib/bounded_authority_protocol/v3/es256.ex",
                    "lib/bounded_authority_protocol/v3/grant.ex",
                    "lib/bounded_authority_protocol/v3/grant_facts.ex",
                    "lib/bounded_authority_protocol/v3/key_transition_codec.ex",
                    "lib/bounded_authority_protocol/v3/key_transition_facts.ex",
                    "lib/bounded_authority_protocol/v3/operation.ex",
                    "lib/bounded_authority_protocol/v3/outside_facts.ex",
                    "lib/bounded_authority_protocol/v3/proof.ex",
                    "lib/bounded_authority_protocol/v3/request_digest.ex",
                    "lib/bounded_authority_protocol/v3/runtime.ex",
                    "lib/bounded_authority_protocol/v3/selector.ex",
                    "mix.exs",
                    "priv/conformance/application-profiles/approval-document-v2/cases.json",
                    "priv/conformance/application-profiles/approval-document-v2/index.json",
                    "priv/conformance/application-profiles/approval-document/cases.json",
                    "priv/conformance/application-profiles/approval-document/index.json",
                    "priv/conformance/application-profiles/consumption-record/cases.json",
                    "priv/conformance/application-profiles/consumption-record/index.json",
                    "priv/conformance/application-profiles/consumption-record/profile.json",
                    "priv/conformance/application-profiles/cross-surface/cases.json",
                    "priv/conformance/application-profiles/cross-surface/index.json",
                    "priv/conformance/application-profiles/cross-surface/profile.json",
                    "priv/conformance/application-profiles/delegated-grant/budget-links.json",
                    "priv/conformance/application-profiles/delegated-grant/cases.json",
                    "priv/conformance/application-profiles/delegated-grant/decode.json",
                    "priv/conformance/application-profiles/delegated-grant/index.json",
                    "priv/conformance/application-profiles/delegated-grant/profile.json",
                    "priv/conformance/application-profiles/detached-artifact-boundaries.json",
                    "priv/conformance/application-profiles/detached-artifact-digests.README.md",
                    "priv/conformance/application-profiles/detached-artifact-digests/arrivals-1.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/arrivals-2.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/encoder-controls-1.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/index.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-1.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-10.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-11.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-12.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-13.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-14.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-15.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-16.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-17.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-18.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-2.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-3.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-4.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-5.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-6.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-7.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-8.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-cases-9.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/ingestion-relations.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-1.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-2.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-3.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-4.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-5.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/recovery-cases-6.json",
                    "priv/conformance/application-profiles/detached-artifact-digests/relations.json",
                    "priv/conformance/application-profiles/detached-artifact.README.md",
                    "priv/conformance/application-profiles/detached-artifact/digest-cases.json",
                    "priv/conformance/application-profiles/detached-artifact/index.json",
                    "priv/conformance/application-profiles/detached-artifact/profile.json",
                    "priv/conformance/application-profiles/detached-artifact/proof-cases.json",
                    "priv/conformance/application-profiles/detached-artifact/proof-edge-cases.json",
                    "priv/conformance/application-profiles/effect-statement/cases.json",
                    "priv/conformance/application-profiles/effect-statement/index.json",
                    "priv/conformance/application-profiles/evidence-archive/cases.json",
                    "priv/conformance/application-profiles/evidence-archive/index.json",
                    "priv/conformance/application-profiles/holder-admission/cases.json",
                    "priv/conformance/application-profiles/holder-admission/index.json",
                    "priv/conformance/application-profiles/host-projection/cases.json",
                    "priv/conformance/application-profiles/host-projection/index.json",
                    "priv/conformance/application-profiles/local-loopback-http/v1/index.json",
                    "priv/conformance/application-profiles/local-loopback-http/v1/profile.json",
                    "priv/conformance/application-profiles/local-loopback-http/v1/proof-cases.json",
                    "priv/conformance/application-profiles/offline-chain/cases.json",
                    "priv/conformance/application-profiles/offline-chain/index.json",
                    "priv/conformance/application-profiles/offline-grant/cases.json",
                    "priv/conformance/application-profiles/offline-grant/index.json",
                    "priv/conformance/application-profiles/offline-grant/profile.json",
                    "priv/conformance/application-profiles/permission-answer/digest-cases.json",
                    "priv/conformance/application-profiles/permission-answer/index.json",
                    "priv/conformance/application-profiles/permission-answer/profile.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-1.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-2.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-3.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-4.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-5.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-6.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-7.json",
                    "priv/conformance/application-profiles/permission-answer/proof-cases-8.json",
                    "priv/conformance/application-profiles/query-projection.README.md",
                    "priv/conformance/application-profiles/query-projection/index.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-a.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-b.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-c.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-d.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-e.json",
                    "priv/conformance/application-profiles/query-projection/projection-cases-f.json",
                    "priv/conformance/application-profiles/query-projection/relations.json",
                    "priv/conformance/application-profiles/tool-call-artifact.README.md",
                    "priv/conformance/application-profiles/tool-call-artifact/cases.json",
                    "priv/conformance/application-profiles/tool-call-artifact/index.json",
                    "priv/conformance/application-profiles/tool-call-artifact/raw-frames.bin",
                    "priv/conformance/attestation-profiles/budget-assertion/cases.json",
                    "priv/conformance/attestation-profiles/budget-assertion/index.json",
                    "priv/conformance/attestation-profiles/budget-assertion/profile.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/attestation-claim-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/attestation-structure-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/attestation-verification-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/equivocation-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/grant-digest-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/headroom-cases.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/index.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/profile.json",
                    "priv/conformance/attestation-profiles/budget-window/v1/successor-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/assembly-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/assertion-structure-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/assertion-verification-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/digest-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/index.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/profile.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/separation-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion-es256/v1/successor-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/assertion-structure-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/assertion-verification-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/content-base.raw",
                    "priv/conformance/attestation-profiles/content-assertion/v1/content-maximum.raw",
                    "priv/conformance/attestation-profiles/content-assertion/v1/content-over-limit.raw",
                    "priv/conformance/attestation-profiles/content-assertion/v1/digest-cases.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/index.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/profile.json",
                    "priv/conformance/attestation-profiles/content-assertion/v1/successor-cases.json",
                    "priv/conformance/attestation-profiles/holder-custody-attestation/v1/attestation-cases.json",
                    "priv/conformance/attestation-profiles/holder-custody-attestation/v1/custody-separation-cases.json",
                    "priv/conformance/attestation-profiles/holder-custody-attestation/v1/index.json",
                    "priv/conformance/attestation-profiles/holder-custody-attestation/v1/profile.json",
                    "priv/conformance/attestation-profiles/role-attestation-es256/v1/attestation-cases.json",
                    "priv/conformance/attestation-profiles/role-attestation-es256/v1/index.json",
                    "priv/conformance/attestation-profiles/role-attestation-es256/v1/profile.json",
                    "priv/conformance/attestation-profiles/role-attestation/v1/attestation-cases.json",
                    "priv/conformance/attestation-profiles/role-attestation/v1/index.json",
                    "priv/conformance/attestation-profiles/role-attestation/v1/profile.json",
                    "priv/conformance/attestation-profiles/session-bounds.README.md",
                    "priv/conformance/attestation-profiles/session-bounds/cases-1.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-10.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-11.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-2.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-3.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-4.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-5.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-6.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-7.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-8.json",
                    "priv/conformance/attestation-profiles/session-bounds/cases-9.json",
                    "priv/conformance/attestation-profiles/session-bounds/index.json",
                    "priv/conformance/attestation-profiles/session-bounds/profile.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/body-digest-cases.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/content-base.raw",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/index.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/profile.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/response-bound-cases.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/response-claim-cases.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/response-structure-cases.json",
                    "priv/conformance/attestation-profiles/signed-response-http/v1/response-verification-cases.json",
                    "priv/conformance/authenticated-operations/index.json",
                    "priv/conformance/authenticated-operations/legacy-map.json",
                    "priv/conformance/authenticated-operations/profile.json",
                    "priv/conformance/authenticated-operations/signed-successor-cases.json",
                    "priv/conformance/content-profiles/action-approval/v1/approval-cases.json",
                    "priv/conformance/content-profiles/action-approval/v1/helper-cases.json",
                    "priv/conformance/content-profiles/action-approval/v1/index.json",
                    "priv/conformance/content-profiles/action-approval/v1/multi-fault-cases.json",
                    "priv/conformance/content-profiles/action-approval/v1/profile.json",
                    "priv/conformance/content-profiles/action-approval/v1/record-cases.json",
                    "priv/conformance/content-profiles/action-approval/v1/rendering-cases.json",
                    "priv/conformance/producer-canonicality/cases/ed25519-assemble/assemble.json",
                    "priv/conformance/producer-canonicality/cases/ed25519-export-encode/encode.json",
                    "priv/conformance/producer-canonicality/cases/es256-assemble/assemble.json",
                    "priv/conformance/producer-canonicality/cases/es256-export-encode/encode.json",
                    "priv/conformance/producer-canonicality/index.json",
                    "priv/conformance/producer-canonicality/profile.json",
                    "priv/conformance/producer-canonicality/revision.json",
                    "priv/conformance/selector-float-zero/cases/envelope/major-1.json",
                    "priv/conformance/selector-float-zero/cases/envelope/major-2.json",
                    "priv/conformance/selector-float-zero/cases/envelope/major-3.json",
                    "priv/conformance/selector-float-zero/cases/grant-decode/major-1.json",
                    "priv/conformance/selector-float-zero/cases/grant-decode/major-2.json",
                    "priv/conformance/selector-float-zero/cases/grant-decode/major-3.json",
                    "priv/conformance/selector-float-zero/cases/grant-signing-input/major-1.json",
                    "priv/conformance/selector-float-zero/cases/grant-signing-input/major-2.json",
                    "priv/conformance/selector-float-zero/cases/grant-signing-input/major-3.json",
                    "priv/conformance/selector-float-zero/index.json",
                    "priv/conformance/selector-float-zero/profile.json",
                    "priv/conformance/selector-float-zero/revision.json",
                    "priv/conformance/selector-nesting/cases/envelope/major-1.json",
                    "priv/conformance/selector-nesting/cases/envelope/major-2.json",
                    "priv/conformance/selector-nesting/cases/envelope/major-3.json",
                    "priv/conformance/selector-nesting/index.json",
                    "priv/conformance/selector-nesting/profile.json",
                    "priv/conformance/selector-nesting/revision.json",
                    "priv/conformance/strict-ed25519/cases/anchored-export/anchored-export-01.json",
                    "priv/conformance/strict-ed25519/cases/anchored-export/anchored-export-02.json",
                    "priv/conformance/strict-ed25519/cases/boundary-anchor/boundary-anchor-01.json",
                    "priv/conformance/strict-ed25519/cases/boundary-anchor/boundary-anchor-02.json",
                    "priv/conformance/strict-ed25519/cases/ca1/assertion.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-01.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-02.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-03.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-04.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-05.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-06.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-07.json",
                    "priv/conformance/strict-ed25519/cases/differential/differential-08.json",
                    "priv/conformance/strict-ed25519/cases/envelope/envelope-01.json",
                    "priv/conformance/strict-ed25519/cases/envelope/envelope-02.json",
                    "priv/conformance/strict-ed25519/cases/envelope/envelope-03.json",
                    "priv/conformance/strict-ed25519/cases/envelope/envelope-04.json",
                    "priv/conformance/strict-ed25519/cases/grant-verify/grant-verify-01.json",
                    "priv/conformance/strict-ed25519/cases/grant-verify/grant-verify-02.json",
                    "priv/conformance/strict-ed25519/cases/jcs-utf8/bom-preservation.json",
                    "priv/conformance/strict-ed25519/cases/jcs-utf8/envelope.json",
                    "priv/conformance/strict-ed25519/cases/jcs-utf8/invalid-sequences.json",
                    "priv/conformance/strict-ed25519/cases/jcs-utf8/jcs-encode.json",
                    "priv/conformance/strict-ed25519/cases/jcs-utf8/request-digest.json",
                    "priv/conformance/strict-ed25519/cases/jwk/decode-public.json",
                    "priv/conformance/strict-ed25519/cases/jwk/encode-public.json",
                    "priv/conformance/strict-ed25519/cases/jwk/public-key-thumbprint-raw.json",
                    "priv/conformance/strict-ed25519/cases/jwk/thumbprint-preimage.json",
                    "priv/conformance/strict-ed25519/cases/jwk/thumbprint-raw.json",
                    "priv/conformance/strict-ed25519/cases/jwk/thumbprint.json",
                    "priv/conformance/strict-ed25519/cases/key-acceptance/acceptable-public-key.json",
                    "priv/conformance/strict-ed25519/cases/key-acceptance/torsion-free.json",
                    "priv/conformance/strict-ed25519/cases/key-transition/key-transition-01.json",
                    "priv/conformance/strict-ed25519/cases/key-transition/key-transition-02.json",
                    "priv/conformance/strict-ed25519/cases/key-transition/key-transition-03.json",
                    "priv/conformance/strict-ed25519/cases/key-transition/key-transition-04.json",
                    "priv/conformance/strict-ed25519/cases/loopback/holder-01.json",
                    "priv/conformance/strict-ed25519/cases/loopback/holder-02.json",
                    "priv/conformance/strict-ed25519/cases/primitive/key-only-forgeries.json",
                    "priv/conformance/strict-ed25519/cases/primitive/verify-strict.json",
                    "priv/conformance/strict-ed25519/cases/ra1/attestation-01.json",
                    "priv/conformance/strict-ed25519/cases/ra1/attestation-02.json",
                    "priv/conformance/strict-ed25519/cases/taming/speccheck.json",
                    "priv/conformance/strict-ed25519/index.json",
                    "priv/conformance/strict-ed25519/profile.json",
                    "priv/conformance/strict-ed25519/revision.json",
                    "priv/conformance/string-or-uri/cases/content-assertion/ipvfuture.json",
                    "priv/conformance/string-or-uri/cases/grant-decode/ipvfuture.json",
                    "priv/conformance/string-or-uri/cases/role-attestation/ipvfuture.json",
                    "priv/conformance/string-or-uri/index.json",
                    "priv/conformance/string-or-uri/profile.json",
                    "priv/conformance/string-or-uri/revision.json",
                    "priv/conformance/v1/corpus/cases/anchored-export/encode.json",
                    "priv/conformance/v1/corpus/cases/anchored-export/verify.json",
                    "priv/conformance/v1/corpus/cases/assemble-compact/assemble.json",
                    "priv/conformance/v1/corpus/cases/base64url/decode.json",
                    "priv/conformance/v1/corpus/cases/boundary-anchor/verify.json",
                    "priv/conformance/v1/corpus/cases/bounds/new.json",
                    "priv/conformance/v1/corpus/cases/consumption-chain/check.json",
                    "priv/conformance/v1/corpus/cases/consumption-chain/entry.json",
                    "priv/conformance/v1/corpus/cases/envelope/check.json",
                    "priv/conformance/v1/corpus/cases/grant-decode/decode.json",
                    "priv/conformance/v1/corpus/cases/grant-verify/verify.json",
                    "priv/conformance/v1/corpus/cases/jcs/encode.json",
                    "priv/conformance/v1/corpus/cases/json/decode-depth-scalar-inner-exact.raw",
                    "priv/conformance/v1/corpus/cases/json/decode-string_bytes-exact.raw",
                    "priv/conformance/v1/corpus/cases/json/decode-string_bytes-plus.raw",
                    "priv/conformance/v1/corpus/cases/json/decode-total_nodes-plus.raw",
                    "priv/conformance/v1/corpus/cases/json/decode.json",
                    "priv/conformance/v1/corpus/cases/json/magnitude-plus-one.raw",
                    "priv/conformance/v1/corpus/cases/json/magnitude.json",
                    "priv/conformance/v1/corpus/cases/jwk/jwk.json",
                    "priv/conformance/v1/corpus/cases/key-locator/untrusted.json",
                    "priv/conformance/v1/corpus/cases/key-transition/verify.json",
                    "priv/conformance/v1/corpus/cases/proof-decode/decode.json",
                    "priv/conformance/v1/corpus/cases/request-digest/digest-jcs-bytes.json",
                    "priv/conformance/v1/corpus/cases/request-digest/digest.json",
                    "priv/conformance/v1/corpus/cases/signing-input/anchor.json",
                    "priv/conformance/v1/corpus/cases/signing-input/grant.json",
                    "priv/conformance/v1/corpus/cases/signing-input/proof.json",
                    "priv/conformance/v1/corpus/cases/signing-input/transition.json",
                    "priv/conformance/v1/corpus/cases/uri/normalize.json",
                    "priv/conformance/v1/corpus/index.json",
                    "priv/conformance/v1/corpus/revision.json",
                    "priv/conformance/v1/schemas/anchored-export-header.schema.json",
                    "priv/conformance/v1/schemas/boundary-anchor-header.schema.json",
                    "priv/conformance/v1/schemas/boundary-anchor-payload.schema.json",
                    "priv/conformance/v1/schemas/conformance-case.schema.json",
                    "priv/conformance/v1/schemas/consumption-row.schema.json",
                    "priv/conformance/v1/schemas/corpus-index.schema.json",
                    "priv/conformance/v1/schemas/grant-header.schema.json",
                    "priv/conformance/v1/schemas/grant-payload.schema.json",
                    "priv/conformance/v1/schemas/json-value.schema.json",
                    "priv/conformance/v1/schemas/key-transition-payload.schema.json",
                    "priv/conformance/v1/schemas/proof-header.schema.json",
                    "priv/conformance/v1/schemas/proof-payload.schema.json",
                    "priv/conformance/v1/schemas/public-okp-jwk.schema.json",
                    "priv/conformance/v1/schemas/selector.schema.json",
                    "priv/conformance/v1/vectors/chain-semantic-edge.json",
                    "priv/conformance/v1/vectors/consumption-chain-archive.json",
                    "priv/conformance/v1/vectors/grant-holder-proof.json",
                    "priv/conformance/v1/vectors/manifest.json",
                    "priv/conformance/v2/corpus/cases/anchored-export/encode.json",
                    "priv/conformance/v2/corpus/cases/anchored-export/verify.json",
                    "priv/conformance/v2/corpus/cases/assemble-compact/assemble.json",
                    "priv/conformance/v2/corpus/cases/base64url/decode.json",
                    "priv/conformance/v2/corpus/cases/boundary-anchor/verify.json",
                    "priv/conformance/v2/corpus/cases/bounds/new.json",
                    "priv/conformance/v2/corpus/cases/consumption-chain/check.json",
                    "priv/conformance/v2/corpus/cases/consumption-chain/entry.json",
                    "priv/conformance/v2/corpus/cases/envelope/check.json",
                    "priv/conformance/v2/corpus/cases/envelope/gap-classes.json",
                    "priv/conformance/v2/corpus/cases/grant-decode/decode.json",
                    "priv/conformance/v2/corpus/cases/grant-verify/verify.json",
                    "priv/conformance/v2/corpus/cases/jcs/encode.json",
                    "priv/conformance/v2/corpus/cases/json/decode-depth-scalar-inner-exact.raw",
                    "priv/conformance/v2/corpus/cases/json/decode-string_bytes-exact.raw",
                    "priv/conformance/v2/corpus/cases/json/decode-string_bytes-plus.raw",
                    "priv/conformance/v2/corpus/cases/json/decode-total_nodes-plus.raw",
                    "priv/conformance/v2/corpus/cases/json/decode.json",
                    "priv/conformance/v2/corpus/cases/json/magnitude-plus-one.raw",
                    "priv/conformance/v2/corpus/cases/json/magnitude.json",
                    "priv/conformance/v2/corpus/cases/jwk/jwk.json",
                    "priv/conformance/v2/corpus/cases/key-locator/untrusted.json",
                    "priv/conformance/v2/corpus/cases/key-transition/verify.json",
                    "priv/conformance/v2/corpus/cases/proof-decode/decode.json",
                    "priv/conformance/v2/corpus/cases/request-digest/digest.json",
                    "priv/conformance/v2/corpus/cases/signing-input/anchor.json",
                    "priv/conformance/v2/corpus/cases/signing-input/grant.json",
                    "priv/conformance/v2/corpus/cases/signing-input/proof.json",
                    "priv/conformance/v2/corpus/cases/signing-input/transition.json",
                    "priv/conformance/v2/corpus/cases/uri/normalize.json",
                    "priv/conformance/v2/corpus/index.json",
                    "priv/conformance/v2/corpus/revision.json",
                    "priv/conformance/v3/corpus/cases/anchored-export/encode.json",
                    "priv/conformance/v3/corpus/cases/anchored-export/verify.json",
                    "priv/conformance/v3/corpus/cases/assemble-compact/assemble.json",
                    "priv/conformance/v3/corpus/cases/base64url/decode.json",
                    "priv/conformance/v3/corpus/cases/boundary-anchor/verify.json",
                    "priv/conformance/v3/corpus/cases/bounds/new.json",
                    "priv/conformance/v3/corpus/cases/consumption-chain/check.json",
                    "priv/conformance/v3/corpus/cases/consumption-chain/entry.json",
                    "priv/conformance/v3/corpus/cases/envelope/check.json",
                    "priv/conformance/v3/corpus/cases/envelope/gap-classes.json",
                    "priv/conformance/v3/corpus/cases/grant-decode/decode.json",
                    "priv/conformance/v3/corpus/cases/grant-verify/verify.json",
                    "priv/conformance/v3/corpus/cases/jcs/encode.json",
                    "priv/conformance/v3/corpus/cases/json/decode-depth-scalar-inner-exact.raw",
                    "priv/conformance/v3/corpus/cases/json/decode-string_bytes-exact.raw",
                    "priv/conformance/v3/corpus/cases/json/decode-string_bytes-plus.raw",
                    "priv/conformance/v3/corpus/cases/json/decode-total_nodes-plus.raw",
                    "priv/conformance/v3/corpus/cases/json/decode.json",
                    "priv/conformance/v3/corpus/cases/json/magnitude-plus-one.raw",
                    "priv/conformance/v3/corpus/cases/json/magnitude.json",
                    "priv/conformance/v3/corpus/cases/jwk/jwk.json",
                    "priv/conformance/v3/corpus/cases/key-locator/untrusted.json",
                    "priv/conformance/v3/corpus/cases/key-transition/verify.json",
                    "priv/conformance/v3/corpus/cases/proof-decode/decode.json",
                    "priv/conformance/v3/corpus/cases/request-digest/digest.json",
                    "priv/conformance/v3/corpus/cases/signing-input/anchor.json",
                    "priv/conformance/v3/corpus/cases/signing-input/grant.json",
                    "priv/conformance/v3/corpus/cases/signing-input/proof.json",
                    "priv/conformance/v3/corpus/cases/signing-input/transition.json",
                    "priv/conformance/v3/corpus/cases/uri/normalize.json",
                    "priv/conformance/v3/corpus/index.json",
                    "priv/conformance/v3/corpus/revision.json",
                    "priv/conformance/verdict-digests.json",
                    "priv/wasm-verifier/THIRD-PARTY-NOTICES",
                    "priv/wasm-verifier/bounded_authority_verifier.wasm",
                    "priv/wasm-verifier/build-record.json",
                    "priv/wasm-verifier/licenses/base16ct/fb50405888adb2ac7b58a377475f8905e02c82b07affb117280f0cf9509dca47/54fb6dfe99a6906f862aa40282f0e8e9d9d0f22d57d99ab8acbaf4c8ceaa70e0.txt",
                    "priv/wasm-verifier/licenses/base16ct/fb50405888adb2ac7b58a377475f8905e02c82b07affb117280f0cf9509dca47/71f43fd6a618c6914ea149f9adb39d11a39876071ea01556b8bee0e93d9d632e.toml",
                    "priv/wasm-verifier/licenses/base16ct/fb50405888adb2ac7b58a377475f8905e02c82b07affb117280f0cf9509dca47/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/block-buffer/b5eb6c81b435d6a00d8ecd09e34a05eeb85af4be98a27edc0e7b75aabc248ca3/98181e7249d0c01737645ec982499ce99a0f07eb8f7d625b8840d799d10dbc01.txt",
                    "priv/wasm-verifier/licenses/block-buffer/b5eb6c81b435d6a00d8ecd09e34a05eeb85af4be98a27edc0e7b75aabc248ca3/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/block-buffer/b5eb6c81b435d6a00d8ecd09e34a05eeb85af4be98a27edc0e7b75aabc248ca3/f21191120ab1d04327657b7125f25b0e3f2bce34af5e921d3c66d24de11d5e60.toml",
                    "priv/wasm-verifier/licenses/bounded-authority-protocol/a1008b498dcca56d0bbcd2af4db6b49092c103326946c716a678478d96a3104c/02eb97b02dad3006874e2de95832c2cbf33a9245e2b468c3b435ffaeb3fe4971.toml",
                    "priv/wasm-verifier/licenses/bounded-authority-protocol/a1008b498dcca56d0bbcd2af4db6b49092c103326946c716a678478d96a3104c/0f0005e8648c1ab81135a85f2159ff71ebdddc5ba41abfdfa5e104f2d0a7272b.txt",
                    "priv/wasm-verifier/licenses/bounded-authority-protocol/a1008b498dcca56d0bbcd2af4db6b49092c103326946c716a678478d96a3104c/4f07499aa481f77a735602a03f77c2cdbae703c3b337001cfbc203cdcb04824c.txt",
                    "priv/wasm-verifier/licenses/bounded-authority-verifier-wasm/70528cf86569198d2b943a3fb9c82e7e06e6326caea3cd5fd417cd9d86f39674/0f0005e8648c1ab81135a85f2159ff71ebdddc5ba41abfdfa5e104f2d0a7272b.txt",
                    "priv/wasm-verifier/licenses/bounded-authority-verifier-wasm/70528cf86569198d2b943a3fb9c82e7e06e6326caea3cd5fd417cd9d86f39674/352884c9420d45471d5a76a84c3a405137465c35b33ea12034dc0773912ccd68.toml",
                    "priv/wasm-verifier/licenses/cfg-if/af9b90faabfec0824af75e4d756908a8d9da122f19e3384b7ed4bcc4c548760b/281d508beb1fe3927cf03d3f2f8c9a5117b1e4fe97ae21b9026cf318e8c35273.toml",
                    "priv/wasm-verifier/licenses/cfg-if/af9b90faabfec0824af75e4d756908a8d9da122f19e3384b7ed4bcc4c548760b/378f5840b258e2779c39418f3f2d7b2ba96f1c7917dd6be0713f88305dbda397.txt",
                    "priv/wasm-verifier/licenses/cfg-if/af9b90faabfec0824af75e4d756908a8d9da122f19e3384b7ed4bcc4c548760b/a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2.txt",
                    "priv/wasm-verifier/licenses/cmov/b6c33629021af3ddd2eef65fa792ed5219e237d241b973555ea77b38b59b92e6/3f91a59940445ae78e4155fc6bd53efaf277f8369a0c6385f0033d986a3455ad.toml",
                    "priv/wasm-verifier/licenses/cmov/b6c33629021af3ddd2eef65fa792ed5219e237d241b973555ea77b38b59b92e6/70c9d40f1f9545c3f133b8a67206e89da850f6468eed072281bb3701514114a9.txt",
                    "priv/wasm-verifier/licenses/cmov/b6c33629021af3ddd2eef65fa792ed5219e237d241b973555ea77b38b59b92e6/cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30.txt",
                    "priv/wasm-verifier/licenses/const-oid/b8adab5d86f6455f2931a294859461643a245568a1369954e09a9fbeaeb67c84/531c13c84fc19597d9ee110fdd1bd72f6e783b0954a540d7da17f16a2eaec443.toml",
                    "priv/wasm-verifier/licenses/const-oid/b8adab5d86f6455f2931a294859461643a245568a1369954e09a9fbeaeb67c84/73b9dc2e79c7308998dd30296e073aefaefb944a68fb89aa412c23c0edcabcaa.txt",
                    "priv/wasm-verifier/licenses/const-oid/b8adab5d86f6455f2931a294859461643a245568a1369954e09a9fbeaeb67c84/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/cpubits/3934ddcd6a235e238076bf67b5da65fa0637c11c110e2370d8c2df133a70df6e/003736bc98408b53511b9cc8ff5d1af3bf0a8f17d53841cc39d8ab1b96a195b0.txt",
                    "priv/wasm-verifier/licenses/cpubits/3934ddcd6a235e238076bf67b5da65fa0637c11c110e2370d8c2df133a70df6e/356af6c2a43e0cae4c7d49193903c64b1d82383b4e5ee5b28b39976f15160bfb.toml",
                    "priv/wasm-verifier/licenses/cpubits/3934ddcd6a235e238076bf67b5da65fa0637c11c110e2370d8c2df133a70df6e/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/crypto-bigint/f09d4f29b4f4d243a9f9352bf1ae283f824070e17cab30fb60540de12da461b3/57a4d75c1d095bb94754a478f3cd15e60ac66a5c5627d844be01a918eea5fe88.txt",
                    "priv/wasm-verifier/licenses/crypto-bigint/f09d4f29b4f4d243a9f9352bf1ae283f824070e17cab30fb60540de12da461b3/6b5b03f5e3d1c9f7d023317005e4f0e7fb683c66c03a40dea66bcf7b73a0a722.toml",
                    "priv/wasm-verifier/licenses/crypto-bigint/f09d4f29b4f4d243a9f9352bf1ae283f824070e17cab30fb60540de12da461b3/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/crypto-common/44d4a3f31bc73aba9220a5cfd174a20f64cf03e9454ad010da12a82cde1f7bf9/1b47561054dd2fe13246f2f6e19c29eac256269e02c96162fd6efed28247e78a.toml",
                    "priv/wasm-verifier/licenses/crypto-common/44d4a3f31bc73aba9220a5cfd174a20f64cf03e9454ad010da12a82cde1f7bf9/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/crypto-common/44d4a3f31bc73aba9220a5cfd174a20f64cf03e9454ad010da12a82cde1f7bf9/d2e7ec5355c96eeade56b09187ceb48a6a30299da3ce7531a66d3d11405ab963.txt",
                    "priv/wasm-verifier/licenses/ctutils/307be20efe76e404453c2d1eb7b8c9df584cfa8e4f6c2c4a71cc0782ab9141e6/91585c36e4fb9ab4ca0d3dfac5d66d3c0c62cc51f640a0e1196542daf2267eae.txt",
                    "priv/wasm-verifier/licenses/ctutils/307be20efe76e404453c2d1eb7b8c9df584cfa8e4f6c2c4a71cc0782ab9141e6/bf494cc0d391c86ad4c804c63cbe43c9894a86f2d3e6440edf7212a4a46e2972.toml",
                    "priv/wasm-verifier/licenses/ctutils/307be20efe76e404453c2d1eb7b8c9df584cfa8e4f6c2c4a71cc0782ab9141e6/cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30.txt",
                    "priv/wasm-verifier/licenses/curve25519-dalek/a4f14be2ae6ca93b139a0d8f7db20ea238bf9f50424f7473c37e719b2f7febc2/9a4eec2812a40c48df5d728f1829c7ca081178ff4baad9ba2c5ff424bf656077.txt",
                    "priv/wasm-verifier/licenses/curve25519-dalek/a4f14be2ae6ca93b139a0d8f7db20ea238bf9f50424f7473c37e719b2f7febc2/b9ffc2227204d95c4c217e2b5c1de6daca08911a9676fcc382a6ceea6da4f877.toml",
                    "priv/wasm-verifier/licenses/der/0df151d2f51c41d7f8796dbb4fa313cf6b9804d88ee0e58bcc4273f233f6ea75/73b9dc2e79c7308998dd30296e073aefaefb944a68fb89aa412c23c0edcabcaa.txt",
                    "priv/wasm-verifier/licenses/der/0df151d2f51c41d7f8796dbb4fa313cf6b9804d88ee0e58bcc4273f233f6ea75/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/der/0df151d2f51c41d7f8796dbb4fa313cf6b9804d88ee0e58bcc4273f233f6ea75/de18a104d776584ebb3c488debd47c25bcce8f899d924be89615401c84aa2d36.toml",
                    "priv/wasm-verifier/licenses/digest/f56298ce9a4c3f47df3d986d7cdb18f297cf03a5a1587385812724502eda4640/59c4f2cba7e34831c87e8f4844718d91d0f276af7bd192de76fda7d5a8978eb9.toml",
                    "priv/wasm-verifier/licenses/digest/f56298ce9a4c3f47df3d986d7cdb18f297cf03a5a1587385812724502eda4640/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/digest/f56298ce9a4c3f47df3d986d7cdb18f297cf03a5a1587385812724502eda4640/af59cea35d7f5e2777a713b8d155d65efa2c339eb43f3c14e868c6ac8506edad.txt",
                    "priv/wasm-verifier/licenses/ecdsa/670c9b1816e73716ad64a66a1016d59c4ceb2bfddd242a2042f3565d5ca34c14/78779d420019e6b4630376af8e86b6b335ee8a2f89ede6e0411e0469a326aaa4.txt",
                    "priv/wasm-verifier/licenses/ecdsa/670c9b1816e73716ad64a66a1016d59c4ceb2bfddd242a2042f3565d5ca34c14/9aa4f92bfcde293ebeca9e2379fa18d1d61f000977da144c7b74c2986c9b6466.txt",
                    "priv/wasm-verifier/licenses/ecdsa/670c9b1816e73716ad64a66a1016d59c4ceb2bfddd242a2042f3565d5ca34c14/f9f30b3c5dd8f63b1b5b8d614605f58de601dae133a2595a37154af3c8a47b6b.toml",
                    "priv/wasm-verifier/licenses/ed25519-dalek/0800a1a28e85fdadced13a68b9061a7764a8f5d3edade707c1b7d236988762be/7a313964a6e050794d2ad57f4863c11f6bbe055c0ae6ce2cf3b9fc45150bada3.txt",
                    "priv/wasm-verifier/licenses/ed25519-dalek/0800a1a28e85fdadced13a68b9061a7764a8f5d3edade707c1b7d236988762be/956ebf89493683eebfba8fc50659ce561f70c5ed93524ee98ece80555e02d042.toml",
                    "priv/wasm-verifier/licenses/ed25519/edaf8055e7b38845a9d808f0065dfb651415da750d612e079dd49dad1597334b/78779d420019e6b4630376af8e86b6b335ee8a2f89ede6e0411e0469a326aaa4.txt",
                    "priv/wasm-verifier/licenses/ed25519/edaf8055e7b38845a9d808f0065dfb651415da750d612e079dd49dad1597334b/7adbaf0eaff63f763bdfaaf6fe82bf3f7e2ef9352e0fba1f7b37cefb610ea06a.toml",
                    "priv/wasm-verifier/licenses/ed25519/edaf8055e7b38845a9d808f0065dfb651415da750d612e079dd49dad1597334b/9aa4f92bfcde293ebeca9e2379fa18d1d61f000977da144c7b74c2986c9b6466.txt",
                    "priv/wasm-verifier/licenses/elliptic-curve/209c4fe5340a39d302066c6626758d78fd73a18005515b93eb2e248de2937f0b/7b8bf8f7af1e040b7552a4642b33d47dfa4c4b093d3aa9664d3b5451390fe71b.toml",
                    "priv/wasm-verifier/licenses/elliptic-curve/209c4fe5340a39d302066c6626758d78fd73a18005515b93eb2e248de2937f0b/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/elliptic-curve/209c4fe5340a39d302066c6626758d78fd73a18005515b93eb2e248de2937f0b/d8c4ab431f20da8452c9a217084163822e5fd9d134e1343903c929f2859fc8fd.txt",
                    "priv/wasm-verifier/licenses/ff/5a04aef63b8501f8340aec8064408cef09f7ad07128603dbf35aadcdf57a6db2/3708458dee7f359ac6c9c5558023ed481be87e5372c43ebd7f2ca7ad23c12026.txt",
                    "priv/wasm-verifier/licenses/ff/5a04aef63b8501f8340aec8064408cef09f7ad07128603dbf35aadcdf57a6db2/4bde28c85aac36dcbb4017ea69d23b7883e2a3d46e047b470df9b344c56eb1ab.toml",
                    "priv/wasm-verifier/licenses/ff/5a04aef63b8501f8340aec8064408cef09f7ad07128603dbf35aadcdf57a6db2/8d0c1d1d4b2bebf5b9211f0e883d5a482b7808f3ed31320da14ddee95811f4ef.txt",
                    "priv/wasm-verifier/licenses/group/bc0b34d598946689b6822966fc96cb6aa3eb5fce83be7769a760b8b880b41c85/23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3.txt",
                    "priv/wasm-verifier/licenses/group/bc0b34d598946689b6822966fc96cb6aa3eb5fce83be7769a760b8b880b41c85/7429802d3e67e3308471b91fbea341e484c4e0a23d0fb230a8636c38184cec79.txt",
                    "priv/wasm-verifier/licenses/group/bc0b34d598946689b6822966fc96cb6aa3eb5fce83be7769a760b8b880b41c85/a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2.txt",
                    "priv/wasm-verifier/licenses/group/bc0b34d598946689b6822966fc96cb6aa3eb5fce83be7769a760b8b880b41c85/ab8b9a364a9b5ea0e5bb28caf465ff457a842564b8ab855cfef0491a721379dc.toml",
                    "priv/wasm-verifier/licenses/hmac/5bee62d9ca8c4e6e560c08a934b8be790dc28c7c36d436237b9599cf2893a6e8/9e0dfd2dd4173a530e238cb6adb37aa78c34c6bc7444e0e10c1ab5d8881f63ba.txt",
                    "priv/wasm-verifier/licenses/hmac/5bee62d9ca8c4e6e560c08a934b8be790dc28c7c36d436237b9599cf2893a6e8/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/hmac/5bee62d9ca8c4e6e560c08a934b8be790dc28c7c36d436237b9599cf2893a6e8/b4f4b988204282ae1e47df9f4353449afd5f389d588e4445f7c8df8e69586fab.toml",
                    "priv/wasm-verifier/licenses/hybrid-array/56c7d862662597b23d7145ad13805ce578c41d644f69d19194c85cb6c98ba366/0f4ca21a2707a25425c1b7f8977a7534bd350c0c650cdea4c49497397a5a8aa8.toml",
                    "priv/wasm-verifier/licenses/hybrid-array/56c7d862662597b23d7145ad13805ce578c41d644f69d19194c85cb6c98ba366/70c9d40f1f9545c3f133b8a67206e89da850f6468eed072281bb3701514114a9.txt",
                    "priv/wasm-verifier/licenses/hybrid-array/56c7d862662597b23d7145ad13805ce578c41d644f69d19194c85cb6c98ba366/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/num-traits/09264653bc24958a901e2703f671f087247a6e58127761780f90327c787aef10/6485b8ed310d3f0340bf1ad1f47645069ce4069dcc6bb46c7d5c6faf41de1fdb.txt",
                    "priv/wasm-verifier/licenses/num-traits/09264653bc24958a901e2703f671f087247a6e58127761780f90327c787aef10/a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2.txt",
                    "priv/wasm-verifier/licenses/num-traits/09264653bc24958a901e2703f671f087247a6e58127761780f90327c787aef10/dd701a0da6cce7e6e047cc944b2330f3c5e48cd64329e10942ea7d9299d435be.toml",
                    "priv/wasm-verifier/licenses/p256/1db6ef1cfb60ef866c2563c4e557103dc271c50e3c480079f664684fdb30be34/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/p256/1db6ef1cfb60ef866c2563c4e557103dc271c50e3c480079f664684fdb30be34/c1c88cd34fba0699412cebc236162845afce21be8ca67984baa7ac14312aea7c.toml",
                    "priv/wasm-verifier/licenses/p256/1db6ef1cfb60ef866c2563c4e557103dc271c50e3c480079f664684fdb30be34/d8c4ab431f20da8452c9a217084163822e5fd9d134e1343903c929f2859fc8fd.txt",
                    "priv/wasm-verifier/licenses/primefield/cd6055969db2f9414bbc97eff9f94620cc35c5ffa65bd2b138fbdea58189fb55/4621bda86773a67b5645bbd25cf1bf8b6820d4fcec3885b23b9ceec612007f63.txt",
                    "priv/wasm-verifier/licenses/primefield/cd6055969db2f9414bbc97eff9f94620cc35c5ffa65bd2b138fbdea58189fb55/5d15ee32fa2e25ff9f56f2cb98a74f211a7fdd2446578ba2b8ce19ffd9f632e2.toml",
                    "priv/wasm-verifier/licenses/primefield/cd6055969db2f9414bbc97eff9f94620cc35c5ffa65bd2b138fbdea58189fb55/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/primeorder/37b8d4206f434f0ff6beba247d55f8bdf8b2dc71ac4eefa422bb1beeb3b4848a/233b95ccbf90dc67e32f3e8995c489f6312d9191ebd141a931c3b684f1e3be6d.txt",
                    "priv/wasm-verifier/licenses/primeorder/37b8d4206f434f0ff6beba247d55f8bdf8b2dc71ac4eefa422bb1beeb3b4848a/627be573f8b5964f6d1c163da400fa6b6873458915493857a9fadecd982044bf.toml",
                    "priv/wasm-verifier/licenses/primeorder/37b8d4206f434f0ff6beba247d55f8bdf8b2dc71ac4eefa422bb1beeb3b4848a/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/rand_core/a79bd035ec3140257d624e81dfd66fd71a667ca41d56490c5fdd8d283cadbd23/4ff4becbb9ef65154f4840262f8d0cffa97d97a265b994b9d53f53925bdd3578.toml",
                    "priv/wasm-verifier/licenses/rand_core/a79bd035ec3140257d624e81dfd66fd71a667ca41d56490c5fdd8d283cadbd23/6df43f6f4b5d4587f3d8d71e45532c688fd168afa5fe89d571cb32fa09c4ef51.txt",
                    "priv/wasm-verifier/licenses/rand_core/a79bd035ec3140257d624e81dfd66fd71a667ca41d56490c5fdd8d283cadbd23/8b6e9feec03e7c9a5facb26855cecd31662bf989b636bcfe79521bdf8ac863f0.txt",
                    "priv/wasm-verifier/licenses/rand_core/a79bd035ec3140257d624e81dfd66fd71a667ca41d56490c5fdd8d283cadbd23/92b81db30f7ab6d693e0af5661a40d273ca1947e891123ed823924192c10cbc7.txt",
                    "priv/wasm-verifier/licenses/rfc6979/ba05ae442a560fa9b52ef0a4dcdc0142268b469679965f89d248fe67034327f4/42cc242be3532bd8b8bb4ee42413a84647be1877b182059303b2ad3ce1e37cbb.toml",
                    "priv/wasm-verifier/licenses/rfc6979/ba05ae442a560fa9b52ef0a4dcdc0142268b469679965f89d248fe67034327f4/78779d420019e6b4630376af8e86b6b335ee8a2f89ede6e0411e0469a326aaa4.txt",
                    "priv/wasm-verifier/licenses/rfc6979/ba05ae442a560fa9b52ef0a4dcdc0142268b469679965f89d248fe67034327f4/9aa4f92bfcde293ebeca9e2379fa18d1d61f000977da144c7b74c2986c9b6466.txt",
                    "priv/wasm-verifier/licenses/rust-library/05315fce6c35f79b8a35454828995fa26336f235895ac64557abc028f4ffcea2.txt",
                    "priv/wasm-verifier/licenses/rust-library/074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff.txt",
                    "priv/wasm-verifier/licenses/rust-library/0ff61769b238634e042ab759dddfd104a8e69d091e3600ae3410e401a6164381.txt",
                    "priv/wasm-verifier/licenses/rust-library/23ee78c8bae49cf08ea2f0c84945c66b987ebe4520881fb51b3dad4fb43d07c2.txt",
                    "priv/wasm-verifier/licenses/rust-library/39cb0234065c92b9e6cee3830cbb52b1aa289aa8fe9ba2e66730fec5cf05c630.txt",
                    "priv/wasm-verifier/licenses/rust-library/54b212ba1f97f6948fa5486239ab505dd820b02e50cbfd296b4062c8609a70af.txt",
                    "priv/wasm-verifier/licenses/rust-library/5647be074c8edf7339fd863055923a8fc80bc5610a8d4661ec3b767b9d392c27.html",
                    "priv/wasm-verifier/licenses/rust-library/8eea8287e5876b539670cadb82e99f9a7afddec6f6730811be1daf25d2e9bcfd.txt",
                    "priv/wasm-verifier/licenses/rust-library/a3966c9410ef94a1efbfa9ec04e9c1994026a70623fbf0885ce36737bfba3b54.txt",
                    "priv/wasm-verifier/licenses/rust-library/b85dcd3e453d05982552c52b5fc9e0bdd6d23c6f8e844b984a88af32570b0cc0.txt",
                    "priv/wasm-verifier/licenses/rust-library/e34c58338bd89d43e709e226610d8f32b3e3c47f4ad9a99a8dc1d4ac7842488e.txt",
                    "priv/wasm-verifier/licenses/rust-library/f32fb3b417a194167cfad068223fc975ba96c5960513a10f66a3c28720aec1df.txt",
                    "priv/wasm-verifier/licenses/rust-library/f5062c9a188d81dfe66b56db4182dcf9e4b17c0d9b0d311a8e20b3a1b075c443.txt",
                    "priv/wasm-verifier/licenses/ryu-js/066cc4a73e59112c19ca56cfa2ff941d1930e2a537fa889f452f575b524e359f/62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a.txt",
                    "priv/wasm-verifier/licenses/ryu-js/066cc4a73e59112c19ca56cfa2ff941d1930e2a537fa889f452f575b524e359f/c9bff75738922193e67fa726fa225535870d2aa1059f91452c411736284ad566.txt",
                    "priv/wasm-verifier/licenses/ryu-js/066cc4a73e59112c19ca56cfa2ff941d1930e2a537fa889f452f575b524e359f/cf9919c8a6cc6fd5fbcf1218a46d21f82b8a8d04c9f077a9faa3ac234c3843a7.toml",
                    "priv/wasm-verifier/licenses/sec1/998a39cc56f1d67a29e46bec7d4844f183e167dbe520b6fd001b4f104aec7b72/57a4d75c1d095bb94754a478f3cd15e60ac66a5c5627d844be01a918eea5fe88.txt",
                    "priv/wasm-verifier/licenses/sec1/998a39cc56f1d67a29e46bec7d4844f183e167dbe520b6fd001b4f104aec7b72/a2683d72c83b46840fee28733bbe3ac948e686bd98a859d6ee176aebc3ad3fe6.toml",
                    "priv/wasm-verifier/licenses/sec1/998a39cc56f1d67a29e46bec7d4844f183e167dbe520b6fd001b4f104aec7b72/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/sha2/d6ccf7c18f4fb27d1c0321be45e96a22d53053a80e9029d91edc023e0e925a18/18a39e64148e26880628ea4bc5928974c5e2eede1b58dcee75c519158cc1ae2a.toml",
                    "priv/wasm-verifier/licenses/sha2/d6ccf7c18f4fb27d1c0321be45e96a22d53053a80e9029d91edc023e0e925a18/831e0f43ad0bf014c1c4fec5767aae470434c1d66d6e671be2d823e729063e25.txt",
                    "priv/wasm-verifier/licenses/sha2/d6ccf7c18f4fb27d1c0321be45e96a22d53053a80e9029d91edc023e0e925a18/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/signature/ae06191503a7a2d901e78924c8465ab16e192fab614b71b47eb84758460146a7/758bad4841d2eaf9f6d79464d99039ef6a96d6bee3c1065b933f682df418e734.toml",
                    "priv/wasm-verifier/licenses/signature/ae06191503a7a2d901e78924c8465ab16e192fab614b71b47eb84758460146a7/9aa4f92bfcde293ebeca9e2379fa18d1d61f000977da144c7b74c2986c9b6466.txt",
                    "priv/wasm-verifier/licenses/signature/ae06191503a7a2d901e78924c8465ab16e192fab614b71b47eb84758460146a7/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/subtle/1c61fd82724fade8542c2767a8d2d776c7b46b30c86fdd921ba6a5a781c718dc/a3b9aefa358b0cd742de62e880ea080414ead838847a95892acaa58575dfc4cf.toml",
                    "priv/wasm-verifier/licenses/subtle/1c61fd82724fade8542c2767a8d2d776c7b46b30c86fdd921ba6a5a781c718dc/d1fc1bc0d155df60b2e7705b6b2ae02a05c96f948e1cec6e2fb86360b09f346b.txt",
                    "priv/wasm-verifier/licenses/typenum/02788886836e1f89e0544d2d4748ea06c2e9a033ca437d7901cae54ec8c3c936/00785a81eae34b3298dfdde78a6bd96fe3ec000de46edd509bd13b7cab7a9870.toml",
                    "priv/wasm-verifier/licenses/typenum/02788886836e1f89e0544d2d4748ea06c2e9a033ca437d7901cae54ec8c3c936/516b24e051bf5630880ebbd55c40a25ce9552ebaf8970a53e8976eb70e522406.txt",
                    "priv/wasm-verifier/licenses/typenum/02788886836e1f89e0544d2d4748ea06c2e9a033ca437d7901cae54ec8c3c936/a825bd853ab71619a4923d7b4311221427848070ff44d990da39b0b274c1683f.txt",
                    "priv/wasm-verifier/licenses/typenum/02788886836e1f89e0544d2d4748ea06c2e9a033ca437d7901cae54ec8c3c936/db11fec9946737df39ca3898d9cd8c10ec6f6c3a884a6802b0ad0b81b4e8f23a.txt",
                    "priv/wasm-verifier/licenses/wnaf/95f06ab2547bae137884c3a54654651dda27812f70147dcc464283f2825ec199/7a584243353d3fef05be8acb58f7decebfc8c6ebb2152e915f8ad6997225fa10.toml",
                    "priv/wasm-verifier/licenses/wnaf/95f06ab2547bae137884c3a54654651dda27812f70147dcc464283f2825ec199/a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5.txt",
                    "priv/wasm-verifier/licenses/wnaf/95f06ab2547bae137884c3a54654651dda27812f70147dcc464283f2825ec199/c1c9d5ca65122bab96e368709f8cfe9b92b443a3c21306c3260fc98eaac7e5fc.txt",
                    "priv/wasm-verifier/licenses/zeroize/e2a21dae689d8755e62c140f278dd0232184d3d6ceff78477aabdf683f03d939/0b04ee3ce0021a922f43f37a17fee09a5a1ee6d1f4e149d5bf75b72395a49c72.txt",
                    "priv/wasm-verifier/licenses/zeroize/e2a21dae689d8755e62c140f278dd0232184d3d6ceff78477aabdf683f03d939/9c1e860dc7a900c701375428b96882698890110eef48cf8375433665859557da.toml",
                    "priv/wasm-verifier/licenses/zeroize/e2a21dae689d8755e62c140f278dd0232184d3d6ceff78477aabdf683f03d939/cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30.txt",
                    "priv/wasm-verifier/sbom.cdx.json",
                    "spec/bap-action-approval-v1.md",
                    "spec/bap-approval-document.md",
                    "spec/bap-budget-assertion.md",
                    "spec/bap-budget-window-v1.md",
                    "spec/bap-consumption-record.md",
                    "spec/bap-content-assertion-es256-v1.md",
                    "spec/bap-content-assertion-v1.md",
                    "spec/bap-cross-surface.md",
                    "spec/bap-delegated-grant.md",
                    "spec/bap-detached-artifact.md",
                    "spec/bap-effect-statement.md",
                    "spec/bap-evidence-archive.md",
                    "spec/bap-holder-admission.md",
                    "spec/bap-holder-custody-attestation-v1.md",
                    "spec/bap-host-projection.md",
                    "spec/bap-local-loopback-http-v1.md",
                    "spec/bap-offline-chain.md",
                    "spec/bap-offline-grant.md",
                    "spec/bap-permission-answer.md",
                    "spec/bap-role-attestation-es256-v1.md",
                    "spec/bap-role-attestation-v1.md",
                    "spec/bap-session-bounds.md",
                    "spec/bap-signed-response-http-v1.md",
                    "spec/bap-tool-call-artifact.md",
                    "spec/bap-v1.md",
                    "spec/bap-v2.md",
                    "spec/bap-v3.md",
                    "spec/cddl/bap-approval-document.cddl",
                    "spec/cddl/bap-evidence-archive.cddl",
                    "spec/cddl/bap-v1.cddl",
                    "spec/diagnostic-rendering.md",
                    "spec/facts/baseline-v1.json",
                    "spec/facts/baseline-v2.json",
                    "spec/facts/baseline-v3.json",
                    "spec/facts/coverage-v1.json",
                    "spec/facts/requirement-statements-v1.json",
                    "spec/formal/FINDINGS.md",
                    "spec/formal/README.md",
                    "spec/formal/attacker-model.md",
                    "spec/formal/expected-summary.txt",
                    "spec/formal/proverif/bap-core.pv",
                    "spec/profiles/bap-action-approval-v1.descriptor.json",
                    "spec/tools/build_examples.exs",
                    "spec/tools/extract_facts.exs",
                    "spec/tools/render_derived.exs",
                    "usage-rules.md"
                  ])

  # With no argument, build a fresh archive from this checkout and check it. With one archive
  # path, check that already-built archive instead: the one CI attests, or the one a
  # publication is about to upload.
  def run!(argv) do
    source_root = Path.expand("..", __DIR__)
    scratch_root = unique_tmp_root!()
    package_root = Path.join(scratch_root, "package")
    consumer_root = Path.join(scratch_root, "consumer")
    source_wasm = wasm_manifest!(source_root)

    try do
      archive_path = archive!(argv, source_root, scratch_root)

      Hex.Tar.unpack!(archive_path, package_root)

      check_exact_files!(package_root)
      check_wasm_package!(package_root, source_root, source_wasm)
      check_source_bytes!(package_root, source_root)
      check_metadata!(package_root)
      compile_package!(package_root)
      check_architecture!(package_root)
      compile_consumer!(consumer_root, package_root, source_root)

      IO.puts("package archive boundary passed")
    after
      rm_rf_tolerant!(scratch_root)
    end
  end

  defp archive!([], source_root, scratch_root) do
    archive_path =
      Path.join(scratch_root, "bounded_authority_protocol-#{mix_exs_version()}.tar")

    run!("mix", ["hex.build", "--output", archive_path], source_root, [])
    assert_regular_nonempty!(archive_path)
    archive_path
  end

  defp archive!([archive_path], _source_root, _scratch_root) do
    archive_path = Path.expand(archive_path)
    assert_regular_nonempty!(archive_path)
    archive_path
  end

  defp archive!(_argv, _source_root, _scratch_root),
    do: fail!("usage: scripts/check_package.exs [ARCHIVE]")

  defp wipe_build!(root) do
    build = BoundedAuthorityProtocol.BuildPath.isolated(root, "prod")

    if File.dir?(build) do
      build
      |> ls_r_with_symlinks()
      |> Enum.filter(fn path ->
        case File.lstat(path) do
          {:ok, %File.Stat{type: :symlink}} -> true
          _ -> false
        end
      end)
      |> Enum.each(&File.rm/1)

      rm_rf_tolerant!(build)
    end
  end

  defp ls_r_with_symlinks(path) do
    case File.ls(path) do
      {:ok, names} ->
        Enum.flat_map(names, fn name ->
          full = Path.join(path, name)

          case File.lstat(full) do
            {:ok, %File.Stat{type: :symlink}} ->
              [full]

            _ ->
              if File.dir?(full), do: ls_r_with_symlinks(full), else: []
          end
        end)

      _ ->
        []
    end
  end

  defp rm_rf_tolerant!(path) do
    # Windows: the consumer's _build carries a symlinked priv whose removal reports
    # "not owner"; the OS temp sweep reclaims the root. Cleanup-only tolerance: never
    # masks a verdict (this runs in the after block).
    try do
      File.rm_rf!(path)
    rescue
      File.Error -> :ok
    end
  end

  defp unique_tmp_root! do
    # Portable scratch root (tri-platform bar): a unique name plus File.mkdir!/1, which
    # refuses an existing directory; it needs no `mktemp` subprocess (a POSIX-only tool).
    root =
      Path.join(
        System.tmp_dir!(),
        "bounded-authority-package.#{System.pid()}.#{System.unique_integer([:positive])}"
      )

    case File.mkdir(root) do
      :ok -> root
      {:error, reason} -> fail!("scratch root #{root} could not be created: #{inspect(reason)}")
    end
  end

  defp check_exact_files!(package_root) do
    actual =
      package_root
      |> package_wildcard()
      |> Enum.map(&Path.relative_to(&1, package_root))
      |> MapSet.new()

    unless actual == @expected_files do
      missing = MapSet.difference(@expected_files, actual) |> Enum.sort()
      unexpected = MapSet.difference(actual, @expected_files) |> Enum.sort()

      fail!(
        "package file census mismatch; missing=#{inspect(missing)} " <>
          "unexpected=#{inspect(unexpected)}"
      )
    end
  end

  defp wasm_manifest!(root) do
    @expected_files
    |> Enum.filter(&String.starts_with?(&1, "priv/wasm-verifier/"))
    |> Enum.sort()
    |> Enum.map(fn relative ->
      path = Path.join(root, relative)

      unless File.lstat!(path).type == :regular,
        do: fail!("nonregular WASM resource: " <> relative)

      digest = :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)
      {relative, digest}
    end)
  end

  defp check_wasm_package!(package_root, source_root, expected) do
    unless wasm_manifest!(package_root) == expected,
      do: fail!("unpacked WASM resource bytes differ from the source bundle")

    run!(
      "elixir",
      [Path.join(source_root, "scripts/check_wasm_verifier.exs"), "--package-root", package_root],
      source_root,
      []
    )
  end

  # Every packed source file is byte-identical to this checkout, so the archive is this commit.
  defp check_source_bytes!(package_root, source_root) do
    @expected_files
    |> MapSet.delete("hex_metadata.config")
    |> Enum.each(fn path ->
      case File.read(Path.join(source_root, path)) do
        {:ok, bytes} ->
          unless File.read!(Path.join(package_root, path)) == bytes do
            fail!("package file differs from the source tree: #{path}")
          end

        {:error, _reason} ->
          fail!("source file is missing: #{path}")
      end
    end)
  end

  defp check_metadata!(package_root) do
    path = Path.join(package_root, "hex_metadata.config")

    metadata =
      case :file.consult(String.to_charlist(path)) do
        {:ok, terms} -> Map.new(terms)
        {:error, reason} -> fail!("cannot read Hex metadata: #{inspect(reason)}")
      end

    expected = %{
      "app" => "bounded_authority_protocol",
      "build_tools" => ["mix"],
      "licenses" => ["Apache-2.0"],
      "name" => "bounded_authority_protocol",
      "requirements" => [],
      "version" => Mix.Project.config() |> Keyword.fetch!(:version)
    }

    Enum.each(expected, fn {key, expected_value} ->
      actual_value = metadata |> Map.get(key) |> decode_metadata()

      unless actual_value == expected_value do
        fail!(
          "Hex metadata #{key} must be #{inspect(expected_value)}, " <>
            "got #{inspect(actual_value)}"
        )
      end
    end)
  end

  defp decode_metadata(value) when is_binary(value), do: value
  defp decode_metadata(value) when is_list(value), do: Enum.map(value, &decode_metadata/1)

  defp decode_metadata({left, right}),
    do: {decode_metadata(left), decode_metadata(right)}

  defp decode_metadata(value), do: value

  defp compile_package!(package_root) do
    environment = [{"MIX_ENV", "prod"}]
    run!("mix", ["deps.get", "--only", "prod"], package_root, environment)
    run!("mix", ["compile", "--warnings-as-errors"], package_root, environment)
  end

  defp check_architecture!(package_root) do
    gate = Path.expand("../tools/architecture_gate.exs", __DIR__)

    code = """
    Code.require_file(#{inspect(gate)})
    alias BoundedAuthorityProtocol.ArchitectureGate
    case ArchitectureGate.check(File.cwd!()) do
      [] -> :ok
      violations -> raise ArchitectureGate.format(violations)
    end
    """

    run!("mix", ["run", "--no-start", "-e", code], package_root, [{"MIX_ENV", "prod"}])
  end

  defp compile_consumer!(consumer_root, package_root, source_root) do
    File.mkdir_p!(Path.join(consumer_root, "lib"))
    wasm_manifest = wasm_manifest!(package_root)

    fixture =
      source_root
      |> Path.join("priv/conformance/v1/vectors/grant-holder-proof.json")
      |> File.read!()
      |> :json.decode()

    context = fixture["expected_context"]

    chain_fixture =
      source_root
      |> Path.join("priv/conformance/v1/vectors/consumption-chain-archive.json")
      |> File.read!()
      |> :json.decode()

    chain_case =
      Enum.find(
        chain_fixture["archives"],
        &(&1["name"] == "one-step-rollover")
      )

    genesis_chain = chain_fixture["chains"]["genesis"]

    File.write!(
      Path.join(consumer_root, "mix.exs"),
      """
      defmodule BoundedAuthorityProtocolConsumer.MixProject do
        use Mix.Project

        def project do
          [
            app: :bounded_authority_protocol_consumer,
            version: "0.0.0",
            elixir: "~> 1.18",
            deps: [
              {:bounded_authority_protocol, path: #{inspect(package_root)}}
            ]
          ]
        end
      end
      """
    )

    consumer_source =
      """
      defmodule BoundedAuthorityProtocolConsumer do
        @moduledoc false

        @grant #{inspect(fixture["grant"]["compact"])}
        @proof #{inspect(fixture["proof"]["compact"])}
        @chain_case #{inspect(chain_case, limit: :infinity, printable_limit: :infinity)}
        @genesis_chain #{inspect(genesis_chain, limit: :infinity, printable_limit: :infinity)}
        @wasm_manifest #{inspect(wasm_manifest, limit: :infinity, printable_limit: :infinity)}

        def wasm_resources_contract? do
          priv = :bounded_authority_protocol |> :code.priv_dir() |> to_string()
          actual = wasm_resource_files!(Path.join(priv, "wasm-verifier"), "priv/wasm-verifier") |> Enum.sort()
          unless actual == @wasm_manifest, do: raise("installed WASM resource census/bytes differ from unpacked package")
          true
        end

        defp wasm_resource_files!(path, relative) do
          case File.lstat!(path).type do
            :directory ->
              unless Enum.any?(@wasm_manifest, fn {name, _} -> String.starts_with?(name, relative <> "/") end),
                do: raise("unexpected installed WASM directory: " <> relative)
              Enum.flat_map(File.ls!(path), fn name ->
                wasm_resource_files!(Path.join(path, name), relative <> "/" <> name)
              end)
            :regular ->
              unless List.keymember?(@wasm_manifest, relative, 0),
                do: raise("unexpected installed WASM file: " <> relative)
              digest = :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)
              [{relative, digest}]
            _ ->
              raise("nonregular/symlink installed WASM resource: " <> relative)
          end
        end

        def package_contract? do
          header =
            Base.url_encode64(
              ~s({"alg":"EdDSA","typ":"ba+cap","kid":"package-proof"}),
              padding: false
            )

          Code.ensure_loaded?(BoundedAuthorityProtocol) and
            match?(
              {:ok,
               %BoundedAuthorityProtocol.V1.KeyLocator{
                 kid: "package-proof",
                 trust: :not_evaluated
               }},
              BoundedAuthorityProtocol.V1.untrusted_key_locator(header <> "..")
            )
        end

        def content_assertion_contract? do
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/attestation-profiles/content-assertion/v1")
          profile = root |> Path.join("profile.json") |> File.read!() |> :json.decode()
          cases = root |> Path.join("assertion-structure-cases.json") |> File.read!() |> :json.decode()
          compact = Enum.find(cases, &(&1["id"] == "valid-genesis"))["compact"]
          key = profile["attestors"]["primary"]
          values = profile["expected"]
          expected = struct!(BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion,
            issuer: values["issuer"], audience: values["audience"], subject: values["subject"],
            profile: values["profile"], profile_digest: b64!(values["profile_digest"]),
            content_digest: b64!(values["content_digest"]), now: values["now"], bounds: %{},
            attestor: struct!(BoundedAuthorityProtocol.V1.HistoricalPublicKey,
              key_id: key["key_id"], public_key: b64!(key["public_key"]),
              valid_from: key["valid_from"], valid_before: key["valid_before"])
          )
          content = File.read!(Path.join(root, profile["content"]["path"]))
          with {:ok, digest} <- BoundedAuthorityProtocol.ContentAssertion.V1.content_digest(content, %{}),
               true <- digest == expected.content_digest,
               {:ok, facts} <- BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(compact, expected),
               {:error, :invalid} <- BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(compact, %{expected | content_digest: <<0::256>>}) do
            facts.verification == :signature_and_window and facts.trust == :not_evaluated
          else
            _ -> false
          end
        end

        def signed_response_contract? do
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/attestation-profiles/signed-response-http/v1")
          profile = root |> Path.join("profile.json") |> File.read!() |> :json.decode()
          cases = root |> Path.join("response-structure-cases.json") |> File.read!() |> :json.decode()
          compact = Enum.find(cases, &(&1["id"] == "valid-baseline"))["compact"]
          key = profile["responders"]["primary"]
          values = profile["expected"]
          content = File.read!(Path.join(root, profile["content"]["path"]))
          expected = struct!(BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse,
            issuer: values["issuer"], audience: values["audience"], status: values["status"],
            request_digest: b64!(values["request_digest"]), context_digest: b64!(values["context_digest"]),
            content: content, bounds: %{},
            responder: struct!(BoundedAuthorityProtocol.V1.HistoricalPublicKey,
              key_id: key["key_id"], public_key: b64!(key["public_key"]),
              valid_from: key["valid_from"], valid_before: key["valid_before"])
          )
          with {:ok, digest} <- BoundedAuthorityProtocol.SignedResponse.V1.body_digest(content, %{}),
               true <- digest == b64!(profile["content"]["body_digest"]),
               {:ok, facts} <- BoundedAuthorityProtocol.SignedResponse.V1.verify_response(compact, expected),
               {:error, :invalid} <- BoundedAuthorityProtocol.SignedResponse.V1.verify_response(compact, %{expected | content: content <> " "}) do
            facts.verification == :signature_and_binding and facts.trust == :not_evaluated
          else
            _ -> false
          end
        end

        def budget_window_contract? do
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/attestation-profiles/budget-window/v1")
          profile = root |> Path.join("profile.json") |> File.read!() |> :json.decode()
          cases = root |> Path.join("attestation-structure-cases.json") |> File.read!() |> :json.decode()
          compact = Enum.find(cases, &(&1["id"] == "valid-baseline"))["compact"]
          key = profile["attestors"]["primary"]
          values = profile["expected"]
          grant = profile["grants"]["v2"]["grant"]
          expected = struct!(BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow,
            issuer: values["issuer"], audience: values["audience"], budget: values["budget"], unit: values["unit"],
            grant_digest: b64!(values["grant_digest"]), min_seq: values["min_seq"], max_age: values["max_age"],
            now: values["now"], bounds: %{},
            attestor: struct!(BoundedAuthorityProtocol.V1.HistoricalPublicKey,
              key_id: key["key_id"], public_key: b64!(key["public_key"]),
              valid_from: key["valid_from"], valid_before: key["valid_before"])
          )
          with {:ok, digest} <- BoundedAuthorityProtocol.BudgetWindow.V1.grant_digest(grant, %{}),
               true <- digest == expected.grant_digest,
               {:ok, facts} <- BoundedAuthorityProtocol.BudgetWindow.V1.verify_attestation(compact, expected),
               {:ok, 0} <- BoundedAuthorityProtocol.BudgetWindow.V1.allotment_headroom(facts, facts.allot),
               {:error, :exceeded} <- BoundedAuthorityProtocol.BudgetWindow.V1.allotment_headroom(facts, facts.allot + 1),
               {:error, :invalid} <- BoundedAuthorityProtocol.BudgetWindow.V1.verify_attestation(compact, %{expected | min_seq: facts.seq + 1}) do
            facts.verification == :signature_and_window and facts.trust == :not_evaluated
          else
            _ -> false
          end
        end

        def session_bounds_contract? do
          alias BoundedAuthorityProtocol.SessionBounds, as: SB
          alias BoundedAuthorityProtocol.Conformance.{Corpus, Runner}
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/attestation-profiles/session-bounds")
          files = Map.new(File.ls!(root), fn name -> {name, File.read!(Path.join(root, name))} end)
          {:ok, corpus} = Corpus.load_session_bounds(files)
          true = Enum.all?(Runner.run(corpus), fn {_, rows} -> Enum.all?(rows, & &1.agree) end)
          policy = %SB.SandboxBounds{file_system_roots: [%{"path" => "/work", "mode" => "read"}], command_patterns: [], network_destinations: [], publication: nil}
          context = %SB.SessionContext{working_directory: "/work/project", roots: [%{"path" => "/work", "mode" => "read"}], tool_servers: [], bounds: %{}}
          {:ok, bytes} = SB.canonical_bounds(policy, %{})
          {:ok, digest} = SB.bounds_digest(policy, %{})
          byte_size(bytes) > 0 and byte_size(digest) == 32 and SB.within_bounds?(policy, context) and
            not SB.within_bounds?(policy, %{context | working_directory: "/workspace"})
        end

        def permission_answer_contract? do
          alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer
          alias BoundedAuthorityProtocol.Conformance.{Corpus, Runner}
          alias BoundedAuthorityProtocol.V1.{Json, TrustedIssuer}
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/application-profiles/permission-answer")
          files = Map.new(File.ls!(root), fn name -> {name, File.read!(Path.join(root, name))} end)
          {:ok, corpus} = Corpus.load_permission_answer(files)
          true = Enum.all?(Runner.run(corpus), fn {_, rows} -> Enum.all?(rows, & &1.agree) end)
          profile = :json.decode(files["profile.json"])
          [row | _] = :json.decode(files["proof-cases-1.json"])
          e = profile["expected"]
          {:ok, arguments} = Json.decode(IO.iodata_to_binary(:json.encode(e["request"]["cast_arguments"])), %{})
          request = %Answer.Request{operation: e["request"]["operation"], cast_arguments: arguments, session_id: e["request"]["session_id"]}
          expected = %Answer.ExpectedAnswer{trusted_issuer: %TrustedIssuer{key_id: profile["issuer"]["key_id"], public_key: b64!(profile["issuer"]["public_key"])}, issuer: e["issuer"], audience: e["audience"], invocation_id: e["invocation_id"], request: request, allowed_options: e["allowed_options"], evaluation_time: e["evaluation_time"], clock_skew: e["clock_skew"], proof_max_age: e["proof_max_age"], nonce: :not_required, bounds: %{}}
          envelope = %Answer.Envelope{grant: profile["grant_compact"], proof: row["compact"], selected_option: "allow"}
          with {:ok, digest} <- Answer.request_digest(request, %{}),
               {:ok, facts} <- Answer.check_envelope(envelope, expected),
               {:ok, decoded} <- Answer.decode_proof(envelope.proof, %{}),
               proof = %Answer.Proof{holder_public_key: b64!(profile["holder_public_key"]), grant_compact: envelope.grant, proof_id: decoded.proof_id, invocation_id: decoded.invocation_id, issued_at: decoded.issued_at, nonce: nil, request: request, selected_option: "allow"},
               {:ok, input} <- Answer.proof_signing_input(proof, %{}),
               [_, _, signature] = String.split(envelope.proof, "."),
               {:ok, compact} <- Answer.assemble_compact(input, b64!(signature), %{}),
               {:ok, ^compact} <- Answer.assemble_compact(input, b64!(signature)),
               {:error, :invalid} <- Answer.check_envelope(%{envelope | selected_option: "once"}, expected) do
            compact == envelope.proof and digest == facts.request_digest and
              facts.authorization == :not_evaluated and decoded.verification == :not_evaluated
          else
            _ -> false
          end
        end

        def recovery_contract? do
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, IngestionRecord, RetainedPointer, RecoveryContext, RecoveryMembers}
          alias BoundedAuthorityProtocol.V1.{Credentials, TrustedIssuer}
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/application-profiles/detached-artifact-digests")
          arrivals = root |> Path.join("arrivals-1.json") |> File.read!() |> :json.decode()
          cases = root |> Path.join("recovery-cases-1.json") |> File.read!() |> :json.decode()
          row = Enum.find(cases, &(&1["id"] == "null"))
          arrival = Enum.find(arrivals, &(&1["id"] == row["arrival_id"]))
          e = arrival["expected"]
          expected = %ExpectedArtifact{trusted_issuer: %TrustedIssuer{key_id: e["trusted_issuer"]["key_id"], public_key: b64!(e["trusted_issuer"]["public_key"])}, issuer: e["issuer"], audience: e["audience"], invocation_id: e["invocation_id"], operation: e["operation"], cast_arguments: :null, artifact_digest: b64!(e["artifact_digest"]), artifact_format: e["artifact_format"], evaluation_time: e["evaluation_time"], clock_skew: e["clock_skew"], proof_max_age: e["proof_max_age"], nonce: :not_required, bounds: %{}}
          context = %RecoveryContext{authority_scope: row["context"]["authority_scope"], caller_identity: row["context"]["caller_identity"], cast_arguments: :null}
          with true <- e["cast_arguments"] === :null,
               {:ok, facts} <- Artifact.check_envelope(%Credentials{grant: arrival["grant_compact"], proof: arrival["proof_compact"]}, expected),
               members = %RecoveryMembers{authority_scope: context.authority_scope, caller_identity: context.caller_identity, invocation_id: facts.invocation_id, grant_hash: facts.grant_hash, artifact_digest: facts.artifact_digest, artifact_format: facts.artifact_format, operation: facts.operation, cast_arguments: :null},
               {:ok, fingerprint} <- Artifact.recovery_fingerprint(members, %{}),
               {:ok, ^fingerprint} <- Artifact.recovery_fingerprint_for_facts(facts, context, %{}),
               true <- fingerprint == b64!(row["expected"]["fingerprint_base64url"]),
               {:error, :invalid} <- Artifact.recovery_fingerprint_for_facts(facts, %{context | cast_arguments: {:integer, 1}}, %{}) do
            ingestion_cases = root |> Path.join("ingestion-cases-16.json") |> File.read!() |> :json.decode()
            ingestion_ok = Enum.all?(["arrival-null-arrival-bytes", "arrival-null-arrival-pointer"], fn id ->
              vector = Enum.find(ingestion_cases, &(&1["id"] == id))
              input = vector["input"]["record"]
              retained = input["retention"]
              retention = case retained["tag"] do
                "bytes_digest" -> {:bytes_digest, b64!(retained["digest"])}
                "immutable_pointer" -> {:immutable_pointer, %RetainedPointer{location: retained["location"], generation: retained["generation"]}}
              end
              record = %IngestionRecord{record_id: input["record_id"], evaluation_time: input["evaluation_time"], retention: retention}
              with {:ok, digest} <- Artifact.ingestion_reference_digest(facts, record, %{}),
                   true <- digest == b64!(vector["expected"]["material"]["digest_base64url"]),
                   {:error, :invalid} <- Artifact.ingestion_reference_digest(facts, %{record | record_id: ""}, %{}),
                   {:error, :invalid} <- Artifact.ingestion_reference_digest(facts, record, %{integer_magnitude: 1}) do
                byte_size(digest) == 32
              else
                _ -> false
              end
            end)
            byte_size(fingerprint) == 32 and facts.authorization == :not_evaluated and ingestion_ok
          else
            _ -> raise "packaged recovery resource/API contract failed"
          end
        end

        def tool_call_contract? do
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext

          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/application-profiles/tool-call-artifact")
          index_bytes = File.read!(Path.join(root, "index.json"))
          true = Base.encode16(:crypto.hash(:sha256, index_bytes), case: :lower) == "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5"
          index = :json.decode(index_bytes)
          true = index["case_count"] == 745 and index["valid_count"] == 111
          true = length(index["files"]) == 2

          files = Map.new(index["files"], fn description ->
            name = description["path"]
            true = name in ["cases.json", "raw-frames.bin"]
            content = File.read!(Path.join(root, name))
            true = byte_size(content) == description["bytes"]
            true = Base.encode16(:crypto.hash(:sha256, content), case: :lower) == description["sha256"]
            {name, content}
          end)

          true = Enum.sort(Map.keys(files)) == ["cases.json", "raw-frames.bin"]
          %{"cases" => cases} = :json.decode(files["cases.json"])
          true = length(cases) == 745
          vector = Enum.find(cases, &(&1["id"] == "CallToolRequestParams-positive"))
          invalid = Enum.find(cases, &(&1["id"] == "CallToolRequestParams-extra"))
          expected = vector["expected"]
          configured = vector["context"]
          context = %ToolCallContext{
            artifact_format: configured["artifact_format"], operation: configured["operation"],
            required_capabilities: configured["required_capabilities"],
            transit_metadata_keys: configured["transit_metadata_keys"]
          }
          received = binary_part(files["raw-frames.bin"], vector["raw_offset"], vector["raw_bytes"])
          rejected = binary_part(files["raw-frames.bin"], invalid["raw_offset"], invalid["raw_bytes"])

          with true <- expected["verdict"] == "valid" and invalid["expected"]["verdict"] == "invalid",
               {:ok, prepared} <- ToolCall.prepare(received, context, %{}),
               true <- prepared.artifact == b64!(expected["artifact_base64url"]),
               {:ok, digest} <- Artifact.artifact_digest(prepared.artifact, %{}),
               true <- digest == prepared.artifact_digest and digest == b64!(expected["artifact_digest_base64url"]),
               {:ok, {:object, dispatch}} <- BoundedAuthorityProtocol.V1.Json.decode(prepared.artifact, %{}),
               true <- prepared.dispatch_parameters == {:object, dispatch},
               {:error, :invalid} <- ToolCall.prepare(rejected, context, %{}),
               {:error, :invalid} <- ToolCall.prepare(received, %{context | operation: "different"}, %{}) do
            arguments = case List.keyfind(dispatch, "arguments", 0) do
              nil -> {:object, []}
              {"arguments", value} -> value
            end

            prepared.cast_arguments == arguments and prepared.verification == :not_evaluated and
              prepared.artifact_format == context.artifact_format and prepared.operation == context.operation and
              prepared.credentials.grant == expected["grant"] and prepared.credentials.proof == expected["proof"] and
              not List.keymember?(dispatch, "_meta", 0)
          else
            _ -> false
          end
        end

        def query_projection_contract? do
          alias BoundedAuthorityProtocol.QueryProjection, as: QP
          alias BoundedAuthorityProtocol.QueryProjection.NormalizedQuery
          alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
          root = Path.join(:code.priv_dir(:bounded_authority_protocol), "conformance/application-profiles/query-projection")
          bytes = File.read!(Path.join(root, "index.json"))
          true = Base.encode16(:crypto.hash(:sha256, bytes), case: :lower) == "c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec"
          index = :json.decode(bytes)
          true = index["case_count"] == 152 and index["relation_count"] == 31 and index["engine_origin_count"] == 8
          true = length(index["files"]) == 7
          files = Map.new(index["files"], fn description ->
            name = description["path"]
            true = name in ~w(projection-cases-a.json projection-cases-b.json projection-cases-c.json projection-cases-d.json projection-cases-e.json projection-cases-f.json relations.json)
            content = File.read!(Path.join(root, name))
            true = byte_size(content) == description["bytes"]
            true = Base.encode16(:crypto.hash(:sha256, content), case: :lower) == description["sha256"]
            {name, content}
          end)
          true = map_size(files) == 7
          %{"cases" => cases} = :json.decode(files["projection-cases-a.json"])
          vector = Enum.find(cases, &(&1["id"] == "empty-collections"))
          expected = vector["expected"]
          query = %NormalizedQuery{resource: "resource", field: "field", arguments: {:object, []},
            filter: {:array, [{:string, "true"}]}, selections: {:array, []}, sort: {:array, []}, page: {:object, []}}
          with {:ok, projected} <- QP.project(query, %{}),
               {:ok, artifact} <- QP.artifact(projected, %{}),
               true <- artifact == b64!(Enum.join(expected["artifact_base64url_chunks"])),
               {:ok, decoded} <- QP.decode(artifact, %{}),
               {:ok, ^artifact} <- QP.artifact(decoded, %{}),
               {:ok, digest} <- BoundedAuthorityProtocol.V2.request_digest("query", decoded, %{}),
               true <- digest == expected["configured_request"]["digest_base64url"],
               {:ok, artifact_digest} <- DetachedArtifact.artifact_digest(artifact, %{}),
               true <- artifact_digest == b64!(expected["artifact_digest_base64url"]),
               {:error, :invalid} <- QP.decode(artifact <> " ", %{}),
               {:error, :invalid} <- QP.project(Map.put(query, :unexpected, :null), %{}) do
            true
          else
            _ -> false
          end
        end

        def decoder_contract? do
          with {:ok, "package-proof"} <-
                 BoundedAuthorityProtocol.V1.Base64Url.decode("cGFja2FnZS1wcm9vZg", %{}),
               {:error, :invalid} <-
                 BoundedAuthorityProtocol.V1.Base64Url.decode("cGFja2FnZS1wcm9vZg=", %{}),
               {:ok, {:object, [{"answer", {:integer, 42}}]}} <-
                 BoundedAuthorityProtocol.V1.Json.decode(~s({"answer":42}), %{}),
               {:error, :invalid} <-
                 BoundedAuthorityProtocol.V1.Json.decode(
                   ~s({"answer":42,"answer":43}),
                   %{}
                 ) do
            true
          else
            _failure -> false
          end
        end

        def grant_proof_contract? do
          alias BoundedAuthorityProtocol.V1
          alias BoundedAuthorityProtocol.V1.Bounds
          alias BoundedAuthorityProtocol.V1.Credentials
          alias BoundedAuthorityProtocol.V1.ExpectedGrant
          alias BoundedAuthorityProtocol.V1.ExpectedRequest
          alias BoundedAuthorityProtocol.V1.SigningInput
          alias BoundedAuthorityProtocol.V1.TrustedIssuer

          bounds = Bounds.maximum()

          trusted = %TrustedIssuer{
            key_id: #{inspect(context["trusted_issuer"]["key_id"])},
            public_key:
              Base.url_decode64!(
                #{inspect(context["trusted_issuer"]["public_key_base64url"])},
                padding: false
              )
          }

          expected_grant = %ExpectedGrant{
            issuer: #{inspect(context["issuer"])},
            audience: #{inspect(context["audience"])},
            evaluation_time: #{inspect(context["evaluation_time"])},
            clock_skew: #{inspect(context["clock_skew"])},
            bounds: bounds
          }

          arguments =
            {:object,
             [
               {"record",
                {:object,
                 [
                   {"tier", {:string, "gold"}},
                   {"region", {:string, "us-east"}}
                 ]}},
               {"limit", {:integer, 10}}
             ]}

          expected_request = %ExpectedRequest{
            trusted_issuer: trusted,
            issuer: #{inspect(context["issuer"])},
            audience: #{inspect(context["audience"])},
            method: #{inspect(context["method"])},
            target_uri: #{inspect(context["target_uri"])},
            invocation_id: #{inspect(context["invocation_id"])},
            operation: #{inspect(context["operation"])},
            cast_arguments: arguments,
            evaluation_time: #{inspect(context["evaluation_time"])},
            clock_skew: #{inspect(context["clock_skew"])},
            proof_max_age: #{inspect(context["proof_max_age"])},
            nonce: {:required, #{inspect(context["nonce"]["required"])}},
            bounds: bounds
          }

          credentials = %Credentials{grant: @grant, proof: @proof}
          [protected, payload, signature_segment] = String.split(@grant, ".")

          signing_input = %SigningInput{
            kind: :grant,
            protected_segment: protected,
            payload_segment: payload,
            message: protected <> "." <> payload
          }

          signature = Base.url_decode64!(signature_segment, padding: false)

          with {:ok, decoded_grant} <- V1.decode_grant(@grant, bounds),
               true <- decoded_grant.verification == :not_evaluated,
               {:ok, decoded_proof} <- V1.decode_proof(@proof, bounds),
               true <- decoded_proof.verification == :not_evaluated,
               {:ok, grant_facts} <- V1.verify_grant(@grant, trusted, expected_grant),
               true <- grant_facts.authorization == :not_evaluated,
               {:ok, envelope_facts} <- V1.check_envelope(credentials, expected_request),
               true <- envelope_facts.authorization == :not_evaluated,
               {:ok, _digest} <- V1.request_digest("read_record", arguments, bounds),
               {:ok, @grant} <- V1.assemble_compact(signing_input, signature),
               {:ok, @grant} <- V1.assemble_compact(signing_input, signature, bounds),
               {:error, :invalid} <- V1.decode_grant(@proof, bounds),
               {:error, :invalid} <-
                 V1.check_envelope(%{credentials | proof: @grant}, expected_request) do
            true
          else
            _failure -> false
          end
        end

        def chain_archive_contract? do
          alias BoundedAuthorityProtocol.V1
          alias BoundedAuthorityProtocol.V1.AnchoredExportInput
          alias BoundedAuthorityProtocol.V1.ArchivedObject
          alias BoundedAuthorityProtocol.V1.ChainInput
          alias BoundedAuthorityProtocol.V1.ConsumptionEntry
          alias BoundedAuthorityProtocol.V1.ExpectedExport

          rows = Enum.map(@genesis_chain["rows"], &b64!/1)
          expected_chain = expected_chain(@chain_case["chain"])
          start_anchor = expected_anchor(@chain_case["start_anchor"])
          end_anchor = expected_anchor(@chain_case["end_anchor"])
          transitions = Enum.map(@chain_case["transitions"], &expected_transition/1)
          expected = expected_archive(@chain_case)
          key_chain = historical_chain(@chain_case)

          input = %AnchoredExportInput{
            rows: rows,
            start_anchor: @chain_case["start_anchor"]["compact"],
            transitions: Enum.map(@chain_case["transitions"], & &1["compact"]),
            end_anchor: @chain_case["end_anchor"]["compact"]
          }

          expected_export = %ExpectedExport{
            chain: expected_chain,
            start_anchor: start_anchor,
            transitions: transitions,
            end_anchor: end_anchor,
            bounds: %{}
          }

          {:ok, {:object, first_members}} = V1.Json.decode(hd(rows), %{})
          first = Map.new(first_members)

          entry = %ConsumptionEntry{
            chain_id: elem(first["chain_id"], 1),
            sequence: elem(first["sequence"], 1),
            previous_hash: first["previous"] |> elem(1) |> b64!(),
            commitment: first["commitment"] |> elem(1) |> b64!()
          }

          archived = %ArchivedObject{
            chunks: [b64!(@chain_case["archive_base64url"])],
            version: @chain_case["object_version"]
          }

          with {:ok, encoded_row} <- V1.encode_consumption_entry(entry, %{}),
               true <- encoded_row.bytes == hd(rows),
               {:error, :invalid} <-
                 V1.encode_consumption_entry(%{entry | previous_hash: <<1::256>>}, %{}),
               {:ok, chain_facts} <-
                 V1.check_chain(%ChainInput{rows: rows}, expected_chain),
               true <- chain_facts.trust == :not_evaluated,
               {:ok, anchor_facts} <-
                 V1.verify_historical_anchor(
                   @chain_case["start_anchor"]["compact"],
                   hd(key_chain.keys),
                   start_anchor
                 ),
               true <- anchor_facts.trust == :not_evaluated,
               {:ok, encoded_archive} <- V1.encode_anchored_export(input, expected_export),
               true <- encoded_archive.digest == b64!(@chain_case["archive_digest"]),
               {:error, :invalid} <-
                 V1.encode_anchored_export(%{input | transitions: []}, expected_export),
               {:ok, archive_facts} <-
                 V1.verify_anchored_export(archived, key_chain, expected),
               true <- archive_facts.authorization == :not_evaluated,
               true <-
                 inspect(archive_facts) ==
                   "#BoundedAuthorityProtocol.V1.AnchoredExportFacts<redacted>",
               {:error, :invalid} <-
                 V1.verify_anchored_export(
                   archived,
                   key_chain,
                   %{expected | digest: <<0::256>>}
                 ) do
            true
          else
            _failure -> false
          end
        end

        defp expected_chain(value) do
          struct!(BoundedAuthorityProtocol.V1.ExpectedChain,
            chain_id: value["chain_id"],
            first_sequence: value["first_sequence"],
            last_sequence: value["last_sequence"],
            row_count: value["row_count"],
            previous_hash: b64!(value["previous_hash"]),
            last_hash: b64!(value["last_hash"]),
            bounds: %{}
          )
        end

        defp expected_anchor(value) do
          struct!(BoundedAuthorityProtocol.V1.ExpectedAnchor,
            anchor_id: value["anchor_id"],
            anchored_at: value["anchored_at"],
            chain_id: value["chain_id"],
            sequence: value["sequence"],
            chain_hash: b64!(value["chain_hash"]),
            key_id: value["key_id"],
            key_fingerprint: b64!(value["key_fingerprint"]),
            bounds: %{}
          )
        end

        defp expected_transition(value) do
          struct!(BoundedAuthorityProtocol.V1.ExpectedKeyTransition,
            transition_id: value["transition_id"],
            chain_id: value["chain_id"],
            effective_at: value["effective_at"],
            current_key_id: value["current_key_id"],
            current_key_fingerprint: b64!(value["current_key_fingerprint"]),
            next_key_id: value["next_key_id"],
            next_key_fingerprint: b64!(value["next_key_fingerprint"]),
            bounds: %{}
          )
        end

        defp expected_archive(value) do
          struct!(BoundedAuthorityProtocol.V1.ExpectedAnchoredExport,
            chain: expected_chain(value["chain"]),
            start_anchor: expected_anchor(value["start_anchor"]),
            transitions: Enum.map(value["transitions"], &expected_transition/1),
            end_anchor: expected_anchor(value["end_anchor"]),
            digest: b64!(value["archive_digest"]),
            object_version: value["object_version"],
            bounds: %{}
          )
        end

        defp historical_chain(value) do
          keys =
            Enum.map(value["historical_keys"], fn key ->
              struct!(BoundedAuthorityProtocol.V1.HistoricalPublicKey,
                key_id: key["key_id"],
                public_key: b64!(key["public_key"]),
                valid_from: key["valid_from"],
                valid_before:
                  if(key["valid_before"] == :null, do: :unbounded, else: key["valid_before"])
              )
            end)

          struct!(BoundedAuthorityProtocol.V1.HistoricalKeyChain, keys: keys)
        end

        defp b64!(value), do: Base.url_decode64!(value, padding: false)
      end
      """

    check_decoder_contract_calls!(consumer_source)

    File.write!(
      Path.join(consumer_root, "lib/bounded_authority_protocol_consumer.ex"),
      consumer_source
    )

    environment = [{"MIX_ENV", "prod"}]
    run!("mix", ["deps.get"], consumer_root, environment)

    # ONE compile+check pass (mix do), not separate compile and run invocations: a later
    # mix pass can decide the path dep is stale and recompile it, removing the _build priv
    # symlink mid-gate. Inside one `mix do` the run rides the same VM and no second sync
    # happens. Tasks are separated by `+` (the comma form is deprecated).
    check_code =
      "unless BoundedAuthorityProtocolConsumer.package_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.wasm_resources_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.decoder_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.content_assertion_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.signed_response_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.budget_window_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.session_bounds_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.permission_answer_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.recovery_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.tool_call_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.query_projection_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.grant_proof_contract?() and " <>
        "BoundedAuthorityProtocolConsumer.chain_archive_contract?() do " <>
        "System.halt(1) end"

    run!(
      "mix",
      ["do", "compile", "--warnings-as-errors", "+", "run", "--no-start", "-e", check_code],
      consumer_root,
      environment
    )

    run!(
      "elixir",
      [Path.join(source_root, "scripts/check_livebooks.exs"), "--local"],
      package_root,
      [{"MIX_ENV", "dev"}]
    )

    # Published-set sufficiency: build the packaged escript and run it against the
    # PACKAGED corpus (inside the unpacked archive), proving the published set alone verifies.
    # The earlier compile pass leaves a linked priv in _build; a later mix pass that
    # recompiles must REMOVE that link, which Windows refuses ("not owner"). Wiping the
    # build first (links via File.rm, which handles them where rm_rf chokes on Windows)
    # makes the escript pass a fresh compile with nothing to remove.
    wipe_build!(package_root)
    run!("mix", ["escript.build"], package_root, environment)

    escript_path = Path.join(package_root, "bounded_authority_conformance")

    corpora = [
      {"v1/corpus", nil, nil, nil},
      {"selector-nesting", nil, nil, nil},
      {"string-or-uri", nil, nil, nil},
      {"authenticated-operations", "bap-authenticated-operations/1", 15, 0},
      {"attestation-profiles/content-assertion-es256/v1", "bap-content-assertion-es256/1", 223,
       0},
      {"attestation-profiles/role-attestation-es256/v1", "bap-role-attestation-es256/1", 256, 0},
      {"attestation-profiles/holder-custody-attestation/v1", "bap-holder-custody-attestation/1",
       76, 0},
      {"content-profiles/action-approval/v1", "bap-action-approval/1", 202, 129}
    ]

    for {relative, profile, total, sdk_owned} <- corpora do
      packaged_corpus = Path.join([package_root, "priv/conformance", relative])

      # Run through the escript command so the check also works on Windows.
      {output, status} =
        System.cmd("escript", [escript_path, "--corpus", packaged_corpus], stderr_to_stdout: true)

      unless status == 0, do: fail!("packaged escript failed for #{relative}:\n#{output}")

      report = :json.decode(output)

      unless report["agreement"] and
               (is_nil(profile) or
                  (report["profile"] == profile and report["total"] == total and
                     report["sdk_owned"] == sdk_owned)),
             do: fail!("packaged escript did not certify #{relative}:\n#{output}")

      IO.puts("packaged escript certified #{relative}")
    end
  end

  defp check_decoder_contract_calls!(consumer_source) do
    expected_calls = [
      {[:BoundedAuthorityProtocol, :V1, :Base64Url], :decode, 2},
      {[:BoundedAuthorityProtocol, :V1, :Json], :decode, 2}
    ]

    target_modules = expected_calls |> Enum.map(&elem(&1, 0)) |> MapSet.new()
    quoted = Code.string_to_quoted!(consumer_source)

    {_quoted, actual_calls} =
      Macro.prewalk(quoted, %{}, fn
        {{:., _dot_meta, [{:__aliases__, _alias_meta, module}, function]}, _call_meta, arguments} =
            node,
        counts ->
          key = {module, function, length(arguments)}

          if function == :decode and MapSet.member?(target_modules, module) do
            {node, Map.update(counts, key, 1, &(&1 + 1))}
          else
            {node, counts}
          end

        node, counts ->
          {node, counts}
      end)

    expected_counts = %{
      {[:BoundedAuthorityProtocol, :V1, :Base64Url], :decode, 2} => 2,
      {[:BoundedAuthorityProtocol, :V1, :Json], :decode, 2} => 3
    }

    unless actual_calls == expected_counts do
      fail!(
        "packed consumer decoder calls must be #{inspect(expected_counts)}, " <>
          "got #{inspect(actual_calls)}"
      )
    end
  end

  defp assert_regular_nonempty!(path) do
    unless File.regular?(path) and File.stat!(path).size > 0 do
      fail!("package archive is missing or empty")
    end
  end

  defp run!(command, arguments, directory, environment) do
    source_root = Path.expand("..", __DIR__)

    build_path =
      if directory == source_root,
        do: BoundedAuthorityProtocol.BuildPath.resolve(directory),
        else: BoundedAuthorityProtocol.BuildPath.isolated(directory, "prod")

    options = [
      cd: directory,
      env: [{"MIX_BUILD_PATH", build_path} | environment],
      into: IO.stream(:stdio, :line),
      stderr_to_stdout: true
    ]

    case System.cmd(command, arguments, options) do
      {_output, 0} -> :ok
      {_output, status} -> fail!("#{command} exited with status #{status}")
    end
  end

  defp package_wildcard(root) do
    # Recursive walk, not the glob engine: erlang's wildcard matched NOTHING under the
    # Windows runner's short-name TEMP root (both separator forms), while plain File
    # operations worked everywhere. Hidden files are enumerated (the match_dot case).
    ls_r(root) |> Enum.filter(&File.regular?/1)
  end

  defp ls_r(path) do
    path
    |> File.ls!()
    |> Enum.flat_map(fn name ->
      full = Path.join(path, name)
      if File.dir?(full), do: ls_r(full), else: [full]
    end)
  end

  # The package version derived from mix.exs (works under `elixir script` invocation where
  # Mix.Project is not alive), the same derivation the supply-chain workflow uses.
  defp mix_exs_version do
    root = Path.expand("..", __DIR__)

    case File.read(Path.join(root, "mix.exs")) do
      {:ok, source} ->
        case Regex.run(~r/@version\s+"([^"]+)"/, source) do
          [_, version] -> version
          _ -> raise "cannot derive the package version from mix.exs"
        end

      _ ->
        raise "cannot read mix.exs to derive the package version"
    end
  end

  defp fail!(message), do: raise("package check failed: #{message}")
end

BoundedAuthorityProtocol.PackageCheck.run!(System.argv())
