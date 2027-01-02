Code.require_file("build_path.exs", __DIR__)

defmodule BoundedAuthorityProtocol.ArchitectureGate do
  @moduledoc false

  # Which development tools may appear, and only in dev/test. Version requirements live in
  # mix.exs alone; Dependabot proposes updates and CI decides.
  @approved_dependencies %{
    credo: [:dev, :test],
    dialyxir: [:dev, :test],
    ex_doc: [:dev, :test],
    jsonschex: [:dev, :test],
    mix_audit: [:dev, :test],
    sbom: [:dev, :test],
    stream_data: [:dev, :test]
  }

  @compiled_dynamic_allowances %{
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.Uri.beam" => %{
      {:normalize, 2} => %{variable_call: 7},
      {:split_http, 1} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.UriPath.beam" => %{
      {:normalize, 1} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.V1.AnchorFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportInput.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportCodec.beam" => %{
      {:parse_archive, 2} => %{variable_call: 10},
      {:parse_expected_transitions, 5} => %{variable_call: 2},
      {:parse_header, 2} => %{variable_call: 18},
      {:read_frame, 2} => %{variable_call: 3},
      {:read_transition_frames, 5} => %{variable_call: 2},
      {:validate_expected_anchored_export, 2} => %{variable_call: 3},
      {:validate_expected_export, 2} => %{variable_call: 18},
      {:validate_expected_key_path, 6} => %{variable_call: 3},
      {:validate_key_chain, 5} => %{variable_call: 4},
      {:verify_transitions, 7} => %{variable_call: 2},
      {:count_offline, 3} => %{variable_call: 3},
      {:encode, 3} => %{variable_call: 14},
      {:verify, 4} => %{variable_call: 20}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ArchivedObject.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Bounds.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchor.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchorCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 5},
      {:validate_anchor, 2} => %{variable_call: 3},
      {:verify, 3} => %{variable_call: 16}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ChainFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ChainInput.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ConsumptionEntry.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ConsumptionChain.beam" => %{
      {:check, 3} => %{variable_call: 5},
      {:check_rows, 7} => %{variable_call: 4},
      {:encode, 3} => %{variable_call: 4},
      {:parse_row, 3} => %{variable_call: 10}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ContextValidation.beam" => %{
      {:expected_transition, 2} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.V1.EncodedAnchoredExport.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.EncodedConsumptionEntry.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchor.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchoredExport.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedChain.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedExport.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedKeyTransition.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.HistoricalKeyChain.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.HistoricalPublicKey.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Json.Container.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Json.JsonValue.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Json.Root.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.KeyLocator.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.KeyTransition.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 6},
      {:validate_transition_input, 2} => %{variable_call: 5},
      {:verify, 4} => %{variable_call: 21}
    },
    "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Violation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.beam" => %{
      {:untrusted_key_locator, 2} => %{variable_call: 8}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Base64Url.beam" => %{
      {:decode, 2} => %{variable_call: 7}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Json.beam" => %{
      {:decode, 2} => %{variable_call: 2},
      {:parse_unsigned_number, 1} => %{variable_call: 3}
    },
    "Elixir.BoundedAuthorityProtocol.V1.Runtime.beam" => %{
      {:decode_audiences, 2} => %{variable_call: 2},
      {:decode_grant_fields, 3} => %{variable_call: 4},
      {:decode_proof_fields, 4} => %{variable_call: 26},
      {:encode_operation, 2} => %{variable_call: 3},
      {:encode_operations, 2} => %{variable_call: 3},
      {:encode_selector, 2} => %{variable_call: 7},
      {:fixed, 1} => %{variable_call: 1},
      {:grant_json, 2} => %{variable_call: 8},
      {:map_ok, 3} => %{variable_call: 1},
      {:operation, 2} => %{variable_call: 6},
      {:operations, 2} => %{variable_call: 2},
      {:proof_json, 3} => %{variable_call: 13},
      {:selector, 2} => %{variable_call: 9},
      {:verify_grant_parsed, 4} => %{variable_call: 8},
      {:approval_grant_signing_input, 3} => %{variable_call: 3},
      {:decode_grant_payload, 3} => %{variable_call: 19},
      {:validate_expected_holder, 3} => %{variable_call: 7},
      {:validate_expected_invocation, 2} => %{variable_call: 2},
      {:verify_holder, 2} => %{variable_call: 3},
      {:verify_proof_target, 5} => %{variable_call: 5}
    },
    # The v2 contract-major mirrors: counts computed from the compiled beams and pinned exactly.
    "Elixir.BoundedAuthorityProtocol.V2.Runtime.beam" => %{
      {:decode_audiences, 2} => %{variable_call: 2},
      {:decode_grant_fields, 3} => %{variable_call: 4},
      {:encode_operation, 2} => %{variable_call: 3},
      {:encode_operations, 2} => %{variable_call: 3},
      {:encode_selector, 2} => %{variable_call: 15},
      {:fixed, 1} => %{variable_call: 1},
      {:grant_json, 2} => %{variable_call: 8},
      {:map_ok, 3} => %{variable_call: 1},
      {:operation, 2} => %{variable_call: 6},
      {:operations, 2} => %{variable_call: 2},
      {:selector, 2} => %{variable_call: 17},
      {:verify_grant_parsed, 4} => %{variable_call: 8},
      {:assemble_permission_answer_compact, 3} => %{variable_call: 4},
      {:permission_answer_proof_signing_input, 2} => %{variable_call: 4},
      {:check_permission_answer_envelope, 2} => %{variable_call: 6},
      {:assemble_detached_artifact_compact, 3} => %{variable_call: 4},
      {:approval_grant_signing_input, 3} => %{variable_call: 3},
      {:decode_grant_payload, 3} => %{variable_call: 19},
      {:decode_proof_fields, 4} => %{variable_call: 22},
      {:decode_proof_target, 3} => %{variable_call: 15},
      {:grant_profile_fields, 4} => %{variable_call: 6},
      {:proof_json, 3} => %{variable_call: 11},
      {:proof_target_json, 3} => %{variable_call: 3},
      {:recovery_fingerprint_for_facts, 3} => %{variable_call: 6},
      {:ingestion_reference_digest, 3} => %{variable_call: 4},
      {:validate_expected_holder, 3} => %{variable_call: 5},
      {:validate_expected_invocation, 2} => %{variable_call: 2},
      {:validate_expected_target, 3} => %{variable_call: 3},
      {:validate_produced_segments, 4} => %{variable_call: 4},
      {:verify_holder_for, 3} => %{variable_call: 5},
      {:verify_proof_target, 6} => %{variable_call: 4},
      {:verify_proof_time, 2} => %{variable_call: 3},
      {:verify_request_digest, 3} => %{variable_call: 3}
    },
    "Elixir.BoundedAuthorityProtocol.V2.Selector.beam" => %{
      {:classify, 3} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.V2.RequestDigest.beam" => %{
      {:canonical_bytes, 3} => %{variable_call: 3},
      {:typed_projection, 2} => %{variable_call: 3}
    },
    "Elixir.BoundedAuthorityProtocol.V2.ConsumptionChain.beam" => %{
      {:check, 2} => %{variable_call: 5},
      {:check_rows, 5} => %{variable_call: 4},
      {:encode, 2} => %{variable_call: 4},
      {:parse_row, 2} => %{variable_call: 10}
    },
    "Elixir.BoundedAuthorityProtocol.V2.BoundaryAnchorCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 5},
      {:validate_anchor, 2} => %{variable_call: 3},
      {:verify, 3} => %{variable_call: 16}
    },
    "Elixir.BoundedAuthorityProtocol.V2.KeyTransitionCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 6},
      {:validate_transition_input, 2} => %{variable_call: 5},
      {:verify, 4} => %{variable_call: 21}
    },
    "Elixir.BoundedAuthorityProtocol.V2.AnchoredExportCodec.beam" => %{
      {:encode, 2} => %{variable_call: 14},
      {:parse_archive, 2} => %{variable_call: 10},
      {:parse_expected_transitions, 5} => %{variable_call: 2},
      {:parse_header, 2} => %{variable_call: 18},
      {:read_frame, 2} => %{variable_call: 3},
      {:read_transition_frames, 5} => %{variable_call: 2},
      {:validate_expected_anchored_export, 2} => %{variable_call: 3},
      {:validate_expected_export, 2} => %{variable_call: 18},
      {:validate_expected_key_path, 6} => %{variable_call: 3},
      {:validate_key_chain, 5} => %{variable_call: 4},
      {:verify, 3} => %{variable_call: 20},
      {:verify_transitions, 7} => %{variable_call: 2}
    },
    # The v3 mirrors: counts computed from the compiled beams and pinned exactly
    # (harvested from the gate's own observed-value output at authoring).
    "Elixir.BoundedAuthorityProtocol.V3.Runtime.beam" => %{
      {:decode_audiences, 2} => %{variable_call: 2},
      {:decode_grant_fields, 3} => %{variable_call: 4},
      {:decode_proof_fields, 3} => %{variable_call: 25},
      {:encode_operation, 2} => %{variable_call: 3},
      {:encode_operations, 2} => %{variable_call: 3},
      {:encode_selector, 2} => %{variable_call: 15},
      {:fixed, 1} => %{variable_call: 1},
      {:grant_json, 2} => %{variable_call: 8},
      {:map_ok, 3} => %{variable_call: 1},
      {:operation, 2} => %{variable_call: 6},
      {:operations, 2} => %{variable_call: 2},
      {:proof_json, 2} => %{variable_call: 13},
      {:selector, 2} => %{variable_call: 17},
      {:verify_grant_parsed, 4} => %{variable_call: 8},
      {:approval_grant_signing_input, 3} => %{variable_call: 3},
      {:decode_grant_payload, 3} => %{variable_call: 19},
      {:validate_expected_holder, 2} => %{variable_call: 7},
      {:validate_expected_invocation, 2} => %{variable_call: 2},
      {:verify_holder, 2} => %{variable_call: 3},
      {:verify_proof_target, 5} => %{variable_call: 5}
    },
    "Elixir.BoundedAuthorityProtocol.V3.Selector.beam" => %{
      {:classify, 3} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.V3.RequestDigest.beam" => %{
      {:digest, 3} => %{variable_call: 4},
      {:digest_raw, 3} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.V3.ConsumptionChain.beam" => %{
      {:check, 2} => %{variable_call: 5},
      {:check_rows, 5} => %{variable_call: 4},
      {:encode, 2} => %{variable_call: 4},
      {:parse_row, 2} => %{variable_call: 10}
    },
    "Elixir.BoundedAuthorityProtocol.V3.BoundaryAnchorCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 5},
      {:validate_anchor, 2} => %{variable_call: 3},
      {:verify, 3} => %{variable_call: 16}
    },
    "Elixir.BoundedAuthorityProtocol.V3.KeyTransitionCodec.beam" => %{
      {:parse, 2} => %{variable_call: 27},
      {:signing_input, 2} => %{variable_call: 6},
      {:validate_transition_input, 2} => %{variable_call: 5},
      {:verify, 4} => %{variable_call: 21}
    },
    "Elixir.BoundedAuthorityProtocol.V3.AnchoredExportCodec.beam" => %{
      {:encode, 2} => %{variable_call: 14},
      {:parse_archive, 2} => %{variable_call: 10},
      {:parse_expected_transitions, 5} => %{variable_call: 2},
      {:parse_header, 2} => %{variable_call: 18},
      {:read_frame, 2} => %{variable_call: 3},
      {:read_transition_frames, 5} => %{variable_call: 2},
      {:validate_expected_anchored_export, 2} => %{variable_call: 3},
      {:validate_expected_export, 2} => %{variable_call: 18},
      {:validate_expected_key_path, 6} => %{variable_call: 3},
      {:validate_key_chain, 5} => %{variable_call: 4},
      {:verify, 3} => %{variable_call: 20},
      {:verify_transitions, 7} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.Runner.beam" => %{
      {:computed_case, 4} => %{variable_call: 2},
      {:assertion_round_trips?, 3} => %{variable_call: 5},
      {:build_loopback_request, 1} => %{variable_call: 13},
      {:content_expected, 3} => %{variable_call: 4},
      {:reduce_build, 2} => %{variable_call: 1},
      {:sibling_agrees?, 4} => %{variable_call: 21},
      {:successor_side, 2} => %{variable_call: 3},
      {:strict_agrees?, 1} => %{variable_call: 6}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.ProfileRunner.beam" => %{
      {:execute, 4} => %{variable_call: 5},
      {:execute_es_role, 2} => %{variable_call: 8},
      {:es_role_signing_input, 3} => %{variable_call: 2},
      {:known_answer?, 2} => %{variable_call: 3},
      {:entry_cases, 3} => %{variable_call: 2},
      {:load, 2} => %{variable_call: 7}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.Cli.beam" => %{
      {:verify, 2} => %{variable_call: 5}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.Corpus.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1},
      {:observed_counts, 1} => %{enum_reduce: 1},
      {:verify_raw_bindings, 2} => %{enum_reduce: 1},
      {:check_one_tamper, 2} => %{variable_call: 2},
      {:check_raw_binding, 3} => %{variable_call: 2},
      {:declared_paths, 1} => %{variable_call: 3},
      {:decode_case_file, 2} => %{variable_call: 4},
      {:decode_case_list, 2} => %{variable_call: 3},
      {:decode_plain, 2} => %{variable_call: 2},
      {:indexed_target_bytes, 2} => %{variable_call: 2},
      {:load_json_file, 3} => %{variable_call: 2},
      {:load_additive_case_file, 3} => %{variable_call: 7},
      {:load_content_assertion, 1} => %{variable_call: 10},
      {:load_local_loopback_http, 1} => %{variable_call: 6},
      {:load_profile, 1} => %{variable_call: 5},
      {:load_role_attestation, 1} => %{variable_call: 3},
      {:load_sibling, 2} => %{variable_call: 10},
      {:sibling_corpus, 6} => %{enum_reduce: 1},
      {:tamper_verbatim_matches?, 5} => %{variable_call: 2},
      {:verify_hashes, 2} => %{variable_call: 2},
      {:verify_additive_counts, 3} => %{enum_reduce: 2},
      {:verify_additive_sidecars, 3} => %{variable_call: 8}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Succession.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.DecodedContentAssertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertionFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.DecodedContentAssertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion.beam" =>
      %{
        {:__struct__, 1} => %{enum_reduce: 1}
      },
    "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.Record.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.VerifiedApprovalFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Codec.beam" => %{
      {:canonical_object, 3} => %{variable_call: 4},
      {:facts_successor, 3} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.beam" => %{},
    "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.RecordCodec.beam" => %{
      {:parse, 3} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.AttestationFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.DecodedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.ExpectedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.HolderCustodyAttestation.beam" =>
      %{
        {:__struct__, 1} => %{enum_reduce: 1}
      },
    "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec.beam" => %{
      {:assemble, 3} => %{variable_call: 3},
      {:decode, 2} => %{variable_call: 2},
      {:parse, 2} => %{variable_call: 32},
      {:signing_input, 2} => %{variable_call: 8},
      {:verify, 2} => %{variable_call: 16}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.ExpectedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.RoleAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.AttestationFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.DecodedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.RoleAttestation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.Codec.beam" => %{
      {:assemble, 4} => %{variable_call: 9},
      {:decode, 3} => %{variable_call: 2},
      {:parse, 3} => %{variable_call: 32},
      # Each producer validation step calls the compiler's shared `with` failure continuation.
      {:signing_input, 3} => %{variable_call: 8},
      {:validate_historical_key, 3} => %{variable_call: 2},
      {:verify, 3} => %{variable_call: 16}
    },
    "Elixir.BoundedAuthorityProtocol.ApprovalDocument.beam" => %{
      {:cap, 2} => %{variable_call: 9},
      {:cap_path, 3} => %{enum_reduce: 1},
      {:challenge, 2} => %{variable_call: 8},
      {:context, 2} => %{variable_call: 3},
      {:encode_answer, 2} => %{variable_call: 5},
      {:encode_document, 4} => %{variable_call: 7},
      {:parse_answer, 2} => %{variable_call: 8},
      {:parse_form, 4} => %{variable_call: 2},
      {:validated_document, 3} => %{variable_call: 11},
      {:verified_answer, 4} => %{variable_call: 7},
      {:verify_answer, 3} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.beam" => %{
      {:grant_signing_input, 4} => %{variable_call: 3},
      {:verify_answer, 3} => %{variable_call: 3}
    },
    "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Codec.beam" => %{
      {:canonical_object, 2} => %{variable_call: 2},
      {:decode_bytes, 3} => %{variable_call: 2},
      {:decode_digest, 1} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Grants.beam" => %{
      {:complete_coverage?, 2} => %{enum_reduce: 1},
      {:decode, 2} => %{variable_call: 2},
      {:decode_tagged, 2} => %{variable_call: 6},
      {:invocation, 4} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.ApprovalDocument.WebAuthn.beam" => %{
      {:client_data, 4} => %{variable_call: 4},
      {:verify, 5} => %{variable_call: 8},
      {:verify_signature, 3} => %{variable_call: 2}
    },
    "Elixir.BoundedAuthorityProtocol.EffectStatement.beam" => %{
      {:encode, 2} => %{variable_call: 4},
      {:parse, 2} => %{variable_call: 9},
      {:request, 1} => %{variable_call: 2},
      {:target, 2} => %{variable_call: 2},
      {:verify_document, 5} => %{variable_call: 12}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.beam" => %{
      {:attenuates_operations?, 3} => %{variable_call: 2},
      {:check_chain, 2} => %{variable_call: 22},
      {:check_envelope, 4} => %{variable_call: 4},
      {:decode_grant, 2} => %{variable_call: 24},
      {:freshness, 3} => %{enum_reduce: 1},
      {:grant_signing_input, 2} => %{variable_call: 18},
      {:links, 8} => %{variable_call: 11},
      {:parse_withdrawal, 3} => %{variable_call: 3},
      {:withdrawal_content, 3} => %{variable_call: 5}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.Grant.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.DecodedGrant.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.Chain.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.Expected.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.ExpectedLeaf.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.ChainFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Delegation.EnvelopeFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Link.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam" =>
      %{
        {:__struct__, 1} => %{enum_reduce: 1},
        {:check, 3} => %{variable_call: 7},
        {:decode, 2} => %{variable_call: 5},
        {:encode, 2} => %{variable_call: 5}
      },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.beam" => %{
      {:headroom, 3} => %{variable_call: 7},
      {:parse, 2} => %{variable_call: 30},
      {:signature, 3} => %{variable_call: 3},
      {:signing_input, 2} => %{variable_call: 10},
      {:verify, 3} => %{variable_call: 7},
      {:verify_link, 2} => %{variable_call: 16},
      {:verify_parsed, 6} => %{variable_call: 10}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Assertion.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Expected.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Decoded.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Facts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.beam" => %{
      {:decode_limits, 4} => %{variable_call: 6},
      {:encode_limits, 4} => %{variable_call: 2},
      {:grant_signing_input, 2} => %{variable_call: 11}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.Grant.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.Limits.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.Facts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.OfflineGrant.DecodedGrant.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.SessionBounds.beam" => %{
      {:computed, 1} => %{enum_reduce: 2},
      {:case_rows, 1} => %{variable_call: 2},
      {:load, 1} => %{variable_call: 12, enum_reduce: 1},
      {:producer_agrees?, 3} => %{variable_call: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatement.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.Codec.beam" => %{
      {:bounded, 2} => %{variable_call: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedSession.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.SandboxBounds.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionContext.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionIntent.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionProof.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SessionBounds.beam" => %{
      {:check_session_proof, 2} => %{variable_call: 5},
      {:session_proof_signing_input, 2} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding.beam" =>
      %{{:digest, 2} => %{variable_call: 4}, {:projection, 3} => %{variable_call: 2}},
    "Elixir.BoundedAuthorityProtocol.Conformance.PermissionAnswer.beam" => %{
      {:computed, 1} => %{enum_reduce: 2},
      {:case_file, 2} => %{variable_call: 2},
      {:load, 1} => %{variable_call: 10, enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.HostProjection.beam" => %{
      {:ciphertext_digest, 2} => %{variable_call: 3},
      {:project, 3} => %{variable_call: 6},
      {:project_member_type, 4} => %{variable_call: 2},
      {:validate, 2} => %{variable_call: 7},
      {:validate_member_type, 4} => %{variable_call: 5}
    },
    "Elixir.BoundedAuthorityProtocol.HostProjection.Declaration.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.HolderAdmission.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedHolder.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.V1.ExpectedInvocation.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.QueryProjection.beam" => %{
      {:artifact, 2} => %{variable_call: 3},
      {:decode, 2} => %{variable_call: 8},
      {:filter, 3} => %{variable_call: 7},
      {:map_ok, 2} => %{variable_call: 1},
      {:project, 2} => %{variable_call: 7},
      {:query, 3} => %{variable_call: 11},
      {:render, 2} => %{variable_call: 3},
      {:sorting, 2} => %{variable_call: 3},
      {:source_members, 4} => %{variable_call: 3}
    },
    "Elixir.BoundedAuthorityProtocol.QueryProjection.NormalizedQuery.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.beam" => %{
      {:carriage, 3} => %{variable_call: 11},
      {:fixed, 1} => %{variable_call: 1},
      {:parameters, 1} => %{variable_call: 6},
      {:prepare, 3} => %{variable_call: 11}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.V1.Jcs.beam" => %{
      {:encode_value, 5} => %{enum_reduce: 2},
      {:validate_member_keys!, 2} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing.beam" => %{
      {:frame_parts, 2} => %{variable_call: 2},
      {:framed_size, 2} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact.beam" =>
      %{{:__struct__, 1} => %{enum_reduce: 1}},
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest.beam" => %{
      {:digest, 2} => %{variable_call: 4}
    },
    "Elixir.BoundedAuthorityProtocol.Conformance.DetachedArtifact.beam" => %{
      {:computed, 1} => %{enum_reduce: 2},
      {:computed_case, 3} => %{variable_call: 3},
      {:case_agrees?, 3} => %{variable_call: 2},
      {:expected, 3} => %{variable_call: 2},
      {:fingerprint, 1} => %{variable_call: 2},
      {:load, 1} => %{variable_call: 10, enum_reduce: 1},
      {:load_cases, 1} => %{variable_call: 3},
      {:proof_key, 1} => %{variable_call: 4},
      {:valid_control_agrees?, 7} => %{variable_call: 5}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.Codec.beam" => %{
      {:assemble, 3} => %{variable_call: 4},
      {:attestation_digest, 2} => %{variable_call: 2},
      {:canonical_object, 3} => %{variable_call: 4},
      {:decode, 2} => %{variable_call: 2},
      {:parse, 2} => %{variable_call: 13},
      {:signing_input, 2} => %{variable_call: 9},
      {:verify, 2} => %{variable_call: 12},
      {:verify_successor, 3} => %{variable_call: 6}
    },
    "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse.beam" => %{
      {:__struct__, 1} => %{enum_reduce: 1}
    },
    "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.Codec.beam" => %{
      {:assemble, 3} => %{variable_call: 4},
      {:body_digest, 2} => %{variable_call: 2},
      {:canonical_object, 3} => %{variable_call: 4},
      {:decode, 2} => %{variable_call: 2},
      {:parse, 2} => %{variable_call: 13},
      {:response_digest, 2} => %{variable_call: 2},
      {:signing_input, 2} => %{variable_call: 10},
      {:verify, 2} => %{variable_call: 10}
    }
  }

  @bap04_struct_beams ~w(
    Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts.beam
    Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation.beam
    Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.ExpectedAttestation.beam
    Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.RoleAttestation.beam
    Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession.beam
    Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Succession.beam
    Elixir.BoundedAuthorityProtocol.V1.AnchorFacts.beam
    Elixir.BoundedAuthorityProtocol.V1.AnchoredExportFacts.beam
    Elixir.BoundedAuthorityProtocol.V1.AnchoredExportInput.beam
    Elixir.BoundedAuthorityProtocol.V1.ArchivedObject.beam
    Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchor.beam
    Elixir.BoundedAuthorityProtocol.V1.ChainFacts.beam
    Elixir.BoundedAuthorityProtocol.V1.ChainInput.beam
    Elixir.BoundedAuthorityProtocol.V1.ConsumptionEntry.beam
    Elixir.BoundedAuthorityProtocol.V1.EncodedAnchoredExport.beam
    Elixir.BoundedAuthorityProtocol.V1.EncodedConsumptionEntry.beam
    Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchor.beam
    Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchoredExport.beam
    Elixir.BoundedAuthorityProtocol.V1.ExpectedChain.beam
    Elixir.BoundedAuthorityProtocol.V1.ExpectedExport.beam
    Elixir.BoundedAuthorityProtocol.V1.ExpectedKeyTransition.beam
    Elixir.BoundedAuthorityProtocol.V1.HistoricalKeyChain.beam
    Elixir.BoundedAuthorityProtocol.V1.HistoricalPublicKey.beam
    Elixir.BoundedAuthorityProtocol.V1.KeyTransition.beam
    Elixir.BoundedAuthorityProtocol.V1.KeyTransitionFacts.beam
    Elixir.BoundedAuthorityProtocol.Delegation.Grant.beam
    Elixir.BoundedAuthorityProtocol.Delegation.DecodedGrant.beam
    Elixir.BoundedAuthorityProtocol.Delegation.Chain.beam
    Elixir.BoundedAuthorityProtocol.Delegation.Expected.beam
    Elixir.BoundedAuthorityProtocol.Delegation.ExpectedLeaf.beam
    Elixir.BoundedAuthorityProtocol.Delegation.ChainFacts.beam
    Elixir.BoundedAuthorityProtocol.Delegation.EnvelopeFacts.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.Link.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink.beam
    Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.Assertion.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.Expected.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.Decoded.beam
    Elixir.BoundedAuthorityProtocol.BudgetAssertion.Facts.beam
    Elixir.BoundedAuthorityProtocol.OfflineGrant.Grant.beam
    Elixir.BoundedAuthorityProtocol.OfflineGrant.Limits.beam
    Elixir.BoundedAuthorityProtocol.OfflineGrant.Facts.beam
    Elixir.BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts.beam
    Elixir.BoundedAuthorityProtocol.OfflineGrant.DecodedGrant.beam
  )
  @struct_exports [
    __info__: 1,
    __struct__: 0,
    __struct__: 1,
    module_info: 0,
    module_info: 1
  ]

  @compiled_export_allowances Map.merge(
                                %{
                                  # The public strict-Ed25519 module (rule S1): the single
                                  # owner of the Ed25519 point and scalar rules.
                                  "Elixir.BoundedAuthorityProtocol.Ed25519.beam" => [
                                    __info__: 1,
                                    acceptable_public_key?: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    signature_gate?: 1,
                                    strict_gate?: 2,
                                    torsion_free?: 1,
                                    verify_strict: 3
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.beam" => [
                                    __info__: 1,
                                    assertion_signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    decode_assertion: 2,
                                    verify_assertion: 2,
                                    content_digest: 2,
                                    assertion_digest: 2,
                                    verify_successor: 4,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.beam" =>
                                    [
                                      __info__: 1,
                                      assertion_signing_input: 2,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      decode_assertion: 2,
                                      verify_assertion: 2,
                                      content_digest: 2,
                                      assertion_digest: 2,
                                      verify_successor: 4,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.beam" => [
                                    __info__: 1,
                                    decode_record: 1,
                                    decode_record: 2,
                                    decode_record: 3,
                                    encode_record: 1,
                                    encode_record: 2,
                                    encode_record: 3,
                                    encode_record: 4,
                                    module_info: 0,
                                    module_info: 1,
                                    profile_digest: 0,
                                    verify_eddsa: 3,
                                    verify_es256: 3
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.beam" =>
                                    [
                                      __info__: 1,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      attestation_signing_input: 2,
                                      decode_attestation: 2,
                                      module_info: 0,
                                      module_info: 1,
                                      verify_attestation: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.beam" =>
                                    [
                                      __info__: 1,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      attestation_signing_input: 2,
                                      decode_attestation: 2,
                                      module_info: 0,
                                      module_info: 1,
                                      verify_attestation: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.beam" => [
                                    __info__: 1,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    attestation_signing_input: 2,
                                    decode_attestation: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    verify_attestation: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.beam" =>
                                    [
                                      __info__: 1,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      check_envelope: 2,
                                      decode_proof: 2,
                                      module_info: 0,
                                      module_info: 1,
                                      normalize_uri: 2,
                                      proof_signing_input: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.Uri.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      normalize: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.UriPath.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    normalize: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V2.beam" => [
                                    __info__: 1,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    decode_grant: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    request_digest: 3,
                                    untrusted_key_locator: 1,
                                    untrusted_key_locator: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V2.Runtime.beam" => [
                                    __info__: 1,
                                    assemble_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    decode_grant: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    approval_grant_payload: 2,
                                    approval_grant_signing_input: 3,
                                    decode_offline_grant: 2,
                                    verify_offline_grant: 3,
                                    check_offline_envelope: 2,
                                    assemble_permission_answer_compact: 3,
                                    check_permission_answer_envelope: 2,
                                    decode_permission_answer_proof: 2,
                                    permission_answer_proof_signing_input: 2,
                                    assemble_detached_artifact_compact: 3,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2,
                                    check_detached_artifact_request: 2,
                                    classify_detached_artifact_request: 2,
                                    verify_detached_artifact_holder: 2,
                                    check_detached_artifact_envelope: 2,
                                    check_detached_artifact_envelope: 3,
                                    check_delegated_envelope: 2,
                                    decode_detached_artifact_proof: 2,
                                    detached_artifact_proof_signing_input: 2,
                                    recovery_fingerprint: 2,
                                    recovery_fingerprint_for_facts: 3,
                                    ingestion_reference_digest: 3
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V3.Runtime.beam" => [
                                    __info__: 1,
                                    assemble_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    decode_grant: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    approval_grant_payload: 2,
                                    approval_grant_signing_input: 3,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V3.beam" => [
                                    __info__: 1,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    decode_grant: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    request_digest: 3,
                                    untrusted_key_locator: 1,
                                    untrusted_key_locator: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.beam" => [
                                    __info__: 1,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    decode_grant: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    request_digest: 3,
                                    untrusted_key_locator: 1,
                                    untrusted_key_locator: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    encode_offline_consumption_entry: 2,
                                    check_offline_chain: 2,
                                    encode_offline_anchored_export: 2,
                                    verify_offline_anchored_export: 3,
                                    count_offline_entries: 3,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportCodec.beam" =>
                                    [
                                      __info__: 1,
                                      encode: 2,
                                      module_info: 0,
                                      module_info: 1,
                                      verify: 3,
                                      encode: 3,
                                      verify: 4,
                                      count_offline: 3
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchorCodec.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      parse: 2,
                                      signing_input: 2,
                                      verify: 3
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.V1.ConsumptionChain.beam" => [
                                    __info__: 1,
                                    check: 2,
                                    encode: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    parse_row: 2,
                                    encode: 3,
                                    check: 3,
                                    parse_row: 3
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.ContextValidation.beam" => [
                                    __info__: 1,
                                    distinct_fingerprints: 3,
                                    expected_anchor: 2,
                                    expected_chain: 2,
                                    expected_transition: 2,
                                    historical_key: 2,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.FixedBytes.beam" => [
                                    __info__: 1,
                                    equal?: 2,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionCodec.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      parse: 2,
                                      signing_input: 2,
                                      verify: 4
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.V1.StringOrUri.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    valid?: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.V1.Runtime.beam" => [
                                    __info__: 1,
                                    assemble_compact: 3,
                                    assemble_local_loopback_compact: 3,
                                    boundary_anchor_signing_input: 2,
                                    check_chain: 2,
                                    check_envelope: 2,
                                    check_local_loopback_envelope: 2,
                                    decode_grant: 2,
                                    decode_local_loopback_proof: 2,
                                    decode_proof: 2,
                                    encode_anchored_export: 2,
                                    encode_consumption_entry: 2,
                                    grant_signing_input: 2,
                                    key_transition_signing_input: 2,
                                    local_loopback_proof_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    proof_signing_input: 2,
                                    verify_anchored_export: 3,
                                    verify_grant: 3,
                                    verify_historical_anchor: 3,
                                    verify_key_transition: 4,
                                    approval_grant_payload: 2,
                                    approval_grant_signing_input: 3,
                                    check_request: 2,
                                    classify_request: 2,
                                    verify_holder: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.Delegation.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    grant_signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    decode_grant: 2,
                                    withdrawal_content: 3,
                                    check_chain: 2,
                                    check_envelope: 4
                                  ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.Grant.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.DecodedGrant.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.Chain.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.Expected.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.ExpectedLeaf.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.ChainFacts.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.Delegation.EnvelopeFacts.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.Link.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      encode: 2,
                                      decode: 2,
                                      check: 3
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      __impl__: 1,
                                      inspect: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.BudgetAssertion.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    decode: 2,
                                    verify: 3,
                                    headroom: 3,
                                    verify_link: 2
                                  ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.Assertion.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.Expected.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.Decoded.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.BudgetAssertion.Facts.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.OfflineGrant.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    grant_signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    untrusted_key_locator: 1,
                                    untrusted_key_locator: 2,
                                    decode_grant: 2,
                                    verify_grant: 3,
                                    check_envelope: 2,
                                    decode_limits: 4,
                                    encode_limits: 4
                                  ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.OfflineGrant.Grant.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.OfflineGrant.Limits.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.OfflineGrant.Facts.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.OfflineGrant.DecodedGrant.beam" =>
                                    [
                                      __info__: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      inspect: 2,
                                      __impl__: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.Conformance.SessionBounds.beam" =>
                                    [
                                      computed: 1,
                                      __info__: 1,
                                      load: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      run: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatement.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.Codec.beam" => [
                                    __info__: 1,
                                    assemble: 4,
                                    bounds_digest: 2,
                                    canonical_bounds: 2,
                                    check_bounds_statement: 2,
                                    check_enforcement_acknowledgment: 2,
                                    decode: 3,
                                    module_info: 0,
                                    module_info: 1,
                                    session_arguments: 2,
                                    shape?: 2,
                                    signing_input: 3,
                                    valid_nonce?: 2,
                                    within_bounds?: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedSession.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.SandboxBounds.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionContext.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionIntent.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionProof.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.SessionBounds.beam" => [
                                    __info__: 1,
                                    assemble_bounds_statement: 2,
                                    assemble_bounds_statement: 3,
                                    assemble_enforcement_acknowledgment: 2,
                                    assemble_enforcement_acknowledgment: 3,
                                    bounds_digest: 2,
                                    bounds_statement_signing_input: 2,
                                    canonical_bounds: 2,
                                    check_bounds_statement: 2,
                                    check_enforcement_acknowledgment: 2,
                                    check_session_proof: 2,
                                    decode_bounds_statement: 2,
                                    decode_enforcement_acknowledgment: 2,
                                    enforcement_acknowledgment_signing_input: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    session_arguments: 2,
                                    session_proof_signing_input: 2,
                                    within_bounds?: 2
                                  ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.BoundsStatement.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.ExpectedSession.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.SandboxBounds.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.SessionContext.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.SessionIntent.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.SessionBounds.SessionProof.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.beam" =>
                                    [
                                      __info__: 1,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      check_envelope: 2,
                                      decode_proof: 2,
                                      proof_signing_input: 2,
                                      request_digest: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding.beam" =>
                                    [
                                      __info__: 1,
                                      allowed_option?: 3,
                                      digest: 2,
                                      opaque_identifier?: 2,
                                      projection: 3,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.Conformance.PermissionAnswer.beam" =>
                                    [
                                      computed: 1,
                                      __info__: 1,
                                      load: 1,
                                      run: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Answer.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Cap.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Challenge.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Context.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Credential.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Document.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.GrantTerms.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.Document.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    decode: 2,
                                    decode_grant: 2,
                                    digest: 2,
                                    encode: 2,
                                    grant_signing_input: 4,
                                    verify_answer: 3,
                                    verify_effect_statement: 4
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.EffectStatement.Expected.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EffectStatement.Facts.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EffectStatement.Statement.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApprovalDocument.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    challenge: 2,
                                    decode: 2,
                                    decode_answer: 2,
                                    decode_grant: 2,
                                    digest: 2,
                                    document_digest: 1,
                                    encode: 2,
                                    encode_answer: 2,
                                    encode_document: 4,
                                    grant_payload: 2,
                                    grant_signing_input: 3,
                                    invocation_digest: 4,
                                    validated_document: 3,
                                    verified_answer: 4,
                                    verify_answer: 3
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.EffectStatement.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    decode: 2,
                                    encode: 2,
                                    grant_digest: 2,
                                    profile_digest: 0,
                                    verify: 4,
                                    verify_document: 5
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.ChainPin.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Inventory.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Part.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Record.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.EvidenceArchive.beam" => [
                                    __info__: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    decode_inventory: 2,
                                    encode_inventory: 2,
                                    encode_records: 3,
                                    lineage_subject: 3,
                                    measure_part: 2,
                                    profile_digest: 0,
                                    read_records: 4,
                                    verify_amendment: 4,
                                    verify_generation: 3,
                                    verify_next: 3,
                                    verify_parts: 2,
                                    verify_segment: 6,
                                    verify_witness: 4
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.HostProjection.Declaration.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.V1.ExpectedHolder.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.V1.ExpectedInvocation.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.HolderAdmission.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.V1.ExpectedInvocation.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.V1.ExpectedHolder.beam" =>
                                    [
                                      __info__: 1,
                                      __impl__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.HolderAdmission.beam" =>
                                    @struct_exports ++
                                      [
                                        audience: 1,
                                        context: 3,
                                        grant_id: 1,
                                        holder_public_key: 1,
                                        holder_thumbprint: 1,
                                        invocation_id: 1,
                                        issuer: 1,
                                        new: 7,
                                        operation: 1
                                      ],
                                  "Elixir.BoundedAuthorityProtocol.HostProjection.beam" => [
                                    __info__: 1,
                                    canonical_bytes: 2,
                                    ciphertext_digest: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    project: 3,
                                    validate_declaration: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.QueryProjection.beam" => [
                                    __info__: 1,
                                    artifact: 2,
                                    decode: 2,
                                    module_info: 0,
                                    module_info: 1,
                                    project: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.QueryProjection.NormalizedQuery.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.beam" =>
                                    [__info__: 1, module_info: 0, module_info: 1, prepare: 3],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.Schema.beam" =>
                                    [
                                      __info__: 1,
                                      metadata_key?: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      transit_key?: 1,
                                      valid?: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext.beam" =>
                                    @struct_exports,
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer.beam" =>
                                    @struct_exports,
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing.beam" =>
                                    [
                                      __info__: 1,
                                      artifact_prefix: 0,
                                      ingestion: 2,
                                      recovery: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.V2.RequestDigest.beam" => [
                                    __info__: 1,
                                    canonical_bytes: 3,
                                    digest: 3,
                                    digest_raw: 3,
                                    digest_raw_from_canonical: 1,
                                    module_info: 0,
                                    module_info: 1,
                                    typed_projection: 2
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof.beam" =>
                                    [
                                      __info__: 1,
                                      __struct__: 0,
                                      __struct__: 1,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.beam" =>
                                    [
                                      __info__: 1,
                                      artifact_digest: 2,
                                      artifact_digest_final: 1,
                                      artifact_digest_init: 1,
                                      artifact_digest_update: 2,
                                      assemble_compact: 2,
                                      assemble_compact: 3,
                                      check_envelope: 2,
                                      check_request: 2,
                                      classify_request: 2,
                                      verify_holder: 2,
                                      decode_proof: 2,
                                      module_info: 0,
                                      module_info: 1,
                                      proof_signing_input: 2,
                                      recovery_fingerprint: 2,
                                      recovery_fingerprint_for_facts: 3,
                                      ingestion_reference_digest: 3
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest.beam" =>
                                    [
                                      __info__: 1,
                                      digest: 2,
                                      final: 1,
                                      init: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      update: 2
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.Conformance.beam" => [
                                    __info__: 1,
                                    denied_public_key_fingerprint?: 1,
                                    denied_public_key_fingerprints: 0,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.Conformance.DetachedArtifact.beam" =>
                                    [
                                      computed: 1,
                                      __info__: 1,
                                      load: 1,
                                      module_info: 0,
                                      module_info: 1,
                                      run: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.Conformance.Corpus.beam" => [
                                    __info__: 1,
                                    __struct__: 0,
                                    __struct__: 1,
                                    load: 1,
                                    complete?: 2,
                                    declared_paths: 1,
                                    load_any: 1,
                                    load_content_assertion: 1,
                                    load_local_loopback_http: 1,
                                    load_role_attestation: 1,
                                    load_selector_float_zero: 1,
                                    load_selector_nesting: 1,
                                    only_declared: 2,
                                    load_permission_answer: 1,
                                    load_session_bounds: 1,
                                    load_detached_artifact: 1,
                                    load_producer_canonicality: 1,
                                    load_strict_ed25519: 1,
                                    load_string_or_uri: 1,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.Inspect.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof.beam" =>
                                    [
                                      __impl__: 1,
                                      __info__: 1,
                                      inspect: 2,
                                      module_info: 0,
                                      module_info: 1
                                    ],
                                  "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.beam" => [
                                    __info__: 1,
                                    attestation_signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    decode_attestation: 2,
                                    verify_attestation: 2,
                                    allotment_headroom: 2,
                                    grant_digest: 2,
                                    attestation_digest: 2,
                                    verify_successor: 3,
                                    equivocation?: 2,
                                    module_info: 0,
                                    module_info: 1
                                  ],
                                  "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.beam" => [
                                    __info__: 1,
                                    response_signing_input: 2,
                                    assemble_compact: 2,
                                    assemble_compact: 3,
                                    decode_response: 2,
                                    verify_response: 2,
                                    body_digest: 2,
                                    response_digest: 2,
                                    module_info: 0,
                                    module_info: 1
                                  ]
                                },
                                Map.new(@bap04_struct_beams, &{&1, @struct_exports})
                              )

  # The package 1.x stable surface: every documented module. A module joins it only by a minor
  # release; removing one, or changing a pinned struct's field set, is a package 2.0.0. The
  # stability page (documentation/topics/reference/api-stability.md) is tested against these lists.
  @stable_modules ~w(
    BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1
    BoundedAuthorityProtocol.Conformance.Cli
    BoundedAuthorityProtocol.ActionApproval.V1
    BoundedAuthorityProtocol.ActionApproval.V1.Record
    BoundedAuthorityProtocol.ActionApproval.V1.VerifiedApprovalFacts
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertionFacts
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1.DecodedContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession
    BoundedAuthorityProtocol.ContentAssertion.V1
    BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts
    BoundedAuthorityProtocol.ContentAssertion.V1.DecodedContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion
    BoundedAuthorityProtocol.ContentAssertion.V1.Succession
    BoundedAuthorityProtocol.Ed25519
    BoundedAuthorityProtocol.Es256
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1.AttestationFacts
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1.DecodedAttestation
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1.ExpectedAttestation
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1.HolderCustodyAttestation
    BoundedAuthorityProtocol.RoleAttestation.ES256.V1
    BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts
    BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation
    BoundedAuthorityProtocol.RoleAttestation.ES256.V1.ExpectedAttestation
    BoundedAuthorityProtocol.RoleAttestation.ES256.V1.RoleAttestation
    BoundedAuthorityProtocol.RoleAttestation.V1
    BoundedAuthorityProtocol.RoleAttestation.V1.AttestationFacts
    BoundedAuthorityProtocol.RoleAttestation.V1.DecodedAttestation
    BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation
    BoundedAuthorityProtocol.RoleAttestation.V1.RoleAttestation
    BoundedAuthorityProtocol.V1
    BoundedAuthorityProtocol.V1.AnchorFacts
    BoundedAuthorityProtocol.V1.AnchoredExportFacts
    BoundedAuthorityProtocol.V1.AnchoredExportInput
    BoundedAuthorityProtocol.V1.ArchivedObject
    BoundedAuthorityProtocol.V1.Base64Url
    BoundedAuthorityProtocol.V1.BoundaryAnchor
    BoundedAuthorityProtocol.V1.Bounds
    BoundedAuthorityProtocol.V1.ChainFacts
    BoundedAuthorityProtocol.V1.ChainInput
    BoundedAuthorityProtocol.V1.ConsumptionEntry
    BoundedAuthorityProtocol.V1.Credentials
    BoundedAuthorityProtocol.V1.DecodedGrant
    BoundedAuthorityProtocol.V1.DecodedProof
    BoundedAuthorityProtocol.V1.EncodedAnchoredExport
    BoundedAuthorityProtocol.V1.EncodedConsumptionEntry
    BoundedAuthorityProtocol.V1.EnvelopeFacts
    BoundedAuthorityProtocol.V1.ExpectedAnchor
    BoundedAuthorityProtocol.V1.ExpectedAnchoredExport
    BoundedAuthorityProtocol.V1.ExpectedChain
    BoundedAuthorityProtocol.V1.ExpectedExport
    BoundedAuthorityProtocol.V1.ExpectedGrant
    BoundedAuthorityProtocol.V1.ExpectedKeyTransition
    BoundedAuthorityProtocol.V1.ExpectedRequest
    BoundedAuthorityProtocol.V1.Grant
    BoundedAuthorityProtocol.V1.GrantFacts
    BoundedAuthorityProtocol.V1.HistoricalKeyChain
    BoundedAuthorityProtocol.V1.HistoricalPublicKey
    BoundedAuthorityProtocol.V1.Jcs
    BoundedAuthorityProtocol.V1.Json
    BoundedAuthorityProtocol.V1.Jwk
    BoundedAuthorityProtocol.V1.KeyLocator
    BoundedAuthorityProtocol.V1.KeyTransition
    BoundedAuthorityProtocol.V1.KeyTransitionFacts
    BoundedAuthorityProtocol.V1.Operation
    BoundedAuthorityProtocol.V1.Proof
    BoundedAuthorityProtocol.V1.Selector
    BoundedAuthorityProtocol.V1.SigningInput
    BoundedAuthorityProtocol.V1.TrustedIssuer
    BoundedAuthorityProtocol.V1.Uri
    BoundedAuthorityProtocol.V2
    BoundedAuthorityProtocol.V2.AnchorFacts
    BoundedAuthorityProtocol.V2.AnchoredExportFacts
    BoundedAuthorityProtocol.V2.ChainFacts
    BoundedAuthorityProtocol.V2.DecodedGrant
    BoundedAuthorityProtocol.V2.DecodedProof
    BoundedAuthorityProtocol.V2.EnvelopeFacts
    BoundedAuthorityProtocol.V2.Grant
    BoundedAuthorityProtocol.V2.GrantFacts
    BoundedAuthorityProtocol.V2.KeyTransitionFacts
    BoundedAuthorityProtocol.V2.Operation
    BoundedAuthorityProtocol.V2.Proof
    BoundedAuthorityProtocol.V2.Selector
    BoundedAuthorityProtocol.V3
    BoundedAuthorityProtocol.V3.AnchorFacts
    BoundedAuthorityProtocol.V3.AnchoredExportFacts
    BoundedAuthorityProtocol.V3.ChainFacts
    BoundedAuthorityProtocol.V3.DecodedGrant
    BoundedAuthorityProtocol.V3.DecodedProof
    BoundedAuthorityProtocol.V3.EcJwk
    BoundedAuthorityProtocol.V3.EnvelopeFacts
    BoundedAuthorityProtocol.V3.Grant
    BoundedAuthorityProtocol.V3.GrantFacts
    BoundedAuthorityProtocol.V3.KeyTransitionFacts
    BoundedAuthorityProtocol.V3.Operation
    BoundedAuthorityProtocol.V3.Proof
    BoundedAuthorityProtocol.V3.Selector
    BoundedAuthorityProtocol.ApprovalDocument.Answer
    BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts
    BoundedAuthorityProtocol.ApprovalDocument.Cap
    BoundedAuthorityProtocol.ApprovalDocument.Challenge
    BoundedAuthorityProtocol.ApprovalDocument.Context
    BoundedAuthorityProtocol.ApprovalDocument.Credential
    BoundedAuthorityProtocol.ApprovalDocument.Document
    BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer
    BoundedAuthorityProtocol.ApprovalDocument.GrantTerms
    BoundedAuthorityProtocol.ApprovalDocument.V2
    BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts
    BoundedAuthorityProtocol.ApprovalDocument.V2.Document
    BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer
    BoundedAuthorityProtocol.ApprovalDocument
    BoundedAuthorityProtocol.EffectStatement.Expected
    BoundedAuthorityProtocol.EffectStatement.Facts
    BoundedAuthorityProtocol.EffectStatement.Statement
    BoundedAuthorityProtocol.EffectStatement
    BoundedAuthorityProtocol.EvidenceArchive.ChainPin
    BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration
    BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts
    BoundedAuthorityProtocol.EvidenceArchive.Inventory
    BoundedAuthorityProtocol.EvidenceArchive.Part
    BoundedAuthorityProtocol.EvidenceArchive.Record
    BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts
    BoundedAuthorityProtocol.EvidenceArchive
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder
    BoundedAuthorityProtocol.HolderAdmission
    BoundedAuthorityProtocol.HostProjection
    BoundedAuthorityProtocol.HostProjection.Declaration
    BoundedAuthorityProtocol.V1.ExpectedHolder
    BoundedAuthorityProtocol.V1.ExpectedInvocation
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall
    BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof
    BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request
    BoundedAuthorityProtocol.BudgetAssertion
    BoundedAuthorityProtocol.BudgetAssertion.Assertion
    BoundedAuthorityProtocol.BudgetAssertion.Decoded
    BoundedAuthorityProtocol.BudgetAssertion.Expected
    BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink
    BoundedAuthorityProtocol.BudgetAssertion.Facts
    BoundedAuthorityProtocol.BudgetAssertion.Link
    BoundedAuthorityProtocol.BudgetWindow.V1
    BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow
    BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts
    BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow
    BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow
    BoundedAuthorityProtocol.Conformance
    BoundedAuthorityProtocol.Delegation
    BoundedAuthorityProtocol.Delegation.Chain
    BoundedAuthorityProtocol.Delegation.ChainFacts
    BoundedAuthorityProtocol.Delegation.DecodedGrant
    BoundedAuthorityProtocol.Delegation.EnvelopeFacts
    BoundedAuthorityProtocol.Delegation.Expected
    BoundedAuthorityProtocol.Delegation.ExpectedLeaf
    BoundedAuthorityProtocol.Delegation.Grant
    BoundedAuthorityProtocol.OfflineGrant
    BoundedAuthorityProtocol.OfflineGrant.DecodedGrant
    BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts
    BoundedAuthorityProtocol.OfflineGrant.Facts
    BoundedAuthorityProtocol.OfflineGrant.Grant
    BoundedAuthorityProtocol.OfflineGrant.Limits
    BoundedAuthorityProtocol.QueryProjection
    BoundedAuthorityProtocol.QueryProjection.NormalizedQuery
    BoundedAuthorityProtocol.SessionBounds
    BoundedAuthorityProtocol.SessionBounds.BoundsStatement
    BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts
    BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement
    BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment
    BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment
    BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts
    BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment
    BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement
    BoundedAuthorityProtocol.SessionBounds.ExpectedSession
    BoundedAuthorityProtocol.SessionBounds.SandboxBounds
    BoundedAuthorityProtocol.SessionBounds.SessionContext
    BoundedAuthorityProtocol.SessionBounds.SessionIntent
    BoundedAuthorityProtocol.SessionBounds.SessionProof
    BoundedAuthorityProtocol.SignedResponse.V1
    BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse
    BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse
    BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse
    BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts
    BoundedAuthorityProtocol.V1.OutsideFacts
    BoundedAuthorityProtocol.V2.OutsideFacts
    BoundedAuthorityProtocol.V3.OutsideFacts
  )

  # Exported but outside the stable surface: internal modules a caller can still reach, and
  # undocumented helpers inside stable modules.
  @excluded_surface ~w(
    BoundedAuthorityProtocol.DiagnosticRendering
    BoundedAuthorityProtocol.V1.Runtime
    BoundedAuthorityProtocol.V2.Runtime
    BoundedAuthorityProtocol.V3.Runtime
    BoundedAuthorityProtocol.Conformance.ProfileRunner
    BoundedAuthorityProtocol.Conformance.Corpus
    BoundedAuthorityProtocol.Conformance.Runner
    BoundedAuthorityProtocol.Conformance.Report
    BoundedAuthorityProtocol.Conformance.Cli.Main
    BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec
    BoundedAuthorityProtocol.V1.Json.decode_approval_record/3
    BoundedAuthorityProtocol.V1.Jcs.encode_approval_record/4
    BoundedAuthorityProtocol.V1.Jcs.escaped_string_bytes/2
    BoundedAuthorityProtocol.V1.Jwk.thumbprint_digest_unchecked/1
    BoundedAuthorityProtocol.Ed25519.signature_gate?/1
    BoundedAuthorityProtocol.Ed25519.strict_gate?/2
    BoundedAuthorityProtocol.V1.Selector.float_zero_free?/1
    BoundedAuthorityProtocol.V1.Selector.integral_float_free?/1
    BoundedAuthorityProtocol.V1.Selector.semantic_equal?/2
    BoundedAuthorityProtocol.V2.Selector.float_zero_free?/1
    BoundedAuthorityProtocol.V2.Selector.integral_float_free?/1
    BoundedAuthorityProtocol.V2.Selector.semantic_equal?/2
    BoundedAuthorityProtocol.V3.Selector.float_zero_free?/1
    BoundedAuthorityProtocol.V3.Selector.integral_float_free?/1
    BoundedAuthorityProtocol.V3.Selector.semantic_equal?/2
    BoundedAuthorityProtocol.HolderAdmission.context/3
    BoundedAuthorityProtocol.HolderAdmission.new/7
    BoundedAuthorityProtocol.V1.Selector.classify/3
    BoundedAuthorityProtocol.V2.Selector.classify/3
    BoundedAuthorityProtocol.V3.Selector.classify/3
  )

  # The exact field set of every stable struct (sorted). Adding a field with a default is a minor
  # release and updates this pin in the same change; removing or renaming one is a 2.0.0.
  @public_struct_fields %{
    "BoundedAuthorityProtocol.ActionApproval.V1.Record" =>
      ~w(action approver_role request_id resources revision_digest subject)a,
    "BoundedAuthorityProtocol.ActionApproval.V1.VerifiedApprovalFacts" =>
      ~w(assertion record suite trust trust_domain)a,
    "BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion" =>
      ~w(attestor_key_id aud content_digest exp gen iat iss jti nbf prev profile profile_digest
        sub)a,
    "BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertionFacts" =>
      ~w(attestor_key_fingerprint attestor_key_id aud content_digest digest exp gen iat iss jti
        nbf prev profile profile_digest sub trust verification version)a,
    "BoundedAuthorityProtocol.ContentAssertion.ES256.V1.DecodedContentAssertion" =>
      ~w(attestor_key_id aud content_digest exp gen iat iss jti nbf prev profile profile_digest
        sub verification version)a,
    "BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion" =>
      ~w(attestor audience bounds content_digest issuer now profile profile_digest subject)a,
    "BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession" => ~w(predecessor successor)a,
    "BoundedAuthorityProtocol.ContentAssertion.V1.Succession" => ~w(predecessor successor)a,
    "BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion" =>
      ~w(attestor_key_id aud content_digest exp gen iat iss jti nbf prev profile profile_digest
        sub)a,
    "BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts" =>
      ~w(attestor_key_fingerprint attestor_key_id aud content_digest digest exp gen iat iss jti
        nbf prev profile profile_digest sub trust verification version)a,
    "BoundedAuthorityProtocol.ContentAssertion.V1.DecodedContentAssertion" =>
      ~w(attestor_key_id aud content_digest exp gen iat iss jti nbf prev profile profile_digest
        sub verification version)a,
    "BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion" =>
      ~w(attestor audience bounds content_digest issuer now profile profile_digest subject)a,
    "BoundedAuthorityProtocol.HolderCustodyAttestation.V1.AttestationFacts" =>
      ~w(attestor_key_fingerprint attestor_key_id custody_class exp jti nbf
        subject_key_fingerprint subject_key_id trust verification version)a,
    "BoundedAuthorityProtocol.HolderCustodyAttestation.V1.DecodedAttestation" =>
      ~w(attestor_key_id custody_class exp jti key_id nbf public_key verification version)a,
    "BoundedAuthorityProtocol.HolderCustodyAttestation.V1.ExpectedAttestation" =>
      ~w(attestor bounds now subject_key_id subject_public_key)a,
    "BoundedAuthorityProtocol.HolderCustodyAttestation.V1.HolderCustodyAttestation" =>
      ~w(attestor_key_id custody_class exp jti key_id nbf public_key)a,
    "BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts" =>
      ~w(attestor_key_fingerprint attestor_key_id exp jti nbf role subject_key_fingerprint
        subject_key_id trust verification version)a,
    "BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation" =>
      ~w(attestor_key_id exp jti key_id nbf public_key role verification version)a,
    "BoundedAuthorityProtocol.RoleAttestation.ES256.V1.ExpectedAttestation" =>
      ~w(attestor bounds now subject_key_id subject_public_key)a,
    "BoundedAuthorityProtocol.RoleAttestation.ES256.V1.RoleAttestation" =>
      ~w(attestor_key_id exp jti key_id nbf public_key role)a,
    "BoundedAuthorityProtocol.RoleAttestation.V1.AttestationFacts" =>
      ~w(attestor_key_fingerprint attestor_key_id exp jti nbf role subject_key_fingerprint
        subject_key_id trust verification version)a,
    "BoundedAuthorityProtocol.RoleAttestation.V1.DecodedAttestation" =>
      ~w(attestor_key_id exp jti key_id nbf public_key role verification version)a,
    "BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation" =>
      ~w(attestor bounds now subject_key_id subject_public_key)a,
    "BoundedAuthorityProtocol.RoleAttestation.V1.RoleAttestation" =>
      ~w(attestor_key_id exp jti key_id nbf public_key role)a,
    "BoundedAuthorityProtocol.V1.AnchorFacts" =>
      ~w(anchor_id anchored_at chain_hash chain_id key_fingerprint sequence trust verification
        version)a,
    "BoundedAuthorityProtocol.V1.AnchoredExportFacts" =>
      ~w(authorization chain_id digest end_anchor_id end_anchored_at end_key_fingerprint
        first_sequence last_hash last_sequence previous_hash row_count start_anchor_id
        start_anchored_at start_key_fingerprint transition_count trust verification version)a,
    "BoundedAuthorityProtocol.V1.AnchoredExportInput" =>
      ~w(end_anchor rows start_anchor transitions)a,
    "BoundedAuthorityProtocol.V1.ArchivedObject" => ~w(chunks version)a,
    "BoundedAuthorityProtocol.V1.BoundaryAnchor" =>
      ~w(anchor_id anchored_at chain_hash chain_id key_id public_key sequence)a,
    "BoundedAuthorityProtocol.V1.Bounds" =>
      ~w(anchor_bytes archive_bytes archive_chunks archive_header_bytes array_items artifact_bytes audiences
        chain_row_bytes chain_rows clock_skew compact_bytes content_bytes decoded_segment_bytes
        depth digest_bytes encoded_segment_bytes float_magnitude identifier_bytes
        integer_magnitude jcs_bytes json_bytes key_bytes key_transitions kid_bytes method_bytes
        nonce_bytes number_lexeme_bytes object_members object_version_bytes one_of_values
        operation_bytes operations path_segments proof_max_age public_key_bytes
        response_body_bytes retention_location_bytes selectors signature_bytes string_bytes
        total_nodes uri_bytes)a,
    "BoundedAuthorityProtocol.V1.ChainFacts" =>
      ~w(chain_id first_sequence last_hash last_sequence previous_hash row_count trust
        verification version)a,
    "BoundedAuthorityProtocol.V1.ChainInput" => ~w(rows)a,
    "BoundedAuthorityProtocol.V1.ConsumptionEntry" =>
      ~w(chain_id commitment previous_hash sequence)a,
    "BoundedAuthorityProtocol.V1.Credentials" => ~w(grant proof)a,
    "BoundedAuthorityProtocol.V1.DecodedGrant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations verification version)a,
    "BoundedAuthorityProtocol.V1.DecodedProof" =>
      ~w(grant_hash holder_public_key holder_thumbprint invocation_id issued_at method nonce
        operation proof_id request_hash target_uri verification version)a,
    "BoundedAuthorityProtocol.V1.EncodedAnchoredExport" => ~w(byte_count chunks digest)a,
    "BoundedAuthorityProtocol.V1.EncodedConsumptionEntry" => ~w(bytes hash)a,
    "BoundedAuthorityProtocol.V1.EnvelopeFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at
        issuer issuer_key_fingerprint matched_audience not_before operation proof_id
        proof_issued_at request_hash target_uri version)a,
    "BoundedAuthorityProtocol.V1.ExpectedAnchor" =>
      ~w(anchor_id anchored_at bounds chain_hash chain_id key_fingerprint key_id sequence)a,
    "BoundedAuthorityProtocol.V1.ExpectedAnchoredExport" =>
      ~w(bounds chain digest end_anchor object_version start_anchor transitions)a,
    "BoundedAuthorityProtocol.V1.ExpectedChain" =>
      ~w(bounds chain_id first_sequence last_hash last_sequence previous_hash row_count)a,
    "BoundedAuthorityProtocol.V1.ExpectedExport" =>
      ~w(bounds chain end_anchor start_anchor transitions)a,
    "BoundedAuthorityProtocol.V1.ExpectedGrant" =>
      ~w(audience bounds clock_skew evaluation_time issuer)a,
    "BoundedAuthorityProtocol.V1.ExpectedKeyTransition" =>
      ~w(bounds chain_id current_key_fingerprint current_key_id effective_at
        next_key_fingerprint next_key_id transition_id)a,
    "BoundedAuthorityProtocol.V1.ExpectedRequest" =>
      ~w(audience bounds cast_arguments clock_skew evaluation_time invocation_id issuer method
        nonce operation proof_max_age target_uri trusted_issuer)a,
    "BoundedAuthorityProtocol.V1.Grant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations)a,
    "BoundedAuthorityProtocol.V1.GrantFacts" =>
      ~w(authorization expires_at grant_id holder_thumbprint issued_at issuer
        issuer_key_fingerprint matched_audience not_before version)a,
    "BoundedAuthorityProtocol.V1.HistoricalKeyChain" => ~w(keys)a,
    "BoundedAuthorityProtocol.V1.HistoricalPublicKey" =>
      ~w(key_id public_key valid_before valid_from)a,
    "BoundedAuthorityProtocol.V1.KeyLocator" => ~w(kid trust)a,
    "BoundedAuthorityProtocol.V1.KeyTransition" =>
      ~w(chain_id current_key_id current_public_key effective_at next_key_id next_public_key
        transition_id)a,
    "BoundedAuthorityProtocol.V1.KeyTransitionFacts" =>
      ~w(chain_id current_key_fingerprint effective_at next_key_fingerprint transition_id trust
        verification version)a,
    "BoundedAuthorityProtocol.V1.Operation" => ~w(name selectors)a,
    "BoundedAuthorityProtocol.V1.Proof" =>
      ~w(cast_arguments grant_compact holder_public_key invocation_id issued_at method nonce
        operation proof_id target_uri)a,
    "BoundedAuthorityProtocol.V1.SigningInput" =>
      ~w(kind message payload_segment protected_segment)a,
    "BoundedAuthorityProtocol.V1.TrustedIssuer" => ~w(key_id public_key)a,
    "BoundedAuthorityProtocol.V2.AnchorFacts" =>
      ~w(anchor_id anchored_at chain_hash chain_id key_fingerprint sequence trust verification
        version)a,
    "BoundedAuthorityProtocol.V2.AnchoredExportFacts" =>
      ~w(authorization chain_id digest end_anchor_id end_anchored_at end_key_fingerprint
        first_sequence last_hash last_sequence previous_hash row_count start_anchor_id
        start_anchored_at start_key_fingerprint transition_count trust verification version)a,
    "BoundedAuthorityProtocol.V2.ChainFacts" =>
      ~w(chain_id first_sequence last_hash last_sequence previous_hash row_count trust
        verification version)a,
    "BoundedAuthorityProtocol.V2.DecodedGrant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations verification version)a,
    "BoundedAuthorityProtocol.V2.DecodedProof" =>
      ~w(grant_hash holder_public_key holder_thumbprint invocation_id issued_at method nonce
        operation proof_id request_hash target_uri verification version)a,
    "BoundedAuthorityProtocol.V2.EnvelopeFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at
        issuer issuer_key_fingerprint matched_audience not_before operation proof_id
        proof_issued_at request_hash target_uri version)a,
    "BoundedAuthorityProtocol.V2.Grant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations)a,
    "BoundedAuthorityProtocol.V2.GrantFacts" =>
      ~w(authorization expires_at grant_id holder_thumbprint issued_at issuer
        issuer_key_fingerprint matched_audience not_before version)a,
    "BoundedAuthorityProtocol.V2.KeyTransitionFacts" =>
      ~w(chain_id current_key_fingerprint effective_at next_key_fingerprint transition_id trust
        verification version)a,
    "BoundedAuthorityProtocol.V2.Operation" => ~w(name selectors)a,
    "BoundedAuthorityProtocol.V2.Proof" =>
      ~w(cast_arguments grant_compact holder_public_key invocation_id issued_at method nonce
        operation proof_id target_uri)a,
    "BoundedAuthorityProtocol.V3.AnchorFacts" =>
      ~w(anchor_id anchored_at chain_hash chain_id key_fingerprint sequence trust verification
        version)a,
    "BoundedAuthorityProtocol.V3.AnchoredExportFacts" =>
      ~w(authorization chain_id digest end_anchor_id end_anchored_at end_key_fingerprint
        first_sequence last_hash last_sequence previous_hash row_count start_anchor_id
        start_anchored_at start_key_fingerprint transition_count trust verification version)a,
    "BoundedAuthorityProtocol.V3.ChainFacts" =>
      ~w(chain_id first_sequence last_hash last_sequence previous_hash row_count trust
        verification version)a,
    "BoundedAuthorityProtocol.V3.DecodedGrant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations verification version)a,
    "BoundedAuthorityProtocol.V3.DecodedProof" =>
      ~w(grant_hash holder_public_key holder_thumbprint invocation_id issued_at method nonce
        operation proof_id request_hash target_uri verification version)a,
    "BoundedAuthorityProtocol.V3.EnvelopeFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at
        issuer issuer_key_fingerprint matched_audience not_before operation proof_id
        proof_issued_at request_hash target_uri version)a,
    "BoundedAuthorityProtocol.V3.Grant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id not_before
        operations)a,
    "BoundedAuthorityProtocol.V3.GrantFacts" =>
      ~w(authorization expires_at grant_id holder_thumbprint issued_at issuer
        issuer_key_fingerprint matched_audience not_before version)a,
    "BoundedAuthorityProtocol.V3.KeyTransitionFacts" =>
      ~w(chain_id current_key_fingerprint effective_at next_key_fingerprint transition_id trust
        verification version)a,
    "BoundedAuthorityProtocol.V3.Operation" => ~w(name selectors)a,
    "BoundedAuthorityProtocol.V3.Proof" =>
      ~w(cast_arguments grant_compact holder_public_key invocation_id issued_at method nonce
        operation proof_id target_uri)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Answer" =>
      ~w(authenticator_data client_data_json credential_id nonce signature)a,
    "BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts" =>
      ~w(action backed_up backup_eligible case_id context credential_id document_digest grant_id nonce origin person revision role rp_id sign_count slot trust version)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Cap" =>
      ~w(distinct_path max_count max_distinct max_sum release_on_final_result sum_path window_seconds)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Challenge" =>
      ~w(action case_id document_digest nonce revision role slot)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Context" =>
      ~w(application domain environment realm)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Credential" =>
      ~w(credential_id person public_key valid_before valid_from)a,
    "BoundedAuthorityProtocol.ApprovalDocument.Document" =>
      ~w(basis context effects expires_at form grant initiator profile_revision requester)a,
    "BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer" =>
      ~w(action bounds case_id context credential nonce origin person revision role rp_id separation slot time)a,
    "BoundedAuthorityProtocol.ApprovalDocument.GrantTerms" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer not_before operations version)a,
    "BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts" =>
      ~w(action backed_up backup_eligible case_id context credential_id document_digest grant_id nonce origin person revision role rp_id sign_count slot terms_digest trust version)a,
    "BoundedAuthorityProtocol.ApprovalDocument.V2.Document" =>
      ~w(basis context effects expires_at form grant initiator profile_revision requester terms_digest)a,
    "BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer" =>
      ~w(action bounds case_id context credential nonce origin person revision role rp_id separation slot terms_digest time)a,
    "BoundedAuthorityProtocol.EffectStatement.Expected" =>
      ~w(attestor audience bounds document_digest issuer purpose time)a,
    "BoundedAuthorityProtocol.EffectStatement.Facts" =>
      ~w(application assertion_digest attestor_key_id document_digest effect operation preconditions purpose request target trust version)a,
    "BoundedAuthorityProtocol.EffectStatement.Statement" =>
      ~w(application effect operation preconditions purpose request target)a,
    "BoundedAuthorityProtocol.EvidenceArchive.ChainPin" => ~w(chain key major unit)a,
    "BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration" =>
      ~w(audience bounds issuer schedule signer subject time)a,
    "BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts" =>
      ~w(assertion history_from inventory last_captured_at_us run_state time trust version)a,
    "BoundedAuthorityProtocol.EvidenceArchive.Inventory" =>
      ~w(amends captured_at_us more parts run schedule subject)a,
    "BoundedAuthorityProtocol.EvidenceArchive.Part" => ~w(digest kind length records ref)a,
    "BoundedAuthorityProtocol.EvidenceArchive.Record" => ~w(kind ref values)a,
    "BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts" => ~w(export start_key trust)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder" =>
      ~w(artifact_digest artifact_format audience bounds clock_skew evaluation_time issuer nonce proof_max_age trusted_issuer)a,
    "BoundedAuthorityProtocol.HolderAdmission" =>
      ~w(audience binding bounds grant issuer_key_fingerprint major proof)a,
    "BoundedAuthorityProtocol.HostProjection.Declaration" =>
      ~w(action members resource_type version)a,
    "BoundedAuthorityProtocol.V1.ExpectedHolder" =>
      ~w(audience bounds clock_skew evaluation_time issuer method nonce proof_max_age target_uri trusted_issuer)a,
    "BoundedAuthorityProtocol.V1.ExpectedInvocation" =>
      ~w(cast_arguments invocation_id operation)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState" =>
      ~w(context count limit)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts" =>
      ~w(artifact_digest artifact_format authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_hash version)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts" =>
      ~w(artifact_digest artifact_format authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_hash version)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord" =>
      ~w(amount endpoint event_time grant_id invocation_id operation sequence unit)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected" =>
      ~w(audience bounds cast_arguments clock_skew evaluation_time issuer nonce proof_max_age record trusted_issuer)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof" =>
      ~w(artifact_digest artifact_format grant_hash holder_public_key holder_thumbprint invocation_id issued_at nonce operation proof_id request_hash verification version)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact" =>
      ~w(artifact_digest artifact_format audience bounds cast_arguments clock_skew evaluation_time invocation_id issuer nonce operation proof_max_age trusted_issuer)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord" =>
      ~w(evaluation_time record_id retention)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof" =>
      ~w(artifact_digest artifact_format cast_arguments grant_compact holder_public_key invocation_id issued_at nonce operation proof_id)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext" =>
      ~w(authority_scope caller_identity cast_arguments)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers" =>
      ~w(artifact_digest artifact_format authority_scope caller_identity cast_arguments grant_hash invocation_id operation)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer" =>
      ~w(generation location)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall" =>
      ~w(artifact artifact_digest artifact_format cast_arguments credentials dispatch_parameters operation verification)a,
    "BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext" =>
      ~w(artifact_format operation required_capabilities transit_metadata_keys)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof" =>
      ~w(grant_hash holder_public_key holder_thumbprint invocation_id issued_at nonce operation proof_id request_hash verification version)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope" =>
      ~w(grant proof selected_option)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer" =>
      ~w(allowed_options audience bounds clock_skew evaluation_time invocation_id issuer nonce proof_max_age request trusted_issuer)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_digest request_hash request_operation selected_option session_id version)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof" =>
      ~w(grant_compact holder_public_key invocation_id issued_at nonce proof_id request selected_option)a,
    "BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request" =>
      ~w(cast_arguments operation session_id)a,
    "BoundedAuthorityProtocol.BudgetAssertion.Assertion" =>
      ~w(aud cap currency grant_digest iat iss jti key_id seq spent window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetAssertion.Decoded" =>
      ~w(aud cap currency grant_digest iat iss jti key_id seq spent verification window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetAssertion.Expected" =>
      ~w(audience bounds issuer min_seq now root_keys)a,
    "BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink" =>
      ~w(audience bounds child_min_seq issuer now parent_min_seq root_keys)a,
    "BoundedAuthorityProtocol.BudgetAssertion.Facts" =>
      ~w(aud digest grant_digest iat iss jti key_fingerprint key_id seq trust verification version window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetAssertion.Link" =>
      ~w(child_assertion child_grant parent_assertion parent_grant)a,
    "BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow" =>
      ~w(allot attestor_key_id aud budget exp grant_digest iat iss jti nbf seq unit window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts" =>
      ~w(allot attestor_key_fingerprint attestor_key_id aud budget digest exp grant_digest iat iss jti nbf seq trust unit verification version window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow" =>
      ~w(allot attestor_key_id aud budget exp grant_digest iat iss jti nbf seq unit verification version window_end window_start)a,
    "BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow" =>
      ~w(attestor audience bounds budget grant_digest issuer max_age min_seq now unit)a,
    "BoundedAuthorityProtocol.Delegation.Chain" =>
      ~w(grants withdrawal_assertion withdrawal_content)a,
    "BoundedAuthorityProtocol.Delegation.ChainFacts" =>
      ~w(authorization depth holder_thumbprint issuer leaf_digest matched_audience offline_path offline_window_end root_digest root_key_fingerprint version withdrawal_digest withdrawal_issued_at)a,
    "BoundedAuthorityProtocol.Delegation.DecodedGrant" =>
      ~w(depth grant limits parent_digest signer_public_key)a,
    "BoundedAuthorityProtocol.Delegation.EnvelopeFacts" => ~w(chain envelope)a,
    "BoundedAuthorityProtocol.Delegation.Expected" =>
      ~w(audience bounds clock_skew evaluation_time issuer max_depth max_withdrawal_age root_keys)a,
    "BoundedAuthorityProtocol.Delegation.ExpectedLeaf" =>
      ~w(cast_arguments invocation_id method nonce operation proof_max_age target_uri)a,
    "BoundedAuthorityProtocol.Delegation.Grant" =>
      ~w(audiences depth expires_at grant_id holder_thumbprint issued_at issuer not_before offline operations parent_compact signer_public_key)a,
    "BoundedAuthorityProtocol.OfflineGrant.DecodedGrant" => ~w(grant limits)a,
    "BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts" =>
      ~w(envelope offline_path window_end)a,
    "BoundedAuthorityProtocol.OfflineGrant.Facts" => ~w(grant window_end)a,
    "BoundedAuthorityProtocol.OfflineGrant.Grant" =>
      ~w(audiences expires_at grant_id holder_thumbprint issued_at issuer key_id limits not_before operations)a,
    "BoundedAuthorityProtocol.OfflineGrant.Limits" =>
      ~w(count currency freshness value window_end)a,
    "BoundedAuthorityProtocol.QueryProjection.NormalizedQuery" =>
      ~w(arguments field filter page resource selections sort)a,
    "BoundedAuthorityProtocol.SessionBounds.BoundsStatement" =>
      ~w(audience build_identity decision_id expires_at issued_at issuer issuer_key_id nonce not_before sandbox_bounds)a,
    "BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts" =>
      ~w(audience bounds_digest build_identity decision_id expires_at issued_at issuer issuer_key_fingerprint issuer_key_id nonce not_before sandbox_bounds statement_digest trust verification version)a,
    "BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement" =>
      ~w(audience bounds_digest build_identity decision_id expires_at issued_at issuer issuer_key_id nonce not_before sandbox_bounds verification version)a,
    "BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment" =>
      ~w(bounds_digest host_key_id invocation_id issued_at mechanisms session_id statement_digest verification version)a,
    "BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment" =>
      ~w(bounds_digest host_key_id invocation_id issued_at mechanisms session_id statement_digest)a,
    "BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts" =>
      ~w(bounds_digest host_key_fingerprint host_key_id invocation_id issued_at mechanisms session_id statement_digest trust verification version)a,
    "BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment" =>
      ~w(bounds_statement invocation_id session_context session_id statement_context trusted_host)a,
    "BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement" =>
      ~w(audience bounds build_identity clock_skew decision_id evaluation_time issuer nonce seen_nonces trusted_issuer)a,
    "BoundedAuthorityProtocol.SessionBounds.ExpectedSession" =>
      ~w(audience bounds_statement intent invocation_id issuer proof_max_age statement_context target_uri trusted_issuer)a,
    "BoundedAuthorityProtocol.SessionBounds.SandboxBounds" =>
      ~w(command_patterns file_system_roots network_destinations publication)a,
    "BoundedAuthorityProtocol.SessionBounds.SessionContext" =>
      ~w(bounds roots tool_servers working_directory)a,
    "BoundedAuthorityProtocol.SessionBounds.SessionIntent" =>
      ~w(bounds_digest roots statement_digest tool_servers working_directory)a,
    "BoundedAuthorityProtocol.SessionBounds.SessionProof" =>
      ~w(grant_compact holder_public_key intent invocation_id issued_at nonce proof_id target_uri)a,
    "BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse" =>
      ~w(aud body_digest context_digest iat iss provenance request_digest responder_key_id status verification version)a,
    "BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse" =>
      ~w(audience bounds content context_digest issuer request_digest responder status)a,
    "BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse" =>
      ~w(aud content context_digest iat iss provenance request_digest responder_key_id status)a,
    "BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts" =>
      ~w(aud body_digest context_digest digest iat iss provenance request_digest responder_key_fingerprint responder_key_id status trust verification version)a,
    "BoundedAuthorityProtocol.V1.OutsideFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_hash target_uri version)a,
    "BoundedAuthorityProtocol.V2.OutsideFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_hash target_uri version)a,
    "BoundedAuthorityProtocol.V3.OutsideFacts" =>
      ~w(authorization expires_at grant_hash grant_id holder_thumbprint invocation_id issued_at issuer issuer_key_fingerprint matched_audience not_before operation proof_id proof_issued_at request_hash target_uri version)a
  }

  @module_categories %{
    "Ecto" => :database,
    "Postgrex" => :database,
    "Req" => :http,
    "Finch" => :http,
    "Mint" => :http,
    "Plug" => :http,
    "Ash" => :product,
    "HostProduct" => :product,
    "BoundedAuthority" => :private_runtime,
    "Oban" => :private_runtime,
    "Reactor" => :private_runtime,
    "File" => :filesystem,
    "IO" => :filesystem,
    "Port" => :process,
    "GenServer" => :otp_service,
    "Supervisor" => :otp_service,
    "DynamicSupervisor" => :otp_service,
    "Agent" => :otp_service,
    "Task" => :otp_service,
    "Registry" => :otp_service,
    "Access" => :dynamic_dispatch,
    "Enum" => :dynamic_dispatch,
    "Stream" => :dynamic_dispatch,
    "Enumerable" => :dynamic_dispatch,
    "Collectable" => :dynamic_dispatch,
    "Node" => :network
  }

  @fact_source_paths [
    "lib/bounded_authority_protocol/v1/anchor_facts.ex",
    "lib/bounded_authority_protocol/v1/anchored_export_facts.ex",
    "lib/bounded_authority_protocol/v1/chain_facts.ex",
    "lib/bounded_authority_protocol/v1/envelope_facts.ex",
    "lib/bounded_authority_protocol/v1/grant_facts.ex",
    "lib/bounded_authority_protocol/v1/key_transition_facts.ex",
    "lib/bounded_authority_protocol/v2/anchor_facts.ex",
    "lib/bounded_authority_protocol/v2/anchored_export_facts.ex",
    "lib/bounded_authority_protocol/v2/chain_facts.ex",
    "lib/bounded_authority_protocol/v2/envelope_facts.ex",
    "lib/bounded_authority_protocol/v2/grant_facts.ex",
    "lib/bounded_authority_protocol/v2/key_transition_facts.ex",
    "lib/bounded_authority_protocol/v3/anchor_facts.ex",
    "lib/bounded_authority_protocol/v3/anchored_export_facts.ex",
    "lib/bounded_authority_protocol/v3/chain_facts.ex",
    "lib/bounded_authority_protocol/v3/envelope_facts.ex",
    "lib/bounded_authority_protocol/v3/grant_facts.ex",
    "lib/bounded_authority_protocol/v3/key_transition_facts.ex",
    "lib/bounded_authority_protocol/role_attestation/v1/attestation_facts.ex",
    "lib/bounded_authority_protocol/role_attestation/es256/v1/attestation_facts.ex",
    "lib/bounded_authority_protocol/role_attestation/es256/v1/decoded_attestation.ex",
    "lib/bounded_authority_protocol/holder_custody_attestation/v1/attestation_facts.ex",
    "lib/bounded_authority_protocol/content_assertion/v1/content_assertion.ex",
    "lib/bounded_authority_protocol/content_assertion/v1/content_assertion_facts.ex",
    "lib/bounded_authority_protocol/content_assertion/v1/decoded_content_assertion.ex",
    "lib/bounded_authority_protocol/content_assertion/v1/expected_content_assertion.ex",
    "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion.ex",
    "lib/bounded_authority_protocol/content_assertion/es256/v1/content_assertion_facts.ex",
    "lib/bounded_authority_protocol/content_assertion/es256/v1/decoded_content_assertion.ex",
    "lib/bounded_authority_protocol/content_assertion/es256/v1/expected_content_assertion.ex",
    "lib/bounded_authority_protocol/action_approval/v1/record.ex",
    "lib/bounded_authority_protocol/action_approval/v1/verified_approval_facts.ex",
    "lib/bounded_authority_protocol/delegation/expected_leaf.ex",
    "lib/bounded_authority_protocol/delegation/chain.ex",
    "lib/bounded_authority_protocol/delegation/envelope_facts.ex",
    "lib/bounded_authority_protocol/delegation/decoded_grant.ex",
    "lib/bounded_authority_protocol/delegation/chain_facts.ex",
    "lib/bounded_authority_protocol/delegation/grant.ex",
    "lib/bounded_authority_protocol/delegation/expected.ex",
    "lib/bounded_authority_protocol/budget_assertion/link.ex",
    "lib/bounded_authority_protocol/budget_assertion/expected_link.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record/expected.ex",
    "lib/bounded_authority_protocol/budget_assertion/assertion.ex",
    "lib/bounded_authority_protocol/budget_assertion/decoded.ex",
    "lib/bounded_authority_protocol/budget_assertion/expected.ex",
    "lib/bounded_authority_protocol/budget_assertion/facts.ex",
    "lib/bounded_authority_protocol/offline_grant/decoded_grant.ex",
    "lib/bounded_authority_protocol/offline_grant/envelope_facts.ex",
    "lib/bounded_authority_protocol/offline_grant/facts.ex",
    "lib/bounded_authority_protocol/offline_grant/grant.ex",
    "lib/bounded_authority_protocol/offline_grant/limits.ex",
    "lib/bounded_authority_protocol/session_bounds/bounds_statement.ex",
    "lib/bounded_authority_protocol/session_bounds/bounds_statement_facts.ex",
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
    "lib/bounded_authority_protocol/application_profile/permission_answer/decoded_proof.ex",
    "lib/bounded_authority_protocol/application_profile/permission_answer/envelope.ex",
    "lib/bounded_authority_protocol/application_profile/permission_answer/expected_answer.ex",
    "lib/bounded_authority_protocol/application_profile/permission_answer/permission_answer_facts.ex",
    "lib/bounded_authority_protocol/application_profile/permission_answer/proof.ex",
    "lib/bounded_authority_protocol/application_profile/permission_answer/request.ex",
    "lib/bounded_authority_protocol/v1/outside_facts.ex",
    "lib/bounded_authority_protocol/v2/outside_facts.ex",
    "lib/bounded_authority_protocol/v3/outside_facts.ex",
    "lib/bounded_authority_protocol/signed_response/v1/decoded_signed_response.ex",
    "lib/bounded_authority_protocol/signed_response/v1/expected_signed_response.ex",
    "lib/bounded_authority_protocol/signed_response/v1/signed_response.ex",
    "lib/bounded_authority_protocol/signed_response/v1/signed_response_facts.ex",
    "lib/bounded_authority_protocol/budget_window/v1/budget_window.ex",
    "lib/bounded_authority_protocol/budget_window/v1/budget_window_facts.ex",
    "lib/bounded_authority_protocol/budget_window/v1/decoded_budget_window.ex",
    "lib/bounded_authority_protocol/budget_window/v1/expected_budget_window.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_digest_state.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_facts.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/outside_facts.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/decoded_proof.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/proof.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_members.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/recovery_context.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/ingestion_record.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/retained_pointer.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/prepared_tool_call.ex"
  ]

  # Input and decoded structs that hold credentials (compacts, typed arguments, nonces). Their
  # Inspect impls render the struct with those fields redacted, built only from
  # Inspect.Algebra.string/1 and Kernel.inspect/1 of the non-sensitive fields.
  @redacted_input_source_paths [
    "lib/bounded_authority_protocol/v1/credentials.ex",
    "lib/bounded_authority_protocol/v1/decoded_proof.ex",
    "lib/bounded_authority_protocol/v1/expected_request.ex",
    "lib/bounded_authority_protocol/v1/proof.ex",
    "lib/bounded_authority_protocol/v1/signing_input.ex",
    "lib/bounded_authority_protocol/v2/decoded_proof.ex",
    "lib/bounded_authority_protocol/v2/proof.ex",
    "lib/bounded_authority_protocol/v3/decoded_proof.ex",
    "lib/bounded_authority_protocol/v3/proof.ex",
    "lib/bounded_authority_protocol/application_profile/detached_artifact/expected_artifact_holder.ex",
    "lib/bounded_authority_protocol/holder_admission.ex",
    "lib/bounded_authority_protocol/v1/expected_holder.ex",
    "lib/bounded_authority_protocol/v1/expected_invocation.ex"
  ]

  @structural_inspect_source_paths [
    "lib/bounded_authority_protocol/v1/decoded_grant.ex",
    "lib/bounded_authority_protocol/v1/operation.ex",
    "lib/bounded_authority_protocol/v2/decoded_grant.ex",
    "lib/bounded_authority_protocol/v2/operation.ex",
    "lib/bounded_authority_protocol/v3/decoded_grant.ex",
    "lib/bounded_authority_protocol/v3/operation.ex",
    "lib/bounded_authority_protocol/role_attestation/v1/decoded_attestation.ex",
    "lib/bounded_authority_protocol/holder_custody_attestation/v1/decoded_attestation.ex"
  ]
  @approval_struct_source_paths [
    "lib/bounded_authority_protocol/approval_document/answer.ex",
    "lib/bounded_authority_protocol/approval_document/answer_facts.ex",
    "lib/bounded_authority_protocol/approval_document/cap.ex",
    "lib/bounded_authority_protocol/approval_document/challenge.ex",
    "lib/bounded_authority_protocol/approval_document/context.ex",
    "lib/bounded_authority_protocol/approval_document/credential.ex",
    "lib/bounded_authority_protocol/approval_document/document.ex",
    "lib/bounded_authority_protocol/approval_document/expected_answer.ex",
    "lib/bounded_authority_protocol/approval_document/grant_terms.ex",
    "lib/bounded_authority_protocol/approval_document/v2/answer_facts.ex",
    "lib/bounded_authority_protocol/approval_document/v2/document.ex",
    "lib/bounded_authority_protocol/approval_document/v2/expected_answer.ex",
    "lib/bounded_authority_protocol/effect_statement/expected.ex",
    "lib/bounded_authority_protocol/effect_statement/facts.ex",
    "lib/bounded_authority_protocol/effect_statement/statement.ex",
    "lib/bounded_authority_protocol/evidence_archive/chain_pin.ex",
    "lib/bounded_authority_protocol/evidence_archive/expected_generation.ex",
    "lib/bounded_authority_protocol/evidence_archive/generation_facts.ex",
    "lib/bounded_authority_protocol/evidence_archive/inventory.ex",
    "lib/bounded_authority_protocol/evidence_archive/part.ex",
    "lib/bounded_authority_protocol/evidence_archive/record.ex",
    "lib/bounded_authority_protocol/evidence_archive/segment_facts.ex"
  ]

  @evidence_archive_source_paths [
    "lib/bounded_authority_protocol/evidence_archive.ex",
    "lib/bounded_authority_protocol/evidence_archive/codec.ex"
  ]
  # Members of the archive's structs and typed records, read without arguments.
  @evidence_archive_fields ~w(
    amends anchored_at assertion binding binding_kind captured_at_us compact digest gen
    history_from key key_fingerprint key_id kind last_captured_at_us length major next_key part parts
    public_key records ref run run_state schedule segment signer sub unit witnessed_at_us
    start_anchor transition_id reason verdict target_kind
  )a

  @inspect_source_paths @fact_source_paths ++
                          @redacted_input_source_paths ++ @structural_inspect_source_paths

  @chain_codec_source_paths [
    "lib/bounded_authority_protocol/v1/anchored_export_codec.ex",
    "lib/bounded_authority_protocol/v1/boundary_anchor_codec.ex",
    "lib/bounded_authority_protocol/v1/consumption_chain.ex",
    "lib/bounded_authority_protocol/v1/key_transition_codec.ex",
    "lib/bounded_authority_protocol/v2/anchored_export_codec.ex",
    "lib/bounded_authority_protocol/v2/boundary_anchor_codec.ex",
    "lib/bounded_authority_protocol/v2/consumption_chain.ex",
    "lib/bounded_authority_protocol/v2/key_transition_codec.ex",
    "lib/bounded_authority_protocol/v3/anchored_export_codec.ex",
    "lib/bounded_authority_protocol/v3/boundary_anchor_codec.ex",
    "lib/bounded_authority_protocol/v3/consumption_chain.ex",
    "lib/bounded_authority_protocol/v3/key_transition_codec.ex"
  ]

  @erlang_module_categories %{
    diameter: :network,
    diameter_config: :network,
    diameter_peer: :network,
    diameter_sctp: :network,
    diameter_service: :network,
    diameter_tcp: :network,
    erl_epmd: :network,
    erpc: :network,
    file: :filesystem,
    filelib: :filesystem,
    ftp: :network,
    gen_sctp: :network,
    gen_tcp: :network,
    gen_udp: :network,
    httpd: :network,
    ssl: :network,
    socket: :network,
    ssh: :network,
    ssh_connection: :network,
    tftp: :network,
    httpc: :network,
    inets: :network,
    inet: :network,
    inet6_tcp: :network,
    inet6_udp: :network,
    inet_db: :network,
    inet_dns: :network,
    inet_res: :network,
    inet_tcp: :network,
    inet_udp: :network,
    net_adm: :network,
    net_kernel: :network,
    rpc: :network,
    gen_tcp_socket: :network,
    gen_udp_socket: :network,
    socket_registry: :network,
    telemetry: :telemetry,
    atomics: :process,
    counters: :process,
    ets: :process,
    dets: :process,
    global: :process,
    persistent_term: :process,
    pg: :process,
    mnesia: :database,
    os: :system_env,
    rand: :randomness
  }

  @application_env_functions ~w(delete_env fetch_env fetch_env! get_all_env get_env put_env)a
  @system_env_functions ~w(delete_env fetch_env fetch_env! get_env put_env)a
  @system_clock_functions ~w(monotonic_time os_time system_time unique_integer)a
  @process_dictionary_functions ~w(delete get get_keys put)a
  @process_functions ~w(alive? cancel_timer demonitor exit flag info link list monitor read_timer register send_after sleep unlink unregister whereis)a
  @erlang_clock_functions ~w(monotonic_time system_time unique_integer)a
  @erlang_process_functions ~w(demonitor exit group_leader link make_ref monitor monitor_node open_port port_close port_command port_connect port_control port_info port_to_list ports process_display process_flag process_info processes register registered send send_after spawn spawn_link spawn_monitor suspend_process system_flag trace trace_delivered trace_info trace_pattern unlink unregister whereis)a
  @erlang_dictionary_functions ~w(erase get get_keys put)a
  @code_evaluation_functions ~w(compile_file eval_file eval_quoted eval_string load_file require_file)a
  @dynamic_module_functions ~w(concat create safe_concat)a
  @crypto_random_functions ~w(generate_key generate_key_nif rand_seed rand_seed_alg rand_uniform strong_rand_bytes)a
  @public_key_random_functions ~w(generate_key)a
  @local_process_functions ~w(exit make_ref self send spawn spawn_link spawn_monitor)a
  @local_protocol_dispatch_functions ~w(inspect to_string)a
  @implicit_execution_attributes ~w(after_compile after_verify before_compile behaviour compile derive external_resource on_definition on_load)a
  @kernel_callback_functions ~w(get_and_update_in get_in pop_in tap then update_in)a
  @map_callback_functions ~w(filter get_and_update get_and_update! get_lazy merge new put_new_lazy reject replace_lazy update update!)a
  @map_set_callback_functions ~w(filter reject)a
  @keyword_callback_functions ~w(filter get_and_update get_and_update! get_lazy merge new pop_lazy put_new_lazy reject replace_lazy update update!)a
  @list_callback_functions ~w(myers_difference update_at)a
  @string_callback_functions ~w(replace)a
  @erlang_callback_functions %{
    lists:
      ~w(all any dropwhile filter filtermap flatlength flatmap foldl foldr foreach keymap map mapfoldl mapfoldr merge predmerge partition search sort splitwith takewhile uniq usort zipwith zipwith3)a,
    maps:
      ~w(filter filtermap fold foreach groups_from_list intersect_with map merge_with update_with)a
  }
  @approved_erlang_runtime_functions %{
    binary: ~w(copy split)a,
    crypto: ~w(hash hash_equals hash_final hash_init hash_update verify)a,
    erlang:
      ~w(+ - * / ++ -- < <= == === =:= > >= and band binary_part binary_to_float binary_to_integer bnot bor bsl bsr bxor byte_size div element error get_module_info hd integer_to_binary is_atom is_binary is_bitstring is_boolean is_float is_function is_integer is_list is_map is_map_key is_number is_pid is_port is_reference is_tuple length map_get map_size max min not or raise rem round setelement size tl trunc tuple_size xor)a,
    json: ~w(decode)a,
    maps: ~w(find merge put to_list)a,
    elixir_erl_pass: ~w(no_parens_remote)a
  }

  @approved_local_aliases ~w(AnchorFacts AnchoredExportCodec AnchoredExportFacts SharedSelector SharedValidation V1Facade V2Facade V3Facade EcJwk Es256
    AnchoredExportInput ArchivedObject AttestationFacts Base64Url BoundaryAnchor BoundaryAnchorCodec Bounds
    ChainFacts ChainInput Codec CompactJws ConsumptionChain ConsumptionEntry Container ContextValidation Credentials
    ContentAssertion ContentAssertionFacts DecodedContentAssertion ExpectedContentAssertion Succession
    Corpus DecodedAttestation DecodedGrant DecodedProof Ed25519 EncodedAnchoredExport EncodedConsumptionEntry
    EnvelopeFacts
    ExpectedAnchor ExpectedAnchoredExport ExpectedAttestation ExpectedChain ExpectedExport ExpectedGrant
    ExpectedKeyTransition ExpectedRequest FixedBytes Grant GrantFacts HistoricalKeyChain
    HistoricalPublicKey HolderCustodyAttestation Jcs Json JsonValue Jwk KeyLocator KeyTransition KeyTransitionCodec
    KeyTransitionFacts Operation Proof Report RequestDigest RoleAttestation Root Runner Runtime Selector SigningInput
    TrustedIssuer Uri Violation
BoundsStatement
BoundsStatementFacts
DecodedBoundsStatement
DecodedEnforcementAcknowledgment
EnforcementAcknowledgment
EnforcementAcknowledgmentFacts
ExpectedAcknowledgment
ExpectedBoundsStatement
ExpectedSession
SandboxBounds
SessionContext
SessionIntent
SessionProof
SignedResponse
SignedResponseFacts
DecodedSignedResponse
ExpectedSignedResponse
BudgetWindow
BudgetWindowFacts
DecodedBudgetWindow
ExpectedBudgetWindow
OutsideFacts
ExpectedHolder
ExpectedInvocation
ExpectedArtifactHolder
HolderAdmission
Declaration
  )
  @approved_struct_fields ~w(array_items compact_bytes count decoded_segment_bytes depth
    encoded_segment_bytes float_magnitude integer_magnitude json_bytes key_bytes kid_bytes kind
    level nodes number_lexeme_bytes object_members seen string_bytes total_nodes value values
    audiences clock_skew digest_bytes identifier_bytes method_bytes nonce_bytes one_of_values
    operation_bytes operations path_segments proof_max_age public_key_bytes selectors signature_bytes
    uri_bytes message payload_segment protected_segment audience bounds cast_arguments evaluation_time
    invocation_id issuer method nonce operation target_uri trusted_issuer public_key key_id expires_at
    grant_id holder_thumbprint issued_at not_before decoded grant_hash jcs_bytes proof_id request_hash
    proof_issued_at signature grant_compact holder_public_key anchor_bytes archive_bytes
    archive_chunks archive_header_bytes chain_row_bytes chain_rows key_transitions
    object_version_bytes anchor_id anchored_at chain_hash chain_id commitment previous_hash
    sequence bytes hash rows first_sequence last_sequence row_count last_hash key_fingerprint
    current_key_id current_key_fingerprint current_public_key next_key_id next_key_fingerprint
    next_public_key transition_id effective_at start_anchor end_anchor transitions chunks digest
    byte_count keys valid_from valid_before verification trust authorization start_anchor_id
    start_anchored_at start_key_fingerprint end_anchor_id end_anchored_at end_key_fingerprint
    transition_count object_version version chain header start_anchor_parsed end_anchor_parsed
    transition_parsed index index_bytes cases raws case_ids id surface class input expected
    bound_profile tamper verdict agree agreed disagreed agreement exit_status total kid
    issuer_key_fingerprint matched_audience major attestor attestor_key_id
    attestor_key_fingerprint subject_key_id subject_key_fingerprint subject_public_key role custody_class jti
    nbf exp now content_bytes iss aud sub profile profile_digest content_digest gen prev iat
    subject action approver_role fingerprint key max_lifetime max_staleness record_bytes request_id
    resource_count resources revision_digest roles trust_domain
bounds_digest
statement_digest
sandbox_bounds
issuer_key_id
build_identity
decision_id
seen_nonces
working_directory
roots
tool_servers
bounds_statement
statement_context
session_context
trusted_host
host_key_id
mechanisms
intent
file_system_roots
command_patterns
network_destinations
publication
fields
responder
responder_key_id
responder_key_fingerprint
status
request_digest
body_digest
context_digest
provenance
content
response_body_bytes
budget
grant_digest
unit
allot
seq
window_start
window_end
min_seq
max_age
artifact_bytes
artifact_digest
artifact_format
limit
context
authority_scope
caller_identity
record_id
retention
location
generation
retention_location_bytes
required_capabilities
transit_metadata_keys
request
session_id
selected_option
allowed_options
grant
proof
context
requester
initiator
basis
profile_revision
effects
form
domain
environment
realm
application
document_digest
case_id
revision
slot
credential_id
authenticator_data
client_data_json
person
rp_id
origin
time
separation
credential
sign_count
backup_eligible
backed_up
window_seconds
max_count
sum_path
max_sum
distinct_path
max_distinct
release_on_final_result
terms_digest
target
preconditions
purpose
effect
assertion_digest
  )a

  def check(root, opts \\ []) do
    root = Path.expand(root)

    violations =
      project_violations(root) ++
        source_violations(root) ++
        if Keyword.get(opts, :compiled, true),
          do: check_compiled(root),
          else: []

    violations
    |> Enum.uniq()
    |> Enum.sort_by(&{&1.category, &1.path, &1.detail})
  end

  # A caller that compiled another checkout into a build path of its own passes that path;
  # otherwise the root's build resolves as a Mix process in that root would place it.
  def check_compiled(root, opts \\ []) do
    build_path =
      Keyword.get_lazy(opts, :build_path, fn ->
        BoundedAuthorityProtocol.BuildPath.resolve(root)
      end)

    path = Path.join(build_path, "lib/bounded_authority_protocol/ebin")
    ebin_paths = if File.dir?(path), do: [path], else: []

    case ebin_paths do
      [] ->
        [
          violation(
            :compiled_artifact,
            build_path,
            "compiled bounded_authority_protocol application is missing"
          )
        ]

      ebin_paths ->
        ebin_paths
        |> Enum.flat_map(&compiled_violations/1)
        |> Enum.uniq()
        |> Enum.sort_by(&{&1.category, &1.path, &1.detail})
    end
  end

  @doc """
  Includes every pinned beam, whether covered by exact exports or a dynamic-call-count allowance. `check_compiled` inspects only
  beams that EXIST, so without this a pinned module's deletion or rename removes its beam and no
  export check runs: a pinned public surface could vanish with the gate green. The
  keys-subset-of-present assertion (below) closes that: `Map.keys(allowances)` MUST be a subset of
  the compiled beams.
  """
  @spec pinned_beams() :: [binary()]
  def pinned_beams do
    (Map.keys(@compiled_export_allowances) ++ Map.keys(@compiled_dynamic_allowances))
    |> Enum.uniq()
  end

  @doc "The package 1.x stable modules, as module-name strings."
  @spec stable_modules() :: [binary()]
  def stable_modules, do: @stable_modules

  @doc """
  Exported names outside the stable surface: module-name strings and `Module.fun/arity` strings.
  """
  @spec excluded_surface() :: [binary()]
  def excluded_surface, do: @excluded_surface

  @doc "The pinned field set of every stable struct, keyed by module-name string."
  @spec public_struct_fields() :: %{binary() => [atom()]}
  def public_struct_fields, do: @public_struct_fields

  @doc """
  Violations for pinned beams absent from `present` (a MapSet of compiled beam basenames). Pure and
  public so its non-vacuity is unit-testable directly (drop one pinned key from a full present set,
  observe a violation).
  """
  @spec missing_pinned_beam_violations(MapSet.t()) :: [map()]
  def missing_pinned_beam_violations(present) do
    pinned_beams()
    |> Enum.reject(&MapSet.member?(present, &1))
    |> Enum.sort()
    |> Enum.map(fn beam ->
      violation(
        :public_surface,
        beam,
        "pinned module #{beam} is absent from the compiled application; a pinned surface was " <>
          "deleted or renamed without updating the export/dynamic allowance"
      )
    end)
  end

  def format(violations) do
    Enum.map_join(violations, "\n", fn violation ->
      "#{violation.category} #{violation.path}: #{violation.detail}"
    end)
  end

  defp project_violations(root) do
    path = Path.join(root, "mix.exs")

    with {:ok, source} <- File.read(path),
         {:ok, ast} <- Code.string_to_quoted(source, file: path),
         {:ok, dependencies} <- dependencies_from_ast(ast) do
      application_violations(ast) ++
        dependency_violations(dependencies) ++
        ignore_modules_violations(ast)
    else
      {:error, reason} ->
        [
          violation(
            :project_parse_failure,
            "mix.exs",
            inspect(reason, limit: 10, printable_limit: 200)
          )
        ]
    end
  end

  # Carve-out pin: the test_coverage ignore_modules list must equal EXACTLY
  # [BoundedAuthorityProtocol.Conformance.Cli.Main], the escript entry whose only behavior is
  # System.halt (untestable in-VM). A second entry or a missing entry is a violation: a second
  # entry hides untested code, a missing entry fails the coverage threshold.
  @cli_main_module "BoundedAuthorityProtocol.Conformance.Cli.Main"

  # The CLI I/O carve-out module. A fully-qualified reference to it (or a submodule) from OUTSIDE
  # the conformance directory leaks the impure CLI into the pure core; the bare-alias form is
  # already caught by the module-allowance discipline, but the fully-qualified form otherwise passes
  # through the blanket `root == "BoundedAuthorityProtocol"` allow. Only Cli.Main (the escript entry,
  # itself inside conformance/) and in-conformance/ references are exempt.
  @conformance_dir "lib/bounded_authority_protocol/conformance/"

  defp ignore_modules_violations(ast) do
    case ignore_modules_from_ast(ast) do
      {:ok, [@cli_main_module]} ->
        []

      {:ok, other} ->
        [
          violation(
            :ignore_modules_drift,
            "mix.exs",
            "test_coverage ignore_modules must equal exactly [#{@cli_main_module}], got: #{inspect(other)}"
          )
        ]

      :error ->
        [
          violation(
            :ignore_modules_drift,
            "mix.exs",
            "test_coverage ignore_modules is missing or unparseable"
          )
        ]
    end
  end

  defp ignore_modules_from_ast(ast) do
    {_ast, ignore} =
      Macro.prewalk(ast, nil, fn
        # In a keyword-list literal (`[test_coverage: [...]]`), keyword pairs are 2-tuples.
        {:test_coverage, opts} = node, _acc when is_list(opts) ->
          {node, Keyword.get(opts, :ignore_modules)}

        node, acc ->
          {node, acc}
      end)

    case ignore do
      nil -> :error
      value -> {:ok, ignore_module_names(value)}
    end
  end

  defp ignore_module_names({:__aliases__, _, segments}) do
    [Enum.join(segments, ".")]
  end

  defp ignore_module_names(list) when is_list(list) do
    Enum.map(list, fn
      {:__aliases__, _, segments} -> Enum.join(segments, ".")
      name when is_atom(name) -> Atom.to_string(name)
    end)
  end

  defp ignore_module_names(_), do: []

  defp dependencies_from_ast(ast) do
    {_ast, bodies} =
      Macro.prewalk(ast, [], fn
        {:defp, _meta, [{:deps, _call_meta, args}, [do: body]]} = node, acc
        when args in [nil, []] ->
          {node, [body | acc]}

        node, acc ->
          {node, acc}
      end)

    case bodies do
      [body] when is_list(body) ->
        body
        |> Enum.map(&dependency_from_ast/1)
        |> collect_ok()

      [] ->
        {:error, :missing_deps_function}

      _many ->
        {:error, :ambiguous_deps_function}
    end
  end

  defp dependency_from_ast({:{}, _meta, [app, requirement, options]})
       when is_atom(app) and is_binary(requirement) and is_list(options) do
    if Keyword.keyword?(options) do
      {:ok, %{app: app, requirement: requirement, options: options}}
    else
      {:error, {:invalid_dependency_options, app}}
    end
  end

  defp dependency_from_ast({app, requirement})
       when is_atom(app) and is_binary(requirement) do
    {:ok, %{app: app, requirement: requirement, options: []}}
  end

  defp dependency_from_ast(other), do: {:error, {:invalid_dependency, Macro.to_string(other)}}

  defp collect_ok(results) do
    case Enum.find(results, &match?({:error, _reason}, &1)) do
      nil -> {:ok, Enum.map(results, fn {:ok, value} -> value end)}
      error -> error
    end
  end

  defp application_violations(ast) do
    {_ast, findings} =
      Macro.prewalk(ast, [], fn
        {kind, _meta, [{:application, _call_meta, _args}, [do: body]]} = node, acc
        when kind in [:def, :defp] ->
          if body == [extra_applications: [:crypto]] do
            {node, acc}
          else
            {node,
             [
               violation(
                 :application_callback,
                 "mix.exs",
                 "application/0 must be exactly [extra_applications: [:crypto]]"
               )
               | acc
             ]}
          end

        {:mod, _value} = node, acc ->
          {node,
           [
             violation(:application_callback, "mix.exs", "application mod entry is forbidden")
             | acc
           ]}

        node, acc ->
          {node, acc}
      end)

    findings
  end

  defp dependency_violations(dependencies) do
    by_app = Map.new(dependencies, &{&1.app, &1})

    unexpected =
      dependencies
      |> Enum.reject(&Map.has_key?(@approved_dependencies, &1.app))
      |> Enum.map(fn dependency ->
        violation(
          :dependency_policy,
          "mix.exs",
          "unapproved dependency #{inspect(dependency.app)}"
        )
      end)

    missing =
      @approved_dependencies
      |> Map.keys()
      |> Enum.reject(&Map.has_key?(by_app, &1))
      |> Enum.map(fn app ->
        violation(
          :dependency_policy,
          "mix.exs",
          "approved development tool #{inspect(app)} is missing"
        )
      end)

    invalid =
      dependencies
      |> Enum.flat_map(fn dependency ->
        case Map.fetch(@approved_dependencies, dependency.app) do
          :error ->
            []

          {:ok, environments} ->
            dependency_option_violations(dependency, environments)
        end
      end)

    unexpected ++ missing ++ invalid
  end

  defp dependency_option_violations(dependency, environments) do
    options = dependency.options
    only = options |> Keyword.get(:only) |> List.wrap() |> Enum.sort()
    expected_only = Enum.sort(environments)

    checks = [
      {only == expected_only, "only must be #{inspect(expected_only)}, got #{inspect(only)}"},
      {Keyword.get(options, :runtime) == false, "runtime must be false"},
      {not Keyword.has_key?(options, :path), "path dependencies are forbidden"},
      {not Keyword.has_key?(options, :git), "git dependencies are forbidden"},
      {not Keyword.has_key?(options, :github), "GitHub dependencies are forbidden"}
    ]

    for {passed?, detail} <- checks,
        not passed? do
      violation(
        :dependency_policy,
        "mix.exs",
        "#{inspect(dependency.app)} #{detail}"
      )
    end
  end

  defp source_violations(root) do
    [
      Path.join(root, "lib/bounded_authority_protocol.ex"),
      Path.join(root, "lib/bounded_authority_protocol/**/*.ex")
    ]
    |> Enum.flat_map(&Path.wildcard(&1, match_dot: true))
    |> Enum.sort()
    |> Enum.flat_map(&source_file_violations(&1, root))
  end

  defp source_file_violations(path, root) do
    relative = Path.relative_to(path, root)

    with {:ok, source} <- File.read(path),
         {:ok, ast} <- Code.string_to_quoted(source, file: path) do
      source_node_violations(ast, relative, %{}) ++
        source_dynamic_allowance_violations(ast, relative) ++
        source_contract_violations(ast, relative)
    else
      {:error, reason} ->
        [
          violation(
            :parse_failure,
            relative,
            inspect(reason, limit: 10, printable_limit: 200)
          )
        ]
    end
  end

  # A short name only inherits package identity from a preceding lexical alias.
  defp source_node_violations({:__block__, _, expressions}, path, aliases) do
    {violations, _aliases} =
      Enum.flat_map_reduce(expressions, aliases, fn expression, bindings ->
        findings = source_node_violations(expression, path, bindings)
        {findings, bind_source_aliases(expression, bindings)}
      end)

    violations
  end

  defp source_node_violations({:alias, _, [target | options]}, path, aliases) do
    Enum.flat_map(source_alias_targets(target, options, aliases), fn {target, options} ->
      alias_shadow_violations(target, options, path) ++ node_violations(target, path)
    end)
  end

  defp source_node_violations({:__aliases__, _, _} = alias_ast, path, aliases),
    do: node_violations(expand_source_alias(alias_ast, aliases), path)

  defp source_node_violations(
         {{:., dot_meta, [module, function]}, meta, args} = node,
         path,
         aliases
       ) do
    expanded = {{:., dot_meta, [expand_source_alias(module, aliases), function]}, meta, args}
    node_violations(expanded, path) ++ source_children(node, path, aliases)
  end

  defp source_node_violations(node, path, aliases),
    do: node_violations(node, path) ++ source_children(node, path, aliases)

  defp source_children(node, path, aliases) when is_tuple(node) do
    node |> Tuple.to_list() |> source_children(path, aliases)
  end

  defp source_children(nodes, path, aliases) when is_list(nodes),
    do: Enum.flat_map(nodes, &source_node_violations(&1, path, aliases))

  defp source_children(_node, _path, _aliases), do: []

  defp bind_source_aliases({:alias, _, [target | options]}, aliases) do
    Enum.reduce(source_alias_targets(target, options, aliases), aliases, fn
      {{:__aliases__, _, segments} = target, options}, bindings ->
        binding = alias_binding_name(target, options)
        Map.put(bindings, binding, segments)

      {target, options}, bindings ->
        Map.delete(bindings, alias_binding_name(target, options))
    end)
  end

  defp bind_source_aliases(_expression, aliases), do: aliases

  defp source_alias_targets(
         {{:., _, [{:__aliases__, _, _} = base, :{}]}, _, members},
         [],
         aliases
       ) do
    {:__aliases__, _, prefix} = expand_source_alias(base, aliases)

    Enum.map(members, fn {:__aliases__, meta, suffix} ->
      {{:__aliases__, meta, prefix ++ suffix}, []}
    end)
  end

  defp source_alias_targets(target, options, aliases),
    do: [{expand_source_alias(target, aliases), List.first(options, [])}]

  defp expand_source_alias({:__aliases__, meta, [root | suffix]} = alias_ast, aliases)
       when is_atom(root) do
    case Map.fetch(aliases, Atom.to_string(root)) do
      {:ok, prefix} -> {:__aliases__, meta, prefix ++ suffix}
      :error -> alias_ast
    end
  end

  defp expand_source_alias(alias_ast, _aliases), do: alias_ast

  defp source_dynamic_allowance_violations(ast, path)
       when path in [
              "lib/bounded_authority_protocol/session_bounds/codec.ex",
              "lib/bounded_authority_protocol/conformance/session_bounds.ex",
              "lib/bounded_authority_protocol/query_projection.ex",
              "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex"
            ] do
    {_ast, count} =
      Macro.prewalk(ast, 0, fn
        {{:., _, [_callable]}, _, args} = node, count when is_list(args) ->
          {node, count + 1}

        node, count ->
          {node, count}
      end)

    if count == 1,
      do: [],
      else: [
        violation(
          :dynamic_dispatch,
          path,
          "source dynamic-call allowance expected 1, got #{count}"
        )
      ]
  end

  defp source_dynamic_allowance_violations(
         ast,
         "lib/bounded_authority_protocol/v2/runtime.ex" = path
       ) do
    {_ast, count} =
      Macro.prewalk(ast, 0, fn
        {{:., _dot_meta, [_callable_ast]}, _meta, args} = node, count when is_list(args) ->
          {node, count + 1}

        node, count ->
          {node, count}
      end)

    if count == 2 do
      []
    else
      [
        violation(
          :dynamic_dispatch,
          path,
          "source dynamic-call allowance expected 2, got #{count}"
        )
      ]
    end
  end

  defp source_dynamic_allowance_violations(
         ast,
         "lib/bounded_authority_protocol/v3/runtime.ex" = path
       ) do
    {_ast, count} =
      Macro.prewalk(ast, 0, fn
        {{:., _dot_meta, [_callable_ast]}, _meta, args} = node, count when is_list(args) ->
          {node, count + 1}

        node, count ->
          {node, count}
      end)

    if count == 2 do
      []
    else
      [
        violation(
          :dynamic_dispatch,
          path,
          "source dynamic-call allowance expected 2, got #{count}"
        )
      ]
    end
  end

  defp source_dynamic_allowance_violations(
         ast,
         "lib/bounded_authority_protocol/v1/runtime.ex" = path
       ) do
    {_ast, count} =
      Macro.prewalk(ast, 0, fn
        {{:., _dot_meta, [_callable_ast]}, _meta, args} = node, count when is_list(args) ->
          {node, count + 1}

        node, count ->
          {node, count}
      end)

    if count == 2 do
      []
    else
      [
        violation(
          :dynamic_dispatch,
          path,
          "source dynamic-call allowance expected 2, got #{count}"
        )
      ]
    end
  end

  defp source_dynamic_allowance_violations(_ast, _path), do: []

  defp source_contract_violations(
         ast,
         "lib/bounded_authority_protocol/v1/fixed_bytes.ex" = path
       ) do
    {_ast, counts} =
      Macro.prewalk(ast, %{hash_equals: 0, ordinary_equality: 0}, fn
        {{:., _dot_meta, [:crypto, :hash_equals]}, _call_meta, [_left, _right]} = node, counts ->
          {node, %{counts | hash_equals: counts.hash_equals + 1}}

        {operator, _meta, [_left, _right]} = node, counts when operator in [:==, :===] ->
          {node, %{counts | ordinary_equality: counts.ordinary_equality + 1}}

        node, counts ->
          {node, counts}
      end)

    if counts == %{hash_equals: 1, ordinary_equality: 1} do
      []
    else
      [
        violation(
          :crypto_contract,
          path,
          "fixed-byte equality must contain one length equality and exactly one :crypto.hash_equals/2"
        )
      ]
    end
  end

  defp source_contract_violations(_ast, _path), do: []

  defp node_violations(
         {{:., _, [{variable, _, context}, field]}, _, []},
         "lib/bounded_authority_protocol/query_projection.ex"
       )
       when is_atom(variable) and is_atom(context) and
              field in [:resource, :field, :arguments, :filter, :selections, :sort, :page],
       do: []

  defp node_violations({{:., _dot_meta, [target, field]}, _meta, []}, path)
       when path in @evidence_archive_source_paths and is_tuple(target) and
              elem(target, 0) != :__aliases__ and field in @evidence_archive_fields,
       do: []

  defp node_violations({:__aliases__, _meta, segments}, path) do
    root = alias_root(segments)
    name = alias_name(segments)

    category =
      cond do
        conformance_cli_leak?(name, path) -> :unapproved_runtime
        root == "BoundedAuthorityProtocol" -> nil
        root == :dynamic -> :dynamic_module
        root in @approved_local_aliases -> nil
        approved_source_module?(path, root) -> nil
        root in ~w(ArgumentError Base ErlangError Exception Kernel Map) -> nil
        category = module_category(root) -> category
        true -> :unapproved_runtime
      end

    category_violation(category, path, "forbidden module #{name}")
  end

  defp node_violations({directive, _meta, [target | _options]}, path)
       when directive in [:import, :require, :use] do
    target_name = module_name(target)

    if package_owned_module?(target_name) do
      []
    else
      category_violation(
        :unapproved_runtime,
        path,
        "external #{directive} is forbidden"
      )
    end
  end

  defp node_violations(
         {:@, _meta, [{attribute, _attribute_meta, _arguments}]},
         path
       )
       when attribute in @implicit_execution_attributes do
    category_violation(
      :unapproved_runtime,
      path,
      "implicit execution hook @#{attribute} is forbidden"
    )
  end

  defp node_violations(
         {{:., _dot_meta, [{variable, _variable_meta, context}, field]}, _meta, []},
         _path
       )
       when is_atom(variable) and is_atom(context) and field in @approved_struct_fields,
       do: []

  defp node_violations(
         {{:., _dot_meta, [{:__aliases__, _alias_meta, [:Map]}, :merge]}, _meta, args},
         _path
       )
       when length(args) == 2,
       do: []

  defp node_violations({{:., _dot_meta, [module_ast, function]}, _meta, _args}, path)
       when is_atom(function) do
    module = module_name(module_ast)

    cond do
      approved_source_call?(path, module, function) ->
        []

      conformance_cli_leak?(module, path) ->
        category_violation(
          :unapproved_runtime,
          path,
          "forbidden call #{format_call(module_ast, function)}"
        )

      module in @approved_local_aliases ->
        []

      true ->
        module
        |> mfa_category(function)
        |> category_violation(path, "forbidden call #{format_call(module_ast, function)}")
    end
  end

  defp node_violations({{:., _dot_meta, [_callable_ast]}, _meta, args}, path)
       when is_list(args) do
    if path in [
         "lib/bounded_authority_protocol/v1/runtime.ex",
         "lib/bounded_authority_protocol/v2/runtime.ex",
         "lib/bounded_authority_protocol/v3/runtime.ex",
         "lib/bounded_authority_protocol/conformance/runner.ex",
         "lib/bounded_authority_protocol/conformance/corpus.ex",
         "lib/bounded_authority_protocol/conformance/report.ex",
         "lib/bounded_authority_protocol/conformance/cli.ex",
         "lib/bounded_authority_protocol/session_bounds/codec.ex",
         "lib/bounded_authority_protocol/offline_grant.ex",
         "lib/bounded_authority_protocol/delegation.ex",
         "lib/bounded_authority_protocol/budget_assertion.ex",
         "lib/bounded_authority_protocol/conformance/session_bounds.ex",
         "lib/bounded_authority_protocol/query_projection.ex",
         "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex"
       ] do
      []
    else
      category_violation(
        :dynamic_dispatch,
        path,
        "forbidden first-class function invocation/#{length(args)}"
      )
    end
  end

  defp node_violations({function, _meta, args}, path)
       when is_atom(function) and is_list(args) do
    category =
      cond do
        function in @local_process_functions -> :process
        function == :receive -> :process
        function in @kernel_callback_functions -> :dynamic_dispatch
        function in @local_protocol_dispatch_functions -> :dynamic_dispatch
        function == :apply -> :dynamic_dispatch
        function in [:binary_to_atom, :list_to_atom] -> :dynamic_module
        true -> nil
      end

    if function == :inspect and
         (path in @inspect_source_paths or path in @approval_struct_source_paths) do
      []
    else
      category_violation(category, path, "forbidden local call #{function}/#{length(args)}")
    end
  end

  defp node_violations(_node, _path), do: []

  defp alias_shadow_violations(target, options, path) do
    target_name = module_name(target)
    binding_name = alias_binding_name(target, options)

    if binding_name == "BoundedAuthorityProtocol" and not package_owned_module?(target_name) do
      category_violation(
        :unapproved_runtime,
        path,
        "external alias cannot shadow BoundedAuthorityProtocol"
      )
    else
      []
    end
  end

  defp package_owned_module?(module) do
    module = to_string(module)

    module == "BoundedAuthorityProtocol" or
      String.starts_with?(module, "BoundedAuthorityProtocol.") or
      String.starts_with?(module, "Inspect.BoundedAuthorityProtocol.")
  end

  defp module_name({:__aliases__, _meta, segments}), do: alias_name(segments)
  defp module_name(module) when is_atom(module), do: module
  defp module_name(_dynamic), do: :dynamic

  defp alias_root([{:__MODULE__, _meta, _context} | _rest]), do: "BoundedAuthorityProtocol"
  defp alias_root([segment | _rest]) when is_atom(segment), do: Atom.to_string(segment)
  defp alias_root(_segments), do: :dynamic

  defp alias_name(segments) do
    Enum.map_join(segments, ".", fn
      {:__MODULE__, _meta, _context} -> "BoundedAuthorityProtocol"
      segment when is_atom(segment) -> Atom.to_string(segment)
      segment -> Macro.to_string(segment)
    end)
  end

  # A fully-qualified BoundedAuthorityProtocol.Conformance.Cli(.Sub) reference from OUTSIDE the
  # conformance directory. Cli.Main (the escript entry) and any reference from within conformance/
  # are exempt. The bare-alias form is caught separately by the module-allowance discipline; this
  # closes the fully-qualified form that would otherwise pass the blanket BoundedAuthorityProtocol.*
  # allow.
  defp conformance_cli_leak?(module, path) when is_binary(module) do
    cli_carveout_module?(module) and not String.starts_with?(path, @conformance_dir)
  end

  defp conformance_cli_leak?(_module, _path), do: false

  # The Cli carve-out AND its Cli.Main escript entry (which does System.halt + delegates to Cli).
  # Cli.Main is NOT exempted here: nothing in lib legitimately references it (the escript entry
  # point is wired via mix.exs config, which the gate does not scan), so exempting it would let a
  # core module call Cli.Main.main/1 and reach System.halt through the pure core. In-conformance
  # references are exempted by the caller's path check, not by module identity.
  defp cli_carveout_module?(module) do
    module == "BoundedAuthorityProtocol.Conformance.Cli" or
      String.starts_with?(module, "BoundedAuthorityProtocol.Conformance.Cli.")
  end

  defp alias_binding_name(target, options) when is_list(options) do
    case Keyword.get(options, :as) do
      nil ->
        target
        |> module_name()
        |> to_string()
        |> String.split(".")
        |> List.last()

      alias_ast ->
        alias_ast |> module_name() |> to_string() |> String.split(".") |> List.last()
    end
  end

  defp alias_binding_name(target, _options), do: alias_binding_name(target, [])

  defp mfa_category(:dynamic, _function), do: :dynamic_dispatch

  defp mfa_category(module, _function) when is_atom(module) and module in [:file, :filelib],
    do: :filesystem

  defp mfa_category(module, _function)
       when is_atom(module) and
              module in [
                :diameter,
                :diameter_config,
                :diameter_peer,
                :diameter_sctp,
                :diameter_service,
                :diameter_tcp,
                :erl_epmd,
                :erpc,
                :ftp,
                :gen_sctp,
                :gen_tcp,
                :gen_tcp_socket,
                :gen_udp,
                :gen_udp_socket,
                :httpc,
                :httpd,
                :inets,
                :inet,
                :inet6_tcp,
                :inet6_udp,
                :inet_db,
                :inet_dns,
                :inet_res,
                :inet_tcp,
                :inet_udp,
                :net_adm,
                :net_kernel,
                :rpc,
                :socket,
                :socket_registry,
                :ssh,
                :ssh_connection,
                :ssl,
                :tftp
              ],
       do: :network

  defp mfa_category(:telemetry, _function), do: :telemetry

  defp mfa_category(module, _function)
       when module in [:atomics, :counters, :dets, :ets, :global, :persistent_term, :pg],
       do: :process

  defp mfa_category(:mnesia, _function), do: :database
  defp mfa_category(:os, _function), do: :system_env
  defp mfa_category(:rand, _function), do: :randomness

  defp mfa_category("Application", function) when function in @application_env_functions,
    do: :application_env

  defp mfa_category("Application", _function), do: :otp_service

  defp mfa_category("System", function) when function in @system_env_functions, do: :system_env
  defp mfa_category("System", function) when function in @system_clock_functions, do: :clock
  defp mfa_category("System", :cmd), do: :process
  defp mfa_category("System", :shell), do: :process

  defp mfa_category("DateTime", function) when function in [:now, :now!, :utc_now],
    do: :clock

  defp mfa_category("NaiveDateTime", :utc_now), do: :clock
  defp mfa_category("Date", :utc_today), do: :clock
  defp mfa_category("Time", :utc_now), do: :clock

  defp mfa_category("Process", function) when function in @process_dictionary_functions,
    do: :process_dictionary

  defp mfa_category("Process", function) when function in @process_functions, do: :process
  defp mfa_category("Process", _function), do: :process
  defp mfa_category("Kernel", :apply), do: :dynamic_dispatch
  defp mfa_category("Base", function) when function in [:url_decode64, :url_encode64], do: nil
  defp mfa_category("String", :valid?), do: nil
  defp mfa_category("URI", :new), do: nil

  defp mfa_category("Map", function)
       when function in [:fetch, :from_struct, :has_key?, :put, :to_list],
       do: nil

  defp mfa_category("Kernel", function) when function in [:struct!, :inspect], do: nil
  defp mfa_category("List", :delete), do: nil
  defp mfa_category("ArgumentError", :exception), do: nil
  defp mfa_category("ErlangError", _function), do: nil
  defp mfa_category("Exception", function) when function in [:exception, :normalize], do: nil
  defp mfa_category("Kernel.Utils", :raise), do: nil

  defp mfa_category("Kernel", function) when function in @local_process_functions,
    do: :process

  defp mfa_category("Kernel", function) when function in @kernel_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category("Kernel", function) when function in @local_protocol_dispatch_functions,
    do: :dynamic_dispatch

  defp mfa_category("Function", :capture), do: :dynamic_dispatch

  defp mfa_category("Map", function) when function in @map_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category("Keyword", function) when function in @keyword_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category("List", function) when function in @list_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category("MapSet", function) when function in @map_set_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category("String", function) when function in @string_callback_functions,
    do: :dynamic_dispatch

  defp mfa_category(:erlang, function) when function in @erlang_clock_functions, do: :clock

  defp mfa_category(:erlang, function) when function in @erlang_dictionary_functions,
    do: :process_dictionary

  defp mfa_category(:erlang, function) when function in [:apply, :make_fun],
    do: :dynamic_dispatch

  defp mfa_category(:erlang, function) when function in @erlang_process_functions, do: :process

  defp mfa_category(:crypto, function) when function in @crypto_random_functions,
    do: :randomness

  defp mfa_category(:public_key, function) when function in @public_key_random_functions,
    do: :randomness

  defp mfa_category(module, function) when is_atom(module) do
    cond do
      function in Map.get(@erlang_callback_functions, module, []) ->
        :dynamic_dispatch

      category = Map.get(@erlang_module_categories, module) ->
        category

      function in Map.get(@approved_erlang_runtime_functions, module, []) ->
        nil

      true ->
        :unapproved_runtime
    end
  end

  defp mfa_category("Code", function) when function in @code_evaluation_functions,
    do: :code_evaluation

  defp mfa_category("Module", function) when function in @dynamic_module_functions,
    do: :dynamic_module

  defp mfa_category("String", function) when function in [:to_atom, :to_existing_atom],
    do: :dynamic_module

  defp mfa_category(module, _function) when is_binary(module) do
    root = module |> String.split(".") |> List.first()

    cond do
      category = module_category(root) -> category
      root == "BoundedAuthorityProtocol" -> nil
      true -> :unapproved_runtime
    end
  end

  defp module_category(root), do: Map.get(@module_categories, root)

  defp approved_source_module?(path, root), do: root in approved_source_modules(path)

  defp approved_source_modules(path) when path in @approval_struct_source_paths, do: ~w(Inspect)

  defp approved_source_modules("lib/bounded_authority_protocol/approval_document.ex"),
    do: ~w(Access Atom Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/approval_document/codec.ex"),
    do: ~w(Enum String)

  defp approved_source_modules("lib/bounded_authority_protocol/approval_document/grants.ex"),
    do: ~w(Enum List MapSet)

  defp approved_source_modules("lib/bounded_authority_protocol/evidence_archive.ex"),
    do: ~w(Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/evidence_archive/codec.ex"),
    do: ~w(Atom Enum Keyword)

  defp approved_source_modules("lib/bounded_authority_protocol/effect_statement.ex"),
    do: ~w(Access Atom List)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex"
       ),
       do: ~w(Enum Map List Atom StringOrUri Inspect Inspect.Algebra)

  defp approved_source_modules("lib/bounded_authority_protocol/delegation.ex"),
    do: ~w(Access Enum Map List IO)

  defp approved_source_modules("lib/bounded_authority_protocol/offline_grant.ex"),
    do: ~w(Access Enum Map List)

  defp approved_source_modules("lib/bounded_authority_protocol/budget_assertion.ex"),
    do: ~w(Access Enum Map StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/host_projection.ex"),
    do: ~w(DateTime Enum List Regex String)

  defp approved_source_modules("lib/bounded_authority_protocol/query_projection.ex"),
    do: ~w(Access Enum Map MapSet NormalizedQuery String)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex"
       ),
       do: ~w(Enum Map)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_digest_state.ex"
       ),
       do: ~w(Inspect Integer)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex"
       ),
       do: ~w(Enum Map)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex"
       ),
       do: ~w(Enum List String)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex"
       ),
       do: ~w(Enum List Regex String)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/permission_answer/request_encoding.ex"
       ),
       do: ~w(Enum String)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/permission_answer.ex"),
    do: ~w(Access Enum Kernel Map MapSet String)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/detached_artifact.ex"),
    do: ~w(Access Atom Enum Map MapSet String)

  defp approved_source_modules(path) when path in @fact_source_paths, do: ~w(Inspect)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/consumption_chain.ex"),
    do: ~w(Access Enum Map List String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/signed_response/v1/codec.ex"),
    do: ~w(Access Atom Enum Map String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/budget_window/v1/codec.ex"),
    do: ~w(Access Atom Enum Map String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/role_attestation/v1/codec.ex"),
    do: ~w(Access Enum Map String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/session_bounds/codec.ex"),
    do: ~w(Access Enum Integer Map Regex String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/session_bounds.ex"),
    do: ~w(Access Enum Integer Map MapSet String)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/jcs.ex"),
    do: ~w(Enum Integer MapSet String)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/json.ex"),
    do: ~w(Atom Enum String)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/request_digest.ex"),
    do: ~w(Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/runtime.ex"),
    do: ~w(Access Enum LocalLoopbackUri MapSet String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/selector.ex"),
    do: ~w(Enum List MapSet String)

  defp approved_source_modules("lib/bounded_authority_protocol/v2/selector.ex"),
    do: ~w(Enum List String)

  # The v3 contract-major mirrors, plus the suite modules (EcJwk/Es256) the codecs pin.
  defp approved_source_modules("lib/bounded_authority_protocol/v3/runtime.ex"),
    do: ~w(Access EcJwk Es256 Enum MapSet String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/v3/selector.ex"),
    do: ~w(Enum List String)

  defp approved_source_modules("lib/bounded_authority_protocol/v3/request_digest.ex"),
    do: ~w(Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/v3/context_validation.ex"),
    do: ~w(String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/v3/ec_jwk.ex"),
    do: ~w(Es256)

  defp approved_source_modules("lib/bounded_authority_protocol/es256.ex"),
    do: ~w(Integer)

  defp approved_source_modules("lib/bounded_authority_protocol/v3/compact_jws.ex"),
    do: ~w(EcJwk)

  defp approved_source_modules(path)
       when path in [
              "lib/bounded_authority_protocol/v3/anchored_export_codec.ex",
              "lib/bounded_authority_protocol/v3/boundary_anchor_codec.ex",
              "lib/bounded_authority_protocol/v3/consumption_chain.ex",
              "lib/bounded_authority_protocol/v3/key_transition_codec.ex"
            ],
       do: ~w(Access EcJwk Es256 Enum Map String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/v2/request_digest.ex"),
    do: ~w(Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/v2/runtime.ex"),
    do: ~w(Access Enum MapSet String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/string_or_uri.ex"),
    do: ~w(String URI)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/context_validation.ex"),
    do: ~w(String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/v1/uri.ex"),
    do: ~w(Enum Integer List UriPath)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1/uri.ex"
       ),
       do: ~w(Enum Integer UriPath)

  defp approved_source_modules("lib/bounded_authority_protocol/uri_path.ex"),
    do: ~w(Enum List)

  defp approved_source_modules(path) when path in @inspect_source_paths, do: ~w(Inspect)

  defp approved_source_modules("lib/bounded_authority_protocol/diagnostic_rendering.ex"),
    do: ~w(Atom Integer String Tuple)

  defp approved_source_modules(path) when path in @chain_codec_source_paths,
    do: ~w(Access Enum Map String StringOrUri URI)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/profile_runner.ex"),
    do: ~w(Atom Enum Integer List Map)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/corpus.ex"),
    do: ~w(Access Bitwise Enum List Map MapSet String)

  # The role-attestation sibling profile (spec/bap-role-attestation-v1.md): the codec mirrors the chain codecs'
  # module set.
  defp approved_source_modules("lib/bounded_authority_protocol/content_assertion/v1/codec.ex"),
    do: ~w(Access Atom Enum Map String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/action_approval/v1.ex"),
    do: ~w(Enum MapSet String)

  defp approved_source_modules(
         "lib/bounded_authority_protocol/action_approval/v1/record_codec.ex"
       ),
       do: ~w(Enum String)

  defp approved_source_modules(path)
       when path in [
              "lib/bounded_authority_protocol/role_attestation/v1/codec.ex",
              "lib/bounded_authority_protocol/holder_custody_attestation/v1/codec.ex"
            ],
       do: ~w(Access Enum Map String StringOrUri)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/runner.ex"),
    do: ~w(Enum Map String)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/report.ex"),
    do: ~w(Enum)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/cli.ex"),
    do: ~w(File IO Keyword Mix Path)

  defp approved_source_modules("lib/bounded_authority_protocol/conformance/cli/main.ex"),
    do: ~w(Cli System)

  defp approved_source_modules(_path), do: []

  defp approved_source_call?(path, _module, :get)
       when path in [
              "lib/bounded_authority_protocol/approval_document.ex",
              "lib/bounded_authority_protocol/effect_statement.ex"
            ],
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/approval_document.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Access", :get},
           {"Atom", :to_string},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Enum", :map},
           {"Enum", :reduce_while},
           {"Enum", :reverse},
           {"Enum", :zip},
           {"Map", :new}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/approval_document/v2.ex",
         "Map",
         :pop!
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/approval_document/codec.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {"Enum", :all?},
           {"Map", :keys},
           {"Map", :new}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/approval_document/grants.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :reverse},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Enum", :reduce},
           {"List", :keyfind},
           {"Map", :keys},
           {"Map", :take},
           {"MapSet", :new},
           {"MapSet", :member?}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/approval_document/web_authn.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Map", :get},
           {"Map", :new},
           {:binary, :decode_unsigned}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/evidence_archive.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Base", :encode16},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Enum", :filter},
           {"Enum", :find},
           {"Enum", :map},
           {"Enum", :reduce_while},
           {"Enum", :sort}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/evidence_archive/codec.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Atom", :to_string},
           {"Enum", :all?},
           {"Enum", :find},
           {"Enum", :map},
           {"Enum", :reduce_while},
           {"Enum", :reverse},
           {"Keyword", :fetch!},
           {"Keyword", :keys},
           {"Map", :fetch!},
           {"Map", :new},
           {"Map", :pop},
           {"Map", :pop!}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/effect_statement.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Access", :get},
           {"Atom", :to_string},
           {"List", :keyfind},
           {"Map", :new}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/anchored_export_codec.ex",
         "Map",
         :take
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/consumption_chain.ex",
         "List",
         :keyfind
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :all?},
           {"Enum", :sort},
           {"List", :keydelete},
           {"List", :keyfind},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"String", :to_charlist}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/tool_call/schema.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :all?},
           {"Enum", :any?},
           {"List", :keyfind},
           {"Map", :get},
           {"Map", :new},
           {"Regex", :match?},
           {"String", :downcase},
           {"String", :split},
           {"String", :starts_with?}
         ]

  defp approved_source_call?(path, "Inspect.Algebra", :string)
       when path in @inspect_source_paths or path in @approval_struct_source_paths, do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/role_attestation/v1/codec.ex",
         module,
         function
       ),
       do:
         function == :get or
           {module, function} in [
             {"Access", :get},
             {"Enum", :map},
             {"Enum", :sort},
             {"Map", :new},
             {"String", :valid?},
             {"StringOrUri", :valid?}
           ]

  defp approved_source_call?(codec, module, function)
       when codec in [
              "lib/bounded_authority_protocol/content_assertion/v1/codec.ex",
              "lib/bounded_authority_protocol/signed_response/v1/codec.ex",
              "lib/bounded_authority_protocol/budget_window/v1/codec.ex"
            ],
       do:
         function == :get or
           {module, function} in [
             {"Access", :get},
             {"Atom", :to_string},
             {"Enum", :all?},
             {"Enum", :map},
             {"Enum", :reduce_while},
             {"Enum", :sort},
             {"Map", :fetch!},
             {"Map", :get},
             {"Map", :keys},
             {"Map", :new},
             {"Map", :take},
             {"String", :valid?},
             {"StringOrUri", :valid?}
           ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/digest.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :sort},
           {"Map", :keys}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/framing.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :all?},
           {"Enum", :map},
           {"Enum", :reduce},
           {"Map", :new},
           {:erlang, :iolist_size}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/artifact_digest_state.ex",
         "Integer",
         :to_string
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/permission_answer/request_encoding.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :all?},
           {"Enum", :sort},
           {"Enum", :uniq},
           {"Map", :keys},
           {"String", :valid?},
           {"String", :to_charlist}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/permission_answer.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :frequencies_by},
           {"Enum", :reject},
           {Access, :get},
           {Kernel, :to_string},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Enum", :flat_map},
           {"Enum", :map},
           {"Enum", :reduce},
           {"Enum", :reduce_while},
           {"Enum", :sort},
           {"Enum", :sum},
           {"Enum", :uniq},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"Access", :get},
           {"Base", :encode16},
           {"Kernel", :to_string},
           {"MapSet", :new},
           {"String", :split}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/detached_artifact.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Access", :get},
           {Access, :get},
           {"Atom", :to_string},
           {"Base", :encode16},
           {"Enum", :all?},
           {"Enum", :flat_map},
           {"Enum", :map},
           {"Enum", :member?},
           {"Enum", :reduce},
           {"Enum", :reduce_while},
           {"Enum", :reject},
           {"Enum", :sort},
           {"Enum", :uniq},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"MapSet", :new},
           {"MapSet", :size},
           {"String", :split}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/host_projection.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"DateTime", :from_iso8601},
           {"Enum", :all?},
           {"Enum", :reduce_while},
           {"Enum", :reverse},
           {"Enum", :sort},
           {"Enum", :uniq},
           {"List", :keyfind},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"Regex", :match?}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/query_projection.ex",
         module,
         function
       ),
       do:
         (module == Access and function == :get) or
           {module, function} in [
             {"NormalizedQuery", :t},
             {"Access", :get},
             {"Enum", :all?},
             {"Enum", :map},
             {"Enum", :reduce_while},
             {"Enum", :reverse},
             {"Enum", :sort},
             {"Enum", :sort_by},
             {"Enum", :uniq_by},
             {"Map", :get},
             {"Map", :keys},
             {"Map", :new},
             {"MapSet", :member?},
             {"MapSet", :new},
             {"MapSet", :put},
             {"String", :valid?}
           ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/session_bounds.ex",
         :dynamic,
         function
       ),
       do:
         function in ~w(bounds_digest statement_digest sandbox_bounds issuer_key_id build_identity decision_id seen_nonces working_directory roots tool_servers bounds_statement statement_context session_context trusted_host host_key_id mechanisms intent file_system_roots command_patterns network_destinations publication fields bounds clock_skew evaluation_time key_id public_key)a

  defp approved_source_call?(
         "lib/bounded_authority_protocol/session_bounds.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Integer", :to_string}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/session_bounds/codec.ex",
         :dynamic,
         function
       ),
       do:
         function in ~w(bounds_digest statement_digest sandbox_bounds issuer_key_id build_identity decision_id seen_nonces working_directory roots tool_servers bounds_statement statement_context session_context trusted_host host_key_id mechanisms intent file_system_roots command_patterns network_destinations publication fields bounds clock_skew evaluation_time key_id public_key)a

  defp approved_source_call?(
         "lib/bounded_authority_protocol/session_bounds/codec.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {Access, :get},
           {:binary, :bin_to_list},
           {"Access", :get},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Enum", :flat_map},
           {"Enum", :map},
           {"Enum", :map_reduce},
           {"Enum", :sort},
           {"Enum", :sort_by},
           {"Enum", :uniq},
           {"Enum", :uniq_by},
           {"Enum", :with_index},
           {"Integer", :to_string},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"Regex", :match?},
           {"String", :contains?},
           {"String", :split},
           {"String", :starts_with?},
           {"String", :to_charlist},
           {"StringOrUri", :valid?}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/session_bounds.ex",
         :dynamic,
         function
       ),
       do:
         function in ~w(bounds_digest statement_digest sandbox_bounds issuer_key_id build_identity decision_id seen_nonces working_directory roots tool_servers bounds_statement statement_context session_context trusted_host host_key_id mechanisms intent file_system_roots command_patterns network_destinations publication fields bounds clock_skew evaluation_time key_id public_key)a

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/session_bounds.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {Access, :get},
           {"Access", :get},
           {"Base", :encode16},
           {"Enum", :all?},
           {"Enum", :flat_map},
           {"Enum", :frequencies_by},
           {"Enum", :map},
           {"Enum", :reduce},
           {"Enum", :reduce_while},
           {"Enum", :sort},
           {"Enum", :uniq},
           {"Integer", :to_string},
           {"Map", :fetch!},
           {"Map", :keys},
           {"Map", :new},
           {"Map", :values},
           {"MapSet", :new},
           {"String", :split}
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/offline_grant.ex", module, function),
    do:
      (module == :dynamic and
         function in [:grant, :key_id, :limits, :count, :currency, :freshness, :value]) or
        {module, function} in [
          {Access, :get},
          {"Access", :get},
          {"Enum", :map},
          {"Enum", :sort},
          {"Map", :new},
          {"Map", :keys},
          {"Map", :delete},
          {"List", :keyreplace}
        ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/budget_assertion.ex",
         module,
         function
       ),
       do:
         (module == :dynamic and
            function in ~w(key_id jti iss aud grant_digest currency cap spent seq window_start window_end iat decoded signature message public_key valid_from valid_before issuer audiences expires_at bounds root_keys audience min_seq now version verification trust key_fingerprint digest grant parent_assertion child_assertion parent_grant child_grant parent_min_seq child_min_seq parent_digest)a) or
           {module, function} in [
             {Access, :get},
             {"Access", :get},
             {"Enum", :all?},
             {"Enum", :map},
             {"Enum", :sort},
             {"Enum", :uniq},
             {"Enum", :find},
             {"Map", :keys},
             {"Map", :new},
             {"Map", :put},
             {"__MODULE__.Link", :__struct__},
             {"__MODULE__.ExpectedLink", :__struct__},
             {"StringOrUri", :valid?},
             {:binary, :bin_to_list}
           ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/detached_artifact/consumption_record.ex",
         module,
         function
       ),
       do:
         (module == :dynamic and
            function in ~w(amount unit endpoint event_time grant_id invocation_id operation sequence integer_magnitude identifier_bytes operation_bytes artifact_bytes bounds record grant)a) or
           {module, function} in [
             {"Enum", :sort},
             {"Enum", :map},
             {"Enum", :all?},
             {"Map", :keys},
             {"Map", :fetch!},
             {"Map", :merge},
             {"Map", :delete},
             {"Atom", :to_string},
             {"List", :keyfind},
             {"StringOrUri", :valid?}
           ]

  defp approved_source_call?("lib/bounded_authority_protocol/delegation.ex", module, function),
    do:
      (module == :dynamic and
         function in ~w(parent_compact signer_public_key issuer grant_id audiences issued_at not_before expires_at holder_thumbprint operations depth offline limits grant parent_digest root_keys max_depth max_withdrawal_age evaluation_time clock_skew bounds grants withdrawal_assertion withdrawal_content public_key key_id valid_from valid_before integer_magnitude compact_bytes decoded_segment_bytes encoded_segment_bytes protected_segment payload_segment message content_bytes clock_skew count value window_end freshness currency attestor_key_id iat)a) or
        {module, function} in [
          {Access, :get},
          {"Access", :get},
          {"Map", :merge},
          {"V1", :{}},
          {"Enum", :all?},
          {"Enum", :any?},
          {"Enum", :map},
          {"Enum", :sort},
          {"Enum", :filter},
          {"Enum", :reject},
          {"Enum", :reduce},
          {"Enum", :uniq},
          {"Map", :keys},
          {"Map", :take},
          {"Map", :put},
          {"Map", :new},
          {"Map", :has_key?},
          {"List", :keyfind},
          {"List", :last},
          {"IO", :iodata_to_binary}
        ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/compact_jws.ex",
         module,
         function
       ),
       do: {module, function} in [{:binary, :match}, {"Map", :new}]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v3/compact_jws.ex",
         module,
         function
       ),
       do: {module, function} in [{:binary, :match}, {"Map", :new}]

  defp approved_source_call?("lib/bounded_authority_protocol/v3/ec_jwk.ex", module, function),
    do: {module, function} in [{"Map", :new}]

  defp approved_source_call?("lib/bounded_authority_protocol/es256.ex", module, function),
    do:
      {module, function} in [
        {:binary, :decode_unsigned},
        {:binary, :first},
        {"Integer", :mod}
      ]

  defp approved_source_call?("lib/bounded_authority_protocol/v3/runtime.ex", _module, :get),
    do: true

  defp approved_source_call?("lib/bounded_authority_protocol/v3/runtime.ex", :dynamic, function),
    do: function in [:name, :public_key, :operation, :session_id]

  defp approved_source_call?("lib/bounded_authority_protocol/v3/runtime.ex", module, function),
    do:
      {module, function} in [
        {:binary, :bin_to_list},
        {"Access", :get},
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :find_value},
        {"Enum", :map},
        {"Enum", :reverse},
        {"Enum", :sort},
        {"Map", :new},
        {"MapSet", :new},
        {"MapSet", :size},
        {"String", :valid?},
        {"StringOrUri", :valid?},
        {"URI", :new}
      ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v3/request_digest.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {"Enum", :all?},
           {"Enum", :reverse}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v3/anchored_export_codec.ex",
         _module,
         :get
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v3/anchored_export_codec.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:erlang, :iolist_to_binary},
           {"Access", :get},
           {"Enum", :map},
           {"Enum", :sort},
           {"Map", :new}
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/v3/selector.ex", module, function),
    do:
      {module, function} in [
        {"List", :keyfind},
        {"String", :valid?},
        {"Enum", :all?},
        {"Enum", :any?}
      ]

  defp approved_source_call?("lib/bounded_authority_protocol/v1/json.ex", module, function),
    do: {module, function} in [{"Atom", :to_string}, {"Enum", :sort}, {"String", :valid?}]

  defp approved_source_call?("lib/bounded_authority_protocol/v1/jcs.ex", module, function),
    do:
      {module, function} in [
        {:binary, :at},
        {:erlang, :float_to_binary},
        {:erlang, :iolist_size},
        {:erlang, :iolist_to_binary},
        {:unicode, :characters_to_binary},
        {"Enum", :map},
        {"Enum", :map_reduce},
        {"Enum", :sort_by},
        {"Integer", :to_string},
        {"MapSet", :new},
        {"MapSet", :size},
        {"String", :downcase},
        {"String", :pad_leading},
        {"String", :valid?},
        {"Enum", :reduce},
        {"MapSet", :member?},
        {"MapSet", :put}
      ]

  defp approved_source_call?("lib/bounded_authority_protocol/v1/jwk.ex", module, function),
    do: function == :to_string or {module, function} == {"Map", :new}

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/string_or_uri.ex",
         module,
         function
       ),
       do: {module, function} in [{:binary, :split}, {"String", :valid?}, {"URI", :new}]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/context_validation.ex",
         module,
         function
       ),
       do: {module, function} in [{"String", :valid?}, {"StringOrUri", :valid?}]

  defp approved_source_call?(path, module, function)
       when path in @chain_codec_source_paths do
    function == :get or
      {module, function} in [
        {:erlang, :iolist_to_binary},
        {"Access", :get},
        {"Enum", :map},
        {"Enum", :sort},
        {"Map", :new},
        {"String", :contains?},
        {"String", :valid?},
        {"StringOrUri", :valid?},
        {"URI", :new}
      ]
  end

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v1/request_digest.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {"Enum", :all?},
           {"Enum", :reverse}
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/v1/runtime.ex", module, function),
    do:
      {module, function} in [
        {:binary, :bin_to_list},
        {"Access", :get},
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :filter},
        {"Enum", :find_value},
        {"Enum", :map},
        {"Enum", :reverse},
        {"Enum", :sort},
        {"Map", :new},
        {"MapSet", :new},
        {"MapSet", :size},
        {"String", :contains?},
        {"String", :valid?},
        {"StringOrUri", :valid?},
        {"URI", :new},
        {"LocalLoopbackUri", :normalize}
      ] or
        (module == :dynamic and function in [:name, :public_key]) or
        function == :get

  defp approved_source_call?("lib/bounded_authority_protocol/v1/selector.ex", module, function),
    do:
      {module, function} in [
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :map},
        {"Enum", :zip},
        {"List", :keyfind},
        {"MapSet", :new},
        {"MapSet", :size},
        {"String", :valid?}
      ]

  defp approved_source_call?("lib/bounded_authority_protocol/v2/selector.ex", module, function),
    do:
      {module, function} in [
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :map},
        {"List", :keyfind},
        {"String", :valid?}
      ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v2/request_digest.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {"Enum", :all?},
           {"Enum", :reverse}
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/v2/runtime.ex", _module, :get),
    do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/v2/runtime.ex",
         :dynamic,
         function
       ),
       do:
         function in [
           :name,
           :public_key,
           :operation,
           :session_id,
           :limits,
           :offline_limits,
           :window_end
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/v2/runtime.ex", module, function),
    do:
      {module, function} in [
        {:binary, :bin_to_list},
        {"Access", :get},
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :find_value},
        {"Enum", :map},
        {"Enum", :reverse},
        {"Enum", :sort},
        {"Map", :new},
        {"MapSet", :new},
        {"MapSet", :size},
        {"String", :valid?},
        {"StringOrUri", :valid?},
        {"URI", :new},
        {"Map", :merge},
        {"Map", :keys}
      ]

  defp approved_source_call?("lib/bounded_authority_protocol/v1/uri.ex", module, function),
    do:
      {module, function} in [
        {:binary, :at},
        {:binary, :bin_to_list},
        {:binary, :match},
        {:binary, :matches},
        {:erlang, :iolist_to_binary},
        {"Enum", :all?},
        {"Enum", :any?},
        {"Enum", :reverse},
        {"Integer", :to_string},
        {"List", :last},
        {"UriPath", :normalize}
      ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/application_profile/local_loopback_http/v1/uri.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {:binary, :match},
           {"Enum", :all?},
           {"Enum", :any?},
           {"Integer", :to_string},
           {"UriPath", :normalize}
         ]

  defp approved_source_call?("lib/bounded_authority_protocol/uri_path.ex", module, function),
    do:
      {module, function} in [
        {:binary, :matches},
        {:erlang, :iolist_to_binary},
        {"Enum", :reverse},
        {"List", :last}
      ]

  defp approved_source_call?(path, "Inspect.Algebra", :string)
       when path in @inspect_source_paths,
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/diagnostic_rendering.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {:binary, :bin_to_list},
           {:erlang, :float_to_binary},
           {:erlang, :iolist_to_binary},
           {"Atom", :to_string},
           {"Integer", :to_string},
           {"String", :pad_leading},
           {"Tuple", :to_list}
         ]

  defp approved_source_call?(path, module, function)
       when path in [
              "lib/bounded_authority_protocol/role_attestation/v1/codec.ex",
              "lib/bounded_authority_protocol/holder_custody_attestation/v1/codec.ex"
            ] do
    function == :get or
      {module, function} in [
        {"Access", :get},
        {"Enum", :map},
        {"Enum", :sort},
        {"Map", :new},
        {"String", :valid?},
        {"StringOrUri", :valid?}
      ]
  end

  # Fixed-shape content codec: only pure helpers and compile-time-selected struct fields.
  defp approved_source_call?(
         "lib/bounded_authority_protocol/content_assertion/v1/codec.ex",
         module,
         function
       ) do
    function == :get or
      {module, function} in [
        {"Access", :get},
        {"Atom", :to_string},
        {"Enum", :all?},
        {"Enum", :map},
        {"Enum", :reduce_while},
        {"Enum", :sort},
        {"Map", :fetch!},
        {"Map", :get},
        {"Map", :keys},
        {"Map", :new},
        {"Map", :take},
        {"String", :valid?},
        {"StringOrUri", :valid?}
      ]
  end

  defp approved_source_call?(
         "lib/bounded_authority_protocol/action_approval/v1.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :member?},
           {"MapSet", :member?},
           {"MapSet", :new},
           {"MapSet", :put},
           {"String", :valid?}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/action_approval/v1/record_codec.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :all?},
           {"Enum", :dedup},
           {"Enum", :map},
           {"Enum", :reverse},
           {"Enum", :sort},
           {"Map", :get},
           {"Map", :new},
           {"String", :valid?}
         ]

  # CLI I/O carve-out: exact-path + exact-function allowances. cli.ex may use File.read/1,
  # File.ls/1, File.lstat/1 (entries are inspected without following links), File.write/2,
  # IO.binwrite/1,2 and Path.join/2 (the only filesystem/io calls in the verification tool's
  # loader/output path), plus Mix.Project.config/0 and Keyword.fetch!/2 in the compile-time
  # @version attribute (no Mix call reaches the compiled module). No halt here.
  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/cli.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"File", :read},
           {"File", :ls},
           {"File", :lstat},
           {"File", :write},
           {"IO", :binwrite},
           {"Keyword", :fetch!},
           {"Map", :get},
           {"Mix.Project", :config},
           {"Path", :join}
         ]

  # cli/main.ex is the escript entry: System.halt/1 only (delegates to Cli.run, which is an
  # approved_source_module above). This two-line entry performs no File/IO.
  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/cli/main.ex",
         "System",
         :halt
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/cli/main.ex",
         "Cli",
         :run
       ),
       do: true

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/profile_runner.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Atom", :to_string},
           {"Base", :decode16!},
           {"Base", :encode16},
           {"Base", :url_decode64!},
           {"Base", :url_encode64},
           {"Enum", :all?},
           {"Enum", :count},
           {"Enum", :flat_map},
           {"Enum", :frequencies_by},
           {"Enum", :intersperse},
           {"Enum", :map},
           {"Enum", :reduce_while},
           {"Enum", :reverse},
           {"Enum", :sort},
           {"Enum", :split_with},
           {"Enum", :uniq},
           {"Integer", :to_string},
           {"List", :keyfind},
           {"Map", :delete},
           {"Map", :drop},
           {"Map", :fetch},
           {"Map", :fetch!},
           {"Map", :from_struct},
           {"Map", :keys},
           {"Map", :get},
           {"Map", :has_key?},
           {"Map", :values},
           {"Map", :new},
           {"Map", :put},
           {:erlang, :iolist_to_binary}
         ]

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/corpus.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Base", :encode16},
           {"Bitwise", :bxor},
           {"Enum", :all?},
           {"Enum", :flat_map},
           {"Enum", :map},
           {"Enum", :reduce},
           {"Enum", :reduce_while},
           {"Enum", :reject},
           {"Enum", :sort_by},
           {"List", :keyfind},
           {"Map", :delete},
           {"Map", :fetch!},
           {"Map", :get},
           {"Map", :keys},
           {"Map", :new},
           {"Map", :update},
           {"MapSet", :equal?},
           {"MapSet", :new},
           {"MapSet", :size},
           {"String", :ends_with?},
           {"String", :split}
         ] or function == :get

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/runner.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Base", :url_decode64!},
           {"Enum", :all?},
           {"Enum", :map},
           {"Enum", :flat_map},
           {"Enum", :reject},
           {"Enum", :reduce_while},
           {"Enum", :reverse},
           {"Enum", :sort_by},
           {"Map", :delete},
           {"Map", :fetch!},
           {"Map", :get},
           {"Map", :new},
           {"String", :ends_with?},
           {"String", :split}
         ] or function == :get

  defp approved_source_call?(
         "lib/bounded_authority_protocol/conformance/report.ex",
         module,
         function
       ),
       do:
         {module, function} in [
           {"Enum", :count},
           {"Enum", :flat_map},
           {"Map", :get}
         ]

  defp approved_source_call?(_path, _module, _function), do: false

  defp category_violation(nil, _path, _detail), do: []
  defp category_violation(category, path, detail), do: [violation(category, path, detail)]

  defp format_call(module_ast, function) do
    "#{Macro.to_string(module_ast)}.#{function}"
  end

  defp compiled_violations(ebin_path) do
    app_path = Path.join(ebin_path, "bounded_authority_protocol.app")
    beam_paths = ebin_path |> Path.join("*.beam") |> Path.wildcard()
    present = MapSet.new(beam_paths, &Path.basename/1)

    app_metadata_violations(app_path) ++
      missing_pinned_beam_violations(present) ++
      Enum.flat_map(beam_paths, &beam_violations/1)
  end

  defp app_metadata_violations(app_path) do
    case :file.consult(String.to_charlist(app_path)) do
      {:ok, [{:application, :bounded_authority_protocol, properties}]} ->
        applications = properties |> Keyword.get(:applications, []) |> Enum.sort()
        modules = properties |> Keyword.get(:modules, []) |> Enum.sort()

        [
          if(applications == [:crypto, :elixir, :kernel, :stdlib],
            do: nil,
            else:
              violation(
                :compiled_artifact,
                app_path,
                "applications must be [:crypto, :elixir, :kernel, :stdlib], got #{inspect(applications)}"
              )
          ),
          if(
            BoundedAuthorityProtocol in modules and
              Enum.all?(modules, fn module ->
                module
                |> Atom.to_string()
                |> String.replace_prefix("Elixir.", "")
                |> package_owned_module?()
              end),
            do: nil,
            else:
              violation(
                :compiled_artifact,
                app_path,
                "modules must remain inside BoundedAuthorityProtocol, got #{inspect(modules)}"
              )
          ),
          if(Keyword.has_key?(properties, :mod),
            do:
              violation(
                :application_callback,
                app_path,
                "compiled application contains a mod callback"
              ),
            else: nil
          )
        ]
        |> Enum.reject(&is_nil/1)

      {:ok, other} ->
        [
          violation(
            :compiled_artifact,
            app_path,
            "unexpected application metadata #{inspect(other, limit: 5)}"
          )
        ]

      {:error, reason} ->
        [
          violation(
            :compiled_artifact,
            app_path,
            "cannot read application metadata: #{inspect(reason)}"
          )
        ]
    end
  end

  defp beam_violations(path) do
    case :beam_lib.chunks(String.to_charlist(path), [:imports, :exports, :abstract_code]) do
      {:ok,
       {_module,
        [
          imports: imports,
          exports: exports,
          abstract_code: {:raw_abstract_v1, forms}
        ]}} ->
        import_violations(imports, path) ++
          export_violations(exports, path) ++
          abstract_violations(forms, path) ++ dynamic_allowance_violations(forms, path)

      {:error, _module, reason} ->
        [violation(:compiled_artifact, path, "cannot inspect BEAM imports: #{inspect(reason)}")]

      {:ok, {_module, _chunks}} ->
        [
          violation(
            :compiled_artifact,
            path,
            "compiled module is missing inspectable abstract code"
          )
        ]
    end
  end

  defp export_violations(exports, path) do
    case Map.fetch(@compiled_export_allowances, Path.basename(path)) do
      {:ok, expected} ->
        if Enum.sort(exports) == Enum.sort(expected) do
          []
        else
          [
            violation(
              :public_surface,
              path,
              "compiled exports must equal #{inspect(Enum.sort(expected))}, got #{inspect(Enum.sort(exports))}"
            )
          ]
        end

      :error ->
        []
    end
  end

  defp import_violations(imports, path) do
    Enum.flat_map(imports, fn {module, function, arity} ->
      case compiled_import_category(module, function, path) do
        nil ->
          []

        category ->
          [
            violation(
              category,
              path,
              "compiled import #{inspect(module)}.#{function}/#{arity}"
            )
          ]
      end
    end)
  end

  defp compiled_import_category(Elixir.Enum, :reduce, path) do
    if Path.basename(path) in [
         "Elixir.BoundedAuthorityProtocol.V1.AnchorFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportInput.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ArchivedObject.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Bounds.beam",
         "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchor.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ChainFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ChainInput.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ConsumptionEntry.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Credentials.beam",
         "Elixir.BoundedAuthorityProtocol.V1.DecodedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.V1.DecodedProof.beam",
         "Elixir.BoundedAuthorityProtocol.V1.EncodedAnchoredExport.beam",
         "Elixir.BoundedAuthorityProtocol.V1.EncodedConsumptionEntry.beam",
         "Elixir.BoundedAuthorityProtocol.V1.EnvelopeFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchor.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedAnchoredExport.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedChain.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedExport.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedKeyTransition.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedRequest.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Grant.beam",
         "Elixir.BoundedAuthorityProtocol.V1.GrantFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.HistoricalKeyChain.beam",
         "Elixir.BoundedAuthorityProtocol.V1.HistoricalPublicKey.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Json.Container.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Json.JsonValue.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Json.Root.beam",
         "Elixir.BoundedAuthorityProtocol.V1.KeyLocator.beam",
         "Elixir.BoundedAuthorityProtocol.V1.KeyTransition.beam",
         "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Operation.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Proof.beam",
         "Elixir.BoundedAuthorityProtocol.V1.SigningInput.beam",
         "Elixir.BoundedAuthorityProtocol.V1.TrustedIssuer.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Violation.beam",
         "Elixir.BoundedAuthorityProtocol.V2.AnchorFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.AnchoredExportFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.ChainFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.DecodedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.V2.DecodedProof.beam",
         "Elixir.BoundedAuthorityProtocol.V2.EnvelopeFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.Grant.beam",
         "Elixir.BoundedAuthorityProtocol.V2.GrantFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.KeyTransitionFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.Operation.beam",
         "Elixir.BoundedAuthorityProtocol.V2.Proof.beam",
         "Elixir.BoundedAuthorityProtocol.V3.AnchorFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.AnchoredExportFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.ChainFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.DecodedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.V3.DecodedProof.beam",
         "Elixir.BoundedAuthorityProtocol.V3.EnvelopeFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.Grant.beam",
         "Elixir.BoundedAuthorityProtocol.V3.GrantFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.KeyTransitionFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.Operation.beam",
         "Elixir.BoundedAuthorityProtocol.V3.Proof.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.Corpus.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.Runner.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.Report.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.Succession.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertionFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.DecodedContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ExpectedContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.Record.beam",
         "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.VerifiedApprovalFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Succession.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertionFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.DecodedContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion.beam",
         "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.AttestationFacts.beam",
         "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.DecodedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.ExpectedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.HolderCustodyAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.ExpectedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.ES256.V1.RoleAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.AttestationFacts.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.DecodedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.RoleAttestation.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Answer.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Cap.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Challenge.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Context.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Credential.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Document.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.ExpectedAnswer.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.GrantTerms.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.AnswerFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.Document.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.ExpectedAnswer.beam",
         "Elixir.BoundedAuthorityProtocol.EffectStatement.Expected.beam",
         "Elixir.BoundedAuthorityProtocol.EffectStatement.Facts.beam",
         "Elixir.BoundedAuthorityProtocol.EffectStatement.Statement.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.ChainPin.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.ExpectedGeneration.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.GenerationFacts.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Inventory.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Part.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Record.beam",
         "Elixir.BoundedAuthorityProtocol.EvidenceArchive.SegmentFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.beam",
         "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Grants.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifactHolder.beam",
         "Elixir.BoundedAuthorityProtocol.HostProjection.Declaration.beam",
         "Elixir.BoundedAuthorityProtocol.HolderAdmission.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedHolder.beam",
         "Elixir.BoundedAuthorityProtocol.V1.ExpectedInvocation.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.SessionBounds.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.PermissionAnswer.beam",
         "Elixir.BoundedAuthorityProtocol.Conformance.DetachedArtifact.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.Grant.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.DecodedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.Chain.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.Expected.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.ExpectedLeaf.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.ChainFacts.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.EnvelopeFacts.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Link.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.ExpectedLink.beam",
         "Elixir.BoundedAuthorityProtocol.Delegation.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Assertion.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Expected.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Decoded.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetAssertion.Facts.beam",
         "Elixir.BoundedAuthorityProtocol.OfflineGrant.Grant.beam",
         "Elixir.BoundedAuthorityProtocol.OfflineGrant.Limits.beam",
         "Elixir.BoundedAuthorityProtocol.OfflineGrant.Facts.beam",
         "Elixir.BoundedAuthorityProtocol.OfflineGrant.EnvelopeFacts.beam",
         "Elixir.BoundedAuthorityProtocol.OfflineGrant.DecodedGrant.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatement.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.BoundsStatementFacts.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedBoundsStatement.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.DecodedEnforcementAcknowledgment.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgment.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.EnforcementAcknowledgmentFacts.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedAcknowledgment.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedBoundsStatement.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.ExpectedSession.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.SandboxBounds.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionContext.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionIntent.beam",
         "Elixir.BoundedAuthorityProtocol.SessionBounds.SessionProof.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.DecodedProof.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Envelope.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.ExpectedAnswer.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.PermissionAnswerFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Proof.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.Request.beam",
         "Elixir.BoundedAuthorityProtocol.QueryProjection.NormalizedQuery.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.PreparedToolCall.beam",
         "Elixir.BoundedAuthorityProtocol.V1.Jcs.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryMembers.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RecoveryContext.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.RetainedPointer.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.OutsideFacts.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.DecodedProof.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact.beam",
         "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Proof.beam",
         "Elixir.BoundedAuthorityProtocol.V1.OutsideFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V2.OutsideFacts.beam",
         "Elixir.BoundedAuthorityProtocol.V3.OutsideFacts.beam",
         "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.DecodedSignedResponse.beam",
         "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.ExpectedSignedResponse.beam",
         "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.SignedResponse.beam",
         "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.SignedResponseFacts.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindow.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.BudgetWindowFacts.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.DecodedBudgetWindow.beam",
         "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.ExpectedBudgetWindow.beam"
       ],
       do: nil,
       else: :dynamic_dispatch
  end

  defp compiled_import_category(module, function, path) do
    module_string = module |> Atom.to_string() |> String.replace_prefix("Elixir.", "")

    cond do
      # Symmetric with the source-AST conformance_cli_leak? check (parallel construction paths must
      # enforce the same invariant): a compiled import of the Cli carve-out from a NON-conformance
      # beam leaks the CLI into the pure core. Catches a macro/codegen-emitted reference the source
      # scan cannot see. Cli.Main and in-conformance beams are exempt (as in the source path).
      cli_carveout_module?(module_string) and not conformance_beam?(path) ->
        :unapproved_runtime

      approved_compiled_import?(Path.basename(path), module, function) ->
        nil

      true ->
        compiled_mfa_category(module, function)
    end
  end

  defp conformance_beam?(path) do
    String.starts_with?(
      Path.basename(path),
      "Elixir.BoundedAuthorityProtocol.Conformance."
    )
  end

  defp approved_compiled_import?(beam, module, function) do
    {module, function} in case beam do
      "Elixir.BoundedAuthorityProtocol.DiagnosticRendering.beam" ->
        [
          {:binary, :bin_to_list},
          {:erlang, :atom_to_binary},
          {:erlang, :float_to_binary},
          {:erlang, :iolist_to_binary},
          {:erlang, :tuple_to_list},
          {String, :pad_leading}
        ]

      "Elixir.BoundedAuthorityProtocol.ApprovalDocument.beam" ->
        [
          {:erlang, :atom_to_binary},
          {:lists, :reverse},
          {Access, :get},
          {Atom, :to_string},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :map},
          {Enum, :reduce_while},
          {Enum, :reverse},
          {Enum, :zip},
          {Map, :new},
          {:erlang, :"=/="},
          {Function, :identity},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.beam" ->
        [{Map, :pop!}]

      "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Codec.beam" ->
        [
          {Enum, :__in__},
          {Enum, :member?},
          {:erlang, :abs},
          {Enum, :all?},
          {Map, :new},
          {Function, :identity},
          {Range, :new},
          {:binary, :bin_to_list},
          {:erlang, :"=/="},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Grants.beam" ->
        [
          {Enum, :reverse},
          {:lists, :reverse},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :member?},
          {Function, :identity},
          {List, :keyfind},
          {Map, :take},
          {MapSet, :new},
          {MapSet, :member?},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.ApprovalDocument.WebAuthn.beam" ->
        [
          {:lists, :member},
          {Map, :get},
          {Map, :new},
          {Function, :identity},
          {Range, :new},
          {:binary, :decode_unsigned},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.EvidenceArchive.beam" ->
        [
          {:erlang, :"=/="},
          {:lists, :member},
          {Base, :encode16},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :filter},
          {Enum, :find},
          {Enum, :map},
          {Enum, :reduce_while},
          {Enum, :sort}
        ]

      "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Codec.beam" ->
        [
          {:erlang, :"=/="},
          {:erlang, :atom_to_binary},
          {:lists, :member},
          {:lists, :reverse},
          {Atom, :to_string},
          {Function, :identity},
          {Keyword, :fetch!},
          {Keyword, :keys},
          {Map, :new},
          {Map, :pop},
          {Map, :pop!},
          {Range, :new},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :find},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reduce_while},
          {Enum, :reverse}
        ]

      "Elixir.BoundedAuthorityProtocol.EffectStatement.beam" ->
        [
          {:erlang, :atom_to_binary},
          {Access, :get},
          {Atom, :to_string},
          {List, :keyfind},
          {Function, :identity},
          {Range, :new},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.HostProjection.beam" ->
        [
          {:erlang, :"=/="},
          {:re, :import},
          {DateTime, :from_iso8601},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :member?},
          {Enum, :reduce_while},
          {Enum, :reverse},
          {Enum, :sort},
          {Enum, :uniq},
          {Function, :identity},
          {List, :keyfind},
          {Map, :get},
          {Map, :new},
          {Range, :new},
          {Regex, :match?},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.QueryProjection.beam" ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reduce_while},
          {Enum, :reverse},
          {Enum, :sort},
          {Enum, :sort_by},
          {Enum, :uniq_by},
          {Map, :get},
          {Map, :new},
          {MapSet, :member?},
          {MapSet, :put},
          {String, :valid?},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.ConsumptionChain.beam" ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {Range, :new},
          {String, :contains?},
          {String, :valid?},
          {URI, :new},
          {List, :keyfind}
        ]

      codec_beam
      when codec_beam in [
             "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchorCodec.beam",
             "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionCodec.beam"
           ] ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {Range, :new},
          {String, :contains?},
          {String, :valid?},
          {URI, :new}
        ]

      sibling_codec_beam
      when sibling_codec_beam in [
             "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Codec.beam",
             "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.Codec.beam",
             "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.Codec.beam"
           ] ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :map},
          {Enum, :reduce_while},
          {Enum, :sort},
          {Map, :get},
          {Map, :new},
          {Map, :take},
          {:maps, :keys},
          {:erlang, :atom_to_binary}
        ]

      "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.Codec.beam" ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {Range, :new},
          {String, :valid?}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.beam" ->
        [
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :all?},
          {Enum, :sort},
          {Function, :identity},
          {List, :keydelete},
          {List, :keyfind},
          {Map, :get},
          {Map, :new},
          {Range, :new},
          {String, :to_charlist},
          {:erlang, :"=/="},
          {:lists, :member},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.Schema.beam" ->
        [
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :all?},
          {Enum, :any?},
          {List, :keyfind},
          {Map, :get},
          {Map, :new},
          {Regex, :match?},
          {String, :downcase},
          {String, :split},
          {String, :starts_with?},
          {:re, :import}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest.beam" ->
        [{Enum, :sort}, {:maps, :keys}]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing.beam" ->
        [{Enum, :all?}, {Enum, :map}, {Map, :new}, {:erlang, :iolist_size}]

      "Elixir.BoundedAuthorityProtocol.Conformance.SessionBounds.beam" ->
        [
          {:lists, :reverse},
          {Access, :get},
          {Base, :encode16},
          {Base, :url_encode64},
          {Enum, :all?},
          {Enum, :flat_map},
          {Enum, :frequencies_by},
          {Enum, :map},
          {Enum, :reduce},
          {Enum, :reduce_while},
          {Enum, :sort},
          {Enum, :uniq},
          {Function, :identity},
          {Map, :new},
          {MapSet, :new},
          {Range, :new},
          {String, :split},
          {:crypto, :hash},
          {:elixir_erl_pass, :no_parens_remote},
          {:erlang, :++},
          {:erlang, :-},
          {:erlang, :"=:="},
          {:erlang, :==},
          {:erlang, :byte_size},
          {:erlang, :element},
          {:erlang, :error},
          {:erlang, :get_module_info},
          {:erlang, :integer_to_binary},
          {:erlang, :is_map_key},
          {:erlang, :length},
          {:erlang, :map_get},
          {:maps, :keys},
          {:maps, :values}
        ]

      "Elixir.BoundedAuthorityProtocol.SessionBounds.Codec.beam" ->
        [
          {Access, :get},
          {Base, :url_encode64},
          {Enum, :__in__},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :flat_map},
          {Enum, :map},
          {Enum, :map_reduce},
          {Enum, :member?},
          {Enum, :sort},
          {Enum, :sort_by},
          {Enum, :uniq},
          {Enum, :uniq_by},
          {Enum, :with_index},
          {Kernel, :struct!},
          {Map, :get},
          {Map, :new},
          {Regex, :match?},
          {String, :contains?},
          {String, :split},
          {String, :starts_with?},
          {String, :to_charlist},
          {String, :valid?},
          {:binary, :bin_to_list},
          {:crypto, :hash},
          {:elixir_erl_pass, :no_parens_remote},
          {:erlang, :+},
          {:erlang, :++},
          {:erlang, :-},
          {:erlang, :"/="},
          {:erlang, :<},
          {:erlang, :"=/="},
          {:erlang, :"=:="},
          {:erlang, :==},
          {:erlang, :>=},
          {:erlang, :abs},
          {:erlang, :byte_size},
          {:erlang, :element},
          {:erlang, :error},
          {:erlang, :get_module_info},
          {:erlang, :integer_to_binary},
          {:erlang, :is_map_key},
          {:erlang, :length},
          {:erlang, :map_get},
          {:erlang, :map_size},
          {:erlang, :min},
          {:erlang, :not},
          {:erlang, :tl},
          {:maps, :keys},
          {:maps, :put},
          {:re, :import}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding.beam" ->
        [
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :all?},
          {Enum, :sort},
          {Enum, :uniq},
          {Function, :identity},
          {Range, :new},
          {String, :to_charlist},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.PermissionAnswer.beam" ->
        [
          {:lists, :reverse},
          {Enum, :frequencies_by},
          {Enum, :reject},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :flat_map},
          {Enum, :map},
          {Enum, :reduce},
          {Enum, :reduce_while},
          {Enum, :sort},
          {Enum, :sum},
          {Enum, :uniq},
          {Map, :get},
          {Map, :keys},
          {Map, :new},
          {Access, :get},
          {Base, :encode16},
          {MapSet, :new},
          {String, :split},
          {Enum, :__in__},
          {Enum, :member?},
          {:maps, :keys}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.DetachedArtifact.beam" ->
        [
          {:lists, :reverse},
          {Access, :get},
          {Base, :encode16},
          {Enum, :all?},
          {Enum, :flat_map},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reduce},
          {Enum, :reduce_while},
          {Enum, :reject},
          {Enum, :sort},
          {Enum, :uniq},
          {Map, :get},
          {Map, :new},
          {MapSet, :new},
          {MapSet, :size},
          {String, :split},
          {:maps, :keys},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.OfflineGrant.beam" ->
        [
          {Access, :get},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {:maps, :keys},
          {:maps, :remove},
          {:erlang, :abs},
          {List, :keyreplace}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam" ->
        [
          {Enum, :__in__},
          {Enum, :sort},
          {Enum, :map},
          {Enum, :all?},
          {Enum, :member?},
          {Function, :identity},
          {:lists, :member},
          {:maps, :keys},
          {:maps, :get},
          {:maps, :remove},
          {:maps, :merge},
          {:erlang, :atom_to_binary},
          {:erlang, :abs},
          {List, :keyfind},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.Delegation.beam" ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :map},
          {Enum, :sort},
          {Enum, :filter},
          {Enum, :reject},
          {Enum, :reduce},
          {Enum, :uniq},
          {Enum, :__in__},
          {Enum, :member?},
          {Function, :identity},
          {Map, :new},
          {Map, :take},
          {Map, :has_key?},
          {List, :keyfind},
          {List, :last},
          {Range, :new},
          {:maps, :keys},
          {:maps, :put},
          {:maps, :merge},
          {:erlang, :abs},
          {:erlang, :iolist_to_binary},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.BudgetAssertion.beam" ->
        [
          {Range, :new},
          {:erlang, :"=/="},
          {Access, :get},
          {Enum, :all?},
          {Enum, :map},
          {Enum, :sort},
          {Enum, :uniq},
          {Enum, :find},
          {Enum, :member?},
          {Enum, :__in__},
          {Function, :identity},
          {Map, :new},
          {:maps, :keys},
          {:maps, :put},
          {:binary, :bin_to_list}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportCodec.beam" ->
        [
          {Access, :get},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {:erlang, :iolist_to_binary},
          {Map, :take}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.Json.beam" ->
        [{:erlang, :atom_to_binary}, {Enum, :sort}, {String, :valid?}]

      codec_beam
      when codec_beam in [
             "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchorCodec.beam",
             "Elixir.BoundedAuthorityProtocol.V1.ConsumptionChain.beam",
             "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionCodec.beam"
           ] ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {Range, :new},
          {String, :contains?},
          {String, :valid?},
          {URI, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Codec.beam" ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :map},
          {Enum, :reduce_while},
          {Enum, :sort},
          {Map, :get},
          {Map, :new},
          {Map, :take},
          {:maps, :keys},
          {:erlang, :atom_to_binary}
        ]

      "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.beam" ->
        [
          {Enum, :member?},
          {String, :valid?}
        ]

      "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.RecordCodec.beam" ->
        [
          {Enum, :all?},
          {Enum, :dedup},
          {Enum, :map},
          {Enum, :reverse},
          {Enum, :sort},
          {Map, :get},
          {Map, :new},
          {String, :valid?}
        ]

      attestation_codec
      when attestation_codec in [
             "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.Codec.beam",
             "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec.beam"
           ] ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {Range, :new},
          {String, :valid?}
        ]

      "Elixir.BoundedAuthorityProtocol.V2.AnchoredExportCodec.beam" ->
        [
          {Access, :get},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {:erlang, :iolist_to_binary}
        ]

      v2_codec_beam
      when v2_codec_beam in [
             "Elixir.BoundedAuthorityProtocol.V2.BoundaryAnchorCodec.beam",
             "Elixir.BoundedAuthorityProtocol.V2.ConsumptionChain.beam",
             "Elixir.BoundedAuthorityProtocol.V2.KeyTransitionCodec.beam"
           ] ->
        # Membership lowering differs by compiler: Enum.__in__/2 on Elixir 1.20, Enum.member?/2 on
        # 1.18/1.19, plus Function.identity/1 on 1.18. The V2 lists carry the same forms as V1.
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.V2.RequestDigest.beam" ->
        [
          {Enum, :all?},
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :reverse},
          {Function, :identity},
          {Range, :new},
          {:binary, :bin_to_list}
        ]

      "Elixir.BoundedAuthorityProtocol.V2.Runtime.beam" ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :find_value},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reverse},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {MapSet, :new},
          {MapSet, :size},
          {Range, :new},
          {:binary, :bin_to_list},
          {:lists, :member},
          {:erlang, :abs},
          {:maps, :keys},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.V2.Selector.beam" ->
        [
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Function, :identity},
          {List, :keyfind},
          {String, :valid?},
          {Range, :new}
        ]

      # The v3 mirrors (observed compiled imports pinned exactly; the suite modules add
      # the EC JWK and ES256 primitives' own imports).
      "Elixir.BoundedAuthorityProtocol.V3.AnchoredExportCodec.beam" ->
        [
          {Access, :get},
          {Enum, :map},
          {Enum, :sort},
          {Map, :new},
          {:erlang, :iolist_to_binary}
        ]

      v3_codec_beam
      when v3_codec_beam in [
             "Elixir.BoundedAuthorityProtocol.V3.BoundaryAnchorCodec.beam",
             "Elixir.BoundedAuthorityProtocol.V3.ConsumptionChain.beam",
             "Elixir.BoundedAuthorityProtocol.V3.KeyTransitionCodec.beam"
           ] ->
        [
          {Access, :get},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.V3.CompactJws.beam" ->
        [{Map, :new}, {:binary, :match}]

      "Elixir.BoundedAuthorityProtocol.V3.EcJwk.beam" ->
        [{Map, :new}]

      "Elixir.BoundedAuthorityProtocol.V3.Es256.beam" ->
        []

      # The public ES256 owner (erratum 3): the scalar and point rules, strict verification,
      # and the producer utilities.
      "Elixir.BoundedAuthorityProtocol.Es256.beam" ->
        [
          {:binary, :decode_unsigned},
          {:binary, :first},
          {Integer, :mod}
        ]

      "Elixir.BoundedAuthorityProtocol.V3.RequestDigest.beam" ->
        [
          {Enum, :all?},
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :reverse},
          {Function, :identity},
          {Range, :new},
          {:binary, :bin_to_list}
        ]

      "Elixir.BoundedAuthorityProtocol.V3.Runtime.beam" ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :find_value},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reverse},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {MapSet, :new},
          {MapSet, :size},
          {Range, :new},
          {:binary, :bin_to_list},
          {:lists, :member}
        ]

      "Elixir.BoundedAuthorityProtocol.V3.Selector.beam" ->
        [
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Function, :identity},
          {List, :keyfind},
          {String, :valid?},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.CompactJws.beam" ->
        [{Map, :new}, {:binary, :match}]

      "Elixir.BoundedAuthorityProtocol.V1.Jcs.beam" ->
        [
          {Enum, :map},
          {Enum, :map_reduce},
          {Enum, :sort_by},
          {MapSet, :new},
          {MapSet, :size},
          {String, :downcase},
          {String, :pad_leading},
          {String, :valid?},
          {:binary, :at},
          {:erlang, :float_to_binary},
          {:erlang, :iolist_size},
          {:erlang, :iolist_to_binary},
          {:unicode, :characters_to_binary},
          {Enum, :reduce},
          {MapSet, :member?},
          {MapSet, :put}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.Jwk.beam" ->
        [{Map, :new}, {String.Chars, :to_string}]

      "Elixir.BoundedAuthorityProtocol.V1.RequestDigest.beam" ->
        [
          {Enum, :all?},
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :reverse},
          {Function, :identity},
          {Range, :new},
          {:binary, :bin_to_list}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.Runtime.beam" ->
        [
          {Access, :get},
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :filter},
          {Enum, :find_value},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :reverse},
          {Enum, :sort},
          {Function, :identity},
          {Map, :new},
          {MapSet, :new},
          {MapSet, :size},
          {String, :contains?},
          {String, :valid?},
          {URI, :new},
          {Range, :new},
          {:binary, :bin_to_list},
          {:lists, :member}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.Selector.beam" ->
        [
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :__in__},
          {Enum, :map},
          {Enum, :member?},
          {Enum, :zip},
          {Function, :identity},
          {List, :keyfind},
          {MapSet, :new},
          {MapSet, :size},
          {String, :valid?},
          {Range, :new}
        ]

      "Elixir.BoundedAuthorityProtocol.V1.Uri.beam" ->
        [
          {Enum, :all?},
          {Enum, :any?},
          {Enum, :__in__},
          {Enum, :member?},
          {Enum, :reverse},
          {List, :last},
          {:binary, :at},
          {:binary, :bin_to_list},
          {:binary, :match},
          {:binary, :matches},
          {:erlang, :"=/="},
          {:erlang, :iolist_to_binary},
          {:lists, :member}
        ]

      "Elixir.BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.Uri.beam" ->
        [
          {Enum, :all?},
          {Enum, :any?},
          {:binary, :bin_to_list},
          {:binary, :match},
          {:erlang, :"=/="}
        ]

      "Elixir.BoundedAuthorityProtocol.UriPath.beam" ->
        [
          {Enum, :reverse},
          {List, :last},
          {:binary, :matches},
          {:erlang, :iolist_to_binary},
          {:lists, :member}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.ProfileRunner.beam" ->
        [
          {Base, :decode16!},
          {Base, :encode16},
          {Base, :url_decode64!},
          {Enum, :all?},
          {Enum, :count},
          {Enum, :flat_map},
          {Enum, :frequencies_by},
          {Enum, :intersperse},
          {Enum, :map},
          {Enum, :reduce_while},
          {Enum, :reverse},
          {Enum, :sort},
          {Enum, :split_with},
          {Enum, :uniq},
          {List, :keyfind},
          {Map, :drop},
          {Map, :from_struct},
          {Map, :get},
          {Map, :new},
          {:erlang, :atom_to_binary},
          {:erlang, :iolist_to_binary},
          {:maps, :keys},
          {:maps, :remove},
          {:maps, :values}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.Corpus.beam" ->
        [
          {:maps, :keys},
          {:maps, :remove},
          {:maps, :to_list},
          {Access, :get},
          {Base, :encode16},
          {Bitwise, :bxor},
          {Enum, :all?},
          {Enum, :flat_map},
          {Enum, :map},
          {Enum, :reduce},
          {Enum, :reduce_while},
          {Enum, :reject},
          {Enum, :sort_by},
          {List, :keyfind},
          {Map, :delete},
          {Map, :fetch!},
          {Map, :get},
          {Map, :keys},
          {Map, :new},
          {Map, :to_list},
          {Map, :update},
          {MapSet, :equal?},
          {MapSet, :new},
          {MapSet, :size},
          {String, :ends_with?},
          {String, :split}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.Runner.beam" ->
        [
          {:maps, :remove},
          {:erlang, :binary_to_integer},
          {Access, :get},
          {Base, :url_decode64!},
          {Enum, :all?},
          {Enum, :map},
          {Enum, :flat_map},
          {Enum, :reject},
          {Enum, :reduce_while},
          {Enum, :reverse},
          {Enum, :sort_by},
          {Map, :delete},
          {Map, :fetch!},
          {Map, :get},
          {Map, :new},
          {String, :ends_with?},
          {String, :split}
        ]

      "Elixir.BoundedAuthorityProtocol.Conformance.Report.beam" ->
        [
          {Enum, :count},
          {Enum, :flat_map},
          {Map, :get}
        ]

      # CLI I/O carve-out compiled imports: the exact File/IO/Path functions cli.ex uses.
      "Elixir.BoundedAuthorityProtocol.Conformance.Cli.beam" ->
        [
          {File, :ls},
          {File, :lstat},
          {File, :read},
          {File, :write},
          {IO, :binwrite},
          {Map, :get},
          {Path, :join}
        ]

      # cli/main.ex compiled imports: System.halt/1 only.
      "Elixir.BoundedAuthorityProtocol.Conformance.Cli.Main.beam" ->
        [
          {System, :halt}
        ]

      inspect_beam when is_binary(inspect_beam) ->
        if String.starts_with?(inspect_beam, "Elixir.Inspect.BoundedAuthorityProtocol."),
          do: [{Inspect.Algebra, :string}],
          else: []
    end
  end

  defp dynamic_allowance_violations(forms, path) do
    case Map.fetch(@compiled_dynamic_allowances, Path.basename(path)) do
      {:ok, expected} ->
        actual = dynamic_calls_by_function(forms)

        if actual == expected do
          []
        else
          [
            violation(
              :dynamic_dispatch,
              path,
              "compiled dynamic-call allowance expected #{inspect(expected)}, got #{inspect(actual)}"
            )
          ]
        end

      :error ->
        []
    end
  end

  defp dynamic_calls_by_function(forms) do
    Enum.reduce(forms, %{}, fn
      {:function, _line, name, arity, _clauses} = form, calls ->
        counts = dynamic_call_counts(form, %{enum_reduce: 0, variable_call: 0})
        nonzero_counts = Map.reject(counts, fn {_kind, count} -> count == 0 end)

        if nonzero_counts == %{} do
          calls
        else
          Map.put(calls, {name, arity}, nonzero_counts)
        end

      _form, calls ->
        calls
    end)
  end

  defp dynamic_call_counts(term, counts) when is_tuple(term) do
    counts =
      case term do
        {:call, _line,
         {:remote, _remote_line, {:atom, _module_line, Elixir.Enum},
          {:atom, _function_line, :reduce}}, _arguments} ->
          Map.update!(counts, :enum_reduce, &(&1 + 1))

        {:call, _line, {:var, _variable_line, _variable}, _arguments} ->
          Map.update!(counts, :variable_call, &(&1 + 1))

        _other ->
          counts
      end

    term
    |> Tuple.to_list()
    |> Enum.reduce(counts, &dynamic_call_counts/2)
  end

  defp dynamic_call_counts(term, counts) when is_list(term),
    do: Enum.reduce(term, counts, &dynamic_call_counts/2)

  defp dynamic_call_counts(_term, counts), do: counts

  defp abstract_violations(
         {:fun, _line,
          {:function, {:atom, _module_line, module}, {:atom, _function_line, function},
           {:integer, _arity_line, arity}}},
         path
       ) do
    case compiled_mfa_category(module, function) do
      nil ->
        []

      category ->
        [
          violation(
            category,
            path,
            "compiled external function #{inspect(module)}.#{function}/#{arity}"
          )
        ]
    end
  end

  defp abstract_violations(
         {:call, _line, {:var, _variable_line, _variable}, _arguments} = term,
         path
       ) do
    findings =
      if Path.basename(path) in [
           "Elixir.BoundedAuthorityProtocol.V2.beam",
           "Elixir.BoundedAuthorityProtocol.V2.AnchoredExportCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V2.BoundaryAnchorCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V2.ConsumptionChain.beam",
           "Elixir.BoundedAuthorityProtocol.V2.KeyTransitionCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V2.RequestDigest.beam",
           "Elixir.BoundedAuthorityProtocol.V2.Runtime.beam",
           "Elixir.BoundedAuthorityProtocol.V2.Selector.beam",
           "Elixir.BoundedAuthorityProtocol.V3.beam",
           "Elixir.BoundedAuthorityProtocol.V3.AnchoredExportCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V3.BoundaryAnchorCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V3.CompactJws.beam",
           "Elixir.BoundedAuthorityProtocol.V3.ConsumptionChain.beam",
           "Elixir.BoundedAuthorityProtocol.V3.EcJwk.beam",
           "Elixir.BoundedAuthorityProtocol.V3.Es256.beam",
           "Elixir.BoundedAuthorityProtocol.Es256.beam",
           "Elixir.BoundedAuthorityProtocol.V3.KeyTransitionCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V3.RequestDigest.beam",
           "Elixir.BoundedAuthorityProtocol.V3.Runtime.beam",
           "Elixir.BoundedAuthorityProtocol.V3.Selector.beam",
           "Elixir.BoundedAuthorityProtocol.V1.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Base64Url.beam",
           "Elixir.BoundedAuthorityProtocol.V1.AnchoredExportCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V1.BoundaryAnchorCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V1.CompactJws.beam",
           "Elixir.BoundedAuthorityProtocol.V1.ConsumptionChain.beam",
           "Elixir.BoundedAuthorityProtocol.V1.ContextValidation.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Jcs.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Json.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Jwk.beam",
           "Elixir.BoundedAuthorityProtocol.V1.KeyTransitionCodec.beam",
           "Elixir.BoundedAuthorityProtocol.V1.RequestDigest.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Runtime.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Selector.beam",
           "Elixir.BoundedAuthorityProtocol.V1.Uri.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.Uri.beam",
           "Elixir.BoundedAuthorityProtocol.UriPath.beam",
           "Elixir.BoundedAuthorityProtocol.ContentAssertion.V1.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.RoleAttestation.V1.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.HolderCustodyAttestation.V1.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.Corpus.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.Runner.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.Report.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.ProfileRunner.beam",
           "Elixir.BoundedAuthorityProtocol.ActionApproval.V1.RecordCodec.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.Cli.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.beam",
           "Elixir.BoundedAuthorityProtocol.Delegation.beam",
           "Elixir.BoundedAuthorityProtocol.BudgetAssertion.beam",
           "Elixir.BoundedAuthorityProtocol.OfflineGrant.beam",
           "Elixir.BoundedAuthorityProtocol.SessionBounds.beam",
           "Elixir.BoundedAuthorityProtocol.SessionBounds.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.SessionBounds.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.RequestEncoding.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.PermissionAnswer.beam",
           "Elixir.BoundedAuthorityProtocol.ApprovalDocument.beam",
           "Elixir.BoundedAuthorityProtocol.ApprovalDocument.V2.beam",
           "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.ApprovalDocument.Grants.beam",
           "Elixir.BoundedAuthorityProtocol.ApprovalDocument.WebAuthn.beam",
           "Elixir.BoundedAuthorityProtocol.EffectStatement.beam",
           "Elixir.BoundedAuthorityProtocol.EvidenceArchive.beam",
           "Elixir.BoundedAuthorityProtocol.EvidenceArchive.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.HostProjection.beam",
           "Elixir.BoundedAuthorityProtocol.QueryProjection.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing.beam",
           "Elixir.BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest.beam",
           "Elixir.BoundedAuthorityProtocol.Conformance.DetachedArtifact.beam",
           "Elixir.BoundedAuthorityProtocol.SignedResponse.V1.Codec.beam",
           "Elixir.BoundedAuthorityProtocol.BudgetWindow.V1.Codec.beam"
         ],
         do: [],
         else: [violation(:dynamic_dispatch, path, "compiled variable function invocation")]

    findings ++ abstract_tuple_children(term, path)
  end

  defp abstract_violations({:receive, _line, _clauses} = term, path) do
    [violation(:process, path, "compiled mailbox receive")] ++
      abstract_tuple_children(term, path)
  end

  defp abstract_violations(
         {:receive, _line, _clauses, _timeout, _timeout_body} = term,
         path
       ) do
    [violation(:process, path, "compiled mailbox receive")] ++
      abstract_tuple_children(term, path)
  end

  defp abstract_violations({:attribute, _line, :on_load, _callback}, path) do
    [violation(:unapproved_runtime, path, "compiled module load hook")]
  end

  defp abstract_violations(term, path) when is_tuple(term) do
    abstract_tuple_children(term, path)
  end

  defp abstract_violations(term, path) when is_list(term) do
    Enum.flat_map(term, &abstract_violations(&1, path))
  end

  defp abstract_violations(_term, _path), do: []

  defp abstract_tuple_children(term, path) do
    term
    |> Tuple.to_list()
    |> Enum.flat_map(&abstract_violations(&1, path))
  end

  defp compiled_mfa_category(module, function) do
    module_name =
      module
      |> Atom.to_string()
      |> String.replace_prefix("Elixir.", "")

    mfa_category(
      if(String.starts_with?(Atom.to_string(module), "Elixir."), do: module_name, else: module),
      function
    )
  end

  defp violation(category, path, detail) do
    %{category: category, path: path, detail: detail}
  end
end
