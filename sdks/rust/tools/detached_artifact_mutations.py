#!/usr/bin/env python3
"""Run targeted, real-backend artifact mutations in a disposable source copy.

No Git checkout, live source mutation, alternate service, or replacement backend is used.
Compilation errors never count as killed mutants. The generated 1 GiB equivalence test runs
in the normal crate gate; the mutation battery keeps the boundary and refusal tests targeted.
"""
from __future__ import annotations

import os
import argparse
import sys
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

CRATE = Path(__file__).resolve().parents[1]
V2 = "src/v2.rs"
ARTIFACT = "src/detached_artifact.rs"
CARGO = os.environ.get("CARGO", "cargo")
MUTATIONS = [
    ("operation-empty", "src/digest.rs", "operation.is_empty()", "false"),
    ("operation-ascii", "src/digest.rs", "!operation.bytes().all(|byte| (0x20..=0x7e).contains(&byte))", "false"),
    ("operation-byte-bound", "src/digest.rs", "operation.len() as u64 > bounds.operation_bytes()", "false"),
    ("artifact-binding", V2, "if !constant_time_eq(got, *digest)", "if false"),
    ("format-binding", V2, "                || proof.payload.artifact_format.as_deref() != Some(*format)\n", ""),
    ("request-binding", V2, "if !constant_time_eq(&proof.payload.request_hash, &recomputed_ba_req)", "if false"),
    ("grant-binding", V2, "if !constant_time_eq(&proof.payload.grant_hash, &recomputed_ath)", "if false"),
    ("holder-binding", V2, "if !constant_time_eq(&holder_thumb, &grant_facts.holder_thumbprint)", "if false"),
    ("operation-binding", V2, "if proof.payload.operation != expected.operation", "if false"),
    ("invocation-binding", V2, "if proof.payload.invocation_id != expected.invocation_id", "if false"),
    ("selector-denial", V2, "if !selector::evaluate_v2(selector_value, expected.cast_arguments, bounds)?", "if false"),
    ("proof-signature", V2, "    ed25519::verify(\n        &proof.holder_public_key,\n        &proof_signing_input,\n        &proof_signature,\n    )?;", "    let _ = (&proof_signing_input, &proof_signature);"),
    ("grant-signature", V2, "    ed25519::verify(&issuer.public_key, &signing_input, &signature)?;", "    let _ = (&signing_input, &signature);"),
    ("grant-issued-at", V2, "if g.payload.issued_at > upper || g.payload.not_before > upper", "if g.payload.not_before > upper"),
    ("grant-not-before", V2, "if g.payload.issued_at > upper || g.payload.not_before > upper", "if g.payload.issued_at > upper"),
    ("grant-expiration", V2, "if g.payload.expires_at <= lower", "if g.payload.expires_at < lower"),
    ("proof-old-boundary", V2, "if proof.payload.issued_at < lower || proof.payload.issued_at > upper", "if proof.payload.issued_at > upper"),
    ("proof-future-boundary", V2, "if proof.payload.issued_at < lower || proof.payload.issued_at > upper", "if proof.payload.issued_at < lower"),
    ("nonce-surplus", V2, "if proof.payload.nonce.is_some()", "if false"),
    ("nonce-challenge", V2, "Some(n) if n == expected_nonce => {}", "Some(_) => {}"),
    ("nonzero-digest-common", V2, "if digest.iter().all(|b| *b == 0)", "if false"),
    ("nonzero-decoder", V2, "            validate_nonzero_artifact_digest(&digest)?;\n", ""),
    ("nonzero-context-before-crypto", V2, "    validate_nonzero_artifact_digest(&expected.artifact_digest)?;\n", ""),
    ("assembly-kind", V2, "if input.kind != SigningKind::DetachedArtifactProof", "if false"),
    ("assembly-canonical-signature", V2, "if !ed25519::strict_gate(signature, &proof.holder_public_key)", "if false"),
    ("header-type", V2, "Some(JsonValue::String(s)) if s == policy.typ() => {}", "Some(JsonValue::String(_)) => {}"),
    ("artifact-domain", "src/detached_artifact/framing.rs", 'b"BAP-ARTIFACT-PROOF\\0ARTIFACT\\0"', 'b"BAP-ARTIFACT-PROOF\\0ARTIFACT"'),
    ("artifact-empty", ARTIFACT, "if self.invalid || self.count == 0", "if self.invalid"),
    ("artifact-chunk-bound", ARTIFACT, "next.map_or(true, |n| n > self.limit)", "next.map_or(true, |n| n > self.limit + 1)"),
    ("producer-serialized-bounds", V2, "    json_decode(\n        &decode_segment(&produced.protected_segment, bounds)?,\n        bounds,\n    )?;\n    json_decode(&decode_segment(&produced.payload_segment, bounds)?, bounds)?;\n", ""),
    ("artifact-prehash-order", ARTIFACT, "        let next = self\n", "        self.hash.update(chunk);\n        let next = self\n"),
    ('recovery-domain', 'src/detached_artifact/framing.rs', 'b"BAP-ARTIFACT-PROOF\\0RECOVERY\\0"', 'b"BAP-ARTIFACT-PROOF\\0RECOVERY"'),
    ('recovery-length-width', 'src/detached_artifact/framing.rs', '    hash.update(length.to_be_bytes());', '    hash.update((length as u32).to_be_bytes());'),
    ('recovery-field-order', 'src/detached_artifact/framing.rs', '            authority_scope,\n            caller_identity,\n', '            caller_identity,\n            authority_scope,\n'),
    ('recovery-omit-authority-scope', 'src/detached_artifact/framing.rs', '            authority_scope,\n', ''),
    ('recovery-omit-caller-identity', 'src/detached_artifact/framing.rs', '            caller_identity,\n', ''),
    ('recovery-omit-invocation-id', 'src/detached_artifact/framing.rs', '            invocation_id,\n', ''),
    ('recovery-omit-grant-hash', 'src/detached_artifact/framing.rs', '            grant_hash,\n', ''),
    ('recovery-omit-artifact-digest', 'src/detached_artifact/framing.rs', '            artifact_digest,\n', ''),
    ('recovery-omit-artifact-format', 'src/detached_artifact/framing.rs', '            artifact_format,\n', ''),
    ('recovery-omit-request-preimage', 'src/detached_artifact/framing.rs', '            request_preimage,\n', ''),
    ('recovery-request-binding', 'src/detached_artifact.rs', 'if !crate::v2::constant_time_eq(\n        &crate::digest::request_hash_from_canonical(&preimage),\n        &facts.request_hash,\n    )', 'if false'),
    ('recovery-members-authority-scope', 'src/detached_artifact.rs', '    crate::v2::validate_identifier(&members.authority_scope, bounds)?;\n', ''),
    ('recovery-members-caller-identity', 'src/detached_artifact.rs', '    crate::v2::validate_identifier(&members.caller_identity, bounds)?;\n', ''),
    ('recovery-context-authority-scope', 'src/detached_artifact.rs', '    crate::v2::validate_identifier(&context.authority_scope, bounds)?;\n', ''),
    ('recovery-context-caller-identity', 'src/detached_artifact.rs', '    crate::v2::validate_identifier(&context.caller_identity, bounds)?;\n', ''),
    ('recovery-members-uuid', 'src/detached_artifact.rs', '    crate::v2::validate_uuid(&members.invocation_id)?;\n', ''),
    ('recovery-facts-version', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if false'),
    ('recovery-facts-identifiers', 'src/detached_artifact.rs', '        crate::v2::validate_identifier(identifier, bounds)?;', '        let _ = identifier;'),
    ('recovery-issued-before-expiration', 'src/v2.rs', 'if issued_at < expires_at && not_before < expires_at {', 'if not_before < expires_at {'),
    ('recovery-not-before-expiration', 'src/v2.rs', 'if issued_at < expires_at && not_before < expires_at {', 'if issued_at < expires_at {'),
    ('recovery-raw-request-domain', 'src/digest.rs', 'hash_request_preimage(SUCCESSOR_REQUEST_DIGEST_PREFIX, preimage)', 'hash_request_preimage(REQUEST_DIGEST_PREFIX, preimage)'),
    ('recovery-forbidden-magnitude-version', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if facts.version.unsigned_abs() > bounds.integer_magnitude() || facts.version != 2 || facts.authorization != NotEvaluated'),
    ('recovery-forbidden-magnitude-issued-at', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if facts.issued_at.unsigned_abs() > bounds.integer_magnitude() || facts.version != 2 || facts.authorization != NotEvaluated'),
    ('recovery-forbidden-magnitude-not-before', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if facts.not_before.unsigned_abs() > bounds.integer_magnitude() || facts.version != 2 || facts.authorization != NotEvaluated'),
    ('recovery-forbidden-magnitude-expires-at', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if facts.expires_at.unsigned_abs() > bounds.integer_magnitude() || facts.version != 2 || facts.authorization != NotEvaluated'),
    ('recovery-forbidden-magnitude-proof-issued-at', 'src/detached_artifact.rs', 'if facts.version != 2 || facts.authorization != NotEvaluated', 'if facts.proof_issued_at.unsigned_abs() > bounds.integer_magnitude() || facts.version != 2 || facts.authorization != NotEvaluated'),
    ('recovery-forbidden-proof-id', 'src/detached_artifact.rs', '    recovery_from_prepared(&members, &preimage)', '    let mut changed = preimage;\n    changed.extend_from_slice(facts.proof_id.as_bytes());\n    recovery_from_prepared(&members, &changed)'),
    ('recovery-forbidden-proof-time', 'src/detached_artifact.rs', '    recovery_from_prepared(&members, &preimage)', '    let mut changed = preimage;\n    changed.extend_from_slice(&facts.proof_issued_at.to_be_bytes());\n    recovery_from_prepared(&members, &changed)'),
    ('recovery-forbidden-matched-audience', 'src/detached_artifact.rs', '    recovery_from_prepared(&members, &preimage)', '    let mut changed = preimage;\n    changed.extend_from_slice(facts.matched_audience.as_bytes());\n    recovery_from_prepared(&members, &changed)'),
    ('recovery-forbidden-holder-thumbprint', 'src/detached_artifact.rs', '    recovery_from_prepared(&members, &preimage)', '    let mut changed = preimage;\n    changed.extend_from_slice(&facts.holder_thumbprint);\n    recovery_from_prepared(&members, &changed)'),
    ('recovery-forbidden-issuer-key-fingerprint', 'src/detached_artifact.rs', '    recovery_from_prepared(&members, &preimage)', '    let mut changed = preimage;\n    changed.extend_from_slice(&facts.issuer_key_fingerprint);\n    recovery_from_prepared(&members, &changed)'),
    ('recovery-integer-tag', 'src/digest.rs', 'JsonValue::Int(n) => tag2("integer", JsonValue::Int(*n)),', 'JsonValue::Int(n) => tag2("float", JsonValue::Int(*n)),'),
    ('recovery-jcs-tightening', 'src/digest.rs', '    jcs_encode(&signing_array, bounds)', '    jcs_encode(&signing_array, &Bounds::maximum())'),
    ('recovery-operation-in-preimage', 'src/digest.rs', 'let signing_array = JsonValue::Array(vec![JsonValue::String(operation.to_string()), projected]);', 'let signing_array = JsonValue::Array(vec![JsonValue::String(String::new()), projected]);'),
    ('recovery-integer-restoration', 'tests/recovery_corpus.rs', '"integer_decimal" => V::Int(decimal(text(value)))', '"integer_decimal" => V::Null'),
    ('recovery-float-restoration', 'tests/recovery_corpus.rs', '"float_lexeme" => V::Float(float(text(value)))', '"float_lexeme" => V::Null'),
    ('recovery-long-string-restoration', 'tests/recovery_corpus.rs', 'out.extend(unhex(chunk));', 'out.extend(unhex(chunk).into_iter().take(1));'),
    ('recovery-recipe-kind', 'tests/recovery_corpus.rs', '_ => panic!("unknown programmatic mutation kind")', '_ => V::Null'),
    ('recovery-recipe-root', 'tests/recovery_corpus.rs', '    assert!(\n        matches!(&p[0],Step::Key(k)if ["members","context","facts_overrides","bounds"].contains(&k.as_str())),\n        "recipe root allowlist"\n    );', ''),
    ('recovery-recipe-overlap', 'tests/recovery_corpus.rs', '        assert!(\n            paths\n                .iter()\n                .all(|other: &Vec<Step>| !p.starts_with(other) && !other.starts_with(&p)),\n            "duplicate or overlapping paths"\n        );', ''),
    ('recovery-metadata-unknown-field', 'tests/recovery_corpus.rs', '    assert!(\n        names\n            .iter()\n            .all(|k| required.contains(k) || options.contains(k)),\n        "unknown metadata field"\n    )', '    assert!(true)'),

    ('ingestion-domain', 'src/detached_artifact/framing.rs', 'b"BAP-ARTIFACT-PROOF\\0INGESTION\\0"', 'b"BAP-ARTIFACT-PROOF\\0INGESTION"'),
    ('ingestion-omit-version', 'src/detached_artifact/framing.rs', '        &version,\n', ''),
    ('ingestion-omit-issuer', 'src/detached_artifact/framing.rs', '        facts.issuer.as_bytes(),\n', ''),
    ('ingestion-omit-grant-id', 'src/detached_artifact/framing.rs', '        facts.grant_id.as_bytes(),\n', ''),
    ('ingestion-omit-matched-audience', 'src/detached_artifact/framing.rs', '        facts.matched_audience.as_bytes(),\n', ''),
    ('ingestion-omit-issuer-key-fingerprint', 'src/detached_artifact/framing.rs', '        &facts.issuer_key_fingerprint,\n', ''),
    ('ingestion-omit-holder-thumbprint', 'src/detached_artifact/framing.rs', '        &facts.holder_thumbprint,\n', ''),
    ('ingestion-omit-issued-at', 'src/detached_artifact/framing.rs', '        &issued_at,\n', ''),
    ('ingestion-omit-not-before', 'src/detached_artifact/framing.rs', '        &not_before,\n', ''),
    ('ingestion-omit-expires-at', 'src/detached_artifact/framing.rs', '        &expires_at,\n', ''),
    ('ingestion-omit-proof-id', 'src/detached_artifact/framing.rs', '        facts.proof_id.as_bytes(),\n', ''),
    ('ingestion-omit-invocation-id', 'src/detached_artifact/framing.rs', '        facts.invocation_id.as_bytes(),\n', ''),
    ('ingestion-omit-operation', 'src/detached_artifact/framing.rs', '        facts.operation.as_bytes(),\n', ''),
    ('ingestion-omit-proof-issued-at', 'src/detached_artifact/framing.rs', '        &proof_issued_at,\n', ''),
    ('ingestion-omit-grant-hash', 'src/detached_artifact/framing.rs', '        &facts.grant_hash,\n', ''),
    ('ingestion-omit-request-hash', 'src/detached_artifact/framing.rs', '        &facts.request_hash,\n', ''),
    ('ingestion-omit-artifact-digest', 'src/detached_artifact/framing.rs', '        &facts.artifact_digest,\n', ''),
    ('ingestion-omit-artifact-format', 'src/detached_artifact/framing.rs', '        facts.artifact_format.as_bytes(),\n', ''),
    ('ingestion-field-order', 'src/detached_artifact/framing.rs', '        facts.issuer.as_bytes(),\n        facts.grant_id.as_bytes(),', '        facts.grant_id.as_bytes(),\n        facts.issuer.as_bytes(),'),
    ('ingestion-integer-endianness', 'src/detached_artifact/framing.rs', '    Ok(value.to_be_bytes())', '    Ok(value.to_le_bytes())'),
    ('ingestion-integer-negative-spelling', 'src/detached_artifact/framing.rs', '    Ok(value.to_be_bytes())', '    Ok(value.unsigned_abs().to_be_bytes())'),
    ('ingestion-positive-magnitude', 'src/detached_artifact/framing.rs', 'if value.unsigned_abs() > bounds.integer_magnitude()', 'if value < 0 && value.unsigned_abs() > bounds.integer_magnitude()'),
    ('ingestion-negative-magnitude', 'src/detached_artifact/framing.rs', 'if value.unsigned_abs() > bounds.integer_magnitude()', 'if value >= 0 && value.unsigned_abs() > bounds.integer_magnitude()'),
    ('ingestion-minimum-integer-panic', 'src/detached_artifact/framing.rs', 'value.unsigned_abs() > bounds.integer_magnitude()', 'value.abs() as u64 > bounds.integer_magnitude()'),
    ('ingestion-record-id-frame', 'src/detached_artifact/framing.rs', 'let record_fields: &[&[u8]] = &[record.record_id.as_bytes(), &evaluation_time];', 'let record_fields: &[&[u8]] = &[&evaluation_time];'),
    ('ingestion-record-time-frame', 'src/detached_artifact/framing.rs', 'let record_fields: &[&[u8]] = &[record.record_id.as_bytes(), &evaluation_time];', 'let record_fields: &[&[u8]] = &[record.record_id.as_bytes()];'),
    ('ingestion-facts-outer-frame', 'src/detached_artifact/framing.rs', '    update_length(&mut hash, facts_length);\n', ''),
    ('ingestion-record-outer-frame', 'src/detached_artifact/framing.rs', '    update_length(&mut hash, record_length);\n', ''),
    ('ingestion-inline-binary-tag', 'src/detached_artifact/framing.rs', 'hash.update([0x00]);', 'hash.update(b"00");'),
    ('ingestion-pointer-binary-tag', 'src/detached_artifact/framing.rs', 'hash.update([0x01]);', 'hash.update(b"01");'),
    ('ingestion-inline-digest', 'src/detached_artifact/framing.rs', '            update_frames(&mut hash, &[digest])?;\n', ''),
    ('ingestion-pointer-order', 'src/detached_artifact/framing.rs', 'update_frames(\n                &mut hash,\n                &[pointer.location.as_bytes(), pointer.generation.as_bytes()],\n            )?;', 'update_frames(&mut hash, &[pointer.generation.as_bytes(), pointer.location.as_bytes()])?;'),
    ('ingestion-pointer-location', 'src/detached_artifact/framing.rs', 'update_frames(\n                &mut hash,\n                &[pointer.location.as_bytes(), pointer.generation.as_bytes()],\n            )?;', 'update_frames(&mut hash, &[pointer.generation.as_bytes()])?;'),
    ('ingestion-pointer-generation', 'src/detached_artifact/framing.rs', 'update_frames(\n                &mut hash,\n                &[pointer.location.as_bytes(), pointer.generation.as_bytes()],\n            )?;', 'update_frames(&mut hash, &[pointer.location.as_bytes()])?;'),
    ('ingestion-record-identifier', 'src/detached_artifact.rs', '    crate::v2::validate_identifier(&record.record_id, bounds)?;\n', ''),
    ('ingestion-retained-digest-nonzero', 'src/detached_artifact.rs', '            crate::v2::validate_nonzero_artifact_digest(digest)?;\n', ''),
    ('ingestion-retained-text-empty', 'src/detached_artifact.rs', 'if value.is_empty() || length > maximum', 'if length > maximum'),
    ('ingestion-retained-text-byte-bound', 'src/detached_artifact.rs', 'if value.is_empty() || length > maximum', 'if value.is_empty()'),
    ('ingestion-forbidden-pointer-URI-grammar', 'src/detached_artifact.rs', '    let length = u64::try_from(value.len()).map_err(|_| Invalid)?;', '    crate::v2::validate_identifier(value, &Bounds::maximum())?;\n    let length = u64::try_from(value.len()).map_err(|_| Invalid)?;'),
    ('ingestion-location-maximum', 'src/bounds.rs', 'const MAX_RETENTION_LOCATION_BYTES: u64 = 8192;', 'const MAX_RETENTION_LOCATION_BYTES: u64 = 8191;'),
    ('ingestion-shared-facts-value-validation', 'src/detached_artifact.rs', 'pub fn ingestion_reference_digest(\n    facts: &ArtifactFacts,\n    record: &IngestionRecord,\n    bounds: &Bounds,\n) -> Result<[u8; 32]> {\n    validate_artifact_facts(facts, bounds)?;', 'pub fn ingestion_reference_digest(\n    facts: &ArtifactFacts,\n    record: &IngestionRecord,\n    bounds: &Bounds,\n) -> Result<[u8; 32]> {\n    let _ = facts;'),
]


def run(copy: Path, target: Path, profile: str = 'artifact') -> tuple[bool, str]:
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTUP_AUTO_INSTALL="0")
    commands = [
        [CARGO, "test", "--locked", "--offline", "--test", "ingestion_reference"],
        [CARGO, "test", "--locked", "--offline", "--test", "recovery_fingerprint"],
        [CARGO, "test", "--locked", "--offline", "--test", "recovery_corpus"],
        [CARGO, "test", "--locked", "--offline", "--test", "detached_artifact", "--", "--skip", "compiled_artifact_ceiling_accepts_generated_bytes_in_both_forms"],
        [CARGO, "test", "--locked", "--offline", "--lib", "detached_artifact"],
    ]
    if profile == "tool-call":
        commands = [
            [CARGO, "test", "--locked", "--offline", "--test", "tool_call_artifact", "--test", "tool_call_corpus"],
            [CARGO, "test", "--locked", "--offline", "--lib", "tool_call_artifact", "--", "--nocapture"],
        ]
    if profile == "query-projection":
        env.pop("BAP_QUERY_CORPUS", None)
        commands = [[CARGO, "test", "--locked", "--offline", "--test", "query_projection", "--test", "query_projection_corpus"]]
    output = ""
    for command in commands:
        result = subprocess.run(command, cwd=copy, env=env, capture_output=True, text=True, timeout=180)
        output += json.dumps({"command": command, "cwd": str(copy), "exit_code": result.returncode, "target": str(target), "RUSTUP_AUTO_INSTALL": env["RUSTUP_AUTO_INSTALL"]}) + "\n" + result.stdout + result.stderr
        if result.returncode:
            return False, output
    return True, output


def source_identity(root: Path) -> dict[str, str]:
    starts = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "src", "tests", "conformance", "tools"]
    files = []
    for start in starts:
        path = root / start
        files.extend(path.rglob("*") if path.is_dir() else [path])
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(files) if p.is_file() and "__pycache__" not in p.parts}


def retain(execution: Path, name: str, output: str, record: dict) -> None:
    data = output.encode()
    path = execution / (name + ".log")
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o444)
    record = dict(record, output_sha256=hashlib.sha256(data).hexdigest(), harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    path = execution / (name + ".json")
    with path.open("xb") as stream:
        stream.write(payload)
    path.chmod(0o444)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["artifact", "tool-call", "query-projection"], default="artifact")
    parser.add_argument("--start-at", help="targeted continuation; reported count covers only selected mutants")
    args = parser.parse_args()
    mutations = MUTATIONS
    instrument = None
    if args.profile == "tool-call":
        sys.dont_write_bytecode = True
        from tool_call_mutations import mutations as selected, instrument
        mutations = selected(CRATE)
    elif args.profile == "query-projection":
        sys.dont_write_bytecode = True
        from query_projection_mutations import mutations as selected
        mutations = selected(CRATE)
    if args.start_at:
        names = [row[0] for row in mutations]
        if args.start_at not in names:
            parser.error("unknown mutation start")
        mutations = mutations[names.index(args.start_at):]
    msrv = tomllib.loads((CRATE / "Cargo.toml").read_text())["package"]["rust-version"]
    os.environ["RUSTUP_TOOLCHAIN"] = msrv + ".0"
    primary_before = source_identity(CRATE)
    evidence = CRATE / "target/evidence/recovery-fingerprint/rust/mutations"
    if args.profile == "tool-call":
        evidence = CRATE / "target/evidence/tool-call/rust/mutations"
    elif args.profile == "query-projection":
        evidence = CRATE / "target/evidence/query-projection/rust/mutations"
    evidence.mkdir(parents=True, exist_ok=True)
    execution = Path(tempfile.mkdtemp(prefix="runtime-", dir=evidence))
    print("mutation evidence: " + str(execution), flush=True)
    with tempfile.TemporaryDirectory(prefix="bap-artifact-rust-mutations-") as temporary:
        base = Path(temporary)
        copy = base / "sdks" / "rust"
        shutil.copytree(CRATE, copy, ignore=shutil.ignore_patterns("target"))
        if instrument is not None:
            purity_output = ""
            for relative in [None, "src/lib.rs", "src/tool_call_artifact/schema.rs"]:
                path = copy / relative if relative else None
                original = path.read_bytes() if path else None
                try:
                    if path:
                        path.write_bytes(b"use std::fs;\n" + original)
                    probe = subprocess.run(["bash", "tools/purity_check.sh"], cwd=copy,
                                           capture_output=True, text=True, timeout=30)
                    purity_output += json.dumps({"planted_import": relative, "exit_code": probe.returncode}) + "\n" + probe.stdout + probe.stderr
                finally:
                    if path:
                        path.write_bytes(original)
                expected = probe.returncode == (1 if relative else 0)
                if not expected:
                    retain(execution, "purity", purity_output, {"passed": False, "primary": primary_before})
                    print("purity enumeration control: FAILED\n" + purity_output)
                    return 1
            retain(execution, "purity", purity_output, {"passed": True, "primary": primary_before})
            print("purity: clean0; flat/nested planted imports1; restored", flush=True)
            instrument(copy)
        target = base / "target"
        copy_before = source_identity(copy)
        good, output = run(copy, target, args.profile)
        retain(execution, "positive", output, {"passed": good, "source": copy_before, "primary": primary_before})
        if not good:
            print("control: FAILED\n" + output)
            return 1
        detail = ("739 raw frames, real signatures, fixture-only real artifact hash counter"
                  if args.profile == "tool-call" else
                  "pinned query vectors, actual typed projection and request backend"
                  if args.profile == "query-projection" else
                  "real signatures, pinned independent corpus, precrypto and prehash counters")
        print("control: passed (" + detail + ")", flush=True)
        for name, file, needle, replacement in mutations:
            path = copy / file
            original = path.read_text()
            if original.count(needle) != 1:
                print(f"{name}: target count {original.count(needle)}; expected exactly one")
                return 1
            mutant = original.replace(needle, replacement, 1)
            if name == "artifact-prehash-order":
                # Move the same backend call ahead of the guard, preserving normal hash output.
                before = mutant.index("    /// Finishes a nonempty")
                prefix, suffix = mutant[:before], mutant[before:]
                at = prefix.rindex("        self.hash.update(chunk);\n")
                prefix = prefix[:at] + prefix[at:].replace("        self.hash.update(chunk);\n", "", 1)
                mutant = prefix + suffix
            path.write_text(mutant)
            try:
                good, output = run(copy, target, args.profile)
            finally:
                path.write_text(original)
            killed = not good and "test result: FAILED" in output and "could not compile" not in output
            retain(execution, name, output, {"killed": killed, "source_path": file, "needle_sha256": hashlib.sha256(needle.encode()).hexdigest(), "replacement_sha256": hashlib.sha256(replacement.encode()).hexdigest(), "mutant_sha256": hashlib.sha256(mutant.encode()).hexdigest(), "runtime_failure": "test result: FAILED" in output, "compiler_error": "could not compile" in output})
            if not killed:
                print(f"{name}: {'SURVIVED' if good else 'INVALID RUN'}\n{output}")
                return 1
            failures = [line.strip() for line in output.splitlines() if "... FAILED" in line or "assertion `" in line]
            print(f"{name}: killed; {'; '.join(failures[:3])}", flush=True)
        good, output = run(copy, target, args.profile)
        if not good:
            print("restored control: FAILED\n" + output)
            return 1
        retain(execution, "restored", output, {"passed": good, "source": source_identity(copy), "primary": source_identity(CRATE)})
        print("restored control: passed", flush=True)
        if source_identity(copy) != copy_before or source_identity(CRATE) != primary_before:
            raise RuntimeError("source restoration or primary stability mismatch")
    if copy.exists():
        raise RuntimeError("temporary source copy still exists")
    print(f"{args.profile} mutation gate: {len(mutations)} mutants killed; source copy removed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
