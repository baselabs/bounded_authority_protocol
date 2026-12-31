"""Run the independently generated session-bounds corpus with no skipped rows."""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from typing import Any

from bounded_authority_verifier import bounds_new, v2
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.v1 import HistoricalPublicKey
from corpus_support import ROOT as CORPUS_ROOT
from corpus_support import CorpusRun

CERTIFIED_INDEX_SHA256 = "5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382"
ROOT = CORPUS_ROOT / "attestation-profiles/session-bounds"


def raw(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def policy(sb: Any, value: Any) -> Any:
    return sb.SandboxBounds(
        tuple(value["file_system_roots"]),
        tuple(value["command_patterns"]),
        tuple(value["network_destinations"]),
        value.get("publication"),
    )


def historical(value: Any) -> HistoricalPublicKey:
    return HistoricalPublicKey(
        value["key_id"],
        raw(value["public_key"]),
        value["valid_from"],
        value["valid_before"],
    )


def statement_context(sb: Any, value: Any) -> Any:
    return sb.ExpectedBoundsStatement(
        historical(value["trusted_issuer"]),
        value["issuer"],
        value["audience"],
        value["build_identity"],
        value["nonce"],
        value["decision_id"],
        value["evaluation_time"],
        value["clock_skew"],
        tuple(value["seen_nonces"]),
        _unwrap(bounds_new(value["bounds"])),
    )


def context(sb: Any, value: Any, limits: Any) -> Any:
    return sb.SessionContext(
        value["working_directory"],
        tuple(value["roots"]),
        tuple(value["tool_servers"]),
        limits,
    )


def intent(sb: Any, value: Any) -> Any:
    # Missing required bindings are retained as invalid native values. This
    # exercises the verifier rather than substituting a loader verdict.
    return sb.SessionIntent(
        value["working_directory"],
        tuple(value["roots"]),
        tuple(value["tool_servers"]),
        raw(value["bounds_digest"]) if "bounds_digest" in value else None,
        raw(value["statement_digest"]) if "statement_digest" in value else None,
    )


def produced(sb: Any, case: Any, decoded: Any, limits: Any, profile: Any) -> None:
    token = case["compact"].encode()
    h, p, s = token.split(b".")
    header, payload = json.loads(raw(h.decode())), json.loads(raw(p.decode()))
    if case["kind"] == "statement":
        value = sb.BoundsStatement(
            header["kid"],
            payload["iss"],
            payload["aud"],
            payload["build_identity"],
            payload["nonce"],
            payload["iat"],
            payload["nbf"],
            payload["exp"],
            payload["decision_id"],
            policy(sb, payload["bounds"]),
        )
        result = sb.bounds_statement_signing_input(value, limits)
        assembler = sb.assemble_bounds_statement
    elif case["kind"] == "acknowledgment":
        value = sb.EnforcementAcknowledgment(
            header["kid"],
            raw(payload["bounds_digest"]),
            raw(payload["statement_digest"]),
            payload["ba_inv"],
            payload["session_id"],
            payload["iat"],
            tuple(payload["mechanisms"]),
        )
        result = sb.enforcement_acknowledgment_signing_input(value, limits)
        assembler = sb.assemble_enforcement_acknowledgment
    else:
        value = sb.SessionProof(
            raw(profile["holder_public_key"]),
            case["grant_compact"].encode(),
            payload["jti"],
            payload["ba_inv"],
            payload["iat"],
            payload["nonce"],
            payload["htu"],
            intent(sb, case["context"]["intent"]),
        )
        result = sb.session_proof_signing_input(value, limits)
        assembler = v2.assemble_compact
    assert result.is_ok, case["id"] + " producer"
    si = result.value
    assert si.protected_segment + b"." + si.payload_segment == h + b"." + p, (
        case["id"] + " independent signing bytes"
    )
    assembled = assembler(si, raw(s.decode()), limits)
    assert assembled.is_ok and assembled.value == token, case["id"] + " assembly"


def run_corpus(sb: Any) -> dict[str, int]:
    execution = CorpusRun(ROOT, CERTIFIED_INDEX_SHA256)
    declaring = {case["id"]: path for path, case in execution.cases}
    index_bytes = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(index_bytes).hexdigest() == CERTIFIED_INDEX_SHA256, "certified index"
    index = json.loads(index_bytes)
    assert {p.name for p in ROOT.iterdir() if p.is_file()} == {"index.json"} | {
        f["path"] for f in index["files"]
    }
    documents = {}
    for entry in index["files"]:
        data = (ROOT / entry["path"]).read_bytes()
        assert len(data) <= 65536 and hashlib.sha256(data).hexdigest() == entry["sha256"], (
            "indexed file integrity"
        )
        documents[entry["path"]] = json.loads(data)
    profile = documents.pop("profile.json")
    cases = [case for batch in documents.values() for case in batch]
    assert len(cases) == index["case_count"]
    assert len({case["id"] for case in cases}) == len(cases)
    assert dict(Counter(case["family"] for case in cases)) == index["family_counts"]
    fingerprints = sorted(
        {
            base64.urlsafe_b64encode(
                hashlib.sha256(
                    json.dumps(key, sort_keys=True, separators=(",", ":")).encode()
                ).digest()
            )
            .rstrip(b"=")
            .decode()
            for key in profile["verification_keys"]
        }
    )
    assert fingerprints == index["public_key_fingerprints"]
    for case in cases:
        kind = case["kind"]
        if kind in ("canonical", "containment"):
            limits = _unwrap(bounds_new(case["bounds"]))
            if "recipe" in case:
                assert case["recipe"]["name"] == "roots-count"
                p = {
                    "file_system_roots": [
                        {"path": f"/root/{i}", "mode": "read"}
                        for i in range(case["recipe"]["count"])
                    ],
                    "command_patterns": [],
                    "network_destinations": [],
                }
            else:
                p = case["policy"]
            native_policy = policy(sb, p)
            if kind == "canonical":
                result = sb.canonical_bounds(native_policy, limits)
                digest = sb.bounds_digest(native_policy, limits)
                actual = {"verdict": "valid" if result.is_ok else "invalid"}
                if result.is_ok:
                    actual.update(
                        canonical=base64.urlsafe_b64encode(result.value).rstrip(b"=").decode(),
                        digest=base64.urlsafe_b64encode(digest.value).rstrip(b"=").decode(),
                    )
                execution.record(case["id"], actual, declaring[case["id"]])
                assert result.is_ok == (case["expected"] == "valid"), case["id"]
                assert digest.is_ok == result.is_ok, case["id"] + " digest verdict"
                if result.is_ok:
                    assert result.value == raw(case["canonical"]) and digest.value == raw(
                        case["digest"]
                    ), case["id"] + " independent bytes"
            else:
                within = sb.within_bounds(native_policy, context(sb, case["context"], limits))
                execution.record(
                    case["id"], {"verdict": "valid" if within else "invalid"}, declaring[case["id"]]
                )
                assert within == (case["expected"] == "valid"), case["id"]
            continue
        e = case["context"]
        token = case["compact"].encode()
        if kind == "statement":
            expected = statement_context(sb, e)
            limits = expected.bounds
            decoded = sb.decode_bounds_statement(token, limits)
            verified = sb.check_bounds_statement(token, expected)
        elif kind == "acknowledgment":
            sx = statement_context(sb, e["statement_context"])
            limits = sx.bounds
            expected = sb.ExpectedAcknowledgment(
                historical(e["trusted_host"]),
                e["invocation_id"],
                e["session_id"],
                e["bounds_statement"].encode(),
                sx,
                context(sb, e["session_context"], limits),
            )
            decoded = sb.decode_enforcement_acknowledgment(token, limits)
            verified = sb.check_enforcement_acknowledgment(token, expected)
        elif kind == "session":
            sx = statement_context(sb, e["statement_context"])
            limits = sx.bounds
            expected = sb.ExpectedSession(
                v2.TrustedIssuer(
                    e["trusted_issuer"]["key_id"],
                    raw(e["trusted_issuer"]["public_key"]),
                ),
                e["issuer"],
                e["audience"],
                e["target_uri"],
                e["invocation_id"],
                e["proof_max_age"],
                intent(sb, e["intent"]),
                e["bounds_statement"].encode(),
                sx,
            )
            decoded = None
            verified = sb.check_session_proof(case["grant_compact"].encode(), token, expected)
        else:
            raise AssertionError("unknown corpus case kind")
        actual = {"verify": "valid" if verified.is_ok else "invalid"}
        if decoded is not None:
            actual["decode"] = "valid" if decoded.is_ok else "invalid"
        execution.record(case["id"], actual, declaring[case["id"]])
        if "decode" in case["expected"]:
            assert decoded.is_ok == (case["expected"]["decode"] == "valid"), case["id"] + " decode"
        assert verified.is_ok == (case["expected"]["verify"] == "valid"), case["id"] + " verify"
        if case["producer"]:
            produced(sb, case, decoded, limits, profile)
    execution.finish()
    return {"total": len(cases), "failed": 0, "skipped": 0}
