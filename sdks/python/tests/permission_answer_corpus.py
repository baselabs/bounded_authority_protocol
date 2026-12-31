"""Execute every case of the independently signed permission-answer corpus."""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from typing import Any

from bounded_authority_verifier import bounds_new, json_decode, v2
from bounded_authority_verifier.bounds import MAXIMUM_BOUNDS
from bounded_authority_verifier.digest import _request_jcs
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT
from corpus_support import CorpusRun

CERTIFIED_INDEX_SHA256 = "f4200c7c1ac6e679185a4e4a6a0d04e13f5737cdec0fb793edae74ad5c890095"
ROOT = CORPUS_ROOT / "application-profiles/permission-answer"


def raw(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def typed(value: Any) -> Any:
    return _unwrap(
        json_decode(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())
    )


def request(a: Any, value: Any) -> Any:
    return a.Request(value["operation"], typed(value["cast_arguments"]), value["session_id"])


def run_corpus(a: Any) -> dict[str, int]:
    execution = CorpusRun(ROOT, CERTIFIED_INDEX_SHA256)
    declaring = {case["id"]: path for path, case in execution.cases}
    index_bytes = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(index_bytes).hexdigest() == CERTIFIED_INDEX_SHA256, "certified index"
    index = json.loads(index_bytes)
    expected_files = {"index.json"} | {entry["path"] for entry in index["files"]}
    assert {p.name for p in ROOT.iterdir() if p.is_file()} == expected_files, (
        "exact corpus inventory"
    )
    documents = {}
    for entry in index["files"]:
        data = (ROOT / entry["path"]).read_bytes()
        assert len(data) <= 65536 and hashlib.sha256(data).hexdigest() == entry["sha256"], (
            "case file integrity"
        )
        documents[entry["path"]] = json.loads(data)
    profile = documents.pop("profile.json")
    digests = documents.pop("digest-cases.json")
    cases = [case for batch in documents.values() for case in batch]
    assert len(digests) == index["digest_cases"] and len(cases) == index["proof_cases"]
    ids = [c["id"] for c in digests + cases]
    assert len(ids) == len(set(ids)) and ids
    keys = [
        {"crv": "Ed25519", "kty": "OKP", "x": profile["issuer"]["public_key"]},
        {"crv": "Ed25519", "kty": "OKP", "x": profile["holder_public_key"]},
    ]
    for case in cases:
        header = json.loads(raw(case["compact"].split(".")[0]))
        if "jwk" in header:
            keys.append(header["jwk"])
    fingerprints = {
        base64.urlsafe_b64encode(
            hashlib.sha256(json.dumps(k, sort_keys=True, separators=(",", ":")).encode()).digest()
        )
        .rstrip(b"=")
        .decode()
        for k in keys
    }
    assert sorted(fingerprints) == index["public_key_fingerprints"], "public key census"
    assert dict(Counter(c["family"] for c in cases)) == index["family_counts"], "family census"
    failed = 0
    for case in digests:
        native = request(a, case["request"])
        result = a.request_digest(native)
        canonical = _request_jcs(native.operation, native.cast_arguments, MAXIMUM_BOUNDS)
        preimage = b"BAP-PERMISSION-ANSWER\x00REQUEST\x00"
        for piece in (native.session_id.encode(), canonical):
            preimage += len(piece).to_bytes(8, "big") + piece
        execution.record(
            case["id"],
            {
                key: base64.urlsafe_b64encode(value).rstrip(b"=").decode()
                for key, value in (
                    ("digest", _unwrap(result)),
                    ("canonical_request", canonical),
                    ("preimage", preimage),
                )
            },
            declaring[case["id"]],
        )
        assert result.is_ok and result.value == raw(case["digest"]), case["id"]
        if "projection_limit" in case:
            limits = _unwrap(bounds_new({"jcs_bytes": case["projection_limit"]}))
            r = request(a, case["request"])
            x = profile["expected"]
            p = a.Proof(
                raw(profile["holder_public_key"]),
                profile["grant_compact"].encode(),
                "urn:example:projection-boundary",
                x["invocation_id"],
                x["evaluation_time"],
                None,
                r,
                "allow",
            )
            bounded = a.request_digest(r, limits)
            assert bounded.is_ok and bounded.value == result.value, case["id"] + " bounded digest"
            assert a.proof_signing_input(p).is_ok, case["id"] + " unbounded producer control"
            assert not a.proof_signing_input(p, limits).is_ok, case["id"] + " projection bound"

    for case in cases:
        context = {**profile["expected"], **case.get("expected_overrides", {})}
        nonce = (
            v2.NonceNotRequired()
            if context["nonce"] is None
            else v2.NonceRequired(context["nonce"])
        )
        expected = a.ExpectedAnswer(
            v2.TrustedIssuer(profile["issuer"]["key_id"], raw(profile["issuer"]["public_key"])),
            context["issuer"],
            context["audience"],
            context["invocation_id"],
            request(a, context["request"]),
            tuple(context["allowed_options"]),
            context["evaluation_time"],
            context["clock_skew"],
            context["proof_max_age"],
            nonce,
        )
        envelope = a.Envelope(
            case.get("grant_compact", profile["grant_compact"]).encode(),
            case["compact"].encode(),
            case.get("selected_option", "allow"),
        )
        decoded = a.decode_proof(envelope.proof)
        verified = a.check_envelope(envelope, expected)
        execution.record(
            case["id"],
            {
                "decode": "valid" if decoded.is_ok else "invalid",
                "verify": "valid" if verified.is_ok else "invalid",
            },
            declaring[case["id"]],
        )
        assert decoded.is_ok == (case["expected"]["decode"] == "valid"), case["id"] + " decode"
        assert verified.is_ok == (case["expected"]["verify"] == "valid"), case["id"] + " verify"
        if case.get("producer"):
            assert decoded.is_ok
            d = decoded.value
            p = a.Proof(
                raw(profile["holder_public_key"]),
                envelope.grant,
                d.proof_id,
                d.invocation_id,
                d.issued_at,
                d.nonce,
                expected.request,
                envelope.selected_option,
            )
            produced = a.proof_signing_input(p)
            assert produced.is_ok, case["id"] + " producer"
            assert (
                produced.value.protected_segment + b"." + produced.value.payload_segment
                == b".".join(envelope.proof.split(b".")[:2])
            ), case["id"] + " exact signing input"
            assembled = a.assemble_compact(
                produced.value, raw(envelope.proof.split(b".")[2].decode())
            )
            assert assembled.is_ok and assembled.value == envelope.proof, (
                case["id"] + " exact assembly"
            )
    execution.finish()
    return {"total": len(ids), "failed": failed, "skipped": 0}
