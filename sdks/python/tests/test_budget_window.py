"""Certified-corpus and boundary tests for the ``bap-budget-window/1`` surface."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import fields
from typing import Any

from bounded_authority_verifier import (
    BudgetWindow,
    BudgetWindowFacts,
    ExpectedBudgetWindow,
    HistoricalPublicKey,
    allotment_headroom,
    assemble_budget_window_compact,
    bounds_new,
    budget_window_digest,
    budget_window_grant_digest,
    budget_window_signing_input,
    decode_assertion,
    decode_attestation,
    decode_budget_window,
    decode_grant,
    decode_local_loopback_http_proof,
    decode_response,
    equivocation,
    v2,
    v3,
    verify_budget_window,
    verify_budget_window_successor,
)
from bounded_authority_verifier.error import InvalidError, _unwrap
from corpus_support import ROOT as CORPUS_ROOT

_ROOT = CORPUS_ROOT / "attestation-profiles/budget-window/v1"
_INDEX_SHA256 = "f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143"
_CASE_FILES = (
    "attestation-structure-cases.json",
    "attestation-claim-cases.json",
    "attestation-verification-cases.json",
)


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _read(name: str) -> Any:
    return json.loads((_ROOT / name).read_text())


def _cases() -> list[dict[str, Any]]:
    return [case for name in _CASE_FILES for case in _read(name)]


def _expected(profile: dict[str, Any], case: dict[str, Any], bounds: Any) -> ExpectedBudgetWindow:
    overrides = case.get("expected_overrides", {})
    values = {**profile["expected"], **overrides}
    key = profile["attestors"][case.get("attestor", "primary")]
    valid_before = overrides.get("attestor_valid_before", key["valid_before"])
    return ExpectedBudgetWindow(
        attestor=HistoricalPublicKey(
            key_id=overrides.get("attestor_key_id", key["key_id"]),
            public_key=_b64(overrides.get("attestor_public_key", key["public_key"])),
            valid_from=overrides.get("attestor_valid_from", key["valid_from"]),
            valid_before=None if valid_before == "unbounded" else valid_before,
        ),
        issuer=values["issuer"],
        audience=values["audience"],
        budget=values["budget"],
        unit=values["unit"],
        grant_digest=_b64(values["grant_digest"]),
        min_seq=values["min_seq"],
        max_age=values["max_age"],
        now=values["now"],
        bounds=bounds,
    )


def _facts(profile: dict[str, Any], record: dict[str, Any]) -> Any:
    compact = record.get("compact", record.get("attestation")).encode()
    if record.get("use_decoded"):
        return decode_budget_window(compact).value
    result = verify_budget_window(compact, _expected(profile, record, _unwrap(bounds_new({}))))
    if not result.is_ok:
        return None
    overrides = dict(record.get("facts_overrides", {}))
    for key in ("digest", "grant_digest", "attestor_key_fingerprint"):
        if key in overrides:
            overrides[key] = _b64(overrides[key])
    return type(result.value)(
        **{
            **{
                name.removeprefix("_"): getattr(result.value, name.removeprefix("_"))
                for name in type(result.value).__slots__
            },
            **overrides,
        }
    )


def test_corpus_index_and_files_are_certified() -> None:
    raw = (_ROOT / "index.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _INDEX_SHA256
    index = json.loads(raw)
    assert index["profile"] == "bap-budget-window/1"
    assert index["private_material_tracked"] is False
    for entry in index["files"]:
        assert hashlib.sha256((_ROOT / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]
    assert len(_cases()) == index["attestation_cases"] == 150
    for name, key, count in (
        ("headroom-cases.json", "headroom_cases", 18),
        ("equivocation-cases.json", "equivocation_cases", 8),
        ("grant-digest-cases.json", "grant_digest_cases", 10),
        ("successor-cases.json", "successor_cases", 19),
    ):
        assert len(_read(name)) == index[key] == count


def test_corpus_drives_verdicts_producer_bytes_and_cross_rejection() -> None:
    profile = _read("profile.json")
    decoders = {
        "v1_grant": decode_grant,
        "v2_grant": v2.decode_grant,
        "v3_grant": v3.decode_grant,
        "loopback": decode_local_loopback_http_proof,
        "role_attestation": decode_attestation,
        "content_assertion": decode_assertion,
        "signed_response": decode_response,
    }
    produced = 0
    for case in _cases():
        compact = case["compact"].encode()
        expected = case["expected"]
        try:
            bounds = _unwrap(bounds_new(case.get("bounds", {})))
        except InvalidError:
            assert expected["decode"] == "invalid" and expected["verify"] == "invalid", case["id"]
            continue
        decoded = decode_budget_window(compact, bounds)
        verified = verify_budget_window(compact, _expected(profile, case, bounds))
        assert decoded.is_ok == (expected["decode"] == "valid"), case["id"]
        assert verified.is_ok == (expected["verify"] == "valid"), case["id"]
        assert budget_window_digest(compact, bounds).is_ok == decoded.is_ok, case["id"]
        accepts = set(case.get("legacy_accepts", []))
        for name, decoder in decoders.items():
            assert decoder(compact).is_ok == (name in accepts), (case["id"], name)
        if verified.is_ok:
            assert verified.value.digest == hashlib.sha256(compact).digest()
        if decoded.is_ok:
            values = {f.name: getattr(decoded.value, f.name) for f in fields(BudgetWindow)}
            signing = budget_window_signing_input(BudgetWindow(**values), bounds)
            assert signing.is_ok, case["id"]
            protected, payload, signature = compact.split(b".")
            assert (signing.value.protected_segment, signing.value.payload_segment) == (
                protected,
                payload,
            ), case["id"]
            assembled = assemble_budget_window_compact(
                signing.value, _b64(signature.decode()), bounds
            )
            assert assembled.is_ok and assembled.value == compact, case["id"]
            produced += 1
    assert produced == 44


def test_grant_digest_equals_each_major_proof_ath() -> None:
    profile = _read("profile.json")
    for case in _read("grant-digest-cases.json"):
        input_value = case["input"]
        compact = (
            profile["grants"][input_value["grant"]]["grant"]
            if "grant" in input_value
            else input_value["compact"]
        ).encode()
        try:
            bounds = _unwrap(bounds_new(input_value["bounds"]))
        except InvalidError:
            assert case["expected"]["verdict"] == "invalid", case["id"]
            continue
        result = budget_window_grant_digest(compact, bounds)
        assert result.is_ok == (case["expected"]["verdict"] == "valid"), case["id"]
        if result.is_ok:
            assert result.value == _b64(case["expected"]["digest"]), case["id"]
        if major := case["expected"].get("equals_proof_ath_of"):
            proof = profile["grants"][major]["proof"]
            ath = json.loads(_b64(proof.split(".")[1]))["ath"]
            assert result.value == _b64(ath), case["id"]


def test_headroom_cases_are_exact_and_refuse_with_one_value() -> None:
    profile = _read("profile.json")
    for case in _read("headroom-cases.json"):
        facts = _facts(profile, case)
        result = allotment_headroom(facts, case["draw"])
        if case["expected"]["verdict"] == "ok":
            assert result.is_ok and result.value == case["expected"]["headroom"], case["id"]
        else:
            assert not result.is_ok, case["id"]


def test_equivocation_cases() -> None:
    profile = _read("profile.json")
    for case in _read("equivocation-cases.json"):
        a = _facts(profile, case["a"])
        b = _facts(profile, case["b"])
        assert equivocation(a, b) == case["expected"]["equivocation"], case["id"]


def test_successor_cases_separate_artifact_and_relation_verdicts() -> None:
    profile = _read("profile.json")
    for case in _read("successor-cases.json"):
        previous = _facts(profile, case["predecessor"])
        following = _facts(profile, case["successor"])
        assert (previous is not None) == (case["expected"]["predecessor"] == "valid"), case["id"]
        assert (following is not None) == (case["expected"]["successor"] == "valid"), case["id"]
        if case["expected"]["relation"] == "not_run":
            assert previous is None or following is None, case["id"]
            continue
        relation = verify_budget_window_successor(previous, following, _unwrap(bounds_new({})))
        assert relation.is_ok == (case["expected"]["relation"] == "valid"), case["id"]


def test_facts_are_non_authorizing_and_carry_no_draw_cap_or_spent() -> None:
    names = {name.removeprefix("_") for name in BudgetWindowFacts.__slots__}
    assert names.isdisjoint({"authorization", "draw", "cap", "spent", "public_key", "signature"})
    assert hasattr(BudgetWindowFacts, "trust")
