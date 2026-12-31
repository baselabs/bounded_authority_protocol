"""Certified-corpus and boundary tests for the ``bap-signed-response/http/1`` surface."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import bounded_authority_verifier.signed_response as signed_response_module
from bounded_authority_verifier import (
    ExpectedSignedResponse,
    HistoricalPublicKey,
    SignedResponse,
    SignedResponseFacts,
    assemble_signed_response_compact,
    body_digest,
    bounds_maximum,
    bounds_new,
    decode_assertion,
    decode_attestation,
    decode_budget_window,
    decode_grant,
    decode_local_loopback_http_proof,
    decode_response,
    response_digest,
    response_signing_input,
    v2,
    v3,
    verify_response,
)
from bounded_authority_verifier.error import InvalidError, _unwrap
from corpus_support import ROOT as CORPUS_ROOT

_ROOT = CORPUS_ROOT / "attestation-profiles/signed-response-http/v1"
_INDEX_SHA256 = "5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc"
_CASE_FILES = (
    "response-structure-cases.json",
    "response-claim-cases.json",
    "response-verification-cases.json",
    "response-bound-cases.json",
)
_PREFIX = b"BAP1-RESPONSE-BODY\x00"


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _read(name: str) -> Any:
    return json.loads((_ROOT / name).read_text())


def _cases() -> list[dict[str, Any]]:
    return [case for name in _CASE_FILES for case in _read(name)]


def _bounds(case: dict[str, Any]) -> Any:
    return _unwrap(bounds_new(case.get("bounds", {})))


def _expected(profile: dict[str, Any], case: dict[str, Any], bounds: Any) -> ExpectedSignedResponse:
    overrides = case.get("expected_overrides", {})
    values = {**profile["expected"], **overrides}
    key = profile["responders"][case.get("responder", "primary")]
    valid_before = overrides.get("responder_valid_before", key["valid_before"])
    content = (
        _b64(overrides["content_base64url"])
        if "content_base64url" in overrides
        else (_ROOT / profile["content"]["path"]).read_bytes()
    )
    return ExpectedSignedResponse(
        responder=HistoricalPublicKey(
            key_id=overrides.get("responder_key_id", key["key_id"]),
            public_key=_b64(overrides.get("responder_public_key", key["public_key"])),
            valid_from=overrides.get("responder_valid_from", key["valid_from"]),
            valid_before=None if valid_before == "unbounded" else valid_before,
        ),
        issuer=values["issuer"],
        audience=values["audience"],
        request_digest=_b64(values["request_digest"]),
        status=values["status"],
        content=content,
        context_digest=_b64(values["context_digest"]),
        bounds=bounds,
    )


def _body_hashes(call: Callable[[], Any]) -> tuple[Any, int]:
    """Count calls of the module's body-digest function with a non-replacing profiler hook."""
    target = signed_response_module._body_digest.__code__
    count = 0

    def profiler(frame: Any, event: str, _arg: Any) -> None:
        nonlocal count
        if event == "call" and frame.f_code is target:
            count += 1

    previous = sys.getprofile()
    sys.setprofile(profiler)
    try:
        result = call()
    finally:
        sys.setprofile(previous)
    return result, count


def test_corpus_index_and_files_are_certified() -> None:
    raw = (_ROOT / "index.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _INDEX_SHA256
    index = json.loads(raw)
    assert index["profile"] == "bap-signed-response/http/1"
    assert index["revision"] == 1
    assert index["private_material_tracked"] is False
    for entry in index["files"]:
        assert hashlib.sha256((_ROOT / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]
    assert len(_cases()) == index["response_cases"] == 193
    assert len(_read("body-digest-cases.json")) == index["body_digest_cases"] == 13


def test_body_digest_corpus_including_the_generated_maximum() -> None:
    for case in _read("body-digest-cases.json"):
        input_value = case["input"]
        if "content_file" in input_value:
            content = (_ROOT / input_value["content_file"]).read_bytes()
        elif "content_generator" in input_value:
            generator = input_value["content_generator"]
            assert generator["rule"] == "byte_i_is_i_mod_251"
            content = bytes(i % 251 for i in range(generator["length"]))
        else:
            content = _b64(input_value["content_base64url"])
        try:
            bounds = _unwrap(bounds_new(input_value["bounds"]))
        except InvalidError:
            assert case["expected"]["verdict"] == "invalid", case["id"]
            continue
        result = body_digest(content, bounds)
        assert result.is_ok == (case["expected"]["verdict"] == "valid"), case["id"]
        if result.is_ok:
            assert result.value == _b64(case["expected"]["digest"]), case["id"]
            assert result.value == hashlib.sha256(_PREFIX + content).digest(), case["id"]


def test_corpus_drives_verdicts_work_and_cross_rejection() -> None:
    profile = _read("profile.json")
    decoders = {
        "v1_grant": decode_grant,
        "v2_grant": v2.decode_grant,
        "v3_grant": v3.decode_grant,
        "loopback": decode_local_loopback_http_proof,
        "role_attestation": decode_attestation,
        "content_assertion": decode_assertion,
        "budget_window": decode_budget_window,
    }
    for case in _cases():
        compact = case["compact"].encode()
        expected = case["expected"]
        try:
            bounds = _bounds(case)
        except InvalidError:
            assert expected["decode"] == "invalid" and expected["verify"] == "invalid", case["id"]
            continue
        decoded = decode_response(compact, bounds)
        verified, hashes = _body_hashes(
            lambda c=compact, e=_expected(profile, case, bounds): verify_response(c, e)
        )
        assert decoded.is_ok == (expected["decode"] == "valid"), case["id"]
        assert verified.is_ok == (expected["verify"] == "valid"), case["id"]
        assert hashes == expected["body_hashes"], case["id"]
        assert response_digest(compact, bounds).is_ok == decoded.is_ok, case["id"]
        if verified.is_ok:
            assert verified.value.digest == hashlib.sha256(compact).digest()
            assert verified.value.provenance == decoded.value.provenance
        accepts = set(case.get("legacy_accepts", []))
        for name, decoder in decoders.items():
            assert decoder(compact).is_ok == (name in accepts), (case["id"], name)


def test_corpus_producer_and_assembly_match_exact_bytes() -> None:
    profile = _read("profile.json")
    checked = 0
    for case in _cases():
        try:
            bounds = _bounds(case)
        except InvalidError:
            continue
        decoded = decode_response(case["compact"].encode(), bounds)
        if not decoded.is_ok:
            continue
        content = _expected(profile, case, bounds).content
        digest = body_digest(content, bounds)
        if not digest.is_ok or digest.value != decoded.value.body_digest:
            continue
        value = decoded.value
        producer = SignedResponse(
            responder_key_id=value.responder_key_id,
            iss=value.iss,
            aud=value.aud,
            iat=value.iat,
            status=value.status,
            request_digest=value.request_digest,
            content=content,
            context_digest=value.context_digest,
            provenance=value.provenance,
        )
        signing = response_signing_input(producer, bounds)
        assert signing.is_ok, case["id"]
        protected, payload, signature = case["compact"].encode().split(b".")
        assert (signing.value.protected_segment, signing.value.payload_segment) == (
            protected,
            payload,
        ), case["id"]
        assembled = assemble_signed_response_compact(
            signing.value, _b64(signature.decode()), bounds
        )
        assert assembled.is_ok and assembled.value == case["compact"].encode(), case["id"]
        checked += 1
    assert checked == 55


def _signed(**changes: Any) -> tuple[bytes, ExpectedSignedResponse, SignedResponse]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    producer = SignedResponse(
        responder_key_id="responder-key",
        iss="urn:example:responder",
        aud="urn:example:requester",
        iat=15,
        status=200,
        request_digest=hashlib.sha256(b"request").digest(),
        content=b"content",
        context_digest=hashlib.sha256(b"context").digest(),
        provenance=("build=1", "contract=2"),
    )
    producer = replace(producer, **changes)
    signing = response_signing_input(producer)
    assert signing.is_ok
    signature = private.sign(signing.value.protected_segment + b"." + signing.value.payload_segment)
    compact = assemble_signed_response_compact(signing.value, signature)
    assert compact.is_ok
    expected = ExpectedSignedResponse(
        responder=HistoricalPublicKey("responder-key", public, 10, 30),
        issuer=producer.iss,
        audience=producer.aud,
        request_digest=producer.request_digest,
        status=producer.status,
        content=producer.content,
        context_digest=producer.context_digest,
        bounds=_unwrap(bounds_maximum()),
    )
    return compact.value, expected, producer


def test_facts_shape_markers_and_each_binding() -> None:
    compact, expected, producer = _signed()
    verified = verify_response(compact, expected)
    assert verified.is_ok and isinstance(verified.value, SignedResponseFacts)
    assert verified.value.verification == "signature_and_binding"
    assert verified.value.trust == "not_evaluated"
    assert not hasattr(verified.value, "authorization")
    assert not hasattr(verified.value, "content")
    assert verified.value.provenance == producer.provenance
    for change in (
        {"issuer": "wrong"},
        {"audience": "wrong"},
        {"status": 201},
        {"request_digest": b"r" * 32},
        {"context_digest": b"c" * 32},
        {"content": b"other"},
        {"content": b""},
        {"request_digest": bytes(32)},
        {"context_digest": bytes(32)},
        {"status": True},
        {"status": 199},
    ):
        assert not verify_response(compact, replace(expected, **change)).is_ok, change
    key = expected.responder
    assert verify_response(compact, replace(expected, responder=replace(key, valid_from=15))).is_ok
    assert not verify_response(
        compact, replace(expected, responder=replace(key, valid_from=16))
    ).is_ok
    assert not verify_response(
        compact, replace(expected, responder=replace(key, valid_before=15))
    ).is_ok
    assert verify_response(
        compact, replace(expected, responder=replace(key, valid_before=16))
    ).is_ok
    assert verify_response(
        compact, replace(expected, responder=replace(key, valid_before=None))
    ).is_ok


def test_producer_refuses_every_closed_claim_violation() -> None:
    for change in (
        {"status": 199},
        {"status": 600},
        {"status": True},
        {"request_digest": bytes(32)},
        {"context_digest": bytes(32)},
        {"request_digest": b"x"},
        {"provenance": tuple(f"t{i}" for i in range(9))},
        {"provenance": ("",)},
        {"provenance": ("t" * 257,)},
        {"provenance": ("a", "a")},
        {"provenance": ("a b",)},
        {"provenance": ("a,b",)},
        {"provenance": ("é",)},
        {"iss": "urn:x#a#b"},
        {"iat": True},
        {"content": b"x" * 16_777_217},
    ):
        try:
            _signed(**change)
        except AssertionError:
            continue
        raise AssertionError(f"producer accepted {change}")
    _signed(status=599, provenance=())
    _signed(content=b"")


def test_body_is_hashed_once_and_only_after_the_signature() -> None:
    compact, expected, _producer = _signed()
    assert _body_hashes(lambda: verify_response(compact, expected))[1] == 1
    assert _body_hashes(lambda: verify_response(compact, replace(expected, content=b"x")))[1] == 1
    for change in ({"issuer": "wrong"}, {"status": 201}, {"content": b"x" * 16_777_217}):
        assert (
            _body_hashes(lambda c=change: verify_response(compact, replace(expected, **c)))[1] == 0
        )
