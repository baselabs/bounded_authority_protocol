"""Permission-answer binding checks with real ephemeral signing keys."""

from __future__ import annotations

import hashlib
import importlib
from dataclasses import replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bounded_authority_verifier import JInt, JObject, Ok, bounds_new, v2
from bounded_authority_verifier.digest import _request_jcs
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.jwk import jwk_from_public_key, thumbprint
from corpus_support import ROOT as CORPUS_ROOT


@pytest.fixture
def answer() -> Any:
    return importlib.import_module("bounded_authority_verifier.permission_answer")


def ok(result: Any) -> Any:
    assert isinstance(result, Ok), "expected valid result"
    return result.value


def public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(si: Any, key: Ed25519PrivateKey) -> bytes:
    return key.sign(si.protected_segment + b"." + si.payload_segment)


def fixture(a: Any) -> tuple[Any, Any, Any, Ed25519PrivateKey]:
    issuer, holder = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    grant = v2.GrantProducer(
        "issuer",
        "urn:issuer",
        "grant",
        ("urn:receiver",),
        0,
        0,
        2000,
        _unwrap(thumbprint(_unwrap(jwk_from_public_key(public(holder))))),
        (v2.OperationInput("ba.acp.permission.approve", ("all",)),),
    )
    si = ok(v2.grant_signing_input(grant))
    compact = ok(v2.assemble_compact(si, sign(si, issuer)))
    request = a.Request("read", JObject({"n": JInt(3)}), "session: opaque")
    proof = a.Proof(
        public(holder),
        compact,
        "proof",
        "123e4567-e89b-42d3-a456-426614174000",
        1000,
        None,
        request,
        "allow",
    )
    pi = ok(a.proof_signing_input(proof))
    envelope = a.Envelope(compact, ok(a.assemble_compact(pi, sign(pi, holder))), "allow")
    expected = a.ExpectedAnswer(
        v2.TrustedIssuer("issuer", public(issuer)),
        "urn:issuer",
        "urn:receiver",
        proof.invocation_id,
        request,
        ("allow", "once"),
        1000,
        0,
        300,
        v2.NonceNotRequired(),
    )
    return envelope, expected, proof, holder


def test_request_framing_and_typed_identity(answer: Any) -> None:
    r = answer.Request("read", JObject({"n": JInt(3)}), "session: opaque")
    from bounded_authority_verifier.bounds import MAXIMUM_BOUNDS

    p = _request_jcs(r.operation, r.cast_arguments, MAXIMUM_BOUNDS)
    session = r.session_id.encode()
    expected = hashlib.sha256(
        b"BAP-PERMISSION-ANSWER\x00REQUEST\x00"
        + len(session).to_bytes(8, "big")
        + session
        + len(p).to_bytes(8, "big")
        + p
    ).digest()
    assert ok(answer.request_digest(r)) == expected
    for changed in (
        replace(r, operation="write"),
        replace(r, session_id="other"),
        replace(r, cast_arguments=JObject({"n": JInt(4)})),
    ):
        assert ok(answer.request_digest(changed)) != expected


def test_real_envelope_facts_decode_and_identical_reverification(answer: Any) -> None:
    e, x, p, _ = fixture(answer)
    f = ok(answer.check_envelope(e, x))
    assert f.authorization == "not_evaluated" and f.version == 2
    assert f.request_digest == ok(answer.request_digest(p.request))
    assert ok(answer.decode_proof(e.proof)).request_hash == f.request_hash
    ok(answer.check_envelope(e, x))
    for value in (e, x, p, p.request, f):
        assert "redacted" in repr(value)


def test_context_and_option_substitution_fail(answer: Any) -> None:
    e, x, p, _ = fixture(answer)
    for changed in (
        replace(x, request=replace(p.request, session_id="other")),
        replace(x, request=replace(p.request, operation="other")),
        replace(x, request=replace(p.request, cast_arguments=JObject({"n": JInt(4)}))),
        replace(x, invocation_id="123e4567-e89b-42d3-a456-426614174001"),
        replace(x, allowed_options=()),
        replace(x, allowed_options=("allow", "allow")),
    ):
        assert not answer.check_envelope(e, changed).is_ok
    assert not answer.check_envelope(replace(e, selected_option="once"), x).is_ok


def test_nonce_time_and_separation(answer: Any) -> None:
    e, x, p, holder = fixture(answer)
    for issued, valid in ((700, True), (699, False), (1000, True), (1001, False)):
        pi = ok(answer.proof_signing_input(replace(p, issued_at=issued)))
        changed = replace(e, proof=ok(answer.assemble_compact(pi, sign(pi, holder))))
        assert answer.check_envelope(changed, x).is_ok == valid
    challenged = replace(p, nonce="challenge")
    pi = ok(answer.proof_signing_input(challenged))
    changed = replace(e, proof=ok(answer.assemble_compact(pi, sign(pi, holder))))
    assert not answer.check_envelope(changed, x).is_ok
    ok(answer.check_envelope(changed, replace(x, nonce=v2.NonceRequired("challenge"))))
    assert not v2.decode_proof(e.proof).is_ok
    assert not answer.decode_proof(e.grant).is_ok


def test_closed_types_controls_and_bounds(answer: Any) -> None:
    e, x, p, _ = fixture(answer)
    for value in ("", "a\x00b", "a\x7fb", "a\x80b", "x" * 513):
        assert not answer.request_digest(replace(p.request, session_id=value)).is_ok
        assert not answer.proof_signing_input(replace(p, selected_option=value)).is_ok
    assert not answer.check_envelope(
        e, replace(x, bounds=_unwrap(bounds_new({"array_items": 1})))
    ).is_ok
    assert not answer.request_digest({"operation": "read"}).is_ok
    assert not answer.proof_signing_input(replace(p, holder_public_key=bytes(32))).is_ok


def test_all_indexed_cases_and_exact_producer_bytes(answer: Any) -> None:
    from permission_answer_corpus import run_corpus

    result = run_corpus(answer)
    assert result["total"] > 0 and result["failed"] == 0 and result["skipped"] == 0


def test_generated_typed_identity_relations(answer: Any) -> None:
    from bounded_authority_verifier import JFloat

    for n in range(-30, 31):
        a = answer.Request("read", JObject({"n": JInt(n), "z": JFloat(-0.0)}), "session")
        b = replace(a, cast_arguments=JObject({"z": JFloat(0.0), "n": JInt(n)}))
        c = replace(a, cast_arguments=JObject({"n": JFloat(float(n)), "z": JFloat(0.0)}))
        assert ok(answer.request_digest(a)) == ok(answer.request_digest(b))
        assert ok(answer.request_digest(a)) != ok(answer.request_digest(c))
        # Independent bytes for this generated bounded family, also executed in Go.
        canonical = (
            '["read",["object",{"n":["integer",' + str(n) + '],"z":["float",0]}]]'
        ).encode()
        preimage = (
            b"BAP-PERMISSION-ANSWER\x00REQUEST\x00"
            + (7).to_bytes(8, "big")
            + b"session"
            + len(canonical).to_bytes(8, "big")
            + canonical
        )
        assert ok(answer.request_digest(a)) == hashlib.sha256(preimage).digest()


def test_strict_corpus_controls_at_new_entrypoints(answer: Any) -> None:
    import base64
    import json

    from permission_answer_corpus import raw

    root = CORPUS_ROOT / "strict-ed25519/cases"
    e, x, p, holder = fixture(answer)
    pi = ok(answer.proof_signing_input(p))
    header_segment, payload_segment, _ = e.proof.split(b".")
    header = json.loads(raw(header_segment.decode()))
    rows = json.loads((root / "key-acceptance/acceptable-public-key.json").read_bytes())["cases"]
    controls = [c for c in rows if c["expected"]["verdict"] == "invalid"]
    assert len(controls) == 52
    for row in controls:
        key = raw(row["input"]["public_key"])
        assert not answer.proof_signing_input(replace(p, holder_public_key=key)).is_ok, row["id"]
        changed = {**header, "jwk": {**header["jwk"], "x": row["input"]["public_key"]}}
        encoded = base64.urlsafe_b64encode(
            json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
        ).rstrip(b"=")
        message = encoded + b"." + payload_segment
        token = message + b"." + base64.urlsafe_b64encode(holder.sign(message)).rstrip(b"=")
        assert not answer.decode_proof(token).is_ok, row["id"]
        assert not answer.check_envelope(replace(e, proof=token), x).is_ok, row["id"]
        assert not answer.check_envelope(
            e, replace(x, trusted_issuer=v2.TrustedIssuer("issuer", key))
        ).is_ok, row["id"]
    rows = json.loads((root / "primitive/verify-strict.json").read_bytes())["cases"]
    signatures = [
        r
        for r in rows
        if r["construction"]["signature"]
        in ("zero", "key-holder-identity-r", "key-holder-order8-r", "identity-r-s-l", "s-2^256-1")
        or r["construction"]["signature"].startswith(
            ("noncanonical-r", "key-holder-noncanonical-r", "key-holder-small-r", "s-plus-")
        )
    ]
    assert len(signatures) == 52
    for row in signatures:
        signature = raw(row["input"]["signature"])
        assert not answer.assemble_compact(pi, signature).is_ok, row["id"]
        token = (
            pi.protected_segment
            + b"."
            + pi.payload_segment
            + b"."
            + base64.urlsafe_b64encode(signature).rstrip(b"=")
        )
        assert not answer.check_envelope(replace(e, proof=token), x).is_ok, row["id"]
