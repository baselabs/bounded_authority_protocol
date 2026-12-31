"""Whole-string grammars reject a final newline on real signed public routes."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from bounded_authority_verifier import (
    Err,
    JNull,
    Ok,
    base64url_decode,
    base64url_encode,
    jwk_from_public_key,
    thumbprint,
    v1,
    v3,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.uri import local_loopback_http_uri_normalize, uri_normalize
from test_detached_artifact import unwrap
from test_identifier_grammar import MAJORS, assemble, native_arrival, signature
from test_recovery_fingerprint import context, make_arrival, members, replace_artifact_facts
from test_tool_call_artifact import context as tool_context
from test_tool_call_artifact import frame, raw


def rewritten(wire: bytes, key: Any, *, header: Any = None, claims: Any = None) -> bytes:
    """Real signatures bypass producers so decoder checks cannot hide behind them."""
    protected, payload, _ = wire.split(b".")
    if header is not None:
        protected = _unwrap(
            base64url_encode(
                json.dumps(
                    header, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode()
            )
        )
    if claims is not None:
        payload = _unwrap(
            base64url_encode(
                json.dumps(
                    claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode()
            )
        )
    message = protected + b"." + payload
    return message + b"." + _unwrap(base64url_encode(signature(key, message)))


def denied(results: tuple[Any, ...]) -> None:
    # Report only closed verdicts, never signed credentials or key material.
    assert tuple(isinstance(result, Err) for result in results) == (True,) * len(results)


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
@pytest.mark.parametrize("field", ("key_id", "operation"))
def test_grant_whole_string_grammar(major: Any, field: str) -> None:
    arrival = native_arrival(major)  # Real grant/envelope positives in the shared fixture.
    header = json.loads(_unwrap(base64url_decode(arrival.grant.split(b".")[0])))
    claims = json.loads(_unwrap(base64url_decode(arrival.grant.split(b".")[1])))
    trusted = arrival.trusted
    if field == "key_id":
        header["kid"] += "\n"
        producer = replace(arrival.producer, key_id=header["kid"])
        trusted = replace(trusted, key_id=header["kid"])
    else:
        claims["operations"][0]["name"] += "\n"
        producer = replace(
            arrival.producer, operations=(major.OperationInput("process\n", ("all",)),)
        )
    wire = rewritten(arrival.grant, arrival.issuer_key, header=header, claims=claims)
    denied(
        (
            major.grant_signing_input(producer),
            major.decode_grant(wire),
            major.verify_grant(wire, trusted, arrival.expected_grant),
        )
    )
    if field == "key_id":
        denied((major.untrusted_key_locator(wire),))


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
@pytest.mark.parametrize(
    "field,claim", (("invocation_id", "ba_inv"), ("operation", "ba_op"), ("method", "htm"))
)
def test_http_proof_whole_string_grammar(major: Any, field: str, claim: str) -> None:
    arrival = native_arrival(major)
    value = getattr(arrival.proof_producer, field) + "\n"
    claims = json.loads(_unwrap(base64url_decode(arrival.proof.split(b".")[1])))
    claims[claim] = value
    wire = rewritten(arrival.proof, arrival.holder_key, claims=claims)
    denied(
        (
            major.proof_signing_input(replace(arrival.proof_producer, **{field: value})),
            major.decode_proof(wire),
            major.check_envelope(arrival.grant, wire, replace(arrival.expected, **{field: value})),
        )
    )


@pytest.mark.parametrize(
    "field,claim",
    (("invocation_id", "ba_inv"), ("operation", "ba_op"), ("artifact_format", "ba_art_f")),
)
def test_artifact_and_value_contract_whole_string_grammar(field: str, claim: str) -> None:
    arrival = make_arrival(arguments=JNull())
    assert isinstance(artifact.decode_proof(arrival.wire), Ok)
    value = getattr(arrival.proof, field) + "\n"
    claims = json.loads(_unwrap(base64url_decode(arrival.wire.split(b".")[1])))
    claims[claim] = value
    wire = rewritten(arrival.wire, arrival.holder_key, claims=claims)
    denied(
        (
            artifact.proof_signing_input(replace(arrival.proof, **{field: value})),
            artifact.decode_proof(wire),
            artifact.check_envelope(
                arrival.grant, wire, replace(arrival.expected, **{field: value})
            ),
        )
    )


@pytest.mark.parametrize("field", ("invocation_id", "operation", "artifact_format"))
def test_recovery_and_ingestion_whole_string_grammar(field: str) -> None:
    arrival = make_arrival(arguments=JNull())
    value = getattr(arrival.proof, field) + "\n"
    service = members(arrival)
    host = context(arrival)
    assert unwrap(artifact.recovery_fingerprint(service)) == unwrap(
        artifact.recovery_fingerprint_for_facts(arrival.facts, host)
    )
    # Malformed facts here are constructed value-contract inputs, not verified arrivals.
    facts = replace_artifact_facts(arrival.facts, **{field: value})
    record = artifact.IngestionRecord(
        "record", 1000, artifact.RetainedBytesDigest(arrival.facts.artifact_digest)
    )
    assert isinstance(artifact.ingestion_reference_digest(arrival.facts, record), Ok)
    denied(
        (
            artifact.recovery_fingerprint(replace(service, **{field: value})),
            artifact.recovery_fingerprint_for_facts(facts, host),
            artifact.ingestion_reference_digest(facts, record),
        )
    )


def key_fingerprint(major: Any, public: bytes) -> bytes:
    if major is v3:
        return _unwrap(v3.public_key_thumbprint_raw(public))
    return _unwrap(
        base64url_decode(_unwrap(thumbprint(_unwrap(jwk_from_public_key(public)))).encode())
    )


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
def test_anchor_and_transition_key_ids_are_whole_strings(major: Any) -> None:
    arrival = native_arrival(major)
    public = arrival.trusted.public_key
    next_public = arrival.proof_producer.holder_public_key
    old = major.HistoricalPublicKey("current", public, 0, None)
    new = major.HistoricalPublicKey("next", next_public, 0, None)
    anchor = major.BoundaryAnchorProducer("anchor", 1000, "chain", 0, bytes(32), "current", public)
    expected = major.ExpectedAnchor(
        "anchor", 1000, "chain", 0, bytes(32), "current", key_fingerprint(major, public)
    )
    wire = assemble(major, major.boundary_anchor_signing_input(anchor), arrival.issuer_key)
    assert isinstance(major.verify_historical_anchor(wire, old, expected), Ok)
    header = json.loads(_unwrap(base64url_decode(wire.split(b".")[0])))
    header["kid"] += "\n"
    bad = rewritten(wire, arrival.issuer_key, header=header)
    results = [
        major.boundary_anchor_signing_input(replace(anchor, key_id="current\n")),
        major.verify_historical_anchor(
            bad, replace(old, key_id="current\n"), replace(expected, key_id="current\n")
        ),
    ]

    transition = major.KeyTransitionProducer(
        "transition", "chain", 1000, "current", public, "next", next_public
    )
    expected_transition = major.ExpectedKeyTransition(
        "transition",
        "chain",
        1000,
        "current",
        key_fingerprint(major, public),
        "next",
        key_fingerprint(major, next_public),
    )
    wire = assemble(major, major.key_transition_signing_input(transition), arrival.issuer_key)
    assert isinstance(major.verify_key_transition(wire, old, new, expected_transition), Ok)
    for field, key in (("current_key_id", "kid"), ("next_key_id", "to_key_id")):
        header = json.loads(_unwrap(base64url_decode(wire.split(b".")[0])))
        claims = json.loads(_unwrap(base64url_decode(wire.split(b".")[1])))
        target = header if field == "current_key_id" else claims
        target[key] += "\n"
        bad = rewritten(wire, arrival.issuer_key, header=header, claims=claims)
        old_bad = replace(old, key_id="current\n") if field == "current_key_id" else old
        new_bad = replace(new, key_id="next\n") if field == "next_key_id" else new
        results.extend(
            (
                major.key_transition_signing_input(replace(transition, **{field: target[key]})),
                major.verify_key_transition(
                    bad, old_bad, new_bad, replace(expected_transition, **{field: target[key]})
                ),
            )
        )
    denied(tuple(results))


@pytest.mark.parametrize(
    "field,claim", (("invocation_id", "ba_inv"), ("operation", "ba_op"), ("method", "htm"))
)
def test_loopback_whole_string_grammar(field: str, claim: str) -> None:
    arrival = native_arrival(v1)
    producer = replace(arrival.proof_producer, target_uri="http://127.0.0.1/invoke", nonce="nonce")
    signing = unwrap(v1.local_loopback_http_proof_signing_input(producer))
    message = signing.protected_segment + b"." + signing.payload_segment
    wire = unwrap(
        v1.assemble_local_loopback_http_compact(signing, signature(arrival.holder_key, message))
    )
    expected = replace(
        arrival.expected, target_uri=producer.target_uri, nonce=v1.NonceRequired("nonce")
    )
    assert isinstance(v1.check_local_loopback_http_envelope(arrival.grant, wire, expected), Ok)
    value = getattr(producer, field) + "\n"
    claims = json.loads(_unwrap(base64url_decode(wire.split(b".")[1])))
    claims[claim] = value
    bad = rewritten(wire, arrival.holder_key, claims=claims)
    denied(
        (
            v1.local_loopback_http_proof_signing_input(replace(producer, **{field: value})),
            v1.decode_local_loopback_http_proof(bad),
            v1.check_local_loopback_http_envelope(
                arrival.grant, bad, replace(expected, **{field: value})
            ),
        )
    )


def test_related_uri_and_tool_context_reject_final_newlines() -> None:
    for normalizer, value in (
        (uri_normalize, b"https://host.test/path"),
        (local_loopback_http_uri_normalize, b"http://127.0.0.1/path"),
    ):
        assert isinstance(normalizer(value), Ok)
        denied((normalizer(value + b"\n"),))
    from bounded_authority_verifier import tool_call_artifact as tool

    request = raw(frame(make_arrival()))
    assert isinstance(tool.prepare_tool_call(request, tool_context()), Ok)
    for field in ("artifact_format", "operation"):
        baseline = tool_context()
        denied(
            (
                tool.prepare_tool_call(
                    request, replace(baseline, **{field: getattr(baseline, field) + "\n"})
                ),
            )
        )
