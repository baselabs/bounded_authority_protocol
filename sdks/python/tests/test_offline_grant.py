"""Offline grants share an independently signed corpus with every implementation."""

import hashlib
import json

from bounded_authority_verifier import offline_grant as offline
from bounded_authority_verifier import v2
from bounded_authority_verifier.base64url import base64url_decode
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/offline-grant"


def test_corpus():
    assert (
        hashlib.sha256((ROOT / "index.json").read_bytes()).hexdigest()
        == "112ad16803caed765fb6fc23b357c4af62bc75b35057e84090fce82cc315a057"
    )
    profile = json.loads((ROOT / "profile.json").read_bytes())
    trusted = v2.TrustedIssuer(
        "root", _unwrap(base64url_decode(profile["root_public_key"].encode()))
    )
    expected = v2.ExpectedGrant(**profile["expected"])
    for row in json.loads((ROOT / "cases.json").read_bytes()):
        wire = row["compact"].encode()
        assert offline.decode_grant(wire).is_ok == row["decode"], row["id"]
        assert offline.verify_grant(wire, trusted, expected).is_ok == row["verify"], row["id"]
        if row["decode"]:
            assert not v2.decode_grant(wire).is_ok, row["id"]


def test_exact_holder_proof():
    profile = json.loads((ROOT / "profile.json").read_bytes())
    row = json.loads((ROOT / "cases.json").read_bytes())[0]
    trusted = v2.TrustedIssuer(
        "root", _unwrap(base64url_decode(profile["root_public_key"].encode()))
    )
    expected = v2.ExpectedRequest(
        trusted_issuer=trusted,
        issuer="issuer",
        audience="endpoint",
        method="POST",
        target_uri="https://endpoint.example/accept",
        invocation_id="00112233-4455-4677-8899-aabbccddeeff",
        operation="accept",
        cast_arguments=v2.JObject({}),
        evaluation_time=150,
        clock_skew=0,
        proof_max_age=60,
        nonce=v2.NonceNotRequired(),
    )
    result = offline.check_envelope(row["compact"].encode(), profile["proof"].encode(), expected)
    assert result.is_ok
    assert [(e.digest, e.count, e.value) for e in result.value.offline_path] == [
        (hashlib.sha256(row["compact"].encode()).digest(), 3, 5000)
    ]
    assert not v2.check_envelope(row["compact"].encode(), profile["proof"].encode(), expected).is_ok


def test_producer_matches_independent_signed_bytes():
    from bounded_authority_verifier.base64url import base64url_encode

    row = json.loads((ROOT / "cases.json").read_bytes())[0]
    wire = row["compact"].encode()
    decoded = offline.decode_grant(wire).value
    g = decoded.grant
    producer = v2.GrantProducer(
        g.key_id,
        g.issuer,
        g.grant_id,
        g.audiences,
        g.issued_at,
        g.not_before,
        g.expires_at,
        _unwrap(base64url_encode(g.holder_thumbprint)).decode(),
        [v2.OperationInput("accept", ["all"])],
    )
    result = offline.grant_signing_input(offline.Grant(producer, decoded.limits))
    assert result.is_ok
    h, p, s = wire.split(b".")
    assert result.value.protected_segment == h
    assert result.value.payload_segment == p
    assembled = offline.assemble_compact(result.value, _unwrap(base64url_decode(s)))
    assert assembled.is_ok and assembled.value == wire


def test_producer_checks_final_sizes_before_signing():
    from bounded_authority_verifier.base64url import base64url_encode
    from bounded_authority_verifier.bounds import Bounds

    row = json.loads((ROOT / "cases.json").read_bytes())[0]
    decoded = offline.decode_grant(row["compact"].encode()).value
    g = decoded.grant
    producer = v2.GrantProducer(
        g.key_id,
        g.issuer,
        g.grant_id,
        g.audiences,
        g.issued_at,
        g.not_before,
        g.expires_at,
        _unwrap(base64url_encode(g.holder_thumbprint)).decode(),
        [v2.OperationInput("accept", ["all"])],
    )
    grant = offline.Grant(producer, decoded.limits)
    result = offline.grant_signing_input(grant)
    assert result.is_ok
    si = result.value
    for name, limit in (
        ("compact_bytes", len(si.protected_segment) + len(si.payload_segment) + 1 + 86),
        ("encoded_segment_bytes", len(si.payload_segment) - 1),
        ("decoded_segment_bytes", len(_unwrap(base64url_decode(si.payload_segment))) - 1),
    ):
        bounds = Bounds({name: limit})
        assert v2.grant_signing_input(producer, bounds).is_ok
        assert not offline.grant_signing_input(grant, bounds).is_ok, name
