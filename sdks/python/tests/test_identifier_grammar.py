"""StringOrURI rules exercised through real producers and signed verification."""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import json
import sys
import types
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bounded_authority_verifier import (
    Err,
    InvalidError,
    JNull,
    Ok,
    base64url_decode,
    base64url_encode,
    jwk_from_public_key,
    thumbprint,
    v1,
    v2,
    v3,
)
from bounded_authority_verifier import _artifact_framing as framing
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import INVOCATION, unwrap
from test_detached_artifact_mutations import mutant_pair
from test_recovery_fingerprint import context, make_arrival, members, replace_artifact_facts

SUSPECT_URIS = ("urn:example:[value]", "urn:example:#x#y")
BAD_URIS = SUSPECT_URIS + (
    "http://[not-ipv6]/",
    "http://[::1]tail/",
    "http://host.test:bad/",
    "http://user@@host.test/",
)
BAD_IDS = (
    "raw-brackets",
    "repeated-fragment",
    "invalid-ip-literal",
    "ip-literal-suffix",
    "nonnumeric-port",
    "duplicate-userinfo",
)
GOOD_IDENTIFIERS = (
    "urn:example:a%20b",
    "https://user:password@host/resource",
    "plain café",
    "plain\x00value",
    "urn:example:%5Bvalue%5D",
    "https://[::1]/resource",
)
MAJORS = (v1, v2, v3)
FIELDS = ("issuer", "grant_id", "matched_audience", "proof_id")


def signature(key: Any, message: bytes) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(message)
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    s = min(s, v3.P256_N - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def key_pair(major: Any) -> tuple[bytes, Any]:
    if major is v3:
        key = ec.generate_private_key(ec.SECP256R1())
        return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint), key
    key = Ed25519PrivateKey.generate()
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), key


def assemble(major: Any, signing: Any, key: Any) -> bytes:
    signing = unwrap(signing)
    message = signing.protected_segment + b"." + signing.payload_segment
    return unwrap(major.assemble_compact(signing, signature(key, message)))


def raw_resign(wire: bytes, key: Any, claims: dict[str, Any]) -> bytes:
    """Sign the actual altered credential bytes independently of producer validation."""
    header, _, _ = wire.split(b".")
    payload = _unwrap(base64url_encode(json.dumps(claims, separators=(",", ":")).encode()))
    message = header + b"." + payload
    return message + b"." + _unwrap(base64url_encode(signature(key, message)))


@dataclass(frozen=True)
class NativeArrival:
    grant: bytes
    proof: bytes
    producer: Any
    proof_producer: Any
    trusted: Any
    expected_grant: Any
    expected: Any
    issuer_key: Any
    holder_key: Any


@functools.lru_cache(maxsize=3)
def native_arrival(major: Any) -> NativeArrival:
    issuer_public, issuer_key = key_pair(major)
    holder_public, holder_key = key_pair(major)
    producer = major.GrantProducer(
        key_id="issuer-key",
        issuer="urn:issuer",
        grant_id="grant-1",
        audiences=("urn:receiver",),
        issued_at=900,
        not_before=900,
        expires_at=2000,
        holder_thumbprint=(
            _unwrap(base64url_encode(_unwrap(v3.public_key_thumbprint_raw(holder_public)))).decode()
            if major is v3
            else _unwrap(thumbprint(_unwrap(jwk_from_public_key(holder_public))))
        ),
        operations=(major.OperationInput("process", ("all",)),),
    )
    grant = assemble(major, major.grant_signing_input(producer), issuer_key)
    proof_producer = major.ProofProducer(
        holder_public_key=holder_public,
        proof_id="proof-1",
        method="POST",
        target_uri="https://receiver.example/process",
        issued_at=1000,
        invocation_id=INVOCATION,
        operation="process",
        grant_compact=grant,
        cast_arguments=JNull(),
    )
    proof = assemble(major, major.proof_signing_input(proof_producer), holder_key)
    trusted = major.TrustedIssuer("issuer-key", issuer_public)
    expected_grant = major.ExpectedGrant("urn:issuer", "urn:receiver", 1000, 0)
    expected = major.ExpectedRequest(
        trusted_issuer=trusted,
        issuer="urn:issuer",
        audience="urn:receiver",
        method="POST",
        target_uri="https://receiver.example/process",
        invocation_id=INVOCATION,
        operation="process",
        cast_arguments=JNull(),
        evaluation_time=1000,
        clock_skew=0,
        proof_max_age=300,
        nonce=major.NonceNotRequired(),
    )
    assert isinstance(major.verify_grant(grant, trusted, expected_grant), Ok)
    assert isinstance(major.check_envelope(grant, proof, expected), Ok)
    return NativeArrival(
        grant,
        proof,
        producer,
        proof_producer,
        trusted,
        expected_grant,
        expected,
        issuer_key,
        holder_key,
    )


def identifier_observations(
    major: Any,
    field: str,
    value: str,
    *,
    source_major: Any = None,
) -> tuple[bool, ...]:
    baseline = native_arrival(major if source_major is None else source_major)
    if source_major is not None:
        # Clone dispatch records as well as runtime source, using the same real signed bytes.
        trusted = major.TrustedIssuer(**baseline.trusted.__dict__)
        producer = major.GrantProducer(
            **{
                **baseline.producer.__dict__,
                "operations": tuple(
                    major.OperationInput(**op.__dict__) for op in baseline.producer.operations
                ),
            }
        )
        baseline = replace(
            baseline,
            producer=producer,
            proof_producer=major.ProofProducer(**baseline.proof_producer.__dict__),
            trusted=trusted,
            expected_grant=major.ExpectedGrant(**baseline.expected_grant.__dict__),
            expected=major.ExpectedRequest(
                **{
                    **baseline.expected.__dict__,
                    "trusted_issuer": trusted,
                    "nonce": major.NonceNotRequired(),
                }
            ),
        )
    expected, expected_grant = baseline.expected, baseline.expected_grant
    grant, proof = baseline.grant, baseline.proof
    if field == "proof_id":
        producer = major.proof_signing_input(replace(baseline.proof_producer, proof_id=value))
        claims = json.loads(_unwrap(base64url_decode(proof.split(b".")[1])))
        claims["jti"] = value
        proof = raw_resign(proof, baseline.holder_key, claims)
    else:
        change = {"audiences": (value,)} if field == "matched_audience" else {field: value}
        producer = major.grant_signing_input(replace(baseline.producer, **change))
        claims = json.loads(_unwrap(base64url_decode(grant.split(b".")[1])))
        claim = {"issuer": "iss", "grant_id": "jti", "matched_audience": "aud"}[field]
        claims[claim] = [value] if field == "matched_audience" else value
        grant = raw_resign(grant, baseline.issuer_key, claims)
        proof_claims = json.loads(_unwrap(base64url_decode(proof.split(b".")[1])))
        proof_claims["ath"] = _unwrap(base64url_encode(hashlib.sha256(grant).digest())).decode()
        proof = raw_resign(proof, baseline.holder_key, proof_claims)
        change = (
            {"audience": value}
            if field == "matched_audience"
            else ({"issuer": value} if field == "issuer" else {})
        )
        expected = replace(expected, **change)
        expected_grant = replace(expected_grant, **change)
    return tuple(
        isinstance(result, Ok)
        for result in (
            producer,
            major.decode_grant(grant),
            major.decode_proof(proof),
            major.verify_grant(grant, baseline.trusted, expected_grant),
            major.check_envelope(grant, proof, expected),
        )
    )


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
@pytest.mark.parametrize("value", BAD_URIS, ids=BAD_IDS)
@pytest.mark.parametrize("field", FIELDS)
def test_all_major_producers_decoders_and_verifiers_refuse_invalid_identifiers(
    major: Any,
    field: str,
    value: str,
) -> None:
    # Producer refusal is separate from parser/verifier refusal of real signed bytes.
    expected = (
        (False, True, False, True, False)
        if field == "proof_id"
        else (False, False, True, False, False)
    )
    assert identifier_observations(major, field, value) == expected


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
def test_all_major_identifier_positive_controls(major: Any) -> None:
    for value in GOOD_IDENTIFIERS:
        for field in FIELDS:
            assert identifier_observations(major, field, value) == (True,) * 5


@pytest.mark.parametrize("field", ("scope", "caller"))
@pytest.mark.parametrize("value", BAD_URIS, ids=BAD_IDS)
def test_both_recovery_apis_refuse_invalid_context_identifiers(field: str, value: str) -> None:
    arrival = make_arrival(arguments=JNull())
    change = {field: value}
    actual = (
        isinstance(artifact.recovery_fingerprint(members(arrival, **change)), Err),
        isinstance(
            artifact.recovery_fingerprint_for_facts(arrival.facts, context(arrival, **change)), Err
        ),
    )
    assert actual == (True, True)


def test_recovery_positive_identifiers_and_constructed_fact_contract() -> None:
    arrival = make_arrival(arguments=JNull())
    for value in GOOD_IDENTIFIERS:
        for field in ("scope", "caller"):
            change = {field: value}
            assert unwrap(artifact.recovery_fingerprint(members(arrival, **change))) == unwrap(
                artifact.recovery_fingerprint_for_facts(arrival.facts, context(arrival, **change))
            )
        for field in FIELDS:
            # These are explicitly constructed value-contract facts, not verified provenance.
            facts = replace_artifact_facts(arrival.facts, **{field: value})
            assert isinstance(artifact.recovery_fingerprint_for_facts(facts, context(arrival)), Ok)
    for value in BAD_URIS:
        for field in FIELDS:
            facts = replace_artifact_facts(arrival.facts, **{field: value})
            denied = isinstance(
                artifact.recovery_fingerprint_for_facts(facts, context(arrival)), Err
            )
            assert denied


def test_artifact_signed_identifiers_and_recovery_share_one_rule() -> None:
    baseline = make_arrival(arguments=JNull())
    for value in GOOD_IDENTIFIERS + BAD_URIS:
        valid = value in GOOD_IDENTIFIERS
        for field in FIELDS:
            grant, proof, expected = baseline.grant, baseline.wire, baseline.expected
            if field == "proof_id":
                producer = artifact.proof_signing_input(replace(baseline.proof, proof_id=value))
                claims = json.loads(_unwrap(base64url_decode(proof.split(b".")[1])))
                claims["jti"] = value
                proof = raw_resign(proof, baseline.holder_key, claims)
            else:
                change = {"audiences": (value,)} if field == "matched_audience" else {field: value}
                producer = v2.grant_signing_input(replace(baseline.grant_input, **change))
                claims = json.loads(_unwrap(base64url_decode(grant.split(b".")[1])))
                claim = {"issuer": "iss", "grant_id": "jti", "matched_audience": "aud"}[field]
                claims[claim] = [value] if field == "matched_audience" else value
                grant = raw_resign(grant, baseline.issuer_key, claims)
                proof_claims = json.loads(_unwrap(base64url_decode(proof.split(b".")[1])))
                proof_claims["ath"] = _unwrap(
                    base64url_encode(hashlib.sha256(grant).digest())
                ).decode()
                proof = raw_resign(proof, baseline.holder_key, proof_claims)
                change = (
                    {"audience": value}
                    if field == "matched_audience"
                    else ({"issuer": value} if field == "issuer" else {})
                )
                expected = replace(expected, **change)
            result = artifact.check_envelope(grant, proof, expected)
            actual = (
                isinstance(producer, Ok),
                isinstance(v2.decode_grant(grant), Ok),
                isinstance(artifact.decode_proof(proof), Ok),
                isinstance(result, Ok),
            )
            assert actual == (
                valid,
                valid or field == "proof_id",
                valid or field != "proof_id",
                valid,
            )
            if isinstance(result, Ok):
                assert getattr(result.value, field) == value
                arrival = replace(
                    baseline, grant=grant, wire=proof, expected=expected, facts=result.value
                )
                assert unwrap(artifact.recovery_fingerprint(members(arrival))) == unwrap(
                    artifact.recovery_fingerprint_for_facts(result.value, context(arrival))
                )


def reduced_framing_limit(limit: int, *, remove_guard: bool = False) -> Any:
    """Real finite bytes under a source-isolated smaller ceiling; no uint64 execution claim."""
    source = Path(str(framing.__file__)).read_text()
    needle = "_MAX_LENGTH = (1 << 64) - 1"
    assert source.count(needle) == 1
    source = source.replace(needle, f"_MAX_LENGTH = {limit}", 1)
    if remove_guard:
        needle = '    if total_length > _MAX_LENGTH:\n        _fail("artifact framing: aggregate overflow")'
        assert source.count(needle) == 1
        source = source.replace(needle, "    if False:\n        pass", 1)
    name = f"bounded_authority_verifier._framing_limit_{limit}_{remove_guard}"
    module = types.ModuleType(name)
    module.__package__ = "bounded_authority_verifier"
    module.__file__ = str(framing.__file__)
    module.__spec__ = importlib.util.spec_from_loader(name, loader=None)
    sys.modules[name] = module
    exec(compile(source, f"<framing-limit-{limit}>", "exec"), module.__dict__)
    return module


def test_aggregate_framing_ceiling_with_real_finite_bytes() -> None:
    prefix, values = b"domain", (b"first", b"second")
    preimage = prefix + b"".join(len(value).to_bytes(8, "big") + value for value in values)
    total = len(preimage)
    assert (
        reduced_framing_limit(total).hash_framed(prefix, values)
        == hashlib.sha256(preimage).digest()
    )
    with pytest.raises(InvalidError):
        reduced_framing_limit(total - 1).hash_framed(prefix, values)
    # Each individual field remains below the smaller ceiling: only the sum can refuse.
    assert all(len(value) < total - 1 for value in values)


def test_aggregate_guard_removal_accepts_the_same_real_bytes() -> None:
    prefix, values = b"domain", (b"first", b"second")
    preimage = prefix + b"".join(len(value).to_bytes(8, "big") + value for value in values)
    mutant = reduced_framing_limit(len(preimage) - 1, remove_guard=True)
    assert mutant.hash_framed(prefix, values) == hashlib.sha256(preimage).digest()


def test_aggregate_framing_checks_before_unsigned_lengths() -> None:
    prefix, values = b"domain", (b"first", b"second")
    preimage = prefix + b"".join(len(value).to_bytes(8, "big") + value for value in values)
    observed = []
    for limit, denied in ((len(preimage), False), (len(preimage) - 1, True)):
        module = reduced_framing_limit(limit)
        prefix_code = module.length_prefix.__code__
        calls = 0

        def trace(frame: Any, event: str, arg: Any, code: Any = prefix_code) -> None:
            nonlocal calls
            if event == "call" and frame.f_code is code:
                calls += 1

        previous = sys.getprofile()
        actual_denied = False
        try:
            sys.setprofile(trace)
            try:
                result = module.hash_framed(prefix, values)
            except InvalidError:
                actual_denied = True
            else:
                assert result == hashlib.sha256(preimage).digest()
        finally:
            sys.setprofile(previous)
        assert actual_denied is denied
        observed.append(calls)
    assert observed == [2, 0]


def test_shared_identifier_owner_mutation_reaches_both_recovery_apis() -> None:
    # Restoring the old opaque-URI early return at the runtime delegation is the protected defect.
    needle = "    return _shared_string_or_uri(s)"
    _, control = mutant_pair("identifier_owner_control", "runtime", needle, needle)
    _, mutant = mutant_pair(
        "identifier_owner_bypass",
        "runtime",
        needle,
        '    return True if s in ("urn:example:[value]", "urn:example:#x#y") else _shared_string_or_uri(s)',
    )
    arrival = make_arrival(arguments=JNull())
    for value in SUSPECT_URIS:
        for keyword in ("scope", "caller"):
            change = {keyword: value}
            service_values = members(arrival, **change).__dict__
            context_values = context(arrival, **change).__dict__
            for module, allowed in ((control, False), (mutant, True)):
                service = module.recovery_fingerprint(module.RecoveryMembers(**service_values))
                facts = module.recovery_fingerprint_for_facts(
                    arrival.facts, module.RecoveryContext(**context_values)
                )
                assert isinstance(service, Ok) is allowed
                assert isinstance(facts, Ok) is allowed


@pytest.mark.parametrize("major", MAJORS, ids=("v1", "v2", "v3"))
def test_all_major_owner_bypass_mutations_are_killed(major: Any) -> None:
    source = Path(str(major.__file__)).read_text()
    needle = "    return _shared_string_or_uri(s)"
    assert source.count(needle) == 1
    variants = []
    for name, replacement in (
        ("control", needle),
        (
            "bypass",
            '    return True if s in ("urn:example:[value]", "urn:example:#x#y") else _shared_string_or_uri(s)',
        ),
    ):
        module_name = f"bounded_authority_verifier._identifier_{major.VERSION}_{name}"
        module = types.ModuleType(module_name)
        module.__package__ = "bounded_authority_verifier"
        module.__file__ = str(major.__file__)
        module.__spec__ = importlib.util.spec_from_loader(module_name, loader=None)
        sys.modules[module_name] = module
        exec(
            compile(source.replace(needle, replacement, 1), f"<identifier-{name}>", "exec"),
            module.__dict__,
        )
        variants.append(module)
    control, mutant = variants
    for value in SUSPECT_URIS:
        for field in FIELDS:
            expected = (
                (False, True, False, True, False)
                if field == "proof_id"
                else (False, False, True, False, False)
            )
            assert identifier_observations(control, field, value, source_major=major) == expected
            assert identifier_observations(mutant, field, value, source_major=major) == (True,) * 5
