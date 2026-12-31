"""Recovery properties and closed guards using real ephemeral signed artifact arrivals."""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass, fields, replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as EdKey

from bounded_authority_verifier import (
    Bounds,
    Err,
    InvalidError,
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    SigningInput,
    base64url_decode,
    base64url_encode,
    bounds_new,
    jcs_encode,
    json_decode,
    jwk_from_public_key,
    thumbprint,
    typed_project,
    v2,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.detached_artifact import (
    RecoveryContext,
    RecoveryMembers,
    recovery_fingerprint,
    recovery_fingerprint_for_facts,
)
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import INVOCATION, public, sign, unwrap


@dataclass(frozen=True)
class Arrival:
    grant: bytes
    wire: bytes
    proof: Any
    expected: Any
    facts: Any
    issuer_key: EdKey
    holder_key: EdKey
    grant_input: Any
    received_bytes: bytes


def make_arrival(
    *,
    arguments: Any = None,
    received_bytes: bytes = b"received work",
    grant_times: tuple[int, int, int] = (900, 900, 2000),
    proof_time: int = 1000,
    evaluation_time: int = 1000,
) -> Arrival:
    """Real major-2 grant, real artifact proof, and public verification of both."""
    issuer, holder = EdKey.generate(), EdKey.generate()
    arguments = JObject({"amount": JInt(7)}) if arguments is None else arguments
    grant_input = v2.GrantProducer(
        key_id="issuer-key",
        issuer="urn:issuer",
        grant_id="grant-1",
        audiences=("urn:receiver:primary", "urn:receiver:secondary"),
        issued_at=grant_times[0],
        not_before=grant_times[1],
        expires_at=grant_times[2],
        holder_thumbprint=_unwrap(thumbprint(_unwrap(jwk_from_public_key(public(holder))))),
        operations=(
            v2.OperationInput("process", ("all",)),
            v2.OperationInput("reconcile", ("all",)),
        ),
    )
    signing = unwrap(v2.grant_signing_input(grant_input))
    grant = unwrap(v2.assemble_compact(signing, sign(signing, issuer)))
    digest = unwrap(artifact.artifact_digest(received_bytes))
    proof = artifact.DetachedArtifactProof(
        holder_public_key=public(holder),
        proof_id="proof-1",
        issued_at=proof_time,
        nonce=None,
        invocation_id=INVOCATION,
        operation="process",
        grant_compact=grant,
        cast_arguments=arguments,
        artifact_digest=digest,
        artifact_format="tool-call-json",
    )
    expected = artifact.ExpectedArtifact(
        trusted_issuer=v2.TrustedIssuer("issuer-key", public(issuer)),
        issuer="urn:issuer",
        audience="urn:receiver:primary",
        invocation_id=INVOCATION,
        operation="process",
        cast_arguments=arguments,
        artifact_digest=digest,
        artifact_format="tool-call-json",
        evaluation_time=evaluation_time,
        clock_skew=0,
        proof_max_age=300,
        nonce=v2.NonceNotRequired(),
    )
    signing = unwrap(artifact.proof_signing_input(proof))
    wire = unwrap(artifact.assemble_compact(signing, sign(signing, holder)))
    facts = unwrap(artifact.check_envelope(grant, wire, expected))
    return Arrival(grant, wire, proof, expected, facts, issuer, holder, grant_input, received_bytes)


def renew(
    arrival: Arrival,
    *,
    proof_changes: dict[str, Any] | None = None,
    expected_changes: dict[str, Any] | None = None,
    grant: bytes | None = None,
) -> Arrival:
    """Re-sign with the real holder and require public verification before returning facts."""
    grant = arrival.grant if grant is None else grant
    proof = replace(arrival.proof, grant_compact=grant, **(proof_changes or {}))
    expected = replace(arrival.expected, **(expected_changes or {}))
    signing = unwrap(artifact.proof_signing_input(proof))
    wire = unwrap(artifact.assemble_compact(signing, sign(signing, arrival.holder_key)))
    facts = unwrap(artifact.check_envelope(grant, wire, expected))
    return replace(arrival, grant=grant, wire=wire, proof=proof, expected=expected, facts=facts)


def context(
    arrival: Arrival, *, scope: str = "urn:authority:shared", caller: str = "urn:caller:stable"
) -> RecoveryContext:
    return RecoveryContext(scope, caller, arrival.expected.cast_arguments)


def members(
    arrival: Arrival, *, scope: str = "urn:authority:shared", caller: str = "urn:caller:stable"
) -> RecoveryMembers:
    """Service members derive from expected context and exact received credentials, not facts."""
    return RecoveryMembers(
        authority_scope=scope,
        caller_identity=caller,
        invocation_id=arrival.expected.invocation_id,
        grant_hash=hashlib.sha256(arrival.grant).digest(),
        artifact_digest=unwrap(artifact.artifact_digest(arrival.received_bytes)),
        artifact_format=arrival.expected.artifact_format,
        operation=arrival.expected.operation,
        cast_arguments=arrival.expected.cast_arguments,
    )


def fingerprint(
    arrival: Arrival,
    *,
    scope: str = "urn:authority:shared",
    caller: str = "urn:caller:stable",
    bounds: Bounds | None = None,
) -> bytes:
    service = unwrap(recovery_fingerprint(members(arrival, scope=scope, caller=caller), bounds))
    host = unwrap(
        recovery_fingerprint_for_facts(
            arrival.facts, context(arrival, scope=scope, caller=caller), bounds
        )
    )
    assert service == host
    assert isinstance(host, bytes) and len(host) == 32
    return host


def closed(result: Any) -> None:
    assert isinstance(result, Err)
    assert str(result.error) == "invalid"
    assert not hasattr(result, "value")


def test_exact_recovery_input_shapes_exclude_transport_and_authorization() -> None:
    arrival = make_arrival()
    assert {field.name for field in fields(members(arrival))} == {
        "authority_scope",
        "caller_identity",
        "invocation_id",
        "grant_hash",
        "artifact_digest",
        "artifact_format",
        "operation",
        "cast_arguments",
    }
    assert {field.name for field in fields(context(arrival))} == {
        "authority_scope",
        "caller_identity",
        "cast_arguments",
    }
    assert isinstance(fingerprint(arrival), bytes)


def test_generated_real_arrivals_have_equal_service_and_host_fingerprints() -> None:
    # Bounded generated cases use the existing tagged algebra, with no new dependency.
    values = [
        JNull(),
        JBool(False),
        JBool(True),
        JInt(-7),
        JInt(0),
        JInt(7),
        JFloat(-7.5),
        JFloat(-0.0),
        JFloat(0.0),
        JFloat(7.0),
        JString(b""),
        JString(b"text\x00value"),
        JArray((JInt(1), JFloat(1.0), JNull())),
        JObject({"z": JInt(1), "a": JString("é".encode())}),
    ]
    for index, value in enumerate(values):
        arrival = make_arrival(arguments=value, received_bytes=(f"arrival-{index}").encode())
        fingerprint(arrival, scope=f"urn:authority:{index}", caller=f"caller\x00{index}")


@pytest.mark.parametrize(
    "field",
    [
        "authority_scope",
        "caller_identity",
        "invocation_id",
        "grant_hash",
        "artifact_digest",
        "artifact_format",
        "operation",
        "cast_arguments",
    ],
)
def test_each_recovery_member_changes_the_fingerprint_with_real_signed_controls(field: str) -> None:
    original = make_arrival()
    baseline = fingerprint(original)
    if field == "authority_scope":
        changed = fingerprint(original, scope="urn:authority:other")
    elif field == "caller_identity":
        changed = fingerprint(original, caller="urn:caller:other")
    elif field == "grant_hash":
        issued = replace(original.grant_input, grant_id="grant-2")
        signing = unwrap(v2.grant_signing_input(issued))
        new_grant = unwrap(v2.assemble_compact(signing, sign(signing, original.issuer_key)))
        reissued = renew(original, grant=new_grant)
        assert members(reissued).grant_hash != members(original).grant_hash
        changed = fingerprint(reissued)
    elif field == "artifact_digest":
        received = original.received_bytes + b" changed"
        digest = unwrap(artifact.artifact_digest(received))
        changed_arrival = renew(
            original, proof_changes={field: digest}, expected_changes={field: digest}
        )
        changed = fingerprint(replace(changed_arrival, received_bytes=received))
    else:
        changes = {
            "invocation_id": "cb73d6ad-c465-449a-a0ba-acd79bab6231",
            "artifact_format": "tool-call-binary",
            "operation": "reconcile",
            "cast_arguments": JObject({"amount": JInt(8)}),
        }
        changed = fingerprint(
            renew(
                original,
                proof_changes={field: changes[field]},
                expected_changes={field: changes[field]},
            )
        )
    assert changed != baseline


@pytest.mark.parametrize("change", ["proof_id", "issued_at", "nonce", "all"])
def test_real_resigning_excludes_proof_id_time_nonce_and_signature(change: str) -> None:
    original = make_arrival()
    proof_changes: dict[str, Any] = {}
    expected_changes: dict[str, Any] = {}
    if change in ("proof_id", "all"):
        proof_changes["proof_id"] = "proof-resigned"
    if change in ("issued_at", "all"):
        proof_changes["issued_at"] = 999
    if change in ("nonce", "all"):
        proof_changes["nonce"] = "fresh-challenge"
        expected_changes["nonce"] = v2.NonceRequired("fresh-challenge")
    resigned = renew(original, proof_changes=proof_changes, expected_changes=expected_changes)
    assert resigned.grant == original.grant
    assert resigned.wire.split(b".")[2] != original.wire.split(b".")[2]
    assert fingerprint(resigned) == fingerprint(original)


def test_actual_signature_reencoding_and_matched_audience_do_not_split_recovery() -> None:
    original = make_arrival()
    protected, payload, _ = original.wire.split(b".")
    # Sign a different valid JSON byte spelling with the real holder; no signature is guessed.
    alternate = _unwrap(
        base64url_encode(
            json.dumps(json.loads(_unwrap(base64url_decode(payload))), indent=1).encode()
        )
    )
    signing = SigningInput("detached_artifact_proof", protected, alternate)
    wire = unwrap(artifact.assemble_compact(signing, sign(signing, original.holder_key)))
    facts = unwrap(artifact.check_envelope(original.grant, wire, original.expected))
    assert wire.split(b".")[2] != original.wire.split(b".")[2]
    assert fingerprint(replace(original, wire=wire, facts=facts)) == fingerprint(original)
    audience_expected = replace(original.expected, audience="urn:receiver:secondary")
    audience_facts = unwrap(
        artifact.check_envelope(original.grant, original.wire, audience_expected)
    )
    assert audience_facts.matched_audience != original.facts.matched_audience
    assert fingerprint(
        replace(original, facts=audience_facts, expected=audience_expected)
    ) == fingerprint(original)


@pytest.mark.parametrize("field", ["authority_scope", "caller_identity"])
@pytest.mark.parametrize("value", ["urn:example:scope", "opaque\x00identifier", "x" * 512])
def test_identifier_positive_controls(field: str, value: str) -> None:
    arrival = make_arrival()
    values = {"scope": value} if field == "authority_scope" else {"caller": value}
    fingerprint(arrival, **values)


@pytest.mark.parametrize("field", ["authority_scope", "caller_identity"])
@pytest.mark.parametrize("value", ["", "scope:a b", "x" * 513, "\ud800", 7, None, b"bytes"])
def test_identifier_refusals_on_both_entry_points(field: str, value: Any) -> None:
    arrival = make_arrival()
    closed(recovery_fingerprint(replace(members(arrival), **{field: value})))
    closed(
        recovery_fingerprint_for_facts(arrival.facts, replace(context(arrival), **{field: value}))
    )


def test_framing_separates_ambiguous_concatenations_and_embedded_nuls() -> None:
    arrival = make_arrival()
    for left, right in [
        (("ab", "c"), ("a", "bc")),
        (("a\x00", "b"), ("a", "\x00b")),
        (("é", "x"), ("e\u0301", "x")),
    ]:
        assert fingerprint(arrival, scope=left[0], caller=left[1]) != fingerprint(
            arrival, scope=right[0], caller=right[1]
        )


def test_numeric_tags_object_order_and_negative_zero_with_one_unchanged_grant() -> None:
    original = make_arrival(arguments=JInt(1))

    def with_arguments(value: Any) -> Arrival:
        return renew(
            original,
            proof_changes={"cast_arguments": value},
            expected_changes={"cast_arguments": value},
        )

    assert fingerprint(original) != fingerprint(with_arguments(JFloat(1.0)))
    assert fingerprint(with_arguments(JFloat(-0.0))) == fingerprint(with_arguments(JFloat(0.0)))
    assert fingerprint(with_arguments(JObject({"z": JInt(1), "a": JFloat(2.0)}))) == fingerprint(
        with_arguments(JObject({"a": JFloat(2.0), "z": JInt(1)}))
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("invocation_id", "AB73D6AD-C465-449A-A0BA-ACD79BAB6231"),
        ("invocation_id", "not-a-uuid"),
        ("operation", ""),
        ("operation", "é"),
        ("operation", "o" * 129),
        ("artifact_format", ""),
        ("artifact_format", "é"),
        ("artifact_format", "f" * 129),
        ("grant_hash", bytes(32)),
        ("grant_hash", b"x" * 31),
        ("grant_hash", b"x" * 33),
        ("artifact_digest", bytes(32)),
        ("artifact_digest", b"x" * 31),
        ("artifact_digest", b"x" * 33),
        ("grant_hash", "not bytes"),
    ],
)
def test_members_refuse_malformed_identity_and_nonzero_digest_fields(
    field: str, value: Any
) -> None:
    closed(recovery_fingerprint(replace(members(make_arrival()), **{field: value})))


@pytest.mark.parametrize(
    "value",
    [
        JFloat(float("nan")),
        JFloat(float("inf")),
        JFloat(float("-inf")),
        JInt(9007199254740992),
        JInt(-9007199254740992),
        JFloat(9007199254740992.0),
        JFloat(-9007199254740992.0),
        JString(b"\xff"),
        JString(b"x" * 8193),
        JInt(True),
        JBool(1),
        JObject({"x": object()}),
        JObject([("x", JInt(1)), ("x", JInt(2))]),
        {"amount": 7},
        None,
    ],
)
def test_arguments_refuse_malformed_tree_and_symmetric_magnitude(value: Any) -> None:
    arrival = make_arrival()
    closed(recovery_fingerprint(replace(members(arrival), cast_arguments=value)))
    closed(
        recovery_fingerprint_for_facts(
            arrival.facts, replace(context(arrival), cast_arguments=value)
        )
    )


def test_duplicate_names_are_refused_at_the_actual_json_boundary() -> None:
    # JObject uses a dict; duplicate wire names must be rejected before building that value.
    for wire in (b'{"x":1,"x":2}', b'{"x":1,"\\u0078":2}'):
        with pytest.raises(InvalidError):
            _unwrap(json_decode(wire))


def test_tightened_identifiers_operation_jcs_structure_and_integer_bounds() -> None:
    arrival = make_arrival()
    value = members(arrival, scope="s" * 32, caller="c" * 31)
    ctx = context(arrival, scope="s" * 32, caller="c" * 31)
    for limit, exact in (("identifier_bytes", 32), ("operation_bytes", 14)):
        assert recovery_fingerprint(value, _unwrap(bounds_new({limit: exact}))).is_ok
        closed(recovery_fingerprint(value, _unwrap(bounds_new({limit: exact - 1}))))
        assert recovery_fingerprint_for_facts(
            arrival.facts, ctx, _unwrap(bounds_new({limit: exact}))
        ).is_ok
        closed(
            recovery_fingerprint_for_facts(
                arrival.facts, ctx, _unwrap(bounds_new({limit: exact - 1}))
            )
        )
    payload = _unwrap(
        jcs_encode(
            JArray(
                (
                    JString(arrival.proof.operation.encode()),
                    _unwrap(typed_project(arrival.expected.cast_arguments)),
                )
            )
        )
    )
    for call in (
        lambda b: recovery_fingerprint(members(arrival), b),
        lambda b: recovery_fingerprint_for_facts(arrival.facts, context(arrival), b),
    ):
        assert call(_unwrap(bounds_new({"jcs_bytes": len(payload)}))).is_ok
        closed(call(_unwrap(bounds_new({"jcs_bytes": len(payload) - 1}))))
        closed(call(_unwrap(bounds_new({"depth": 1}))))
        closed(call(_unwrap(bounds_new({"total_nodes": 1}))))
    assert recovery_fingerprint_for_facts(
        arrival.facts, context(arrival), _unwrap(bounds_new({"integer_magnitude": 2000}))
    ).is_ok
    assert fingerprint(
        arrival, bounds=_unwrap(bounds_new({"integer_magnitude": 1999}))
    ) == fingerprint(arrival)
    for bad in (
        Bounds({"unknown": 1}),
        Bounds({"identifier_bytes": 513}),
        Bounds({"jcs_bytes": 0}),
        {},
    ):
        closed(recovery_fingerprint(members(arrival), bad))
        closed(recovery_fingerprint_for_facts(arrival.facts, context(arrival), bad))


def test_argument_specific_tightenings_have_valid_exact_limit_controls() -> None:
    object_arguments = JObject({"a" * 8: JString(b"v" * 9), "b" * 8: JString(b"q")})
    samples = (
        ("object_members", 2, object_arguments),
        ("key_bytes", 8, object_arguments),
        ("string_bytes", 9, object_arguments),
        ("array_items", 3, JArray((JInt(1), JInt(2), JInt(3)))),
    )
    for limit, exact, arguments in samples:
        arrival = make_arrival(arguments=arguments)
        fingerprint(arrival, bounds=_unwrap(bounds_new({limit: exact})))
        closed(recovery_fingerprint(members(arrival), _unwrap(bounds_new({limit: exact - 1}))))
        closed(
            recovery_fingerprint_for_facts(
                arrival.facts, context(arrival), _unwrap(bounds_new({limit: exact - 1}))
            )
        )
    for tag, limit in ((JInt, "integer_magnitude"), (JFloat, "float_magnitude")):
        arrival = make_arrival(arguments=tag(0 if tag is JInt else 0.0))
        for value in (-7, 7):
            number = value if tag is JInt else float(value)
            assert recovery_fingerprint(
                replace(members(arrival), cast_arguments=tag(number)),
                _unwrap(bounds_new({limit: 7})),
            ).is_ok
        for value in (-8, 8):
            number = value if tag is JInt else float(value)
            closed(
                recovery_fingerprint(
                    replace(members(arrival), cast_arguments=tag(number)),
                    _unwrap(bounds_new({limit: 7})),
                )
            )


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", 1),
        ("version", 3),
        ("version", True),
        ("version", 2.0),
        ("authorization", "allowed"),
        ("authorization", None),
        ("issuer", ""),
        ("issuer", "bad:uri space"),
        ("grant_id", ""),
        ("matched_audience", ""),
        ("proof_id", ""),
        ("issued_at", True),
        ("not_before", 1.5),
        ("expires_at", "2000"),
        ("issued_at", 2000),
        ("not_before", 2000),
        ("expires_at", 900),
        ("proof_issued_at", True),
        ("proof_issued_at", 1.5),
        ("invocation_id", "invalid"),
        ("operation", ""),
        ("artifact_format", ""),
    ],
)
def test_facts_refuse_wrong_marker_major_identifiers_and_incoherent_times(
    field: str, value: Any
) -> None:
    arrival = make_arrival()
    closed(
        recovery_fingerprint_for_facts(
            replace_artifact_facts(arrival.facts, **{field: value}), context(arrival)
        )
    )


@pytest.mark.parametrize(
    "field",
    [
        "issuer_key_fingerprint",
        "holder_thumbprint",
        "grant_hash",
        "request_hash",
        "artifact_digest",
    ],
)
@pytest.mark.parametrize("width", [0, 31, 33])
def test_facts_validate_every_digest_width(field: str, width: int) -> None:
    arrival = make_arrival()
    closed(
        recovery_fingerprint_for_facts(
            replace_artifact_facts(arrival.facts, **{field: b"x" * width}), context(arrival)
        )
    )


def test_facts_request_mismatch_is_separate_from_member_hashing() -> None:
    arrival = make_arrival()
    other_arguments = JObject({"amount": JInt(8)})
    assert recovery_fingerprint(replace(members(arrival), cast_arguments=other_arguments)).is_ok
    closed(
        recovery_fingerprint_for_facts(
            arrival.facts, replace(context(arrival), cast_arguments=other_arguments)
        )
    )
    closed(
        recovery_fingerprint_for_facts(
            replace_artifact_facts(
                arrival.facts, request_hash=hashlib.sha256(b"different request").digest()
            ),
            context(arrival),
        )
    )


def test_real_negative_times_and_issued_after_not_before_remain_accepted() -> None:
    fingerprint(make_arrival(grant_times=(-20, -30, 20), proof_time=0, evaluation_time=0))
    fingerprint(make_arrival(grant_times=(950, 900, 2000)))


@pytest.mark.parametrize("arguments", [JNull(), JInt(0), JFloat(0.0)])
def test_tightened_integer_bound_excludes_verified_fact_times_and_fixed_version(
    arguments: Any,
) -> None:
    # make_arrival really signs and verifies with the default maximum bounds first.
    arrival = make_arrival(arguments=arguments)
    assert arrival.facts.version == 2
    assert all(
        getattr(arrival.facts, field) > 1
        for field in (
            "issued_at",
            "not_before",
            "expires_at",
            "proof_issued_at",
        )
    )
    default = fingerprint(arrival)
    tight = _unwrap(bounds_new({"integer_magnitude": 1}))
    assert fingerprint(arrival, bounds=tight) == default


def test_tightened_integer_bound_keeps_fact_type_marker_and_coherence_refusals() -> None:
    arrival = make_arrival(arguments=JNull())
    tight = _unwrap(bounds_new({"integer_magnitude": 1}))
    assert fingerprint(arrival, bounds=tight) == fingerprint(arrival)
    for field, value in (
        ("version", 2.0),
        ("version", True),
        ("version", 3),
        ("authorization", "allowed"),
        ("issued_at", True),
        ("not_before", 1.5),
        ("expires_at", "2000"),
        ("issued_at", 2000),
        ("not_before", 2000),
        ("expires_at", 900),
        ("proof_issued_at", True),
        ("proof_issued_at", 1.5),
        ("proof_issued_at", None),
    ):
        closed(
            recovery_fingerprint_for_facts(
                replace_artifact_facts(arrival.facts, **{field: value}),
                context(arrival),
                tight,
            )
        )


def test_shared_facts_validator_owns_both_nonzero_recovery_hash_guards() -> None:
    arrival = make_arrival(arguments=JNull())
    tight = _unwrap(bounds_new({"integer_magnitude": 1}))
    # Directly observe this shared guard: a later RecoveryMembers refusal cannot satisfy it.
    artifact._validate_artifact_facts(arrival.facts, tight)
    for field in ("grant_hash", "artifact_digest"):
        with pytest.raises(InvalidError):
            artifact._validate_artifact_facts(
                replace_artifact_facts(arrival.facts, **{field: bytes(32)}), tight
            )


def test_wrong_missing_extra_and_decoded_shapes_return_closed_errors() -> None:
    arrival = make_arrival()
    for wrong in (None, {}, arrival.facts, arrival.proof):
        closed(recovery_fingerprint(wrong))
    for wrong in (None, {}, unwrap(artifact.decode_proof(arrival.wire)), members(arrival)):
        closed(recovery_fingerprint_for_facts(wrong, context(arrival)))
    for wrong in (None, {}, members(arrival)):
        closed(recovery_fingerprint_for_facts(arrival.facts, wrong))
    for value, call in (
        (members(arrival), lambda x: recovery_fingerprint(x)),
        (context(arrival), lambda x: recovery_fingerprint_for_facts(arrival.facts, x)),
    ):
        object.__setattr__(value, "unexpected", "extra")
        closed(call(value))

    class ExtraFacts(type(arrival.facts)):
        pass

    extra = object.__new__(ExtraFacts)
    for name in type(arrival.facts).__slots__:
        object.__setattr__(extra, name, getattr(arrival.facts, name))
    object.__setattr__(extra, "unexpected", "extra")
    closed(recovery_fingerprint_for_facts(extra, context(arrival)))
    missing = object.__new__(RecoveryMembers)
    closed(recovery_fingerprint(missing))


def test_invalid_context_fails_before_real_hashing_and_valid_control_is_observed() -> None:
    arrival = make_arrival()
    good_members, good_context = members(arrival), context(arrival)
    invalid_calls = (
        lambda: recovery_fingerprint(replace(good_members, authority_scope="bad:identifier space")),
        lambda: recovery_fingerprint(replace(good_members, grant_hash=bytes(32))),
        lambda: recovery_fingerprint_for_facts(
            arrival.facts, replace(good_context, caller_identity="")
        ),
        lambda: recovery_fingerprint_for_facts(
            replace_artifact_facts(arrival.facts, authorization="allowed"), good_context
        ),
    )
    calls = 0

    def profile(_frame: Any, event: str, arg: Any) -> None:
        nonlocal calls
        if (
            event == "c_call"
            and getattr(arg, "__name__", None) == "update"
            and type(getattr(arg, "__self__", None)).__module__ == "_hashlib"
        ):
            calls += 1

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        for call in invalid_calls:
            closed(call())
    finally:
        sys.setprofile(previous)
    assert calls == 0
    sys.setprofile(profile)
    try:
        unwrap(recovery_fingerprint_for_facts(arrival.facts, good_context))
    finally:
        sys.setprofile(previous)
    assert calls > 0


def test_facts_entry_encodes_typed_request_once_for_check_and_fingerprint() -> None:
    arrival = make_arrival()
    projected = JArray(
        (
            JString(arrival.proof.operation.encode()),
            _unwrap(typed_project(arrival.expected.cast_arguments)),
        )
    )
    calls = 0

    def profile(frame: Any, event: str, _arg: Any) -> None:
        nonlocal calls
        if (
            event == "call"
            and frame.f_code is jcs_encode.__code__
            and frame.f_locals.get("value") == projected
        ):
            calls += 1

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        assert recovery_fingerprint_for_facts(arrival.facts, context(arrival)).is_ok
    finally:
        sys.setprofile(previous)
    assert calls == 1


def replace_artifact_facts(facts: Any, **overrides: Any) -> Any:
    names = (
        "version",
        "issuer",
        "grant_id",
        "issuer_key_fingerprint",
        "holder_thumbprint",
        "matched_audience",
        "issued_at",
        "not_before",
        "expires_at",
        "proof_id",
        "invocation_id",
        "operation",
        "grant_hash",
        "request_hash",
        "proof_issued_at",
        "artifact_digest",
        "artifact_format",
        "authorization",
    )
    values = {name: getattr(facts, name) for name in names}
    return type(facts)(**{**values, **overrides})
