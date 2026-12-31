"""Ingestion properties over actual verified artifact facts and native inputs."""

from __future__ import annotations

import functools
import hashlib
import sys
from dataclasses import fields, replace
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, InvalidError, JNull, bounds_new, v2
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.detached_artifact import (
    IngestionRecord,
    RetainedBytesDigest,
    RetainedPointer,
    ingestion_reference_digest,
)
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import unwrap
from test_detached_artifact_mutations import mutant_pair as artifact_mutant_pair
from test_recovery_fingerprint import context, make_arrival, renew, replace_artifact_facts

MAXIMUM_INTEGER = 9007199254740991
INTEGER_NAMES = ("version", "issued_at", "not_before", "expires_at", "proof_issued_at")
FACT_NAMES = (
    "version",
    "issuer",
    "grant_id",
    "matched_audience",
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "issued_at",
    "not_before",
    "expires_at",
    "proof_id",
    "invocation_id",
    "operation",
    "proof_issued_at",
    "grant_hash",
    "request_hash",
    "artifact_digest",
    "artifact_format",
)


@functools.lru_cache(maxsize=1)
def actual_arrival() -> Any:
    # One unmodified real verification control per run; every changed arrival is still signed.
    return make_arrival(arguments=JNull())


def closed(result: Any) -> None:
    assert isinstance(result, Err) and str(result.error) == "invalid"
    assert not hasattr(result, "value")


def inline(arrival: Any, record_id: str = "urn:ingestion:one") -> IngestionRecord:
    return IngestionRecord(
        record_id,
        arrival.expected.evaluation_time,
        RetainedBytesDigest(arrival.facts.artifact_digest),
    )


def test_closed_input_fields_and_same_retained_artifact_spelling() -> None:
    arrival = actual_arrival()
    assert {field.name for field in fields(IngestionRecord)} == {
        "record_id",
        "evaluation_time",
        "retention",
    }
    assert {field.name for field in fields(RetainedBytesDigest)} == {"digest"}
    assert {field.name for field in fields(RetainedPointer)} == {"location", "generation"}
    same_bytes = unwrap(artifact.artifact_digest(arrival.received_bytes))
    assert same_bytes == arrival.facts.artifact_digest
    record = inline(arrival)
    digest = unwrap(ingestion_reference_digest(arrival.facts, record))
    assert type(digest) is bytes and len(digest) == 32
    assert digest == unwrap(
        ingestion_reference_digest(
            arrival.facts, replace(record, retention=RetainedBytesDigest(same_bytes))
        )
    )
    plain = hashlib.sha256(arrival.received_bytes).digest()
    assert plain != same_bytes
    assert digest != unwrap(
        ingestion_reference_digest(
            arrival.facts, replace(record, retention=RetainedBytesDigest(plain))
        )
    )
    pointer = replace(record, retention=RetainedPointer(same_bytes.hex(), "digest"))
    assert digest != unwrap(ingestion_reference_digest(arrival.facts, pointer))


@pytest.mark.parametrize(
    "name",
    [
        "matched_audience",
        "proof_id",
        "proof_issued_at",
        "invocation_id",
        "artifact_digest",
        "artifact_format",
    ],
)
def test_actual_verified_single_field_sensitivity(name: str) -> None:
    base = actual_arrival()
    proof_changes: dict[str, Any] = {}
    expected_changes: dict[str, Any] = {}
    if name == "matched_audience":
        expected_changes["audience"] = "urn:receiver:secondary"
    elif name == "proof_id":
        proof_changes["proof_id"] = "proof-other"
    elif name == "proof_issued_at":
        proof_changes["issued_at"] = 999
    elif name == "invocation_id":
        proof_changes[name] = expected_changes[name] = "cb73d6ad-c465-449a-a0ba-acd79bab6231"
    elif name == "artifact_digest":
        proof_changes[name] = expected_changes[name] = unwrap(
            artifact.artifact_digest(b"different received artifact")
        )
    else:
        proof_changes[name] = expected_changes[name] = "tool-call-binary"
    changed = renew(base, proof_changes=proof_changes, expected_changes=expected_changes)
    if name == "artifact_digest":
        changed = replace(changed, received_bytes=b"different received artifact")
    assert [
        field for field in FACT_NAMES if getattr(base.facts, field) != getattr(changed.facts, field)
    ] == [name]
    record = inline(base)  # Keep retention unchanged: isolate the encoded facts member.
    assert unwrap(ingestion_reference_digest(base.facts, record)) != unwrap(
        ingestion_reference_digest(changed.facts, record)
    )


def test_constructed_value_contract_fields_are_isolated_and_are_not_verified_provenance() -> None:
    base = actual_arrival()
    changes = {
        "issuer": "urn:issuer:other",
        "grant_id": "grant-2",
        "matched_audience": "urn:audience:other",
        "issuer_key_fingerprint": hashlib.sha256(b"constructed issuer fingerprint").digest(),
        "holder_thumbprint": hashlib.sha256(b"constructed holder fingerprint").digest(),
        "issued_at": 901,
        "not_before": 901,
        "expires_at": 2001,
        "proof_id": "proof-2",
        "invocation_id": "cb73d6ad-c465-449a-a0ba-acd79bab6231",
        "operation": "reconcile",
        "proof_issued_at": 1001,
        "grant_hash": hashlib.sha256(b"constructed grant").digest(),
        "request_hash": hashlib.sha256(b"constructed request").digest(),
        "artifact_digest": hashlib.sha256(b"constructed artifact").digest(),
        "artifact_format": "tool-call-binary",
    }
    assert set(changes) == set(FACT_NAMES) - {"version"}
    record = inline(base)
    digest = unwrap(ingestion_reference_digest(base.facts, record))
    for name, value in changes.items():
        constructed_facts = replace_artifact_facts(base.facts, **{name: value})
        assert (
            sum(
                getattr(base.facts, field) != getattr(constructed_facts, field)
                for field in FACT_NAMES
            )
            == 1
        )
        assert unwrap(ingestion_reference_digest(constructed_facts, record)) != digest, name
    # Fixed major has no other valid value; independent known answers protect its encoded frame.
    closed(ingestion_reference_digest(replace_artifact_facts(base.facts, version=3), record))
    for name in ("issuer_key_fingerprint", "holder_thumbprint", "request_hash"):
        assert ingestion_reference_digest(
            replace_artifact_facts(base.facts, **{name: bytes(32)}), record
        ).is_ok


def test_record_context_and_nonce_fact_invariance_use_actual_verification() -> None:
    base = actual_arrival()
    other = renew(base, expected_changes={"evaluation_time": 999, "clock_skew": 1})
    assert other.facts == base.facts
    one = inline(base)
    digest = unwrap(ingestion_reference_digest(base.facts, one))
    assert digest != unwrap(
        ingestion_reference_digest(other.facts, replace(one, evaluation_time=999))
    )
    assert digest != unwrap(
        ingestion_reference_digest(base.facts, replace(one, record_id="urn:ingestion:two"))
    )
    nonce = renew(
        base,
        proof_changes={"nonce": "fresh-challenge"},
        expected_changes={"nonce": v2.NonceRequired("fresh-challenge")},
    )
    assert nonce.facts == base.facts
    assert unwrap(ingestion_reference_digest(nonce.facts, one)) == digest
    for field in ("location", "generation"):
        pointer = IngestionRecord(
            "opaque\x00record", 1000, RetainedPointer(" key ", " generation ")
        )
        reference = unwrap(ingestion_reference_digest(base.facts, pointer))
        changed = replace(pointer, retention=replace(pointer.retention, **{field: "changed"}))
        assert unwrap(ingestion_reference_digest(base.facts, changed)) != reference
        stripped = replace(
            pointer,
            retention=replace(
                pointer.retention, **{field: getattr(pointer.retention, field).strip()}
            ),
        )
        assert unwrap(ingestion_reference_digest(base.facts, stripped)) != reference


@pytest.mark.parametrize(
    "times,instant",
    [
        ((-120, -130, -80), -100),
        ((-MAXIMUM_INTEGER, -MAXIMUM_INTEGER, -MAXIMUM_INTEGER + 300), -MAXIMUM_INTEGER + 1),
        ((MAXIMUM_INTEGER - 300, MAXIMUM_INTEGER - 300, MAXIMUM_INTEGER), MAXIMUM_INTEGER - 1),
    ],
)
def test_real_negative_and_extreme_times_have_signed_i64_values(
    times: tuple[int, int, int], instant: int
) -> None:
    arrival = make_arrival(
        arguments=JNull(), grant_times=times, proof_time=instant, evaluation_time=instant
    )
    values = artifact._ingestion_fact_values(arrival.facts, _unwrap(bounds_new({})))
    assert len(values) == len(FACT_NAMES) == 17
    for index, name in enumerate(FACT_NAMES):
        if name in INTEGER_NAMES:
            assert len(values[index]) == 8
            assert int.from_bytes(values[index], "big", signed=True) == getattr(arrival.facts, name)
    assert ingestion_reference_digest(arrival.facts, inline(arrival)).is_ok


def test_encoded_ingestion_bounds_are_distinct_from_rf8_excluded_recovery_times() -> None:
    arrival = actual_arrival()
    tight = _unwrap(bounds_new({"integer_magnitude": 1}))
    assert artifact.recovery_fingerprint_for_facts(arrival.facts, context(arrival), tight).is_ok
    closed(ingestion_reference_digest(arrival.facts, inline(arrival), tight))
    # Constructed coherent facts isolate the fixed encoded major, with every time inside ±1.
    constructed_facts = replace_artifact_facts(
        arrival.facts, issued_at=-1, not_before=-1, expires_at=1, proof_issued_at=0
    )
    record = replace(inline(arrival), evaluation_time=0)
    assert ingestion_reference_digest(
        constructed_facts, record, _unwrap(bounds_new({"integer_magnitude": 2}))
    ).is_ok
    closed(ingestion_reference_digest(constructed_facts, record, tight))
    for name in INTEGER_NAMES:
        value = getattr(arrival.facts, name)
        assert artifact._ingestion_i64(value, _unwrap(bounds_new({}))) == value.to_bytes(
            8, "big", signed=True
        )
    for value in (-7, 0, 7):
        assert artifact._ingestion_i64(
            value, _unwrap(bounds_new({"integer_magnitude": 7}))
        ) == value.to_bytes(8, "big", signed=True)
    for value in (
        -8,
        8,
        -(MAXIMUM_INTEGER + 1),
        MAXIMUM_INTEGER + 1,
        -(1 << 63),
        (1 << 63) - 1,
        True,
        1.0,
    ):
        with pytest.raises(InvalidError):
            artifact._ingestion_i64(value, _unwrap(bounds_new({"integer_magnitude": 7})))
    for name, value in (
        ("issued_at", -2000),
        ("not_before", -2000),
        ("expires_at", 2000),
        ("proof_issued_at", -2000),
    ):
        closed(
            ingestion_reference_digest(
                replace_artifact_facts(arrival.facts, **{name: value}),
                inline(arrival),
                _unwrap(bounds_new({"integer_magnitude": 1999})),
            )
        )


def test_retention_maxima_tightenings_and_opaque_utf8() -> None:
    arrival = actual_arrival()
    for limit in (1, 8192):
        assert (
            _unwrap(
                _unwrap(bounds_new({"retention_location_bytes": limit})).resolve(
                    "retention_location_bytes"
                )
            )
            == limit
        )
    for limit in (0, 8193, True):
        with pytest.raises(InvalidError):
            _unwrap(bounds_new({"retention_location_bytes": limit}))
    for location, generation in (
        ("x", "g"),
        ("l" * 8192, "g" * 512),
        ("bad:uri space\x00", "g\x00"),
        ("é", "é"),
    ):
        record = replace(inline(arrival), retention=RetainedPointer(location, generation))
        assert ingestion_reference_digest(arrival.facts, record).is_ok
    for field, limit, exact in (
        ("location", "retention_location_bytes", 7),
        ("generation", "object_version_bytes", 7),
    ):
        retention = RetainedPointer("x", "g")
        record = replace(inline(arrival), retention=replace(retention, **{field: "x" * exact}))
        assert ingestion_reference_digest(
            arrival.facts, record, _unwrap(bounds_new({limit: exact}))
        ).is_ok
        closed(
            ingestion_reference_digest(
                arrival.facts, record, _unwrap(bounds_new({limit: exact - 1}))
            )
        )
    for field, maximum in (("location", 8192), ("generation", 512)):
        for value in ("", "x" * (maximum + 1), "\ud800", 7, None):
            record = replace(
                inline(arrival), retention=replace(RetainedPointer("x", "g"), **{field: value})
            )
            closed(ingestion_reference_digest(arrival.facts, record))
    for retention in (
        RetainedBytesDigest(arrival.facts.artifact_digest),
        RetainedPointer("x", "g"),
    ):
        for bad in (
            Bounds({"retention_location_bytes": 0}),
            Bounds({"retention_location_bytes": 8193}),
            Bounds({"unknown": 1}),
        ):
            closed(
                ingestion_reference_digest(
                    arrival.facts, replace(inline(arrival), retention=retention), bad
                )
            )


def test_closed_record_retention_and_fact_refusals() -> None:
    arrival = actual_arrival()
    record = inline(arrival)
    for wrong in (None, {}, arrival.proof, b"facts"):
        closed(ingestion_reference_digest(wrong, record))
    for wrong in (None, {}, arrival.facts, b"record"):
        closed(ingestion_reference_digest(arrival.facts, wrong))
    for name, value in (
        ("record_id", ""),
        ("record_id", "bad:uri space"),
        ("record_id", "r" * 513),
        ("record_id", "\ud800"),
        ("evaluation_time", True),
        ("evaluation_time", 1.0),
        ("evaluation_time", MAXIMUM_INTEGER + 1),
        ("evaluation_time", -MAXIMUM_INTEGER - 1),
    ):
        closed(ingestion_reference_digest(arrival.facts, replace(record, **{name: value})))
    for width in (0, 31, 32, 33):
        closed(
            ingestion_reference_digest(
                arrival.facts, replace(record, retention=RetainedBytesDigest(bytes(width)))
            )
        )
    for value in (
        None,
        {},
        ("bytes_digest", arrival.facts.artifact_digest),
        bytearray(b"wrong retention"),
    ):
        closed(ingestion_reference_digest(arrival.facts, replace(record, retention=value)))
    for name, value in (
        ("version", 3),
        ("version", 2.0),
        ("authorization", "allowed"),
        ("issued_at", 2000),
        ("not_before", 2000),
        ("proof_issued_at", True),
        ("grant_hash", bytes(32)),
        ("artifact_digest", bytes(32)),
    ):
        closed(
            ingestion_reference_digest(
                replace_artifact_facts(arrival.facts, **{name: value}), record
            )
        )
    for value in (
        record,
        RetainedPointer("x", "g"),
        RetainedBytesDigest(arrival.facts.artifact_digest),
    ):
        object.__setattr__(value, "extra", "mixed")
        bad = (
            value
            if isinstance(value, IngestionRecord)
            else replace(inline(arrival), retention=value)
        )
        closed(ingestion_reference_digest(arrival.facts, bad))


def test_invalid_ingestion_inputs_precede_real_hashing_with_observed_positive_control() -> None:
    arrival = actual_arrival()
    record = inline(arrival)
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
    try:
        sys.setprofile(profile)
        for invalid in (
            replace(record, record_id=""),
            replace(record, evaluation_time=MAXIMUM_INTEGER + 1),
            replace(record, retention=RetainedBytesDigest(bytes(32))),
            replace(record, retention=RetainedPointer("x", "")),
        ):
            closed(ingestion_reference_digest(arrival.facts, invalid))
        assert calls == 0
        assert ingestion_reference_digest(arrival.facts, record).is_ok
        assert calls > 0
    finally:
        sys.setprofile(previous)


def test_ingestion_does_not_apply_request_json_or_jcs_bounds() -> None:
    arrival = actual_arrival()
    record = inline(arrival)
    expected = unwrap(ingestion_reference_digest(arrival.facts, record))
    unrelated = _unwrap(
        bounds_new(
            {
                "json_bytes": 1,
                "jcs_bytes": 1,
                "string_bytes": 1,
                "key_bytes": 1,
                "total_nodes": 1,
                "depth": 1,
            }
        )
    )
    assert unwrap(ingestion_reference_digest(arrival.facts, record, unrelated)) == expected
    pointer = replace(
        record, retention=RetainedPointer("opaque location: not a URI\x00", "generation")
    )
    assert unwrap(ingestion_reference_digest(arrival.facts, pointer, unrelated)) == unwrap(
        ingestion_reference_digest(arrival.facts, pointer)
    )


@pytest.mark.parametrize(
    "field",
    (
        "issuer_key_fingerprint",
        "holder_thumbprint",
        "grant_hash",
        "request_hash",
        "artifact_digest",
    ),
)
@pytest.mark.parametrize(
    "bad",
    ("x" * 32, [1] * 32, bytearray([1] * 32), None),
    ids=("str32", "list32", "bytearray32", "none"),
)
def test_ingestion_reuses_the_existing_native_facts_digest_guard(field: str, bad: Any) -> None:
    arrival = actual_arrival()
    malformed_value = replace_artifact_facts(arrival.facts, **{field: bad})
    for retention in (
        RetainedBytesDigest(arrival.facts.artifact_digest),
        RetainedPointer("x", "g"),
    ):
        closed(
            ingestion_reference_digest(
                malformed_value, replace(inline(arrival), retention=retention)
            )
        )


def test_record_facts_and_retention_subtypes_remain_closed() -> None:
    arrival = actual_arrival()

    class RecordSubtype(IngestionRecord):
        pass

    class FactsSubtype(type(arrival.facts)):
        pass

    class BytesSubtype(RetainedBytesDigest):
        pass

    class PointerSubtype(RetainedPointer):
        pass

    # These are actual native subclass instances, not replaced functions or fake backends.
    record = inline(arrival)
    closed(ingestion_reference_digest(arrival.facts, RecordSubtype(**record.__dict__)))
    facts = object.__new__(FactsSubtype)
    for field in type(arrival.facts).__slots__:
        object.__setattr__(facts, field, getattr(arrival.facts, field))
    closed(ingestion_reference_digest(facts, record))
    for retention in (BytesSubtype(arrival.facts.artifact_digest), PointerSubtype("x", "g")):
        closed(ingestion_reference_digest(arrival.facts, replace(record, retention=retention)))


@pytest.mark.parametrize("bad", ("x" * 32, [1] * 32, bytearray([1] * 32), None))
def test_private_retention_encoder_owns_its_native_digest_type(bad: Any) -> None:
    arrival = actual_arrival()
    good = RetainedBytesDigest(arrival.facts.artifact_digest)
    assert artifact._ingestion_retention_values(good, _unwrap(bounds_new({}))) == (
        b"\x00",
        (arrival.facts.artifact_digest,),
    )
    with pytest.raises(InvalidError):
        artifact._ingestion_retention_values(RetainedBytesDigest(bad), _unwrap(bounds_new({})))


def test_ingestion_aggregate_refusal_precedes_actual_length_and_hash_calls() -> None:
    # Real finite bytes and a source-isolated smaller ceiling; no uint64 allocation claim.
    arrival = actual_arrival()
    for retained in (
        RetainedBytesDigest(arrival.facts.artifact_digest),
        RetainedPointer("opaque location\x00", "generation"),
    ):
        record = replace(inline(arrival), retention=retained)
        expected = unwrap(ingestion_reference_digest(arrival.facts, record))
        fact_values = artifact._ingestion_fact_values(arrival.facts, _unwrap(bounds_new({})))
        record_values = (
            record.record_id.encode(),
            record.evaluation_time.to_bytes(8, "big", signed=True),
        )
        tag, retained_values = artifact._ingestion_retention_values(
            retained, _unwrap(bounds_new({}))
        )
        total = (
            len(b"BAP-ARTIFACT-PROOF\x00INGESTION\x00")
            + 8
            + sum(8 + len(value) for value in fact_values)
            + 8
            + sum(8 + len(value) for value in record_values)
            + len(tag)
            + sum(8 + len(value) for value in retained_values)
        )
        expected_prefix_calls = len(fact_values) + len(record_values) + 2 + len(retained_values)
        for limit, denied in ((total, False), (total - 1, True)):
            _, module = artifact_mutant_pair(
                "ingestion_finite_limit_" + str(limit),
                "framing",
                "_MAX_LENGTH = (1 << 64) - 1",
                "_MAX_LENGTH = " + str(limit),
            )
            module_retention = (
                module.RetainedBytesDigest(retained.digest)
                if type(retained) is RetainedBytesDigest
                else module.RetainedPointer(retained.location, retained.generation)
            )
            module_record = module.IngestionRecord(
                record.record_id, record.evaluation_time, module_retention
            )
            owner = sys.modules[module._hash_ingestion.__module__]
            prefix_code = owner.length_prefix.__code__
            observed = {"prefix": 0, "hash_init": 0, "hash_update": 0}

            def trace(
                frame: Any,
                event: str,
                arg: Any,
                code: Any = prefix_code,
                counts: dict[str, int] = observed,
            ) -> None:
                if event == "call" and frame.f_code is code:
                    counts["prefix"] += 1
                if event == "c_call" and arg is hashlib.sha256:
                    counts["hash_init"] += 1
                if (
                    event == "c_call"
                    and getattr(arg, "__name__", None) == "update"
                    and type(getattr(arg, "__self__", None)).__module__ == "_hashlib"
                ):
                    counts["hash_update"] += 1

            previous = sys.getprofile()
            try:
                sys.setprofile(trace)
                result = module.ingestion_reference_digest(arrival.facts, module_record)
            finally:
                sys.setprofile(previous)
            if denied:
                closed(result)
                assert observed == {"prefix": 0, "hash_init": 0, "hash_update": 0}
            else:
                assert unwrap(result) == expected
                assert observed["prefix"] == expected_prefix_calls
                assert observed["hash_init"] > 0
                assert observed["hash_update"] > 0
