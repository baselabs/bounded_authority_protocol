"""Closed canonical consumption records bound to independent journal context."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, cast

from . import detached_artifact as artifact
from . import offline_grant, v2
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .error import Ok, Result, _fail, _require, _unwrap
from .facts import ArtifactFacts
from .jcs import jcs_encode
from .json_alg import JInt, JObject, JString, Tagged, json_decode, str_utf8

FORMAT = "io.bounded-authority/consumption-record"


@dataclass(frozen=True, repr=False)
class ConsumptionRecord:
    """Canonical consumption values bound to a grant, invocation and sequence."""

    amount: int
    unit: str
    endpoint: str
    event_time: int
    grant_id: str
    invocation_id: str
    operation: str
    sequence: int

    def __repr__(self) -> str:
        return "ConsumptionRecord(<redacted>)"


@dataclass(frozen=True, repr=False)
class Expected:
    """Caller-selected record, trusted issuer and request verification context."""

    record: ConsumptionRecord
    trusted_issuer: v2.TrustedIssuer
    issuer: str
    audience: str
    cast_arguments: Tagged
    evaluation_time: int
    clock_skew: int
    proof_max_age: int
    nonce: v2.NonceNotRequired | v2.NonceRequired
    bounds: Bounds | None = None

    def __repr__(self) -> str:
        return "Expected(<redacted>)"


def _encode(record: ConsumptionRecord, b: Bounds) -> bytes:
    _require(type(record) is ConsumptionRecord)
    m = _unwrap(bounds_resolve(b, "integer_magnitude"))
    _require(type(record.amount) is int and 0 <= record.amount <= m)
    _require(type(record.event_time) is int and abs(record.event_time) <= m)
    _require(type(record.sequence) is int and 1 <= record.sequence <= m)
    for value in (record.unit, record.endpoint, record.grant_id):
        v2._require_string_or_uri(JString(_unwrap(str_utf8(value))), "identifier", b)
    v2._require_uuid(JString(_unwrap(str_utf8(record.invocation_id))), "invocation")
    v2._require_operation(JString(_unwrap(str_utf8(record.operation))), "operation", b)
    encoded = _unwrap(
        jcs_encode(
            JObject(
                {
                    f.name: JInt(getattr(record, f.name))
                    if f.name in ("amount", "event_time", "sequence")
                    else JString(_unwrap(str_utf8(getattr(record, f.name))))
                    for f in fields(record)
                }
            ),
            b,
        )
    )
    _require(len(encoded) <= _unwrap(bounds_resolve(b, "artifact_bytes")))
    return encoded


@v2._closed_shape
def encode(record: ConsumptionRecord, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode a closed consumption record as bounded canonical JSON bytes."""

    return v2._trying(lambda: _encode(record, _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))))


def _decode(raw: bytes, b: Bounds) -> ConsumptionRecord:
    _require(isinstance(raw, bytes) and len(raw) <= _unwrap(bounds_resolve(b, "artifact_bytes")))
    o = v2._require_object_exact(
        _unwrap(json_decode(raw, b)), [f.name for f in fields(ConsumptionRecord)], "record"
    )
    values: dict[str, Any] = {}
    for f in fields(ConsumptionRecord):
        v = o.v[f.name]
        if f.name in ("amount", "event_time", "sequence"):
            _require(isinstance(v, JInt))
            values[f.name] = cast(JInt, v).v
        else:
            _require(isinstance(v, JString))
            values[f.name] = cast(JString, v).v.decode("utf-8")
    record = ConsumptionRecord(**values)
    _require(_encode(record, b) == raw)
    return record


@v2._closed_shape
def decode(raw: bytes, bounds: Bounds | None = None) -> Result[ConsumptionRecord]:
    """Decode a canonical consumption record, rejecting noncanonical or unknown members."""

    return v2._trying(lambda: _decode(raw, _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))))


def __digest(raw: bytes, b: Bounds) -> bytes:
    result = artifact.artifact_digest(raw, b)
    _require(result.is_ok)
    if not isinstance(result, Ok):
        _fail()
    return cast(bytes, result.value)


@v2._closed_shape
def check(grant: bytes, proof: bytes, raw: bytes, expected: Expected) -> Result[ArtifactFacts]:
    """Verify the detached artifact proof and bind it to the expected consumption record."""

    def body() -> ArtifactFacts:
        b = _unwrap(coerce_bounds(expected.bounds or MAXIMUM_BOUNDS))
        record = _decode(raw, b)
        _require(_encode(expected.record, b) == raw)
        context = artifact.ExpectedArtifact(
            expected.trusted_issuer,
            expected.issuer,
            expected.audience,
            record.invocation_id,
            record.operation,
            expected.cast_arguments,
            __digest(raw, b),
            FORMAT,
            expected.evaluation_time,
            expected.clock_skew,
            expected.proof_max_age,
            expected.nonce,
            b,
        )
        profile = "offline" if offline_grant.decode_grant(grant, b).is_ok else "standard"
        facts = cast(
            ArtifactFacts,
            v2._check_envelope_body(grant, proof, context, "detached_artifact", profile),
        )
        _require(facts.grant_id == record.grant_id)
        return facts

    return v2._trying(body)
