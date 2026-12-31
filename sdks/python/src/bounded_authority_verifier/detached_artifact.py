"""Bounded detached artifact proofs over the existing major-2 grant mechanics.

The host hashes its received bytes with the bounded digest constructor and supplies that
digest and its immutable projection format as expected context. Verification returns facts;
it does not select trust, reserve replay, or authorize execution.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, fields
from typing import Any, cast

from . import v2
from ._artifact_framing import ARTIFACT_PREFIX as ARTIFACT_PREFIX
from ._artifact_framing import RECOVERY_PREFIX, hash_framed
from ._artifact_framing import hash_ingestion as _hash_ingestion
from .base64url import base64url_decode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import SigningInput
from .digest import REQUEST_PREFIX_V2, _request_jcs
from .digest import request_digest_v2 as _request_digest
from .ed25519 import _strict_gate, sha256
from .error import Result, _fail, _unwrap
from .facts import ArtifactFacts, DetachedArtifactProofDecoded
from .json_alg import (
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    Tagged,
    is_valid_utf8,
    json_decode,
    str_utf8,
)

ARTIFACT_PROFILE = "bap-application-proof/detached-artifact"
ARTIFACT_TYP = "ba+artifact-proof"
_ZERO_DIGEST = bytes(32)


@dataclass(frozen=True)
class DetachedArtifactProof:
    """Holder proof input binding a major-2 grant to an artifact and request."""

    holder_public_key: bytes
    proof_id: str
    issued_at: int
    nonce: str | None
    invocation_id: str
    operation: str
    grant_compact: bytes
    cast_arguments: Tagged
    artifact_digest: bytes
    artifact_format: str


@dataclass(frozen=True)
class ExpectedArtifact:
    """Already-trusted issuer and explicit artifact, request and evaluation context."""

    trusted_issuer: v2.TrustedIssuer
    issuer: str
    audience: str
    invocation_id: str
    operation: str
    cast_arguments: Tagged
    artifact_digest: bytes
    artifact_format: str
    evaluation_time: int
    clock_skew: int
    proof_max_age: int
    nonce: v2.NonceNotRequired | v2.NonceRequired
    bounds: Bounds | None = None


class ArtifactDigester:
    """Incremental bounded hashing. A refused update leaves the previous state usable.

    Empty updates are allowed, but a digest requires at least one byte. ``digest`` is a
    snapshot: it neither consumes the state nor prevents further updates.
    """

    __slots__ = ("_bounds", "_count", "_hash")

    def __init__(self, bounds: Bounds | None = None) -> None:
        self._bounds = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        self._count = 0
        self._hash = hashlib.sha256()
        self._hash.update(ARTIFACT_PREFIX)

    def __repr__(self) -> str:
        return f"ArtifactDigester(count={self._count}, limit={_unwrap(bounds_resolve(self._bounds, 'artifact_bytes'))})"

    def update(self, chunk: bytes) -> Result[None]:
        """Add a bounded byte chunk; a refused update preserves the previous state."""

        def body() -> None:
            if not isinstance(chunk, bytes):
                _fail("artifact update: binary chunk")
            limit = _unwrap(bounds_resolve(_unwrap(coerce_bounds(self._bounds)), "artifact_bytes"))
            if self._count + len(chunk) > limit:
                _fail("artifact update: byte bound")
            self._hash.update(chunk)
            self._count += len(chunk)

        return v2._trying(body)

    def digest(self) -> Result[bytes]:
        """Return a non-consuming digest snapshot of nonempty bounded artifact bytes."""

        def body() -> bytes:
            limit = _unwrap(bounds_resolve(_unwrap(coerce_bounds(self._bounds)), "artifact_bytes"))
            if not 0 < self._count <= limit:
                _fail("artifact digest: nonempty bounded input")
            return self._hash.digest()

        return v2._trying(body)


@v2._closed_shape(native=True)
def artifact_digester(bounds: Bounds | None = None) -> Result[ArtifactDigester]:
    """Construct the incremental artifact digester under explicit protocol limits."""

    return v2._trying(lambda: ArtifactDigester(bounds))


@v2._closed_shape(native=True)
def artifact_digest(artifact: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash nonempty native artifact bytes with the detached-artifact domain separator."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        if not 0 < len(artifact) <= _unwrap(bounds_resolve(b, "artifact_bytes")):
            _fail("artifact digest: nonempty byte bound")
        digester = ArtifactDigester(b)
        v2._require_ok(digester.update(artifact), "artifact digest: update")
        return v2._require_ok(digester.digest(), "artifact digest: final")

    return v2._trying(body)


def _require_artifact_digest(value: bytes) -> None:
    if len(value) != 32 or v2._bytes_equal(value, _ZERO_DIGEST):
        _fail("artifact: nonzero raw digest")


def _validate_expected_artifact(  # pyright: ignore[reportUnusedFunction]
    expected: ExpectedArtifact, bounds: Bounds
) -> None:
    _require_artifact_digest(expected.artifact_digest)
    v2._require_operation(
        JString(_unwrap(str_utf8(expected.artifact_format))), "artifact_format", bounds
    )
    v2._require_operation(JString(_unwrap(str_utf8(expected.operation))), "operation", bounds)
    v2._require_string_or_uri(JString(_unwrap(str_utf8(expected.issuer))), "issuer", bounds)
    v2._require_string_or_uri(JString(_unwrap(str_utf8(expected.audience))), "audience", bounds)
    v2._require_uuid(JString(_unwrap(str_utf8(expected.invocation_id))), "invocation_id")
    _request_digest(expected.operation, expected.cast_arguments, bounds)
    if isinstance(expected.nonce, v2.NonceRequired):
        nonce = _unwrap(str_utf8(expected.nonce.value))
        if not 1 <= len(nonce) <= _unwrap(bounds_resolve(bounds, "nonce_bytes")):
            _fail("artifact expected: nonce bytes")


@v2._closed_shape(native=True)
def proof_signing_input(
    proof: DetachedArtifactProof, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate detached-artifact proof claims and return their exact JWS signing input."""

    def body() -> SigningInput:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        signing = v2._proof_signing_input_body(proof, b, "detached_artifact")
        _validate_produced_input(signing, b)
        return signing

    return v2._trying(body)


def _validate_produced_input(signing: SigningInput, bounds: Bounds) -> None:
    for segment in (signing.protected_segment, signing.payload_segment):
        if len(segment) > _unwrap(bounds_resolve(bounds, "encoded_segment_bytes")):
            _fail("artifact producer: encoded segment bound")
        raw = _unwrap(
            base64url_decode(segment, _unwrap(bounds_resolve(bounds, "decoded_segment_bytes")))
        )
        _unwrap(json_decode(raw, bounds))
    signature_text_bytes = (_unwrap(bounds_resolve(bounds, "signature_bytes")) * 8 + 5) // 6
    compact_bytes = (
        len(signing.protected_segment) + len(signing.payload_segment) + 2 + signature_text_bytes
    )
    if compact_bytes > _unwrap(bounds_resolve(bounds, "compact_bytes")):
        _fail("artifact producer: compact byte bound")


@v2._closed_shape(native=True)
def assemble_compact(
    signing_input: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate only the detached-artifact proof signing kind."""

    return v2._assemble_compact_for(signing_input, signature, bounds, "detached_artifact")


def _require_canonical_signature(  # pyright: ignore[reportUnusedFunction]
    signature: bytes, public_key: bytes
) -> None:
    if not _strict_gate(signature, public_key):
        _fail("artifact assembly: canonical Ed25519 signature")


@v2._closed_shape(native=True)
def decode_proof(
    compact: bytes, bounds: Bounds | None = None
) -> Result[DetachedArtifactProofDecoded]:
    """Parse detached-artifact proof claims without evaluating signature or trust."""

    return v2._trying(
        lambda: cast(
            DetachedArtifactProofDecoded,
            v2._decode_proof_body(compact, bounds, "detached_artifact"),
        )
    )


@v2._closed_shape(native=True)
def check_envelope(
    grant_compact: bytes, proof_compact: bytes, expected: ExpectedArtifact
) -> Result[ArtifactFacts]:
    """Verify issuer and holder signatures and all expected artifact and request bindings."""

    return v2._trying(
        lambda: cast(
            ArtifactFacts,
            v2._check_envelope_body(grant_compact, proof_compact, expected, "detached_artifact"),
        )
    )


@dataclass(frozen=True)
class RecoveryMembers:
    """Expected-context values for recovery lookup; their fingerprint authorizes nothing."""

    authority_scope: str
    caller_identity: str
    invocation_id: str
    grant_hash: bytes
    artifact_digest: bytes
    artifact_format: str
    operation: str
    cast_arguments: Tagged


@dataclass(frozen=True)
class RecoveryContext:
    """Host-selected scope, caller identity and typed arguments for recovery lookup."""

    authority_scope: str
    caller_identity: str
    cast_arguments: Tagged


def _exact_record(value: object, expected: type[Any]) -> None:
    if type(value) is not expected:
        _fail("artifact value: exact record type")
    from .facts import _Facts

    if issubclass(expected, _Facts):
        slot_names = cast(tuple[str, ...], expected.__slots__)
        if not all(hasattr(value, name) for name in slot_names):
            _fail("artifact value: missing facts field")
        return
    values = getattr(value, "__dict__", None)
    names = frozenset(field.name for field in fields(cast(Any, expected)))
    if not isinstance(values, dict) or frozenset(cast(dict[str, object], values)) != names:
        _fail("artifact value: exact record fields")


def _identifier_bytes(value: str, name: str, bounds: Bounds) -> bytes:
    if not v2._is_well_formed(value):
        _fail("artifact value: identifier UTF-8")
    raw = _unwrap(str_utf8(value))
    v2._require_string_or_uri(JString(raw), name, bounds)
    return raw


def _operation_bytes(value: str, name: str, bounds: Bounds) -> bytes:
    if not v2._is_well_formed(value):
        _fail("artifact value: operation UTF-8")
    raw = _unwrap(str_utf8(value))
    v2._require_operation(JString(raw), name, bounds)
    return raw


def _validate_artifact_facts(facts: ArtifactFacts, bounds: Bounds) -> None:
    """One closed facts validator, shared with the later ingestion construction."""
    _exact_record(facts, ArtifactFacts)
    if (
        not v2._is_int(facts.version)
        or facts.version != 2
        or facts.authorization != "not_evaluated"
    ):
        _fail("artifact facts: version or marker")
    if not v2._coherent_times(facts.issued_at, facts.not_before, facts.expires_at):
        _fail("artifact facts: coherent times")
    if not v2._is_int(facts.proof_issued_at):
        _fail("artifact facts: integral proof time")
    for name in ("issuer", "grant_id", "matched_audience", "proof_id"):
        _identifier_bytes(getattr(facts, name), name, bounds)
    if not v2._is_well_formed(facts.invocation_id):
        _fail("artifact facts: invocation UTF-8")
    v2._require_uuid(JString(_unwrap(str_utf8(facts.invocation_id))), "invocation_id")
    _operation_bytes(facts.operation, "operation", bounds)
    _operation_bytes(facts.artifact_format, "artifact_format", bounds)
    for value in (
        facts.issuer_key_fingerprint,
        facts.holder_thumbprint,
        facts.grant_hash,
        facts.request_hash,
        facts.artifact_digest,
    ):
        if type(value) is not bytes or len(value) != 32:
            _fail("artifact facts: digest width")
    _require_artifact_digest(facts.grant_hash)
    _require_artifact_digest(facts.artifact_digest)


def _validate_argument_shape(value: Tagged, bounds: Bounds) -> None:
    """Validate programmatic tag interiors before the existing projection walks them.

    The shared canonical request encoder remains the owner of projected-tree bounds and
    byte semantics. This guard closes malformed Python runtime shapes at the new boundary.
    """
    remaining = _unwrap(bounds_resolve(bounds, "total_nodes"))

    def walk(node: Tagged, depth: int) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > _unwrap(bounds_resolve(bounds, "depth")):
            _fail("artifact arguments: traversal bound")
        if type(node) is JNull:
            return
        if type(node) is JBool:
            if type(node.v) is not bool:
                _fail("artifact arguments: boolean tag")
        elif type(node) is JInt:
            if type(node.v) is not int:
                _fail("artifact arguments: integer tag")
        elif type(node) is JFloat:
            if type(node.v) is not float or not math.isfinite(node.v):
                _fail("artifact arguments: float tag")
        elif type(node) is JString:
            if type(node.v) is not bytes or not _unwrap(is_valid_utf8(node.v)):
                _fail("artifact arguments: string tag")
        elif type(node) is JArray:
            if not isinstance(node.v, (list, tuple)) or len(node.v) > _unwrap(
                bounds_resolve(bounds, "array_items")
            ):
                _fail("artifact arguments: array tag")
            for member in node.v:
                walk(member, depth + 1)
        elif type(node) is JObject:
            if type(node.v) is not dict or len(node.v) > _unwrap(
                bounds_resolve(bounds, "object_members")
            ):
                _fail("artifact arguments: object tag")
            for key, member in node.v.items():
                if type(key) is not str or not v2._is_well_formed(key):
                    _fail("artifact arguments: object key")
                if len(_unwrap(str_utf8(key))) > _unwrap(bounds_resolve(bounds, "key_bytes")):
                    _fail("artifact arguments: object key bound")
                walk(member, depth + 1)
        else:
            _fail("artifact arguments: unknown tag")

    walk(value, 0)


def _recovery_values(members: RecoveryMembers, bounds: Bounds) -> tuple[bytes, ...]:
    _exact_record(members, RecoveryMembers)
    scope = _identifier_bytes(members.authority_scope, "authority_scope", bounds)
    caller = _identifier_bytes(members.caller_identity, "caller_identity", bounds)
    if not v2._is_well_formed(members.invocation_id):
        _fail("artifact recovery: invocation UTF-8")
    invocation = _unwrap(str_utf8(members.invocation_id))
    v2._require_uuid(JString(invocation), "invocation_id")
    _require_artifact_digest(members.grant_hash)
    _require_artifact_digest(members.artifact_digest)
    format_bytes = _operation_bytes(members.artifact_format, "artifact_format", bounds)
    _operation_bytes(members.operation, "operation", bounds)
    _validate_argument_shape(members.cast_arguments, bounds)
    canonical_request = _request_jcs(members.operation, members.cast_arguments, bounds)
    return (
        scope,
        caller,
        invocation,
        members.grant_hash,
        members.artifact_digest,
        format_bytes,
        canonical_request,
    )


def _recovery_fingerprint_body(
    members: RecoveryMembers, bounds: Bounds, expected_request_hash: bytes | None = None
) -> bytes:
    values = _recovery_values(members, bounds)
    if expected_request_hash is not None:
        # P is encoded once above, then used by both the existing request domain and framing.
        actual = _unwrap(sha256(REQUEST_PREFIX_V2, values[-1]))
        if not v2._bytes_equal(actual, expected_request_hash):
            _fail("artifact recovery: request binding")
    return hash_framed(RECOVERY_PREFIX, values)


@v2._closed_shape(native=True)
def recovery_fingerprint(members: RecoveryMembers, bounds: Bounds | None = None) -> Result[bytes]:
    """Frame and hash the closed expected-context recovery members."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        return _recovery_fingerprint_body(members, b)

    return v2._trying(body)


@v2._closed_shape(native=True)
def recovery_fingerprint_for_facts(
    facts: ArtifactFacts, context: RecoveryContext, bounds: Bounds | None = None
) -> Result[bytes]:
    """Validate native artifact facts and request binding before hashing recovery members."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        _exact_record(context, RecoveryContext)
        _validate_artifact_facts(facts, b)
        members = RecoveryMembers(
            context.authority_scope,
            context.caller_identity,
            facts.invocation_id,
            facts.grant_hash,
            facts.artifact_digest,
            facts.artifact_format,
            facts.operation,
            context.cast_arguments,
        )
        return _recovery_fingerprint_body(members, b, facts.request_hash)

    return v2._trying(body)


@dataclass(frozen=True)
class RetainedBytesDigest:
    """Profile artifact digest of actual retained bytes; no retrieval or durability claim."""

    digest: bytes


@dataclass(frozen=True)
class RetainedPointer:
    """Exact opaque host-qualified location and immutable generation supplied by the host."""

    location: str
    generation: str


@dataclass(frozen=True)
class IngestionRecord:
    """Host-selected record identity, evaluation time and retained-bytes or pointer context."""

    record_id: str
    evaluation_time: int
    retention: RetainedBytesDigest | RetainedPointer


def _ingestion_i64(value: int, bounds: Bounds) -> bytes:
    # Only ingestion's encoded integers get this bound. Shared facts/RF8 stay unchanged.
    if not v2._is_int(value) or abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):
        _fail("artifact ingestion: symmetric integer magnitude")
    return value.to_bytes(8, "big", signed=True)


def _ingestion_fact_values(facts: ArtifactFacts, bounds: Bounds) -> tuple[bytes, ...]:
    """Closed 17-field sequence; authorization is validated rather than encoded."""
    return (
        _ingestion_i64(facts.version, bounds),
        _unwrap(str_utf8(facts.issuer)),
        _unwrap(str_utf8(facts.grant_id)),
        _unwrap(str_utf8(facts.matched_audience)),
        facts.issuer_key_fingerprint,
        facts.holder_thumbprint,
        _ingestion_i64(facts.issued_at, bounds),
        _ingestion_i64(facts.not_before, bounds),
        _ingestion_i64(facts.expires_at, bounds),
        _unwrap(str_utf8(facts.proof_id)),
        _unwrap(str_utf8(facts.invocation_id)),
        _unwrap(str_utf8(facts.operation)),
        _ingestion_i64(facts.proof_issued_at, bounds),
        facts.grant_hash,
        facts.request_hash,
        facts.artifact_digest,
        _unwrap(str_utf8(facts.artifact_format)),
    )


def _ingestion_pointer_text(value: str, limit: str, bounds: Bounds) -> bytes:
    if type(value) is not str or not v2._is_well_formed(value):
        _fail("artifact ingestion: pointer UTF-8")
    raw = _unwrap(str_utf8(value))
    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):
        _fail("artifact ingestion: pointer byte bound")
    return raw


def _ingestion_retention_values(
    retention: RetainedBytesDigest | RetainedPointer, bounds: Bounds
) -> tuple[bytes, tuple[bytes, ...]]:
    if type(retention) is RetainedBytesDigest:
        _exact_record(retention, RetainedBytesDigest)
        if type(retention.digest) is not bytes:
            _fail("artifact ingestion: retained digest type")
        _require_artifact_digest(retention.digest)
        return b"\x00", (retention.digest,)
    if type(retention) is RetainedPointer:
        _exact_record(retention, RetainedPointer)
        location = _ingestion_pointer_text(retention.location, "retention_location_bytes", bounds)
        generation = _ingestion_pointer_text(retention.generation, "object_version_bytes", bounds)
        return b"\x01", (location, generation)
    return _fail("artifact ingestion: retention variant")


@v2._closed_shape(native=True)
def ingestion_reference_digest(
    facts: ArtifactFacts, record: IngestionRecord, bounds: Bounds | None = None
) -> Result[bytes]:
    """Commit checked facts and host retention context; infer no storage or authority."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        _validate_artifact_facts(facts, b)
        _exact_record(record, IngestionRecord)
        record_id = _identifier_bytes(record.record_id, "record_id", b)
        evaluation_time = _ingestion_i64(record.evaluation_time, b)
        fact_values = _ingestion_fact_values(facts, b)
        retention_tag, retained_values = _ingestion_retention_values(record.retention, b)
        return _hash_ingestion(
            fact_values, (record_id, evaluation_time), retention_tag, retained_values
        )

    return v2._trying(body)
