"""Bounded Agent Client Protocol permission answers; facts never authorize effects."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, fields
from typing import cast

from . import v2
from .base64url import base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import SigningInput, _parse_compact
from .detached_artifact import _validate_produced_input
from .digest import _request_jcs
from .error import Result, _fail, _unwrap
from .facts import EnvelopeFacts
from .json_alg import JObject, JString, Tagged, json_decode, str_utf8, utf8_str

OPERATION = "ba.acp.permission.approve"
PROFILE = "bap-application-proof/permission-answer"
TYP = "ba+permission-answer-proof"
_DOMAIN = b"BAP-PERMISSION-ANSWER\x00REQUEST\x00"


class _Redacted:
    def __repr__(self) -> str:
        return type(self).__name__ + "<redacted>"


@dataclass(frozen=True, repr=False)
class Request(_Redacted):
    """Permission operation, typed arguments and opaque session identifier."""

    operation: str
    cast_arguments: Tagged
    session_id: str


@dataclass(frozen=True, repr=False)
class Envelope(_Redacted):
    """Raw major-2 grant and permission proof with the selected answer option."""

    grant: bytes
    proof: bytes
    selected_option: str


@dataclass(frozen=True, repr=False)
class Proof(_Redacted):
    """Holder proof input binding the permission request to one selected option."""

    holder_public_key: bytes
    grant_compact: bytes
    proof_id: str
    invocation_id: str
    issued_at: int
    nonce: str | None
    request: Request
    selected_option: str


@dataclass(frozen=True, repr=False)
class ExpectedAnswer(_Redacted):
    """Already-trusted issuer, expected request, allowed options and explicit time context."""

    trusted_issuer: v2.TrustedIssuer
    issuer: str
    audience: str
    invocation_id: str
    request: Request
    allowed_options: tuple[str, ...]
    evaluation_time: int
    clock_skew: int
    proof_max_age: int
    nonce: v2.NonceNotRequired | v2.NonceRequired
    bounds: Bounds | None = None


@dataclass(frozen=True, repr=False)
class DecodedProof(_Redacted):
    """Parsed permission proof claims whose signature and trust remain unevaluated."""

    version: int
    proof_id: str
    issued_at: int
    nonce: str | None
    invocation_id: str
    operation: str
    grant_hash: bytes
    request_hash: bytes
    holder_public_key: bytes
    holder_thumbprint: bytes
    verification: str = field(default="not_evaluated", init=False)


@dataclass(frozen=True, repr=False)
class PermissionAnswerFacts(_Redacted):
    """Verified permission-answer bindings with authorization left unevaluated."""

    version: int
    issuer: str
    grant_id: str
    issuer_key_fingerprint: bytes
    holder_thumbprint: bytes
    matched_audience: str
    issued_at: int
    not_before: int
    expires_at: int
    proof_id: str
    proof_issued_at: int
    invocation_id: str
    operation: str
    grant_hash: bytes
    request_hash: bytes
    request_digest: bytes
    request_operation: str
    session_id: str
    selected_option: str
    authorization: str = field(default="not_evaluated", init=False)


def _closed(value: Request | Envelope | Proof | ExpectedAnswer | SigningInput) -> None:
    if set(vars(value)) != {f.name for f in fields(value)}:
        _fail("permission answer: closed native value")


def _opaque(value: str, bounds: Bounds) -> None:
    raw = _unwrap(str_utf8(value))
    if not 0 < len(raw) <= _unwrap(bounds_resolve(bounds, "identifier_bytes")) or any(
        ord(c) < 32 or 127 <= ord(c) <= 159 for c in value
    ):
        _fail("permission answer: opaque identifier")


def _request(request: Request, bounds: Bounds) -> bytes:
    _closed(request)
    _opaque(request.session_id, bounds)
    p = _request_jcs(request.operation, request.cast_arguments, bounds)
    state = hashlib.sha256(_DOMAIN)
    for piece in (_unwrap(str_utf8(request.session_id)), p):
        state.update(len(piece).to_bytes(8, "big"))
        state.update(piece)
    return state.digest()


@v2._closed_shape
def request_digest(request: Request, bounds: Bounds | None = None) -> Result[bytes]:
    """Frame and hash the session identifier and canonical typed permission request."""

    return v2._trying(lambda: _request(request, _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))))


def _projection(request: Request, selected: str, bounds: Bounds) -> tuple[bytes, Tagged]:
    _opaque(selected, bounds)
    digest = _request(request, bounds)
    arguments = JObject(
        {
            "operation": JString(_unwrap(str_utf8(request.operation))),
            "arguments": request.cast_arguments,
            "session_id": JString(_unwrap(str_utf8(request.session_id))),
            "request_digest": JString(_unwrap(base64url_encode(digest))),
            "selected_option": JString(_unwrap(str_utf8(selected))),
        }
    )
    _request_jcs(OPERATION, arguments, bounds)
    return digest, arguments


@v2._closed_shape
def proof_signing_input(proof: Proof, bounds: Bounds | None = None) -> Result[SigningInput]:
    """Validate permission-answer claims and return their exact JWS signing input."""

    def body() -> SigningInput:
        _closed(proof)
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _, arguments = _projection(proof.request, proof.selected_option, b)
        v2._require_ok(v2.decode_grant(proof.grant_compact, b), "permission answer: major-2 grant")
        p = v2.ProofProducer(
            proof.holder_public_key,
            proof.proof_id,
            "",
            "",
            proof.issued_at,
            proof.invocation_id,
            OPERATION,
            proof.grant_compact,
            arguments,
            proof.nonce,
        )
        signing = v2._proof_signing_input_body(p, b, "permission_answer")
        _validate_produced_input(signing, b)
        return signing

    return v2._trying(body)


@v2._closed_shape
def assemble_compact(
    signing_input: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate only the permission-answer proof signing kind."""

    def body() -> bytes:
        _closed(signing_input)
        return cast(
            bytes,
            v2._require_ok(
                v2._assemble_compact_for(signing_input, signature, bounds, "permission_answer"),
                "permission answer: assembly",
            ),
        )

    return v2._trying(body)


@v2._closed_shape
def decode_proof(compact: bytes, bounds: Bounds | None = None) -> Result[DecodedProof]:
    """Parse permission-answer proof claims without evaluating signature or trust."""

    def body() -> DecodedProof:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        seg = _parse_compact(compact, b)
        thumb, public_key = v2._parse_proof_header(seg, b, "permission_answer")
        p = _unwrap(json_decode(seg.payload_bytes, b))
        v2._validate_proof_payload(p, b, "permission_answer")
        if not isinstance(p, JObject):
            _fail("permission answer: proof object")
        nonce = _unwrap(utf8_str(cast(JString, p.v["nonce"]).v)) if "nonce" in p.v else None
        return DecodedProof(
            2,
            v2._require_string_or_uri(p.v["jti"], "jti", b),
            v2._require_int(p.v["iat"], "iat"),
            nonce,
            v2._require_uuid(p.v["ba_inv"], "ba_inv"),
            OPERATION,
            v2._require_b64url_n(p.v["ath"], "ath", 32),
            v2._require_b64url_n(p.v["ba_req"], "ba_req", 32),
            public_key,
            thumb,
        )

    return v2._trying(body)


@v2._closed_shape
def check_envelope(envelope: Envelope, expected: ExpectedAnswer) -> Result[PermissionAnswerFacts]:
    """Verify grant, holder proof, request and selected-option bindings; never authorize."""

    def body() -> PermissionAnswerFacts:
        _closed(envelope)
        _closed(expected)
        b = _unwrap(coerce_bounds(expected.bounds or MAXIMUM_BOUNDS))
        options = expected.allowed_options
        if not 0 < len(options) <= _unwrap(bounds_resolve(b, "array_items")) or len(
            set(options)
        ) != len(options):
            _fail("permission answer: allowed options")
        for option in options:
            _opaque(option, b)
        if envelope.selected_option not in options:
            _fail("permission answer: option membership")
        digest, arguments = _projection(expected.request, envelope.selected_option, b)
        if abs(expected.evaluation_time) > _unwrap(bounds_resolve(b, "integer_magnitude")):
            _fail("permission answer: evaluation time")
        x = v2.ExpectedRequest(
            expected.trusted_issuer,
            expected.issuer,
            expected.audience,
            "",
            "",
            expected.invocation_id,
            OPERATION,
            arguments,
            expected.evaluation_time,
            expected.clock_skew,
            expected.proof_max_age,
            expected.nonce,
            b,
        )
        f = cast(
            EnvelopeFacts,
            v2._check_envelope_body(envelope.grant, envelope.proof, x, "permission_answer"),
        )
        return PermissionAnswerFacts(
            f.version,
            f.issuer,
            f.grant_id,
            f.issuer_key_fingerprint,
            f.holder_thumbprint,
            f.matched_audience,
            f.grant_issued_at,
            f.grant_not_before,
            f.grant_expires_at,
            f.proof_id,
            f.proof_issued_at,
            f.invocation_id,
            f.operation,
            f.grant_hash,
            f.request_hash,
            digest,
            expected.request.operation,
            expected.request.session_id,
            envelope.selected_option,
        )

    return v2._trying(body)
